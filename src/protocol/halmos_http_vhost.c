#include "halmos_http_vhost.h"
#include "halmos_global.h"
#include "halmos_log.h"
#include "halmos_http_utils.h"

#include <string.h>
#include <stdio.h>
#include <sys/stat.h>
#include <errno.h>
#include <sys/inotify.h>
#include <unistd.h>
#include <sys/epoll.h>

// Variabel global internal untuk menyimpan FD inotify vhost
static int g_vhost_inotify_fd = -1;

static void _vhost_load_single_route_file(VHostEntry *vh, const char *path);

/**
 * Mencari pointer ke struktur VHost berdasarkan header Host.
 * Jika tidak ditemukan, akan mengembalikan default context (jika ada).
 */
VHostEntry* http_vhost_get_context(const char *incoming_host) {
    if (!incoming_host) return NULL;

    // 1. Bersihkan incoming_host dari port (misal: localhost:8080 -> localhost)
    char clean_host[128];
    strncpy(clean_host, incoming_host, sizeof(clean_host) - 1);
    clean_host[sizeof(clean_host) - 1] = '\0';
    
    char *port_ptr = strchr(clean_host, ':');
    if (port_ptr) *port_ptr = '\0';

    // 2. Logika SKIP WWW (p_host)
    const char *p_host = clean_host;
    if (strncasecmp(clean_host, "www.", 4) == 0) {
        p_host += 4;
    }

    // 3. Iterasi mencari yang cocok di config global
    // config.vhosts adalah array HalmosVHost yang sudah diparsing dari halmos.conf
    for (int i = 0; i < config.vhost_count; i++) {
        // Cek domain asli atau domain tanpa www
        if (strcasecmp(config.vhosts[i].host, clean_host) == 0 || 
            strcasecmp(config.vhosts[i].host, p_host) == 0) {
            
            // Increment request count untuk statistik Monitor API
            config.vhosts[i].request_count++;
            return &config.vhosts[i];
        }
    }

    return NULL; // Tidak ditemukan
}

/**
 * Inisialisasi awal. Memastikan semua VHost mulai dengan 0 rute,
 * membersihkan BackendGroup khusus, dan memuat .htroute.
 */
void http_vhost_init_all() {
    for (int i = 0; i < config.vhost_count; i++) {
        config.vhosts[i].total_routes = 0;
        config.vhosts[i].last_route_mtime = 0;
        config.vhosts[i].request_count = 0;

        /* * PENTING: Jika di config.c saat parsing data VHost tidak ditemukan,
         * kita pastikan di sini node_count adalah 0. 
         * Ini agar logika fallback ke Global Config berjalan aman.
         */
        // Hanya reset jika belum diisi oleh parser (safety first)
        if (config.vhosts[i].python.node_count < 0) config.vhosts[i].python.node_count = 0;
        if (config.vhosts[i].php.node_count < 0)    config.vhosts[i].php.node_count = 0;
        if (config.vhosts[i].rust.node_count < 0)   config.vhosts[i].rust.node_count = 0;
    }
    
    // Melakukan load awal untuk semua file .htroute
    http_vhost_reload_routes();
}

/**
 * Menginisialisasi inotify untuk memantau perubahan file .htroute di setiap direktori vhost root.
 * Dipanggil sekali saat server start (misal di http_vhost_init_all atau main initialization).
 */
int http_vhost_init_inotify(int epoll_fd) {
    g_vhost_inotify_fd = inotify_init1(IN_NONBLOCK);
    if (g_vhost_inotify_fd < 0) {
        write_log_error_code(ERR_PROTO_INOTIFY_INIT, strerror(errno));
        return -1;
    }

    for (int i = 0; i < config.vhost_count; i++) {
        if (config.vhosts[i].root[0] == '\0') continue;

        char root_clean[256];
        strncpy(root_clean, config.vhosts[i].root, sizeof(root_clean) - 1);
        root_clean[sizeof(root_clean) - 1] = '\0';
        trim_whitespace(root_clean);

        int wd = inotify_add_watch(g_vhost_inotify_fd, root_clean, IN_MODIFY | IN_CREATE | IN_MOVED_TO);
        if (wd < 0) {
            write_log_error_code(ERR_PROTO_INOTIFY_WATCH, root_clean, strerror(errno));
        }
    }

    // Daftarkan direktori document root agar perubahan /var/www/html/.htroute terdeteksi
    const char *doc_root = (config.document_root[0] != '\0') ? config.document_root : "/var/www/html";
    char doc_root_clean[256];
    strncpy(doc_root_clean, doc_root, sizeof(doc_root_clean) - 1);
    doc_root_clean[sizeof(doc_root_clean) - 1] = '\0';
    trim_whitespace(doc_root_clean);

    int root_wd = inotify_add_watch(g_vhost_inotify_fd, doc_root_clean, IN_MODIFY | IN_CREATE | IN_MOVED_TO);
    if (root_wd < 0) {
        write_log_error_code(ERR_PROTO_INOTIFY_WATCH, doc_root_clean, strerror(errno));
    }

    struct epoll_event ev;
    ev.data.fd = g_vhost_inotify_fd;
    ev.events = EPOLLIN;
    if (epoll_ctl(epoll_fd, EPOLL_CTL_ADD, g_vhost_inotify_fd, &ev) < 0) {
        write_log_error_code(ERR_PROTO_INOTIFY_EPOLL, strerror(errno));
        close(g_vhost_inotify_fd);
        g_vhost_inotify_fd = -1;
        return -1;
    }

    return g_vhost_inotify_fd;
}

void http_vhost_reload_routes() {
    for (int i = 0; i < config.vhost_count; i++) {
        char path_route[512];
        char root_clean[256];
        
        if (config.vhosts[i].root[0] == '\0') {
            continue;
        }

        strncpy(root_clean, config.vhosts[i].root, sizeof(root_clean)-1);
        root_clean[sizeof(root_clean)-1] = '\0';
        trim_whitespace(root_clean);

        size_t len = strlen(root_clean);
        if (len > 0 && root_clean[len-1] == '/') {
            snprintf(path_route, sizeof(path_route), "%s.htroute", root_clean);
        } else {
            snprintf(path_route, sizeof(path_route), "%s/.htroute", root_clean);
        }

        struct stat st;
        if (stat(path_route, &st) == 0) {
            // FILE ADA: Reload jika mtime berubah
            if (st.st_mtime > config.vhosts[i].last_route_mtime) {
                _vhost_load_single_route_file(&config.vhosts[i], path_route);
                config.vhosts[i].last_route_mtime = st.st_mtime;
                write_log("[VHOST] Routes updated dynamically for %s", config.vhosts[i].host);
            }
        } else {
            // FILE TIDAK ADA: Reset rute
            if (config.vhosts[i].total_routes > 0) {
                config.vhosts[i].total_routes = 0;
                config.vhosts[i].last_route_mtime = 0;
            }
        }
    }
}

/**
 * Fungsi handler yang dipanggil oleh event loop utama ketika g_vhost_inotify_fd siap dibaca (EPOLLIN)
 */
void http_vhost_handle_inotify_event() {
    if (g_vhost_inotify_fd < 0) return;

    char buffer[4096] __attribute__((aligned(__alignof__(struct inotify_event))));
    int vhost_triggered = 0;
    int root_triggered = 0;

    while (1) {
        ssize_t len = read(g_vhost_inotify_fd, buffer, sizeof(buffer));
        if (len < 0) {
            if (errno == EINTR) continue;
            if (errno == EAGAIN || errno == EWOULDBLOCK) break;
            break;
        }
        if (len == 0) break;

        const struct inotify_event *event;
        for (char *ptr = buffer; ptr < buffer + len;
             ptr += sizeof(struct inotify_event) + event->len) {
            event = (const struct inotify_event *)ptr;
            if (event->len > 0 && strstr(event->name, ".htroute") != NULL) {
                if (http_route_is_root_watch(event->wd)) {
                    root_triggered = 1;
                } else {
                    vhost_triggered = 1;
                }
            }
        }
    }

    if (vhost_triggered) {
        http_vhost_reload_routes();
    }
    if (root_triggered) {
        http_route_reload_root();
    }
}

int http_vhost_get_inotify_fd(void) {
    return g_vhost_inotify_fd;
}

/*
FUNGSI HELPER
*/

void _vhost_load_single_route_file(VHostEntry *vh, const char *path) {
    if (!vh) return;

    FILE *fp = fopen(path, "r");
    if (!fp) {
        // Jika file tidak bisa dibuka, kita biarkan rute lama tetap ada 
        // atau bisa log error sesuai kebutuhan
        return; 
    }

    // Gunakan variabel sementara untuk menghitung rute yang berhasil di-parse
    int temp_count = 0;
    char line[512];
    
    // Kita bersihkan dulu buffer rute sementara di vh (opsional tapi bagus untuk keamanan data)
    // memset(vh->routes, 0, sizeof(vh->routes));

    while (fgets(line, sizeof(line), fp) && temp_count < MAX_ROUTES) {
        // Skip baris komentar (#) atau baris kosong
        if (line[0] == '#' || line[0] == '\n' || line[0] == '\r' || line[0] == ' ') continue;

        RouteTable *rt = &vh->routes[temp_count];
        char type_str[16], fcgi_str[16], vars_str[256] = {0};
        
        // Parsing dengan delimiter |
        // Format: TYPE|SOURCE|TARGET|FCGI_TYPE|VARS
        int n = sscanf(line, "%[^|]|%[^|]|%[^|]|%[^|]|%[^\n]", 
                       type_str, rt->source, rt->target, fcgi_str, vars_str);

        if (n >= 4) {
            // Bersihkan spasi di sekitar string
            trim_whitespace(type_str); 
            trim_whitespace(rt->source); 
            trim_whitespace(rt->target); 
            trim_whitespace(fcgi_str);

            // Tentukan tipe rute (QUERY string atau PATH based)
            rt->type = (strcmp(type_str, "QUERY") == 0) ? RT_QUERY : 
                       (strcmp(type_str, "PATH") == 0) ? RT_PATH : RT_NONE;
            
            // Mapping tipe backend FastCGI
            if (strcmp(fcgi_str, "FCGI_PY") == 0) rt->fcgi_type = FCGI_PY;
            else if (strcmp(fcgi_str, "FCGI_RS") == 0) rt->fcgi_type = FCGI_RS;
            else if (strcmp(fcgi_str, "FCGI_PHP") == 0) rt->fcgi_type = FCGI_PHP;
            else rt->fcgi_type = FCGI_PHP;

            // Parsing variabel tambahan jika tipe rute adalah QUERY (format: [var1,var2])
            rt->var_count = 0;
            if (n == 5 && rt->type == RT_QUERY) {
                char *start = strchr(vars_str, '[');
                char *end = strchr(vars_str, ']');
                if (start && end) {
                    *end = '\0';
                    char *token = strtok(start + 1, ",");
                    while (token && rt->var_count < 10) {
                        trim_whitespace(token);
                        strncpy(rt->var_names[rt->var_count++], token, 31);
                        token = strtok(NULL, ",");
                    }
                }
            }
            temp_count++;
        }
    }
    
    // Update jumlah rute secara "Atomic" di akhir proses
    vh->total_routes = temp_count;
    
    fclose(fp);
}
