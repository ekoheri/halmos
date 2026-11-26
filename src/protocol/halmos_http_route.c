#include "halmos_http_route.h"
#include "halmos_global.h"
#include "halmos_core_config.h"
#include "halmos_http_utils.h"
#include "halmos_http_vhost.h"
#include "halmos_log.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#include <sys/stat.h>
#include <errno.h>
#include <time.h>
#include <sys/inotify.h>
#include <pthread.h>
#include <unistd.h>
#include <pwd.h>

// #define route_config_filename "/etc/halmos/route.conf"

// Definisi variabel global
RouteTable g_routes[MAX_ROUTES];
int g_total_routes = 0;
static time_t last_file_mtime = 0;

static int g_root_inotify_wd = -1;

static pthread_rwlock_t g_route_rwlock = PTHREAD_RWLOCK_INITIALIZER;
static struct timespec last_file_mtim = {0, 0};

// Helper internal untuk konversi string ke Enum
static RouteType parse_route_type(const char *s);
static FcgiBackend parse_fcgi_type(const char *s);
static void route_load(const char *path_route);
static void trim_util(char *str);

static int timespec_not_equal(const struct timespec *a, const struct timespec *b) {
    return (a->tv_sec != b->tv_sec) || (a->tv_nsec != b->tv_nsec);
}

static void build_root_htroute_path(char *out_path, size_t out_size) {
    char doc_root_clean[256];
    snprintf(doc_root_clean, sizeof(doc_root_clean), "%s", config.document_root);
    trim_whitespace(doc_root_clean);

    size_t len = strlen(doc_root_clean);
    if (len > 0 && doc_root_clean[len - 1] == '/') {
        snprintf(out_path, out_size, "%s.htroute", doc_root_clean);
    } else {
        snprintf(out_path, out_size, "%s/.htroute", doc_root_clean);
    }
}

static void ensure_editable_htroute_perms(const char *path_route) {
    // Beri izin baca/tulis agar user non-root tetap bisa mengedit tanpa sudo
    if (chmod(path_route, 0666) != 0) {
        write_log("[ROUTER] Warning: failed to chmod 0666 on %s: %s", path_route, strerror(errno));
    }

    // Jika dijalankan dengan sudo/root, kembalikan kepemilikan ke pemanggil SUDO_UID/SUDO_GID bila ada
    if (geteuid() == 0) {
        const char *sudo_uid_env = getenv("SUDO_UID");
        const char *sudo_gid_env = getenv("SUDO_GID");
        if (sudo_uid_env && sudo_gid_env) {
            uid_t uid = (uid_t)strtoul(sudo_uid_env, NULL, 10);
            gid_t gid = (gid_t)strtoul(sudo_gid_env, NULL, 10);
            if (uid > 0 && chown(path_route, uid, gid) != 0) {
                write_log("[ROUTER] Warning: failed to chown %s to %u:%u: %s",
                          path_route, (unsigned)uid, (unsigned)gid, strerror(errno));
            }
        }
    }
}

void http_route_auto_reload() {
    static time_t last_check = 0;
    time_t now = time(NULL);

    if (now - last_check < 5) return;
    last_check = now;

    char doc_root_clean[256];
    snprintf(doc_root_clean, sizeof(doc_root_clean), "%s", config.document_root);
    
    // Pakai fungsi trim kamu di sini
    trim_whitespace(doc_root_clean); 

    char path_route[512];
    size_t len = strlen(doc_root_clean);
    
    // Gabungkan path (menangani slash di ujung)
    if (len > 0 && doc_root_clean[len - 1] == '/') {
        snprintf(path_route, sizeof(path_route), "%s.htroute", doc_root_clean);
    } else {
        snprintf(path_route, sizeof(path_route), "%s/.htroute", doc_root_clean);
    }

    struct stat st;
    int res = stat(path_route, &st);
    
    if (res == 0) {
        if (st.st_mtime > last_file_mtime) {
            route_load(path_route);
            last_file_mtime = st.st_mtime;
        }
    } else {
        // INI BAGIAN PENTING: Apa alasan sebenarnya?
        int err_code = errno;
        if (err_code == ENOENT) {
            // File tidak ada, panggil load_routes untuk buat baru
            write_log("[ROUTER] File .htroute not found, attempting to create...");
            route_load(path_route);
        } else {
            // Jika bukan ENOENT, maka ini adalah masalah Izin atau Path Rusak
            //write_log_error("[ROUTER] SYSTEM ERROR on path: [%s]", path_route);
            write_log_error_code(ERR_PROTO_ROUTE_FAIL, path_route);
        }
    }
}

void http_route_init_root(void) {
    pthread_rwlock_wrlock(&g_route_rwlock);
    g_total_routes = 0;
    last_file_mtim.tv_sec = 0;
    last_file_mtim.tv_nsec = 0;
    pthread_rwlock_unlock(&g_route_rwlock);

    http_route_reload_root();
}

void http_route_reload_root(void) {
    char path_route[512];
    build_root_htroute_path(path_route, sizeof(path_route));

    struct stat st;
    if (stat(path_route, &st) == 0) {
        pthread_rwlock_rdlock(&g_route_rwlock);
        int need_reload = timespec_not_equal(&st.st_mtim, &last_file_mtim) || (g_total_routes == 0);
        pthread_rwlock_unlock(&g_route_rwlock);

        if (need_reload) {
            pthread_rwlock_wrlock(&g_route_rwlock);
            if (timespec_not_equal(&st.st_mtim, &last_file_mtim) || g_total_routes == 0) {
                route_load(path_route);
                last_file_mtim = st.st_mtim;
                write_log("[ROUTER] Root routes loaded/updated (%d routes) from %s", g_total_routes, path_route);
            }
            pthread_rwlock_unlock(&g_route_rwlock);
        }
    } else if (errno == ENOENT) {
        pthread_rwlock_wrlock(&g_route_rwlock);
        route_load(path_route);
        if (stat(path_route, &st) == 0) {
            last_file_mtim = st.st_mtim;
        }
        pthread_rwlock_unlock(&g_route_rwlock);
    } else {
        write_log_error_code(ERR_PROTO_ROUTE_FAIL, path_route);
    }
}

int http_route_watch_root_inotify(int inotify_fd) {
    if (inotify_fd < 0 || config.document_root[0] == '\0') return -1;

    char root_clean[256];
    snprintf(root_clean, sizeof(root_clean), "%s", config.document_root);
    trim_whitespace(root_clean);

    g_root_inotify_wd = inotify_add_watch(inotify_fd, root_clean, IN_MODIFY | IN_CREATE | IN_MOVED_TO | IN_DELETE);
    return g_root_inotify_wd;
}

int http_route_is_root_watch(int wd) {
    return (g_root_inotify_wd >= 0 && wd == g_root_inotify_wd);
}

static RouteTable* match_in_table(RouteTable *table, int count, const char *uri) {
    if (!table || count <= 0 || !uri) return NULL;

    RouteTable *best_match = NULL;
    size_t max_len = 0;

    for (int i = 0; i < count; i++) {
        size_t source_len = strlen(table[i].source);
        //fprintf(stderr, "[DEBUG_ROUTE] loop[%d]: uri='%s', src='%s', len=%zu, cmp=%d\n",
        //        i, uri, table[i].source, source_len, strncmp(uri, table[i].source, source_len));
        if (source_len > 0 && strncmp(uri, table[i].source, source_len) == 0) {
            if (source_len > max_len) {
                max_len = source_len;
                best_match = &table[i];
            }
        }
    }
    return best_match;
}

RouteTable* http_route_match(VHostEntry *vh, const char *uri) {
    static _Thread_local RouteTable tls_match;

    //fprintf(stderr, "[DEBUG_ROUTE] match masuk: uri=%s, vh=%p, vh_routes=%d, g_total_routes=%d\n",
    //        uri ? uri : "NULL", (void*)vh, vh ? vh->total_routes : -1, g_total_routes);
    if (!uri) return NULL;

    // 1. Cek rute spesifik Virtual Host jika tersedia
    if (vh && vh->total_routes > 0) {
        RouteTable *vh_match = match_in_table(vh->routes, vh->total_routes, uri);
        if (vh_match != NULL) {
            tls_match = *vh_match;
            return &tls_match;
        }
    }

    // 2. Fallback ke rute global milik document_root (jika vh NULL atau tidak ada match di vh)
    pthread_rwlock_rdlock(&g_route_rwlock);
    RouteTable *result = NULL;
    if (g_total_routes > 0) {
        RouteTable *global_match = match_in_table(g_routes, g_total_routes, uri);
        if (global_match != NULL) {
            tls_match = *global_match;
            result = &tls_match;
        }
    }
    pthread_rwlock_unlock(&g_route_rwlock);

    return result;
}

/**
 * Melakukan transformasi URL berdasarkan tipe rute (NONE, QUERY, PATH).
 */
void http_route_apply_logic(RouteTable *match, const char *original_uri, char *out_target, char *out_query, char *out_path_info) {
    // 1. Tentukan file mana yang akan dieksekusi (Target)
    // original_uri: "/p/1" -> out_target: "/produk.php"
    strcpy(out_target, match->target);

    // 2. Ambil sisa setelah source
    // Misal source "/p", original_uri "/p/1", maka remainder adalah "/1"
    const char *remainder = original_uri + strlen(match->source);

    if (match->type == RT_NONE) {
        out_query[0] = '\0';
        out_path_info[0] = '\0';
    } 
    else if (match->type == RT_PATH) {
        // Tipe PATH: /info-path/user/123 -> out_path_info: "/user/123"
        strcpy(out_path_info, remainder);
        out_query[0] = '\0';
    } 
    else if (match->type == RT_QUERY) {
        // Tipe QUERY: /p/1 -> out_query: "id=1"
        out_path_info[0] = '\0';
        out_query[0] = '\0';

        char temp[256];
        strncpy(temp, remainder, sizeof(temp)-1);
        
        // Buang slash di depan (/1 jadi 1)
        char *p = temp;
        if (*p == '/') p++;

        int var_idx = 0;
        char *token = strtok(p, "/");
        while (token && var_idx < match->var_count) {
            char pair[128];
            // Susun: "id=1" atau "&alamat=malang"
            snprintf(pair, sizeof(pair), "%s%s=%s", 
                     (var_idx > 0 ? "&" : ""), 
                     match->var_names[var_idx], 
                     token);
            strcat(out_query, pair);
            token = strtok(NULL, "/");
            var_idx++;
        }
    }
    //fprintf(stderr, "[DEBUG_ROUTE] apply_logic: uri=%s -> target=%s, query=%s, path=%s\n",
    //        original_uri, out_target, out_query, out_path_info);
}


RouteType parse_route_type(const char *s) {
    if (strcmp(s, "QUERY") == 0) return RT_QUERY;
    if (strcmp(s, "PATH") == 0) return RT_PATH;
    return RT_NONE;
}

FcgiBackend parse_fcgi_type(const char *s) {
    if (strcmp(s, "FCGI_PY") == 0) return FCGI_PY;
    if (strcmp(s, "FCGI_RS") == 0) return FCGI_RS;
    return FCGI_PHP;
}

void route_load(const char *path_route) {
    FILE *fp = fopen(path_route, "r");
    if (!fp) {
        if (errno == ENOENT) {
            fp = fopen(path_route, "w");
            if (fp) {
                fprintf(fp,
                    "# Halmos Dynamic Route Configuration\n"
                    "#\n"
                    "# TYPE      : NONE | QUERY | PATH\n"
                    "# SOURCE    : Prefix URI masuk (contoh: /p, /hello-laravel, /api/v1/items)\n"
                    "# TARGET    : Script/endpoint tujuan (contoh: /produk.php, /hello-laravel/public/index.php, /app.py)\n"
                    "# FCGI_TYPE : FCGI_PHP | FCGI_PY | FCGI_RS\n"
                    "# [VARS]    : Wajib untuk tipe QUERY, daftar nama parameter dipisah koma\n"
                    "#\n"
                    "# Format:\n"
                    "# %-6s | %-30s | %-38s | %-9s | %s\n"
                    "#\n"
                    "# --- Contoh Rute (Hapus tanda '#' di awal baris untuk mengaktifkan) ---\n"
                    "#%-6s | %-30s | %-38s | %-9s | %s\n"
                    "#%-6s | %-30s | %-38s | %-9s | %s\n"
                    "#%-6s | %-30s | %-38s | %-9s |\n"
                    "#%-6s | %-30s | %-38s | %-9s |\n"
                    "#%-6s | %-30s | %-38s | %-9s |\n"
                    "#%-6s | %-30s | %-38s | %-9s |\n",
                    "TYPE",  "SOURCE",                         "TARGET",                                 "FCGI_TYPE", "[VARS]",
                    "QUERY", "/p",                             "/produk.php",                            "FCGI_PHP",  "[id]",
                    "QUERY", "/produk",                        "/produk.php",                            "FCGI_PHP",  "[kategori, id]",
                    "PATH",  "/artikel",                       "/artikel.php",                           "FCGI_PHP",
                    "PATH",  "/hello-laravel",                 "/hello-laravel/public/index.php",        "FCGI_PHP",
                    "NONE",  "/health",                        "/health.py",                             "FCGI_PY",
                    "NONE",  "/rust-ping",                     "/ping.rs",                               "FCGI_RS"
                );
                
                fclose(fp);
                ensure_editable_htroute_perms(path_route);
                write_log("[ROUTER] Created new empty config file: %s", path_route);
            }
            g_total_routes = 0;
            return;
        } else {
            write_log_error_code(ERR_PROTO_ROUTE_ACCESS, path_route);
            return;
        }
    }

    RouteTable temp_routes[MAX_ROUTES];
    int temp_count = 0;
    char line[512];

    while (fgets(line, sizeof(line), fp) && temp_count < MAX_ROUTES) {
        if (line[0] == '#' || line[0] == '\n' || line[0] == '\r') continue;

        RouteTable *rt = &temp_routes[temp_count];
        char type_str[16], fcgi_str[16], vars_str[256] = {0};

        int n = sscanf(line, "%[^|]|%[^|]|%[^|]|%[^|]|%[^\n]",
                       type_str, rt->source, rt->target, fcgi_str, vars_str);

        if (n >= 4) {
            trim_util(type_str); trim_util(rt->source);
            trim_util(rt->target); trim_util(fcgi_str);

            rt->type = parse_route_type(type_str);
            rt->fcgi_type = parse_fcgi_type(fcgi_str);
            rt->var_count = 0;

            if (n == 5 && rt->type == RT_QUERY) {
                char *start = strchr(vars_str, '[');
                char *end = strchr(vars_str, ']');
                if (start && end) {
                    *end = '\0';
                    char *token = strtok(start + 1, ",");
                    while (token && rt->var_count < MAX_VAR_COUNT) {
                        trim_util(token);
                        strncpy(rt->var_names[rt->var_count++], token, MAX_VAR_NAME_LEN - 1);
                        token = strtok(NULL, ",");
                    }
                }
            }
            temp_count++;
        }
    }

    fclose(fp);

    memcpy(g_routes, temp_routes, sizeof(RouteTable) * (size_t)temp_count);
    g_total_routes = temp_count;

    //fprintf(stderr, "[DEBUG_ROUTE] route_load selesai: path=%s, g_total_routes=%d\n",
    //        path_route, g_total_routes);
    write_log("[ROUTER] Successfully loaded %d routes from config", g_total_routes);
}

void trim_util(char *str) {
    if (!str) return;
    char *start = str;
    while (isspace((unsigned char)*start)) start++;

    if (*start == '\0') {
        str[0] = '\0';
        return;
    }

    char *end = start + strlen(start) - 1;
    while (end > start && isspace((unsigned char)*end)) end--;
    end[1] = '\0';

    if (start != str) {
        memmove(str, start, (end - start) + 2);
    }
}