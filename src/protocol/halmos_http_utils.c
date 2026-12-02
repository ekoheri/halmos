#include "halmos_http_utils.h"
#include "halmos_global.h"
#include "halmos_core_config.h"
#include "halmos_log.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <fcntl.h>
#include <ctype.h>
#include <sys/time.h>
#include <time.h>
#include <sys/sysinfo.h> // untuk info CPU dan RAM
#include <errno.h>

#define PATH_MAX 4096

static int equals_ci(const char *a, size_t len, const char *b) {
    size_t blen = strlen(b);
    if (len != blen) return 0;
    for (size_t i = 0; i < len; i++) {
        if (tolower((unsigned char)a[i]) != tolower((unsigned char)b[i])) {
            return 0;
        }
    }
    return 1;
}

static int starts_with_dot_env_ci(const char *seg, size_t len) {
    if (len < 4) return 0;
    const char prefix[] = ".env";
    for (size_t i = 0; i < 4; i++) {
        if (tolower((unsigned char)seg[i]) != prefix[i]) {
            return 0;
        }
    }
    return (len == 4 || seg[4] == '.');
}

int http_is_forbidden_uri(const char *uri) {
    if (!uri || uri[0] == '\0') return 0;

    const char *q = strchr(uri, '?');
    size_t path_len = q ? (size_t)(q - uri) : strlen(uri);

    const char *p = uri;
    const char *end = uri + path_len;

    while (p < end) {
        while (p < end && *p == '/') p++;
        if (p >= end) break;

        const char *seg_start = p;
        while (p < end && *p != '/') p++;
        size_t seg_len = (size_t)(p - seg_start);

        if (equals_ci(seg_start, seg_len, "..")) {
            return 1;
        }

        if (starts_with_dot_env_ci(seg_start, seg_len) ||
            equals_ci(seg_start, seg_len, ".git") ||
            equals_ci(seg_start, seg_len, ".htaccess") ||
            equals_ci(seg_start, seg_len, ".htroute") ||
            equals_ci(seg_start, seg_len, "vendor") ||
            equals_ci(seg_start, seg_len, "storage") ||
            equals_ci(seg_start, seg_len, "app") ||
            equals_ci(seg_start, seg_len, "bootstrap") ||
            equals_ci(seg_start, seg_len, "config") ||
            equals_ci(seg_start, seg_len, "database") ||
            equals_ci(seg_start, seg_len, "resources") ||
            equals_ci(seg_start, seg_len, "routes") ||
            equals_ci(seg_start, seg_len, "tests")) {
            return 1;
        }
    }

    return 0;
}

// Fungsi untuk men-dekode URL
// Contoh : ?nama=Eko+hHeri
// Menjadi : ?nama = Eko Heri
void url_decode(char *src) {
    char *dst = src;
    while (*src) {
        if (*src == '+') {
            // Dalam URL, '+' biasanya berarti spasi
            *dst = ' ';
        } else if (*src == '%' && isxdigit(src[1]) && isxdigit(src[2])) {
            // Ambil 2 digit hex (misal %20)
            char hex[3] = { src[1], src[2], '\0' };
            *dst = (char)strtol(hex, NULL, 16);
            src += 2;
        } else {
            *dst = *src;
        }
        src++;
        dst++;
    }
    *dst = '\0';
}

// Fungsi untuk menghapus spasi sebelah kanan tulisan
void trim_right(char *s) {
    if (!s) return;
    int len = strlen(s);
    while (len > 0 && (s[len-1] == '\r' || s[len-1] == '\n' || isspace(s[len-1]))) {
        s[len-1] = '\0';
        len--;
    }
}

// Fungsi untuk mengenkode satu pasangan parameter (name-value)
void trim_whitespace(char *str) {
    int len = strlen(str);
    while (len > 0 && (str[len - 1] == ' ' || str[len - 1] == '\r' || str[len - 1] == '\n' || str[len - 1] == '\t')) {
        str[len - 1] = '\0';
        len--;
    }
}

/****************************************
 * Fungsi untuk mengambil nilai waktu sistem
 * Tanggal, bulan, tahun, jam, menit, detik, milidetik
****************************************/
char *get_time_string() {
    struct timeval tv;
    gettimeofday(&tv, NULL);
    
    // Mengambil waktu dalam format struct tm (GMT)
    struct tm *tm_info = localtime(&tv.tv_sec);

    // Alokasikan buffer untuk waktu dan milidetik
    char *buf = (char *)malloc(64);
    if (!buf) return NULL; 

    // Format waktu tanpa milidetik terlebih dahulu
    strftime(buf, 64, "%a, %d %b %Y %H:%M:%S", tm_info);
    
    // Tambahkan milidetik ke string
    int millis = tv.tv_usec / 1000;
    snprintf(buf + strlen(buf), 64 - strlen(buf), ".%03d GMT", millis);

    return buf;
}

// Fungsi pembantu: Cek apakah string berakhir dengan suffix tertentu
// Lebih kencang dan akurat daripada strstr()
int has_extension(const char *uri, const char *path_info, const char *ext) {
    if (!uri || !ext || ext[0] == '\0') return 0;

    char temp_path[1024];
    size_t len_to_check;

    // 1. Tentukan berapa banyak karakter yang harus dicek
    if (path_info && path_info >= uri) { // Pastikan path_info memang di dalam/setelah uri
        len_to_check = (size_t)(path_info - uri);
    } else {
        len_to_check = strlen(uri);
    }

    // 2. Batasi agar tidak overflow buffer temp
    if (len_to_check >= sizeof(temp_path)) len_to_check = sizeof(temp_path) - 1;

    // 3. Copy bagian file-nya saja ke buffer sementara agar aman dari "sampah" body
    strncpy(temp_path, uri, len_to_check);
    temp_path[len_to_check] = '\0';

    // 4. Baru cari ekstasinya di temp_path
    size_t len_ext = strlen(ext);
    if (len_to_check < len_ext) return 0;

    return (strcasecmp(temp_path + len_to_check - len_ext, ext) == 0);
}

char *sanitize_path(const char *root, const char *uri) {
    char full_path[PATH_MAX];
    char resolved_root[PATH_MAX];
    char clean_uri[PATH_MAX];

    if (!root || !uri) {
        return NULL;
    }

    // 1. Validasi Root di awal
    if (realpath(root, resolved_root) == NULL) {
        return NULL;
    }

    // 2. Hitung dan bersihkan trailing slash
    size_t root_len = strlen(resolved_root);
    if (root_len > 0 && resolved_root[root_len - 1] == '/') {
        resolved_root[root_len - 1] = '\0';
        root_len--;
    }

    // 3. Salin URI dan buang query string jika masih ada
    snprintf(clean_uri, sizeof(clean_uri), "%s", uri);
    char *qmark = strchr(clean_uri, '?');
    if (qmark) {
        *qmark = '\0';
    }

    // 4. Pisahkan bagian sampai ekstensi skrip (.php, .rs, .py, .sh) dan buang segmen di belakangnya
    const char *exts_list[] = {".php", ".rs", ".py", ".sh"};
    for (int i = 0; i < 4; i++) {
        char *ptr_ext = strcasestr(clean_uri, exts_list[i]);
        if (ptr_ext) {
            size_t elen = strlen(exts_list[i]);
            char after = ptr_ext[elen];
            if (after == '/' || after == '\0') {
                ptr_ext[elen] = '\0';
                break;
            }
        }
    }

    size_t u_len = strlen(clean_uri);
    if (root_len + u_len + 2 > PATH_MAX) {
        write_log_error_code(ERR_PROTO_PATH_TOO_LONG);
        return NULL;
    }

    // 5. Gabungkan Root + bagian skrip (tanpa segmen di belakang .php)
    memcpy(full_path, resolved_root, root_len);
    size_t current = root_len;

    if (clean_uri[0] != '/') {
        full_path[current++] = '/';
    }

    memcpy(full_path + current, clean_uri, u_len + 1);

    char resolved_path[PATH_MAX];
    if (realpath(full_path, resolved_path) == NULL) {
        return NULL;
    }

    if (strncmp(resolved_root, resolved_path, root_len) != 0 ||
        (resolved_path[root_len] != '\0' && resolved_path[root_len] != '/')) {
        write_log_warn_code(WARN_PROTO_PATH_TRAVERSAL, resolved_path);
        return NULL;
    }

    return strdup(resolved_path);
}

// WAJIB URUT ABJAD buat Binary Search
static MimeMap mime_types[] = {
    {".css",  "text/css"},
    {".gif",  "image/gif"},
    {".html", "text/html"},
    {".ico",  "image/x-icon"},
    {".js",   "text/javascript"}, 
    {".jpg",  "image/jpeg"},
    {".png",  "image/png"},
    {".txt",  "text/plain"}
};

const char *get_mime_type(const char *file) {
    const char *dot = strrchr(file, '.');
    if (!dot) return "text/html";

    // Pake Binary Search (bsearch) bawaan C
    // Kecepatannya O(log n), jauh lebih kenceng dari else-if
    int low = 0, high = sizeof(mime_types) / sizeof(MimeMap) - 1;
    while (low <= high) {
        int mid = (low + high) / 2;
        int res = strcmp(dot, mime_types[mid].ext);
        if (res == 0) return mime_types[mid].type;
        if (res < 0) high = mid - 1;
        else low = mid + 1;
    }

    return "application/octet-stream"; // Default buat file gak dikenal
}

const char* get_status_text(int code) {
    switch (code) {
        case 100: return "Continue";
        case 101: return "Switching Protocols";
        case 200: return "OK";
        case 201: return "Created";         // Penting untuk PUT
        case 202: return "Accepted";
        case 204: return "No Content";      // Penting untuk DELETE
        case 206: return "Partial Content";
        case 301: return "Moved Permanently";
        case 302: return "Found";
        case 303: return "See Other";
        case 304: return "Not Modified";
        case 400: return "Bad Request";
        case 401: return "Unauthorized";
        case 403: return "Forbidden";
        case 404: return "Not Found";
        case 405: return "Method Not Allowed";
        case 413: return "Payload Too Large";
        case 500: return "Internal Server Error";
        case 501: return "Not Implemented";
        case 502: return "Bad Gateway";
        case 503: return "Service Unavailable";
        case 504: return "Gateway Timeout";
        default:  return "Unknown Status";
    }
}