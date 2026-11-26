#include "halmos_core_thread_pool.h"
#include "halmos_global.h"
//#include "halmos_core_adaptive.h"
#include "halmos_core_event_loop.h"
#include "halmos_core_conn_table.h"
#include "halmos_http_bridge.h"
#include "halmos_log.h"
 
#include <pthread.h>
#include <sys/epoll.h>
#include <sys/socket.h>
#include <unistd.h>
#include <string.h>
#include <errno.h>
#include <time.h>

static int spawn_detached_worker(pthread_t *out_tid, void *(*routine)(void *), void *arg);
static void mark_worker_idle(TaskQueue *q);

/********************************************************************
- core_thread_pool_start() - Memulai Antrean & Worker Pool
 ********************************************************************/
void core_thread_pool_start(void) {
    int initial_workers = adaptive_hw_aware.worker_min;
    int actually_spawned = 0;
    
    // Buat worker thread sejumlah worker_min dengan status DETACHED
    for (int i = 0; i < initial_workers; i++) {
        pthread_t tid;
        if (spawn_detached_worker(&tid, core_thread_pool_worker, &global_queue) != 0) {
            write_log_error_code(ERR_CORE_INIT_WORKER, i);
        } else {
            actually_spawned++;
        }
    }

    pthread_mutex_lock(&global_queue.lock);
    global_queue.total_workers = actually_spawned;
    pthread_mutex_unlock(&global_queue.lock);
}

/********************************************************************
- core_thread_pool_stop() - Menghentikan Worker Pool & Sinkronisasi Exit
 ********************************************************************/
void core_thread_pool_stop(void) {
    // 1. Beritahu queue untuk berhenti & broadcast thread yang sedang menunggu
    pthread_mutex_lock(&global_queue.lock);
    global_queue.is_running = 0; 
    pthread_cond_broadcast(&global_queue.cond);

    // 2. Tunggu sampai seluruh worker benar-benar keluar (total_workers == 0)
    while (global_queue.total_workers > 0) {
        pthread_cond_wait(&global_queue.exit_cond, &global_queue.lock);
    }
    pthread_mutex_unlock(&global_queue.lock);
}

/********************************************************************
- core_thread_pool_spawn_workers() - Helper untuk Upscaling Thread
 ********************************************************************/
int core_thread_pool_spawn_workers(int count) {
    int actually_spawned = 0;
    for (int i = 0; i < count; i++) {
        pthread_t tid;
        if (spawn_detached_worker(&tid, core_thread_pool_worker, &global_queue) == 0) {
            actually_spawned++;
        } else {
            write_log_error_code(ERR_CORE_PTHREAD_SCALE);
        }
    }
    return actually_spawned;
}

/********************************************************************
 * core_thread_pool_worker() -> [SIKLUS KERJA KOKI]
 ********************************************************************/
void *core_thread_pool_worker(void *arg) {
    (void)arg;
    
    while (1) {
        struct timeval arrival;
        halmos_event_t event_item;
        
        // 1. Ambil tugas (halmos_event_t) dari antrean
        int sock_client = core_queue_pop(&global_queue, &event_item, &arrival);
        
        // Ret -3: Shutdown sequence -> Exit thread secara elegan.
        if (sock_client < 0) {
            break; 
        }    
 
        // === AMBIL POINTER KONEKSI ===
        halmos_conn_t *conn = core_conn_t_get(event_item.fd);
 
        // Mencegah Race Condition jika socket sudah di-close / di-recycle 
        if (!conn || !core_conn_t_is_valid(event_item.fd, event_item.generation)) {
            write_log("[WORKER] Stale event detected on FD %d (Gen: %u). Dropping task.", 
                      event_item.fd, event_item.generation);
            mark_worker_idle(&global_queue);
            
            // Kondisi ini sudah ada di core_queue_pop. Jadi baris pengecekan ini sudah tidak ada gunanya lagi.
            // Jika baris ini dipertahankan, maka akan membuat total_workers tidak berkurang dan tidk memicu
            // pthread_cond_signal(&global_queue.exit_cond)`. 
            // Akibatnya deadlock / hang saat shutdown (core_thread_pool_stop() menunggu exit_cond selamanya)
            //if (!global_queue.is_running && global_queue.head == NULL) {
            //    break;
            //}
            continue;
        }
 
        // --- AKUISISI KUNCI KONEKSI ---
        // Mengunci koneksi agar Event Loop tidak dapat memanggil 
        // core_event_loop_cleanup_connection (yang akan membebaskan SSL & close fd)
        // selama worker sedang memproses I/O pada koneksi ini.
        core_conn_t_lock(conn);
 
        // Validasi ulang setelah mendapatkan kunci (double-checked locking pattern)
        // Karena bisa saja Event Loop melakukan cleanup TEPAT SEBELUM worker berhasil mendapat kunci.
        if (!core_conn_t_is_valid(event_item.fd, event_item.generation)) {
            core_conn_t_unlock(conn);
            mark_worker_idle(&global_queue);
            
            // Kondisi ini sudah ada di core_queue_pop. Jadi baris pengecekan ini sudah tidak ada gunanya lagi.
            // Jika baris ini dipertahankan, maka akan membuat total_workers tidak berkurang dan tidk memicu
            // pthread_cond_signal(&global_queue.exit_cond)`. 
            // Akibatnya deadlock / hang saat shutdown (core_thread_pool_stop() menunggu exit_cond selamanya)
            //if (!global_queue.is_running && global_queue.head == NULL) {
            //    break;
            //}
            continue;
        }

        // 2. PROSES REQUEST (Dispatcher Utama)
        // Sepanjang fungsi ini, I/O terproteksi oleh conn->io_lock
        int status = http_bridge_dispatch(sock_client, event_item.events);

        if (status == 1) {
            // Status 1: Keep-Alive atau SSL Handshake butuh data lagi (EAGAIN)
            // Rearm harus dilakukan SAAT MASIH TERKUNCI agar tidak berlomba dengan cleanup.

            core_event_loop_rearm_epoll_ex(sock_client, EPOLLIN);
            core_conn_t_unlock(conn); // Lepaskan kunci setelah selesai mengatur state
        } else if (status == 2) {
            // Status 2: Butuh BACA lagi saja
            core_event_loop_rearm_epoll_ex(sock_client, EPOLLIN);
            core_conn_t_unlock(conn);
        } else if (status == 3) {
             // Status 3: Butuh TULIS lagi saja
            core_event_loop_rearm_epoll_ex(sock_client, EPOLLOUT);
            core_conn_t_unlock(conn);
        } else if (status == 4) {
            // --- Status 4 : untuk HTTP/2 digunakan untuk file streaning/write backlog
            core_event_loop_rearm_epoll_ex(sock_client, EPOLLIN | EPOLLOUT);
            core_conn_t_unlock(conn);
        } else {
            // Status 0 atau -1: Koneksi selesai atau Error
            // Lepaskan kunci TERLEBIH DAHULU, biarkan fungsi cleanup yang mengakuisisi kunci 
            // agar tidak terjadi deadlock saat cleanup mencoba mengunci ulang.
            core_conn_t_unlock(conn);
            core_event_loop_cleanup_connection(sock_client);
        }
 
        // 4. Tandai koki (thread) kembali IDLE
        mark_worker_idle(&global_queue);
    }
    return NULL;
}

/* Helper core_thread_pool*/

/********************************************************************
- spawn_detached_worker()
 ********************************************************************/
int spawn_detached_worker(pthread_t *out_tid, void *(*routine)(void *), void *arg) {
    pthread_attr_t attr;
    pthread_attr_init(&attr);
    pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
    pthread_attr_setstacksize(&attr, 256 * 1024); // Batasi stack size worker jadi 256 KB
    
    int ret = pthread_create(out_tid, &attr, routine, arg);
    pthread_attr_destroy(&attr);
    return ret;
}

/********************************************************************
 * mark_worker_idle()
 * ---------------------------------------------------------------
 * Analogi:
 * Setelah koki selesai masak:
 *
 * Dia laporan ke manajer:
 * "Saya sudah selesai, siap terima pesanan lagi."
 *
 * Status active_workers dikurangi satu.
 ********************************************************************/
void mark_worker_idle(TaskQueue *q) {
    atomic_fetch_sub(&q->active_workers, 1);
}
