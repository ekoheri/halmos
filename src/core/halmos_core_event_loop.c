#include "halmos_transport_tcp_server.h"
#include "halmos_global.h"
#include "halmos_core_event_loop.h"
#include "halmos_core_config.h"
#include "halmos_core_admission.h"
#include "halmos_core_conn_table.h"
#include "halmos_core_queue.h"
#include "halmos_log.h"
#include "halmos_sec_traffic.h"
#include "halmos_sec_tls.h"
#include "halmos_http_route.h"
#include "halmos_http_vhost.h"
#include "halmos_ws_system.h"
#include "halmos_ws_ipc.h"
 
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/epoll.h>
#include <sys/socket.h>
#include <arpa/inet.h>
#include <sys/resource.h>
#include <poll.h>
#include <errno.h>
#include <sys/stat.h>
#include <signal.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <signal.h>
#include <stdatomic.h>
 
// Pemilik variable global
int epoll_fd;
int bridge_fd;
struct epoll_event *events;
 
//Variable Local
int sock_server;

// Deklarasikan pointer admission controller
AdmissionController *admission_ctrl = NULL;
 
volatile sig_atomic_t server_running = 1;

int shutdown_pipe[2];
 
// PERBAIKAN: Mengubah void menjadi int
int core_event_loop_start(void) {
    server_running = 1;
 
    events = malloc(sizeof(struct epoll_event) * adaptive_hw_aware.event_batch_size);
    if (!events) {
        //write_log_error("[FATAL] Failed to allocate memory for epoll events");
        write_log_error_code(ERR_CORE_EPOLL_MEM);
        return -1;
    }

    if (pipe2(shutdown_pipe, O_NONBLOCK) < 0) {
        free(events);
        events = NULL;
        return -1;
    }
 
    sock_server = tcp_create_server(config.server_name, config.server_port);
    if (sock_server < 0) {
        close(shutdown_pipe[0]);
        close(shutdown_pipe[1]);
        free(events);
        events = NULL;
        return -1; // PERBAIKAN: Return -1, bukan exit(EXIT_FAILURE)
    }
 
    epoll_fd = epoll_create1(0);
    if (epoll_fd < 0) { // PERBAIKAN: Cek kegagalan epoll_create1
        //write_log_error("[FATAL] epoll_create1 failed: %s", strerror(errno));
        write_log_error_code(ERR_CORE_EPOLL_CREATE, strerror(errno));
        close(shutdown_pipe[0]);
        close(shutdown_pipe[1]);
        close(sock_server);
        free(events);
        events = NULL;
        return -1;
    }
 
    struct epoll_event ev;
    ev.data.fd = sock_server;
    ev.events = EPOLLIN;
    if (epoll_ctl(epoll_fd, EPOLL_CTL_ADD, sock_server, &ev) < 0) {
        //write_log_error("[FATAL] Failed to add sock_server to epoll: %s", strerror(errno));
        write_log_error_code(ERR_CORE_EPOLL_ADD_SOCK, strerror(errno));
        close(shutdown_pipe[0]);
        close(shutdown_pipe[1]);
        close(sock_server);
        close(epoll_fd);
        free(events);
        events = NULL;
        return -1;
    }

    struct epoll_event ev_pipe;
    ev_pipe.data.fd = shutdown_pipe[0];
    ev_pipe.events = EPOLLIN;
    if (epoll_ctl(epoll_fd, EPOLL_CTL_ADD, shutdown_pipe[0], &ev_pipe) < 0) {
        close(shutdown_pipe[0]);
        close(shutdown_pipe[1]);
        close(sock_server);
        close(epoll_fd);
        free(events);
        events = NULL;
        return -1;
    }
 
    bridge_fd = setup_uds_bridge("/tmp/halmos_bridge.sock");
    if (bridge_fd >= 0) {
        struct epoll_event ev_bridge;
        ev_bridge.data.fd = bridge_fd;
        ev_bridge.events = EPOLLIN;
        epoll_ctl(epoll_fd, EPOLL_CTL_ADD, bridge_fd, &ev_bridge);
    } else {
        //write_log_error("[WARN] IPC UDS Bridge initialization failed.");
        write_log_error_code(ERR_CORE_UDS_INIT);
    }

    // Inisialisasi Admission Control saat server start:
    admission_ctrl = core_admission_init();
    if (!admission_ctrl) {
        write_log_error("[CRIT] Failed to initialize Admission Control module");
        if (bridge_fd >= 0) {
            close(bridge_fd);
            unlink("/tmp/halmos_bridge.sock");
            bridge_fd = -1;
        }
        close(shutdown_pipe[0]);
        close(shutdown_pipe[1]);
        close(sock_server);
        close(epoll_fd);
        free(events);
        events = NULL;
        return -1;
    }
 
    write_log("[CORE] Server listening on %s:%d", config.server_name, config.server_port);
    return 0; // PERBAIKAN: Return 0 jika sukses
}
 
void core_event_loop_run(void) {
    while (server_running) {
        int num_fds = epoll_wait(epoll_fd, events, adaptive_hw_aware.event_batch_size, 100); // awalnya -1
        if (num_fds < 0) {
            if (errno != EINTR) {
                //write_log_error("[CORE] epoll_wait critical error: %s", strerror(errno));
                write_log_error_code(ERR_CORE_EPOLL_WAIT, strerror(errno));
            }
            continue; // Jangan for-loop kalau error
        }
 
        for (int i = 0; i < num_fds; i++) {
            int current_fd = events[i].data.fd;

            if (current_fd == shutdown_pipe[0]) {
                char trash[128];
                while (read(shutdown_pipe[0], trash, sizeof(trash)) > 0);
                server_running = 0;
                break; // Keluar dari loop events
            }
            
            // Tambahan handler Inotify Jika jenisnya Virtual Host
            if (current_fd == http_vhost_get_inotify_fd()) {
                http_vhost_handle_inotify_event();
            } else if (current_fd == sock_server) {
                // LOOP ACCEPT: Ambil semua tamu yang antre sampai ludes
                while (server_running) {
                    // 1. Guard FD 0 (stdin): cegah kernel mengalokasikan fd=0 ke socket klien baru
                    // saat descriptor 0 tertutup/EBADF, yang bisa memicu WebSocket Code 1006.
                    if (fcntl(0, F_GETFD) < 0) {
                        int devnull = open("/dev/null", O_RDWR);
                        if (devnull >= 0 && devnull != 0) {
                            dup2(devnull, 0);
                            close(devnull);
                        }
                    }

                    // 2. Terima koneksi terlebih dahulu dari socket listener (non-blocking)
                    struct sockaddr_in client_addr;
                    socklen_t addr_len = sizeof(client_addr);
                    int sock_client = accept(sock_server, (struct sockaddr *)&client_addr, &addr_len);
                    
                    if (sock_client < 0) {
                        if (errno == EAGAIN || errno == EWOULDBLOCK) {
                            break; 
                        }
                        if (errno == EINTR) continue;
 
                        write_log_error_code(ERR_CORE_ACCEPT_FAIL, strerror(errno), errno);

                        // Jika karena limit file descriptor (EMFILE), kita harus berhenti sebentar
                        if (errno == EMFILE || errno == ENFILE) {
                            // Kasih jeda 1ms biar kernel bisa bersih-bersih FD lama
                            usleep(1000); 
                        }
                        break;
                    }

                    // 3. Evaluasi Admission Control SETELAH accept berhasil
                    pthread_mutex_lock(&global_queue.lock);
                    size_t current_q_sz = (size_t)global_queue.count;
                    pthread_mutex_unlock(&global_queue.lock);

                    if (admission_ctrl &&
                        !core_admission_evaluate(admission_ctrl, current_q_sz)) {
                        // Server Overload: Tolak koneksi secara instan tanpa membebani worker pool
                        close(sock_client);
                        continue;  // Lanjutkan menguras sisa backlog di antrean TCP
                    }
 
                    // Set SO_RCVTIMEO agar worker tidak menggantung di read socket I/O (Keep-Alive Safety)
                    struct timeval tv = { .tv_sec = 5, .tv_usec = 0 };
                    setsockopt(sock_client, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
                    setsockopt(sock_client, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
 
                    // === MODIFIKASI 2: Aktifkan slot tracking koneksi & ambil generation baru ===
                    uint32_t conn_gen = core_conn_t_activate(sock_client);
                    if (conn_gen == 0) {
                        // FD berada di luar jangkauan g_max_fd
                        //write_log_error("[CRIT] FD %d exceeds g_max_fd capacity", sock_client);
                        write_log_error_code(ERR_CORE_MAX_FD_EXCEED, sock_client);
                        close(sock_client);
                        break;
                    }
 
                    // --- PANGGIL ANTI SLOW LORIS ---
                    // Jika di konfigurasi diset true
                    if(config.anti_slow_loris_enabled == true){
                        sec_traffic_anti_slow_loris(sock_client);
                    }
                    // -------------------------
 
                    // Set tamu jadi non-blocking agar tidak bikin thread pool macet
                    tcp_set_nonblocking(sock_client);
 
                    struct epoll_event ev_client;
                    ev_client.data.fd = sock_client;
                    // EPOLLONESHOT = Begitu resepsionis minta satu pelayan (worker thread) 
                    // buat ngurus meja nomor 5, resepsionis bakal "tutup mata" 
                    // terhadap meja nomor 5 itu. 
                    // Dia nggak bakal manggil pelayan lain buat meja yang sama 
                    // sampai pelayan pertama bilang "Selesai!".
                    ev_client.events = EPOLLIN | EPOLLET | EPOLLONESHOT; 
                    
                    if (epoll_ctl(epoll_fd, EPOLL_CTL_ADD, sock_client, &ev_client) == -1) {
                        if (errno != EBADF) {
                            //write_log_error("[CRIT] Epoll add failed for client FD %d: %s", sock_client, strerror(errno));
                            write_log_error_code(ERR_CORE_EPOLL_ADD_CLI, sock_client, strerror(errno));
                        }
                        // Kurangi counter & jalankan cleanup terisolasi agar slot connection kembali reset
                        core_event_loop_cleanup_connection(sock_client);
                    }
                }
            } else if(current_fd == bridge_fd) {
                handle_bridge_request(bridge_fd);
            } else {
                int client_fd = events[i].data.fd;
                uint32_t ev = events[i].events;
 
                // 1. CEK ERROR / DISCONNECT DULU
                if (ev & (EPOLLERR | EPOLLHUP | EPOLLRDHUP)) {
                    core_event_loop_cleanup_connection(client_fd);
                    continue;
                }
 
                // 2. CEK I/O EVENT (BACA ATAU TULIS)
                if (ev & (EPOLLIN | EPOLLOUT)) {
                    if (!server_running) {
                        core_event_loop_cleanup_connection(client_fd);
                        continue;
                    }
 
                    halmos_conn_t *conn = core_conn_t_get(client_fd);
                    if (!conn || !atomic_load(&conn->active)) {
                        continue;
                    }
                    
                    // === PERBAIKAN: Sertakan informasi event (EPOLLIN/EPOLLOUT) ke struct event ===
                    halmos_event_t event_item = {
                        .fd = client_fd,
                        .generation = atomic_load(&conn->generation),
                        .events = ev // Pastikan halmos_event_t memiliki field ini, atau tangani di worker
                    };
 
                    int status = core_queue_push(&global_queue, event_item);
 
                    if (status < 0) {
                        core_event_loop_cleanup_connection(client_fd);
                    }
                }
            }
        }
    }
}

void core_event_loop_destroy(void) {
    if (shutdown_pipe[0] >= 0) {
        close(shutdown_pipe[0]);
        shutdown_pipe[0] = -1;
    }
    if (shutdown_pipe[1] >= 0) {
        close(shutdown_pipe[1]);
        shutdown_pipe[1] = -1;
    }
 
    if (admission_ctrl) {
        core_admission_destroy(admission_ctrl);
        admission_ctrl = NULL;
    }

    if (bridge_fd >= 0) {
        close(bridge_fd);
        unlink("/tmp/halmos_bridge.sock");
        bridge_fd = -1;
    }
    
    if (sock_server >= 0) {
        close(sock_server);
        sock_server = -1;
    }
    
    // epoll_fd ditutup DI SINI, pastikan dipanggil SETELAH worker thread core join/mati total
    if (epoll_fd >= 0) {
        close(epoll_fd);
        epoll_fd = -1;
    }
    
    if (events) {
        free(events);
        events = NULL;
    }
 
    write_log("[CORE] Server stopped. Resource cleanup complete."); 
}

void core_event_loop_stop(void) {
    //(void)sig;
    server_running = 0;
 
    // 1. Tutup listener socket agar accept() tidak lagi menerima koneksi baru
    if (sock_server >= 0) {
        close(sock_server);
        sock_server = -1;
    }
 
    // 2. Bangunkan thread pool worker secara paksa 
    // agar mereka tidak menunggu timeout timedwait di core_queue_pop
    pthread_mutex_lock(&global_queue.lock);
    global_queue.is_running = 0;
    pthread_cond_broadcast(&global_queue.cond);
    pthread_mutex_unlock(&global_queue.lock);
}
 
/**
 * REARM EPOLL ONESHOT
 * Analogi: Pelayan (Worker) melapor ke Resepsionis (Epoll) 
 * bahwa meja ini sudah selesai dibersihkan dan siap menerima pesanan lagi.
 */
 
void core_event_loop_rearm_epoll_ex(int fd, uint32_t events_mask) {
    struct epoll_event ev;
    // Selalu sertakan EPOLLET (Edge Triggered) dan EPOLLONESHOT
    ev.events = events_mask | EPOLLET | EPOLLONESHOT;
    ev.data.fd = fd;
 
    if (epoll_ctl(epoll_fd, EPOLL_CTL_MOD, fd, &ev) == -1) {
        if (errno != EBADF) {
            //write_log_error("[NET] Failed to re-arm epoll for FD %d: %s", fd, strerror(errno));
            write_log_error_code(ERR_CORE_EPOLL_REARM, fd, strerror(errno));
        }
    }
} 

// Rearm standar untuk membaca request HTTP berikutnya
void core_event_loop_rearm_epoll(int fd) {
    core_event_loop_rearm_epoll_ex(fd, EPOLLIN); // PERBAIKAN: Hanya EPOLLIN saat idle/reading!
}

void core_event_loop_cleanup_connection(int sock_client) {
    halmos_conn_t *conn = core_conn_t_get(sock_client);
    
    // Hapus dari epoll lebih awal
    epoll_ctl(epoll_fd, EPOLL_CTL_DEL, sock_client, NULL);
 
    if (conn) {
        // Kunci slot untuk mengamankan SSL free & close() dari worker
        core_conn_t_lock(conn);

        // Guard idempotensi: jika koneksi sudah di-cleanup oleh thread lain dan belum diaktivasi ulang,
        // batalkan pembersihan ganda agar tidak melakukan double close pada FD yang sudah di-recycle.
        if (!atomic_load(&conn->active) && atomic_load(&conn->state) == CONN_STATE_DEAD) {
            core_conn_t_unlock(conn);
            return;
        }
 
        atomic_store(&conn->active, false);
        atomic_store(&conn->state, CONN_STATE_DEAD);

        // === PERBAIKAN KRITIS: Bebaskan memory write_buf jika koneksi putus di tengah transfer ===
        core_conn_t_clear_write_buf(conn);
 
        ws_system_cleanup_fd(sock_client);
 
        // Bereskan protocol_session (misal HTTP2Session)
        core_conn_t_destroy_protocol_session(conn);
 
        // Ambil SSL dari conn->ssl atau modul TLS
        SSL *ssl = conn->ssl ? conn->ssl : ssl_get_for_fd(sock_client);
        ssl_nullify_ptr(sock_client); 
        conn->ssl = NULL;
 
        if (ssl) {
            SSL_free(ssl);
            ERR_clear_error();
        }
 
        // Drain & Close TCP
        shutdown(sock_client, SHUT_WR);
        char junk[1024];
        while (recv(sock_client, junk, sizeof(junk), MSG_DONTWAIT) > 0);
        
        close(sock_client);
 
        // Buka kunci slot
        core_conn_t_unlock(conn);
    } else {
        close(sock_client);
    }
}
