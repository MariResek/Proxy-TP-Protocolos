/**
 * tests/stress.c - generador de carga para tests/stress.sh
 *
 *   stress [-x proxy] -c N [-m pid]               concurrencia
 *   stress [-x proxy] -t K [-b bytes] [-m pid]    throughput
 *
 * Concurrencia: abre N conexiones a la vez a un servidor de eco propio y
 * verifica cada una con un byte de ida y vuelta (que el proxy las atienda,
 * no solo que las acepte). Al final abre una más, para ver si se recupera.
 *   N establecidas vivas cerradas rep_error sin_respuesta rss_kb recupera
 *
 * Throughput: K descargas en paralelo desde un servidor de datos propio, que
 * entre todas suman `bytes' (1 GiB por defecto). MB = 10^6 bytes.
 *   K bytes segundos MBps_total MBps_min MBps_prom rss_kb
 *
 * -m: memoria del proxy (VmRSS); en throughput, el máximo de la corrida.
 *
 * Usa poll y no select para no tener ella misma el límite de 1024 fds que
 * se mide en el proxy. Sale con 2 si no pudo medir.
 */
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include <arpa/inet.h>
#include <netdb.h>
#include <netinet/in.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/time.h>

#define REPLY_TIMEOUT_S 5
/** conexiones seguidas sin respuesta después de las que se deja de abrir */
#define MAX_SILENT      3
/** throughput: segundos sin datos después de los que se aborta */
#define STALL_TIMEOUT_S 30
#define CHUNK           (64 * 1024)
#define DEFAULT_BYTES   (1024LL * 1024 * 1024)

static void
fail(const char *msg) {
    fprintf(stderr, "stress: %s\n", msg);
    exit(2);
}

static void
fail_errno(const char *msg) {
    fprintf(stderr, "stress: %s: %s\n", msg, strerror(errno));
    exit(2);
}

static double
now_s(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (double) t.tv_sec + (double) t.tv_nsec / 1e9;
}

static void
sleep_ms(const long ms) {
    const struct timespec t = { .tv_sec = ms / 1000, .tv_nsec = (ms % 1000) * 1000000L };
    nanosleep(&t, NULL);
}

/** VmRSS del proceso `pid' en KB, o -1 si no se pudo leer */
static long
rss_kb(const pid_t pid) {
    if(pid <= 0) {
        return -1;
    }
    char path[64];
    snprintf(path, sizeof(path), "/proc/%ld/status", (long) pid);
    FILE *f = fopen(path, "r");
    if(f == NULL) {
        return -1;
    }
    char line[256];
    long kb = -1;
    while(fgets(line, sizeof(line), f) != NULL) {
        if(sscanf(line, "VmRSS: %ld kB", &kb) == 1) {
            break;
        }
    }
    fclose(f);
    return kb;
}

static void
rss_str(const long kb, char *out, const size_t size) {
    if(kb < 0) {
        snprintf(out, size, "-");
    } else {
        snprintf(out, size, "%ld", kb);
    }
}

/** la herramienta usa más fds que el límite blando habitual (1024) */
static void
raise_fd_limit(void) {
    struct rlimit rl;
    if(getrlimit(RLIMIT_NOFILE, &rl) == 0 && rl.rlim_cur < rl.rlim_max) {
        rl.rlim_cur = rl.rlim_max;
        setrlimit(RLIMIT_NOFILE, &rl);
    }
}

static void
set_nonblocking(const int fd) {
    const int flags = fcntl(fd, F_GETFL, 0);
    if(flags == -1 || fcntl(fd, F_SETFL, flags | O_NONBLOCK) == -1) {
        fail_errno("fcntl");
    }
}

////////////////////////////////////////////////////////////////////////////////
// Servidores locales (eco y datos), cada uno en su hilo
////////////////////////////////////////////////////////////////////////////////

/** escucha en 127.0.0.1 en un puerto libre, que deja en `port' */
static int
listen_local(in_port_t *port) {
    const int fd = socket(AF_INET, SOCK_STREAM, 0);
    if(fd == -1) {
        fail_errno("socket");
    }
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &(int){ 1 }, sizeof(int));
    struct sockaddr_in addr = { .sin_family = AF_INET, .sin_port = 0 };
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if(bind(fd, (struct sockaddr *) &addr, sizeof(addr)) == -1
       || listen(fd, SOMAXCONN) == -1) {
        fail_errno("bind/listen");
    }
    socklen_t len = sizeof(addr);
    if(getsockname(fd, (struct sockaddr *) &addr, &len) == -1) {
        fail_errno("getsockname");
    }
    *port = addr.sin_port;   // en orden de red, como va en el REQUEST
    set_nonblocking(fd);
    return fd;
}

/** left[i]: bytes que faltan mandar por p[i] (solo el servidor de datos) */
struct server {
    struct pollfd *p;
    long long     *left;
    size_t         n, cap;
};

static void
server_add(struct server *sv, const int fd, const short events,
           const long long left) {
    if(sv->n == sv->cap) {
        sv->cap  = sv->cap == 0 ? 64 : 2 * sv->cap;
        sv->p    = realloc(sv->p, sv->cap * sizeof(*sv->p));
        sv->left = realloc(sv->left, sv->cap * sizeof(*sv->left));
        if(sv->p == NULL || sv->left == NULL) {
            fail("sin memoria");
        }
    }
    sv->p[sv->n]    = (struct pollfd){ .fd = fd, .events = events };
    sv->left[sv->n] = left;
    sv->n++;
}

/** cierra p[i] y pone el último en su lugar */
static void
server_remove(struct server *sv, const size_t i) {
    close(sv->p[i].fd);
    sv->n--;
    sv->p[i]    = sv->p[sv->n];
    sv->left[i] = sv->left[sv->n];
}

static void
server_accept(struct server *sv, const int lfd, const short events,
              const long long left) {
    int fd;
    while((fd = accept(lfd, NULL, NULL)) != -1) {
        set_nonblocking(fd);
        server_add(sv, fd, events, left);
    }
}

static void *
echo_server(void *data) {
    const int     lfd = (int) (intptr_t) data;
    struct server sv  = { 0 };
    uint8_t       buf[4096];

    server_add(&sv, lfd, POLLIN, 0);
    for(;;) {
        if(poll(sv.p, sv.n, -1) == -1) {
            if(errno == EINTR) {
                continue;
            }
            fail_errno("poll (eco)");
        }
        // de atrás para adelante: server_remove trae el último a la posición i
        for(size_t i = sv.n; i-- > 0;) {
            if(sv.p[i].revents == 0) {
                continue;
            }
            if(sv.p[i].fd == lfd) {
                server_accept(&sv, lfd, POLLIN, 0);
                continue;
            }
            const ssize_t n = read(sv.p[i].fd, buf, sizeof(buf));
            if(n > 0) {
                if(write(sv.p[i].fd, buf, (size_t) n) != n) {
                    server_remove(&sv, i);
                }
            } else if(n == 0 || (errno != EAGAIN && errno != EINTR)) {
                server_remove(&sv, i);
            }
        }
    }
    return NULL;
}

static long long bytes_per_conn;

#define WAITING_GO -1

/**
 * por cada conexión espera un byte del cliente (la orden de arrancar, así
 * todas las descargas empiezan juntas) y le manda bytes_per_conn bytes
 */
static void *
data_server(void *data) {
    const int      lfd = (int) (intptr_t) data;
    struct server  sv  = { 0 };
    static uint8_t chunk[CHUNK];

    memset(chunk, 'x', sizeof(chunk));
    server_add(&sv, lfd, POLLIN, 0);
    for(;;) {
        if(poll(sv.p, sv.n, -1) == -1) {
            if(errno == EINTR) {
                continue;
            }
            fail_errno("poll (datos)");
        }
        for(size_t i = sv.n; i-- > 0;) {
            const short ev = sv.p[i].revents;
            if(ev == 0) {
                continue;
            }
            if(sv.p[i].fd == lfd) {
                server_accept(&sv, lfd, POLLIN, WAITING_GO);
            } else if(ev & (POLLERR | POLLNVAL)) {
                server_remove(&sv, i);
            } else if(sv.left[i] == WAITING_GO) {
                uint8_t       go;
                const ssize_t r = read(sv.p[i].fd, &go, 1);
                if(r == 1) {
                    sv.left[i]     = bytes_per_conn;
                    sv.p[i].events = POLLOUT;
                } else if(r == 0 || (errno != EAGAIN && errno != EINTR)) {
                    server_remove(&sv, i);
                }
            } else if(ev & POLLOUT) {
                const size_t  want = sv.left[i] < CHUNK ? (size_t) sv.left[i] : CHUNK;
                const ssize_t n    = write(sv.p[i].fd, chunk, want);
                if(n > 0) {
                    sv.left[i] -= n;
                    if(sv.left[i] == 0) {
                        server_remove(&sv, i);   // cerrar = fin de la descarga
                    }
                } else if(errno != EAGAIN && errno != EINTR) {
                    server_remove(&sv, i);
                }
            } else if(ev & POLLHUP) {
                server_remove(&sv, i);
            }
        }
    }
    return NULL;
}

static void
start_server(void *(*body)(void *), in_port_t *port) {
    const int lfd = listen_local(port);
    pthread_t tid;
    if(pthread_create(&tid, NULL, body, (void *) (intptr_t) lfd) != 0) {
        fail("no se pudo crear el hilo del servidor");
    }
    pthread_detach(tid);
}

////////////////////////////////////////////////////////////////////////////////
// Cliente SOCKS
////////////////////////////////////////////////////////////////////////////////

static int
send_all(const int fd, const uint8_t *p, size_t n) {
    while(n > 0) {
        const ssize_t w = send(fd, p, n, MSG_NOSIGNAL);
        if(w > 0) {
            p += w;
            n -= (size_t) w;
        } else if(w == -1 && errno == EINTR) {
            continue;
        } else {
            return -1;
        }
    }
    return 0;
}

/** 0 si leyó los `n' bytes, -1 si se cerró o falló, -2 si venció el timeout */
static int
recv_exact(const int fd, uint8_t *p, size_t n) {
    while(n > 0) {
        const ssize_t r = recv(fd, p, n, 0);
        if(r > 0) {
            p += r;
            n -= (size_t) r;
        } else if(r == 0) {
            return -1;
        } else if(errno == EINTR) {
            continue;
        } else if(errno == EAGAIN || errno == EWOULDBLOCK) {
            return -2;
        } else {
            return -1;
        }
    }
    return 0;
}

enum open_result {
    OPEN_OK,
    /** el proxy cerró la conexión antes de responder */
    OPEN_CLOSED,
    OPEN_REP_ERROR,
    OPEN_TIMEOUT,
};

static enum open_result
read_result(const int r) {
    return r == -2 ? OPEN_TIMEOUT : OPEN_CLOSED;
}

/** CONNECT sin autenticación a 127.0.0.1:`port' (en orden de red) */
static enum open_result
socks_open(const struct addrinfo *proxy, const in_port_t port, int *out) {
    const int fd = socket(proxy->ai_family, SOCK_STREAM, IPPROTO_TCP);
    if(fd == -1) {
        fail_errno("socket (se quedó sin fds la herramienta)");
    }
    const struct timeval tv = { .tv_sec = REPLY_TIMEOUT_S, .tv_usec = 0 };
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

    enum open_result ret = OPEN_CLOSED;
    if(connect(fd, proxy->ai_addr, proxy->ai_addrlen) == -1) {
        // con SO_SNDTIMEO, un connect que no termina vuelve con EINPROGRESS
        ret = (errno == EINPROGRESS || errno == EAGAIN) ? OPEN_TIMEOUT : OPEN_CLOSED;
        goto fail;
    }

    static const uint8_t hello[] = { 0x05, 0x01, 0x00 };
    // la respuesta más larga: 4 + largo + dominio de 255 + puerto
    uint8_t rep[4 + 1 + 255 + 2];
    int     r;
    if(send_all(fd, hello, sizeof(hello)) == -1) {
        goto fail;
    }
    if((r = recv_exact(fd, rep, 2)) != 0) {
        ret = read_result(r);
        goto fail;
    }
    if(rep[0] != 0x05 || rep[1] != 0x00) {
        ret = OPEN_REP_ERROR;
        goto fail;
    }

    uint8_t req[10] = { 0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1 };
    memcpy(req + 8, &port, sizeof(port));
    if(send_all(fd, req, sizeof(req)) == -1) {
        goto fail;
    }
    if((r = recv_exact(fd, rep, 4)) != 0) {
        ret = read_result(r);
        goto fail;
    }
    // falta BND.ADDR, cuyo largo depende de ATYP, y BND.PORT
    size_t rest = 0;
    switch(rep[3]) {
        case 0x01: rest = 4 + 2;  break;
        case 0x04: rest = 16 + 2; break;
        case 0x03:
            if((r = recv_exact(fd, rep + 4, 1)) != 0) {
                ret = read_result(r);
                goto fail;
            }
            rest = (size_t) rep[4] + 2;
            break;
        default:
            ret = OPEN_REP_ERROR;
            goto fail;
    }
    if((r = recv_exact(fd, rep + 5, rest)) != 0) {
        ret = read_result(r);
        goto fail;
    }
    if(rep[1] != 0x00) {
        ret = OPEN_REP_ERROR;
        goto fail;
    }
    *out = fd;
    return OPEN_OK;

fail:
    close(fd);
    return ret;
}

////////////////////////////////////////////////////////////////////////////////
// Modos
////////////////////////////////////////////////////////////////////////////////

static int
run_concurrency(const struct addrinfo *proxy, const unsigned n, const pid_t pid) {
    in_port_t port;
    start_server(echo_server, &port);

    int *fds = calloc(n, sizeof(*fds));
    if(fds == NULL) {
        fail("sin memoria");
    }
    unsigned ok = 0, closed = 0, rep_error = 0, silent = 0, no_answer = 0;
    for(unsigned i = 0; i < n; i++) {
        switch(socks_open(proxy, port, &fds[ok])) {
            case OPEN_OK:        ok++;        silent = 0; break;
            case OPEN_CLOSED:    closed++;    silent = 0; break;
            case OPEN_REP_ERROR: rep_error++; silent = 0; break;
            case OPEN_TIMEOUT:   no_answer++; silent++;   break;
        }
        if(silent == MAX_SILENT) {
            // el proxy dejó de responder: las que faltan también cuentan
            fprintf(stderr, "stress: %u sin respuesta seguidas, no se abren las %u restantes\n",
                    silent, n - i - 1);
            no_answer += n - i - 1;
            break;
        }
    }

    // todas abiertas a la vez: memoria y eco por cada una
    char rss[32];
    rss_str(rss_kb(pid), rss, sizeof(rss));
    unsigned alive = 0;
    for(unsigned i = 0; i < ok; i++) {
        uint8_t b = 'x';
        if(send_all(fds[i], &b, 1) == 0 && recv_exact(fds[i], &b, 1) == 0 && b == 'x') {
            alive++;
        }
    }
    for(unsigned i = 0; i < ok; i++) {
        close(fds[i]);
    }
    free(fds);

    // ¿se recupera? una conexión más, cuando el proxy ya cerró las anteriores
    sleep_ms(1000);
    int  fd;
    const bool recovered = socks_open(proxy, port, &fd) == OPEN_OK;
    if(recovered) {
        close(fd);
    }

    printf("%u\t%u\t%u\t%u\t%u\t%u\t%s\t%s\n", n, ok, alive, closed, rep_error,
           no_answer, rss, recovered ? "si" : "no");
    return 0;
}

static int
run_throughput(const struct addrinfo *proxy, const unsigned k,
               const long long total, const pid_t pid) {
    bytes_per_conn = total / k;
    in_port_t port;
    start_server(data_server, &port);

    struct pollfd *p   = calloc(k, sizeof(*p));
    long long     *got = calloc(k, sizeof(*got));
    double        *end = calloc(k, sizeof(*end));
    if(p == NULL || got == NULL || end == NULL) {
        fail("sin memoria");
    }
    // primero se abren las K, después arrancan todas juntas
    for(unsigned i = 0; i < k; i++) {
        int fd;
        if(socks_open(proxy, port, &fd) != OPEN_OK) {
            fprintf(stderr, "stress: no se pudo abrir la conexión %u de %u\n", i + 1, k);
            return 2;
        }
        p[i] = (struct pollfd){ .fd = fd, .events = POLLIN };
    }
    const double t0 = now_s();
    for(unsigned i = 0; i < k; i++) {
        const uint8_t go = 'g';
        if(send_all(p[i].fd, &go, 1) == -1) {
            fail_errno("send (orden de arrancar)");
        }
        set_nonblocking(p[i].fd);
    }

    static uint8_t buf[4 * CHUNK];
    long     rss_max     = rss_kb(pid);
    double   last_sample = t0, last_data = t0;
    unsigned remaining   = k;
    while(remaining > 0) {
        const int    r = poll(p, k, 100);
        const double t = now_s();
        if(t - last_sample >= 0.1) {
            const long rss = rss_kb(pid);
            rss_max     = rss > rss_max ? rss : rss_max;
            last_sample = t;
        }
        if(r == -1 && errno != EINTR) {
            fail_errno("poll");
        }
        if(r <= 0) {
            if(t - last_data > STALL_TIMEOUT_S) {
                fail("throughput: no llegan datos (¿proxy trabado?)");
            }
            continue;
        }
        for(unsigned i = 0; i < k; i++) {
            if(p[i].fd < 0 || p[i].revents == 0) {
                continue;
            }
            const ssize_t n = read(p[i].fd, buf, sizeof(buf));
            if(n > 0) {
                got[i]   += n;
                last_data = t;
            } else if(n == 0 || (errno != EAGAIN && errno != EINTR)) {
                end[i] = t;
                close(p[i].fd);
                p[i].fd = -1;   // poll ignora los fds negativos
                remaining--;
            }
        }
    }

    double t_end = t0, min_mbps = -1, sum_mbps = 0;
    for(unsigned i = 0; i < k; i++) {
        if(got[i] != bytes_per_conn) {
            fprintf(stderr, "stress: la conexión %u recibió %lld de %lld bytes\n",
                    i + 1, got[i], bytes_per_conn);
            return 2;
        }
        const double mbps = (double) got[i] / 1e6 / (end[i] - t0);
        min_mbps  = (min_mbps < 0 || mbps < min_mbps) ? mbps : min_mbps;
        sum_mbps += mbps;
        t_end     = end[i] > t_end ? end[i] : t_end;
    }
    const long long sent = bytes_per_conn * k;
    const double    secs = t_end - t0;
    char rss[32];
    rss_str(rss_max, rss, sizeof(rss));
    printf("%u\t%lld\t%.3f\t%.1f\t%.1f\t%.1f\t%s\n", k, sent, secs,
           (double) sent / 1e6 / secs, min_mbps, sum_mbps / k, rss);
    free(p);
    free(got);
    free(end);
    return 0;
}

////////////////////////////////////////////////////////////////////////////////

static void
usage(const char *progname) {
    fprintf(stderr,
            "Uso: %s [-x proxy] -c N [-m pid]               concurrencia\n"
            "     %s [-x proxy] -t K [-b bytes] [-m pid]    throughput\n"
            "Detalle en el comentario de tests/stress.c.\n",
            progname, progname);
    exit(2);
}

/** resuelve "host:puerto" (o "[ipv6]:puerto") */
static struct addrinfo *
resolve(const char *hostport) {
    char host[256];
    snprintf(host, sizeof(host), "%s", hostport);
    char *colon = strrchr(host, ':');
    if(colon == NULL) {
        fail("el proxy va como host:puerto");
    }
    *colon = '\0';
    const char *port = colon + 1;
    char       *h    = host;
    if(h[0] == '[') {
        h++;
        h[strcspn(h, "]")] = '\0';
    }
    const struct addrinfo hints = { .ai_family = AF_UNSPEC, .ai_socktype = SOCK_STREAM };
    struct addrinfo *res = NULL;
    if(getaddrinfo(h, port, &hints, &res) != 0 || res == NULL) {
        fail("no se pudo resolver la dirección del proxy");
    }
    return res;
}

int
main(const int argc, char * const *argv) {
    const char *proxy = "127.0.0.1:1080";
    long        n = 0, k = 0;
    long long   total = DEFAULT_BYTES;
    pid_t       pid = 0;
    int         c;

    while((c = getopt(argc, argv, "x:c:t:b:m:h")) != -1) {
        switch(c) {
            case 'x': proxy = optarg;                    break;
            case 'c': n     = strtol(optarg, NULL, 10);  break;
            case 't': k     = strtol(optarg, NULL, 10);  break;
            case 'b': total = strtoll(optarg, NULL, 10); break;
            case 'm': pid   = (pid_t) strtol(optarg, NULL, 10); break;
            default:  usage(argv[0]);
        }
    }
    if((n > 0) == (k > 0) || total < k) {
        usage(argv[0]);
    }
    signal(SIGPIPE, SIG_IGN);
    raise_fd_limit();

    struct addrinfo *addr = resolve(proxy);
    const int ret = n > 0 ? run_concurrency(addr, (unsigned) n, pid)
                          : run_throughput(addr, (unsigned) k, total, pid);
    freeaddrinfo(addr);
    return ret;
}
