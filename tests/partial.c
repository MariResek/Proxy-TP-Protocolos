/**
 * tests/partial.c - el proxy tiene que tolerar mensajes partidos
 *
 * Levanta un servidor de eco local y se conecta a él a través del proxy
 * mandando el hello y el request de a un byte, con pausas entre bytes.
 * Después manda datos por el túnel de a un byte y un bloque grande de una
 * vez, y verifica que vuelvan iguales.
 *
 * Es una herramienta de prueba, no parte del servidor: usa E/S bloqueante.
 *
 * Uso: partial [-x 127.0.0.1:1080] [-s pausa_ms]
 * Sale con 0 si todo anduvo.
 */
#include <errno.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include <arpa/inet.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <sys/socket.h>
#include <sys/time.h>

#define BIG_SIZE  (1024 * 1024)
#define TIMEOUT_S 10

static void
check(const int cond, const char *msg) {
    if(!cond) {
        printf("partial: FALLA: %s\n", msg);
        exit(1);
    }
}

static void
sleep_ms(const unsigned ms) {
    struct timespec ts = { .tv_sec = ms / 1000, .tv_nsec = (ms % 1000) * 1000000L };
    while(nanosleep(&ts, &ts) == -1 && errno == EINTR) {
        // seguir durmiendo lo que faltaba
    }
}

static int
send_all(const int fd, const uint8_t *p, size_t n) {
    while(n > 0) {
        const ssize_t w = send(fd, p, n, MSG_NOSIGNAL);
        if(w == -1) {
            if(errno == EINTR) {
                continue;
            }
            return 0;
        }
        p += w;
        n -= (size_t) w;
    }
    return 1;
}

/** lee exactamente n bytes; false si hubo EOF, error o timeout */
static int
recv_exact(const int fd, uint8_t *p, size_t n) {
    while(n > 0) {
        const ssize_t r = recv(fd, p, n, 0);
        if(r == 0) {
            return 0;
        }
        if(r == -1) {
            if(errno == EINTR) {
                continue;
            }
            return 0;
        }
        p += r;
        n -= (size_t) r;
    }
    return 1;
}

/** manda de a un byte, con una pausa entre cada uno */
static void
send_slowly(const int fd, const uint8_t *p, const size_t n, const unsigned pause_ms) {
    for(size_t i = 0; i < n; i++) {
        check(send_all(fd, p + i, 1), "send de a un byte");
        sleep_ms(pause_ms);
    }
}

////////////////////////////////////////////////////////////////////////////////
// servidor de eco

static void *
echo_conn(void *data) {
    const int fd = (int) (intptr_t) data;
    uint8_t   buf[64 * 1024];
    ssize_t   n;
    while((n = recv(fd, buf, sizeof(buf), 0)) > 0) {
        if(!send_all(fd, buf, (size_t) n)) {
            break;
        }
    }
    close(fd);
    return NULL;
}

static void *
echo_accept(void *data) {
    const int srv = (int) (intptr_t) data;
    for(;;) {
        const int fd = accept(srv, NULL, NULL);
        if(fd == -1) {
            continue;
        }
        pthread_t tid;
        if(pthread_create(&tid, NULL, echo_conn, (void *) (intptr_t) fd) == 0) {
            pthread_detach(tid);
        } else {
            close(fd);
        }
    }
    return NULL;
}

/** servidor de eco en 127.0.0.1, puerto elegido por el sistema (orden de red) */
static in_port_t
echo_server(void) {
    const int srv = socket(AF_INET, SOCK_STREAM, 0);
    check(srv != -1, "socket del eco");

    struct sockaddr_in addr = { .sin_family = AF_INET };
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    socklen_t len = sizeof(addr);
    check(bind(srv, (struct sockaddr *) &addr, sizeof(addr)) == 0
          && listen(srv, 8) == 0
          && getsockname(srv, (struct sockaddr *) &addr, &len) == 0,
          "levantar el eco");

    pthread_t tid;
    check(pthread_create(&tid, NULL, echo_accept, (void *) (intptr_t) srv) == 0,
          "hilo del eco");
    pthread_detach(tid);
    return addr.sin_port;
}

////////////////////////////////////////////////////////////////////////////////

/** se conecta al proxy "host:puerto" */
static int
connect_proxy(const char *proxy) {
    char host[256];
    const char *colon = strrchr(proxy, ':');
    check(colon != NULL && (size_t) (colon - proxy) < sizeof(host),
          "-x tiene que ser host:puerto");
    memcpy(host, proxy, (size_t) (colon - proxy));
    host[colon - proxy] = '\0';

    const struct addrinfo hints = { .ai_family = AF_UNSPEC, .ai_socktype = SOCK_STREAM };
    struct addrinfo *res;
    check(getaddrinfo(host, colon + 1, &hints, &res) == 0, "resolver el proxy");

    int fd = -1;
    for(struct addrinfo *ai = res; ai != NULL && fd == -1; ai = ai->ai_next) {
        fd = socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
        if(fd != -1 && connect(fd, ai->ai_addr, ai->ai_addrlen) == -1) {
            close(fd);
            fd = -1;
        }
    }
    freeaddrinfo(res);
    check(fd != -1, "conectarse al proxy");

    const int on = 1;
    setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &on, sizeof(on));
    const struct timeval tv = { .tv_sec = TIMEOUT_S };
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    return fd;
}

struct big_send {
    int            fd;
    const uint8_t *data;
    size_t         len;
    int            ok;
};

static void *
big_sender(void *data) {
    struct big_send *b = data;
    b->ok = send_all(b->fd, b->data, b->len);
    return NULL;
}

int
main(const int argc, char * const *argv) {
    const char *proxy    = "127.0.0.1:1080";
    unsigned    pause_ms = 50;

    int c;
    while((c = getopt(argc, argv, "x:s:")) != -1) {
        switch(c) {
            case 'x': proxy    = optarg;                        break;
            case 's': pause_ms = (unsigned) strtoul(optarg, NULL, 10); break;
            default:
                fprintf(stderr, "Uso: %s [-x host:puerto] [-s pausa_ms]\n", argv[0]);
                return 2;
        }
    }

    const in_port_t echo_port = echo_server();
    const int s = connect_proxy(proxy);

    // hello: versión 5, un método, "sin autenticación"
    const uint8_t hello[] = { 0x05, 0x01, 0x00 };
    send_slowly(s, hello, sizeof(hello), pause_ms);
    uint8_t hello_rep[2];
    check(recv_exact(s, hello_rep, sizeof(hello_rep))
          && hello_rep[0] == 0x05 && hello_rep[1] == 0x00, "respuesta del hello");

    // request: CONNECT a 127.0.0.1:echo_port
    uint8_t req[10] = { 0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1 };
    memcpy(req + 8, &echo_port, sizeof(echo_port));
    send_slowly(s, req, sizeof(req), pause_ms);
    uint8_t rep[10];
    check(recv_exact(s, rep, sizeof(rep)) && rep[0] == 0x05 && rep[1] == 0x00,
          "respuesta del request");

    // datos por el túnel de a un byte
    const uint8_t msg[] = "hola, de a un byte";
    uint8_t got[sizeof(msg)];
    send_slowly(s, msg, sizeof(msg), pause_ms / 5);
    check(recv_exact(s, got, sizeof(got)) && memcmp(got, msg, sizeof(msg)) == 0,
          "eco de a un byte");

    // un bloque más grande que los buffers del proxy, de una vez. Se manda
    // desde otro hilo para que el eco no se trabe esperando que leamos.
    uint8_t *big  = malloc(BIG_SIZE);
    uint8_t *back = malloc(BIG_SIZE);
    check(big != NULL && back != NULL, "memoria");
    srand((unsigned) time(NULL));
    for(size_t i = 0; i < BIG_SIZE; i++) {
        big[i] = (uint8_t) rand();
    }
    struct big_send b = { .fd = s, .data = big, .len = BIG_SIZE };
    pthread_t tid;
    check(pthread_create(&tid, NULL, big_sender, &b) == 0, "hilo de envío");
    const int received = recv_exact(s, back, BIG_SIZE);
    pthread_join(tid, NULL);
    check(b.ok && received && memcmp(big, back, BIG_SIZE) == 0, "eco de 1 MB");

    free(big);
    free(back);
    close(s);
    printf("partial: OK\n");
    return 0;
}
