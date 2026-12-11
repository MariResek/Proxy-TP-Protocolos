/**
 * tests/origin.c - servidor de origen para las pruebas
 *
 * Servidor HTTP mínimo: a cualquier pedido le responde con el contenido de
 * un archivo y cierra. Alcanza para que curl baje un archivo a través del
 * proxy. Atiende cada conexión en un proceso hijo, así varias descargas
 * pueden ir en paralelo.
 *
 * Es una herramienta de prueba, no parte del servidor: usa E/S bloqueante.
 *
 * Uso: origin [-l dirección] -p puerto -f archivo
 *   -l  dirección donde escuchar (por defecto 127.0.0.1; ::1 para IPv6)
 *   -p  puerto
 *   -f  archivo a servir
 */
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <netdb.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/stat.h>

#define REQUEST_MAX 8192

static void
usage(const char *progname) {
    fprintf(stderr, "Uso: %s [-l dirección] -p puerto -f archivo\n", progname);
    exit(2);
}

/** socket pasivo en addr:port, o -1 */
static int
listen_on(const char *addr, const char *port) {
    const struct addrinfo hints = {
        .ai_family   = AF_UNSPEC,
        .ai_socktype = SOCK_STREAM,
        .ai_flags    = AI_PASSIVE | AI_NUMERICHOST | AI_NUMERICSERV,
    };
    struct addrinfo *res;
    const int err = getaddrinfo(addr, port, &hints, &res);
    if(err != 0) {
        fprintf(stderr, "origin: %s:%s: %s\n", addr, port, gai_strerror(err));
        return -1;
    }

    int fd = socket(res->ai_family, res->ai_socktype, res->ai_protocol);
    if(fd != -1) {
        const int on = 1;
        setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &on, sizeof(on));
        if(bind(fd, res->ai_addr, res->ai_addrlen) == -1
           || listen(fd, 128) == -1) {
            close(fd);
            fd = -1;
        }
    }
    if(fd == -1) {
        fprintf(stderr, "origin: %s:%s: %s\n", addr, port, strerror(errno));
    }
    freeaddrinfo(res);
    return fd;
}

/** escribe los n bytes; false si se cortó la conexión */
static int
write_all(const int fd, const char *p, size_t n) {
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

/** lee el pedido hasta la línea vacía que cierra los encabezados */
static void
read_request(const int fd) {
    char   buf[REQUEST_MAX];
    size_t len = 0;
    while(len < sizeof(buf) - 1) {
        const ssize_t n = recv(fd, buf + len, sizeof(buf) - 1 - len, 0);
        if(n <= 0) {
            return;
        }
        len += (size_t) n;
        buf[len] = '\0';
        if(strstr(buf, "\r\n\r\n") != NULL) {
            return;
        }
    }
}

/** atiende una conexión: responde el archivo y cierra */
static void
serve(const int client, const char *path) {
    read_request(client);

    const int file = open(path, O_RDONLY);
    struct stat st;
    if(file == -1 || fstat(file, &st) == -1) {
        const char *notfound = "HTTP/1.0 404 Not Found\r\n"
                               "Content-Length: 0\r\nConnection: close\r\n\r\n";
        write_all(client, notfound, strlen(notfound));
        return;
    }

    char header[256];
    const int hlen = snprintf(header, sizeof(header),
                              "HTTP/1.0 200 OK\r\n"
                              "Content-Type: application/octet-stream\r\n"
                              "Content-Length: %lld\r\n"
                              "Connection: close\r\n\r\n",
                              (long long) st.st_size);
    if(!write_all(client, header, (size_t) hlen)) {
        close(file);
        return;
    }

    char    buf[64 * 1024];
    ssize_t n;
    while((n = read(file, buf, sizeof(buf))) > 0) {
        if(!write_all(client, buf, (size_t) n)) {
            break;
        }
    }
    close(file);
}

int
main(const int argc, char * const *argv) {
    const char *addr = "127.0.0.1";
    const char *port = NULL;
    const char *path = NULL;

    int c;
    while((c = getopt(argc, argv, "l:p:f:")) != -1) {
        switch(c) {
            case 'l': addr = optarg; break;
            case 'p': port = optarg; break;
            case 'f': path = optarg; break;
            default:  usage(argv[0]);
        }
    }
    if(port == NULL || path == NULL || optind != argc) {
        usage(argv[0]);
    }

    // los hijos terminan solos, sin quedar zombies
    signal(SIGCHLD, SIG_IGN);

    const int srv = listen_on(addr, port);
    if(srv == -1) {
        return 1;
    }

    for(;;) {
        const int client = accept(srv, NULL, NULL);
        if(client == -1) {
            if(errno == EINTR) {
                continue;
            }
            perror("origin: accept");
            return 1;
        }
        const pid_t pid = fork();
        if(pid == 0) {
            close(srv);
            serve(client, path);
            close(client);
            _exit(0);
        }
        if(pid == -1) {
            perror("origin: fork");
        }
        close(client);
    }
}
