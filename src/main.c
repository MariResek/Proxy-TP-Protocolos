/**
 * main.c - servidor proxy SOCKSv5 concurrente
 *
 * Interpreta los argumentos de línea de comandos, monta los dos sockets
 * pasivos (SOCKS y administración) y atiende todo en un único hilo con el
 * selector. Lo único que va a otro hilo es la resolución de nombres, que
 * avisa al selector con selector_notify_block.
 *
 * Señales:
 *  - SIGPIPE se ignora: escribir en un socket que el otro extremo cerró
 *    devuelve EPIPE en lugar de matar el proceso.
 *  - SIGINT (Ctrl+C) cierra "progresivo": deja de aceptar conexiones nuevas
 *    (SOCKS y administración) y sigue atendiendo las que ya están. Cuando
 *    terminan todas las SOCKS, sale. A las de administración no se las
 *    espera, porque una sesión puede quedar abierta indefinidamente.
 *  - Un segundo SIGINT, o SIGTERM, corta todo sin esperar.
 *  - Al salir, por cualquiera de los dos caminos, se libera todo (útil con
 *    valgrind).
 *  SIGINT y SIGTERM se bloquean fuera de pselect: así solo llegan mientras
 *  el selector espera y el loop las ve sin carreras.
 */
#include <inttypes.h>
#include <errno.h>
#include <signal.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>

#include <netdb.h>
#include <netinet/in.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <unistd.h>

#include "accesslog.h"
#include "admin.h"
#include "args.h"
#include "config.h"
#include "metrics.h"
#include "selector.h"
#include "socks5nio.h"
#include "users.h"

/** cantidad inicial de fds del selector (pselect no admite más de 1024) */
#define SELECTOR_INITIAL_FDS 1024

/** primer SIGINT: dejar de aceptar y esperar a las conexiones abiertas */
static volatile sig_atomic_t stop_requested = 0;
/** segundo SIGINT o SIGTERM: cortar todo sin esperar */
static volatile sig_atomic_t force_quit = 0;

static void
sigint_handler(const int signal) {
    (void) signal;
    if(stop_requested) {
        force_quit = 1;
    } else {
        stop_requested = 1;
    }
}

static void
sigterm_handler(const int signal) {
    (void) signal;
    force_quit = 1;
}

/**
 * Crea un socket pasivo TCP no bloqueante en addr:port.
 *
 * Usa getaddrinfo con AI_PASSIVE para aceptar tanto direcciones IPv4 como
 * IPv6 (por ejemplo -l 0.0.0.0 o -l ::). Se queda con la primera dirección
 * que puede bindear. Retorna el fd, o -1 dejando un mensaje en *err_msg.
 */
static int
passive_socket(const char *addr, const unsigned short port,
               const char **err_msg) {
    char service[6];
    snprintf(service, sizeof(service), "%u", port);

    const struct addrinfo hints = {
        .ai_family   = AF_UNSPEC,
        .ai_socktype = SOCK_STREAM,
        .ai_protocol = IPPROTO_TCP,
        .ai_flags    = AI_PASSIVE | AI_NUMERICSERV,
    };
    struct addrinfo *res = NULL;
    const int gai = getaddrinfo(addr, service, &hints, &res);
    if(gai != 0) {
        fprintf(stderr, "%s: %s\n", addr, gai_strerror(gai));
        *err_msg = "invalid listen address";
        return -1;
    }

    int fd = -1;
    for(struct addrinfo *ai = res; ai != NULL && fd == -1; ai = ai->ai_next) {
        fd = socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
        if(fd == -1) {
            *err_msg = "unable to create socket";
            continue;
        }
        // man 7 socket: permite volver a bindear el puerto apenas se cierra
        setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &(int){ 1 }, sizeof(int));
        if(ai->ai_family == AF_INET6) {
            // man 7 ipv6: con IPV6_V6ONLY en 0 el socket también acepta
            // IPv4, como direcciones ::ffff:a.b.c.d. Se fija explícito
            // porque el valor por defecto depende del sistema
            // (net.ipv6.bindv6only).
            setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &(int){ 0 }, sizeof(int));
        }

        if(bind(fd, ai->ai_addr, ai->ai_addrlen) < 0) {
            *err_msg = "unable to bind socket";
        } else if(listen(fd, SOMAXCONN) < 0) {
            *err_msg = "unable to listen";
        } else if(selector_fd_set_nio(fd) == -1) {
            *err_msg = "unable to set socket as non blocking";
        } else {
            break;  // listo
        }
        close(fd);
        fd = -1;
    }
    freeaddrinfo(res);
    return fd;
}

/**
 * Sube el límite blando de fds abiertos (ulimit -n) hasta el duro.
 *
 * pselect solo admite fds menores a FD_SETSIZE (1024): eso pone el techo en
 * ~509 clientes, porque cada uno usa dos fds. Con el límite blando típico de
 * 1024, al llegar al techo accept() falla con EMFILE y el cliente queda en la
 * cola del socket pasivo, que sigue "listo para leer" para pselect. Con el
 * límite más alto accept() funciona, el selector rechaza el fd >= 1024 y la
 * conexión se cierra enseguida. Si no se puede subir, se sigue igual (ver el
 * fd de reserva en socksv5_passive_accept).
 */
static void
raise_fd_limit(void) {
    struct rlimit rl;
    if(getrlimit(RLIMIT_NOFILE, &rl) == 0 && rl.rlim_cur < rl.rlim_max) {
        rl.rlim_cur = rl.rlim_max;
        if(setrlimit(RLIMIT_NOFILE, &rl) == -1) {
            perror("setrlimit(RLIMIT_NOFILE)");
        }
    }
}

/**
 * Deja de escuchar en un socket pasivo: lo saca del selector y lo cierra.
 * Así un cliente nuevo recibe "connection refused" en lugar de quedar
 * esperando en la cola del socket. Deja *fd en -1.
 */
static void
stop_listening(fd_selector selector, int *fd) {
    if(*fd >= 0) {
        selector_unregister_fd(selector, *fd);
        close(*fd);
        *fd = -1;
    }
}

/** conexiones SOCKS abiertas, según las métricas */
static uint64_t
open_socks_connections(void) {
    struct metrics m;
    metrics_get(&m);
    return m.current_connections;
}

int
main(const int argc, char **argv) {
    struct socks5args args;
    parse_args(argc, argv, &args);

    // antes que el resto de los init: si falla no hay nada que liberar
    if(!admin_init(args.admin.name, args.admin.pass)) {
        fprintf(stderr, "-a: usuario y clave deben tener entre 1 y %d bytes,"
                        " y el usuario no puede tener espacios\n",
                ADMIN_CREDENTIAL_MAX);
        return 1;
    }
    if(args.admin.name == NULL) {
        fprintf(stderr, "sin -a: nadie podrá autenticarse en administración\n");
    }

    config_init();
    metrics_init();
    users_init(args.users, MAX_USERS);

    const char     *err_msg  = NULL;
    selector_status ss       = SELECTOR_SUCCESS;
    fd_selector     selector = NULL;
    int             socks_fd = -1;
    int             admin_fd = -1;
    int             ret      = 0;

    raise_fd_limit();

    // 1. señales
    signal(SIGPIPE, SIG_IGN);

    struct sigaction act = { .sa_handler = sigint_handler };
    sigemptyset(&act.sa_mask);
    sigaction(SIGINT, &act, NULL);
    act.sa_handler = sigterm_handler;
    sigaction(SIGTERM, &act, NULL);

    sigset_t stop_signals;
    sigemptyset(&stop_signals);
    sigaddset(&stop_signals, SIGINT);
    sigaddset(&stop_signals, SIGTERM);
    sigprocmask(SIG_BLOCK, &stop_signals, NULL);

    // 2. sockets pasivos
    socks_fd = passive_socket(args.socks_addr, args.socks_port, &err_msg);
    if(socks_fd == -1 && strcmp(args.socks_addr, "::") == 0) {
        // sin soporte de IPv6 en la máquina: al menos servir IPv4
        fprintf(stderr, "no se pudo escuchar en ::, se usa 0.0.0.0 (solo IPv4)\n");
        args.socks_addr = "0.0.0.0";
        socks_fd = passive_socket(args.socks_addr, args.socks_port, &err_msg);
    }
    if(socks_fd == -1) {
        goto finally;
    }
    admin_fd = passive_socket(args.mng_addr, args.mng_port, &err_msg);
    if(admin_fd == -1) {
        goto finally;
    }
    err_msg = NULL;

    // 3. selector
    const struct selector_init conf = {
        .signal = SIGALRM,
        // sin actividad pselect despierta una vez por segundo, para que
        // socksv5_check_timeouts y admin_check_timeouts revisen los timeouts
        // con esa precisión
        .select_timeout = {
            .tv_sec  = 1,
            .tv_nsec = 0,
        },
    };
    if(0 != selector_init(&conf)) {
        err_msg = "initializing selector";
        goto finally;
    }

    selector = selector_new(SELECTOR_INITIAL_FDS);
    if(selector == NULL) {
        err_msg = "unable to create selector";
        goto finally;
    }

    const struct fd_handler socks_passive = {
        .handle_read  = socksv5_passive_accept,
        .handle_write = NULL,
        .handle_close = NULL, // nada que liberar
    };
    ss = selector_register(selector, socks_fd, &socks_passive, OP_READ, NULL);
    if(ss != SELECTOR_SUCCESS) {
        err_msg = "registering SOCKS fd";
        goto finally;
    }

    const struct fd_handler admin_passive = {
        .handle_read  = admin_passive_accept,
        .handle_write = NULL,
        .handle_close = NULL,
    };
    ss = selector_register(selector, admin_fd, &admin_passive, OP_READ, NULL);
    if(ss != SELECTOR_SUCCESS) {
        err_msg = "registering admin fd";
        goto finally;
    }

    // registro de accesos en stdout, escrito a través del selector para no
    // bloquear (ver accesslog.h)
    ss = accesslog_init(selector, STDOUT_FILENO);
    if(ss != SELECTOR_SUCCESS) {
        err_msg = "starting access log";
        goto finally;
    }

    fprintf(stderr, "SOCKS en %s:%u, administración en %s:%u\n",
            args.socks_addr, args.socks_port, args.mng_addr, args.mng_port);

    // 4. loop principal. Después del primer SIGINT se sigue hasta que no
    // quedan conexiones SOCKS; force_quit lo corta en cualquier momento.
    bool accepting = true;
    while(!force_quit) {
        if(stop_requested && accepting) {
            stop_listening(selector, &socks_fd);
            stop_listening(selector, &admin_fd);
            accepting = false;
            fprintf(stderr, "señal recibida: no se aceptan conexiones nuevas;"
                            " quedan %" PRIu64 " abiertas"
                            " (Ctrl+C de nuevo para cortarlas)\n",
                    open_socks_connections());
        }
        if(!accepting && open_socks_connections() == 0) {
            break;
        }
        ss = selector_select(selector);
        if(ss != SELECTOR_SUCCESS) {
            err_msg = "serving";
            goto finally;
        }
        socksv5_check_timeouts(selector);
        admin_check_timeouts(selector);
    }
    if(force_quit) {
        fprintf(stderr, "señal recibida, cerrando sin esperar\n");
    } else {
        fprintf(stderr, "terminaron las conexiones, cerrando\n");
    }

finally:
    if(ss != SELECTOR_SUCCESS) {
        fprintf(stderr, "%s: %s\n", (err_msg == NULL) ? "" : err_msg,
                ss == SELECTOR_IO ? strerror(errno) : selector_error(ss));
        ret = 2;
    } else if(err_msg) {
        perror(err_msg);
        ret = 1;
    }
    if(selector != NULL) {
        selector_destroy(selector);
    }
    selector_close();

    socksv5_pool_destroy();
    users_destroy();
    // después de selector_destroy: así también se escriben las líneas de
    // las conexiones que se cerraron ahí
    accesslog_close();

    if(socks_fd >= 0) {
        close(socks_fd);
    }
    if(admin_fd >= 0) {
        close(admin_fd);
    }
    return ret;
}
