/**
 * client.c - cliente del protocolo de administración (doc/protocolo-admin.md)
 *
 * Uso: client [-h] [-v] [-L dirección] [-P puerto] -a usuario:clave
 *             SUBCOMANDO [ARGUMENTOS]...
 *
 * El usuario no escribe el protocolo: cada subcomando (add-user, stats...)
 * valida sus argumentos y se traduce al comando del protocolo (ADDUSER,
 * STATS...). El cliente espera el saludo 220, se autentica con -a, manda ese
 * comando, muestra la respuesta sin los códigos del protocolo y cierra con
 * QUIT. Con el subcomando `session' manda varios en la misma conexión: los
 * lee de la entrada estándar, uno por línea, hasta quit o fin de archivo.
 * Usa E/S bloqueante con un plazo (es una herramienta de línea de comandos,
 * no el servidor).
 *
 * Salida: 0 si todas las respuestas fueron 2xx, 1 si alguna fue un error, 2
 * ante un error de uso o de conexión.
 */
#include <ctype.h>
#include <errno.h>
#include <limits.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <unistd.h>

#include <getopt.h>
#include <netdb.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/types.h>

/** línea de comando con su CR LF, como en el servidor */
#define LINE_MAX_LEN   1024
/** línea de respuesta (la más larga, de USERS, mide 1026) */
#define REPLY_MAX_LEN  2048
#define CREDENTIAL_MAX 255
/** plazo de cada lectura o escritura */
#define IO_TIMEOUT_S   10

#define EXIT_REPLY_ERROR 1
#define EXIT_USAGE       2

/** cómo se muestra una respuesta 2xx */
enum output {
    OUT_MESSAGE,    // solo el texto de la línea final ("User added")
    OUT_LIST,       // una línea por dato, sin la línea final ("2 users")
    OUT_TABLE,      // "clave valor" en dos columnas alineadas, sin el "OK"
};

/**
 * Un subcomando del cliente. `build' recibe sus `nargs' argumentos, los
 * valida y arma en `command' (LINE_MAX_LEN bytes) el comando del protocolo;
 * si no sirven imprime por qué y retorna false.
 */
struct subcommand {
    const char  *name;
    int          nargs;
    const char  *args;          // para la ayuda
    const char  *help;
    enum output  output;
    bool       (*build)(char **args, char *command);
};

static bool build_stats(char **args, char *command);
static bool build_users(char **args, char *command);
static bool build_add_user(char **args, char *command);
static bool build_del_user(char **args, char *command);
static bool build_set_buffer(char **args, char *command);
static bool build_set_timeout(char **args, char *command);
static bool build_config(char **args, char *command);

static const struct subcommand subcommands[] = {
    { "stats",       0, "",                               "métricas del servidor",
      OUT_TABLE,   build_stats },
    { "users",       0, "",                               "usuarios del proxy",
      OUT_LIST,    build_users },
    { "add-user",    2, "<usuario> <clave>",              "agrega un usuario",
      OUT_MESSAGE, build_add_user },
    { "del-user",    1, "<usuario>",                      "borra un usuario",
      OUT_MESSAGE, build_del_user },
    { "set-buffer",  1, "<bytes>",                        "tamaño de buffer de las conexiones nuevas",
      OUT_MESSAGE, build_set_buffer },
    { "set-timeout", 2, "<connect|idle|handshake> <seg>", "timeouts de las conexiones nuevas",
      OUT_MESSAGE, build_set_timeout },
    { "config",      0, "",                               "configuración actual",
      OUT_TABLE,   build_config },
};

#define N_SUBCOMMANDS (sizeof(subcommands) / sizeof(subcommands[0]))

/** la lista de subcomandos, para la ayuda y para "help" en una sesión */
static void
print_subcommands(FILE *out) {
    for(size_t i = 0; i < N_SUBCOMMANDS; i++) {
        const struct subcommand *sc = &subcommands[i];
        fprintf(out, "   %-11s %-30s  %s\n", sc->name, sc->args, sc->help);
    }
}

static void
usage(const char *progname, FILE *out) {
    fprintf(out,
            "Uso: %s [OPCIÓN]... -a <usuario>:<clave> SUBCOMANDO [ARGUMENTOS]...\n"
            "\n"
            "Manda un comando al servicio de administración del proxy y muestra la respuesta.\n"
            "\n"
            "   -h               Imprime la ayuda y termina.\n"
            "   -a <name>:<pass> Usuario y contraseña del administrador (los de -a del servidor).\n"
            "   -L <conf  addr>  Dirección del servicio de administración. Por defecto 127.0.0.1.\n"
            "   -P <conf port>   Puerto del servicio de administración. Por defecto 8080.\n"
            "   -v               Imprime información sobre la versión y termina.\n"
            "\n"
            "En -a, un ':' dentro del nombre se escribe \\: y un '\\' se escribe \\\\.\n"
            "La clave va tal cual y puede tener ':'.\n"
            "\n"
            "Subcomandos:\n",
            progname);
    print_subcommands(out);
    fprintf(out,
            "   %-11s %-30s  %s\n"
            "\n"
            "Una clave con espacios va entre comillas: add-user bob 'clave de bob'.\n"
            "\n"
            "En una sesión se escribe un subcomando por línea, sin comillas: el último\n"
            "argumento es el resto de la línea (add-user bob clave de bob). help muestra\n"
            "la lista; quit o fin de archivo (Ctrl-D) terminan.\n"
            "\n"
            "Ejemplos:\n"
            "   %s -a admin:clave add-user pablito pass1234\n"
            "   %s -a admin:clave set-timeout idle 30\n"
            "   %s -a admin:clave stats\n"
            "   printf 'users\\nconfig\\n' | %s -a admin:clave session\n",
            "session", "", "varios subcomandos en una conexión",
            progname, progname, progname, progname);
}

static void
version(void) {
    fprintf(stderr, "client version 1.0\n"
            "ITBA Protocolos de Comunicación 2026/2 -- Grupo 15\n");
}

/** puerto entre 1 y 65535; si no, termina */
static const char *
check_port(const char *s) {
    char      *end = NULL;
    errno          = 0;
    const long n   = strtol(s, &end, 10);
    if(end == s || *end != '\0' || errno == ERANGE || n < 1 || n > 65535) {
        fprintf(stderr, "puerto inválido (tiene que estar entre 1 y 65535): %s\n", s);
        exit(EXIT_USAGE);
    }
    return s;
}

/**
 * Separa "<nombre>:<clave>" como el -a del servidor: en el nombre \: es ':'
 * y \\ es '\'; la clave es el resto, tal cual. Modifica `s'.
 */
static void
split_credentials(char *s, char **user, char **pass) {
    char *r = s;    // próximo byte a leer
    char *w = s;    // dónde va el próximo byte del nombre ya sin escapes

    while(*r != '\0' && *r != ':') {
        if(*r == '\\') {
            r++;
            if(*r != ':' && *r != '\\') {
                fprintf(stderr, "escape inválido en el usuario de -a: use \\: para ':' "
                                "y \\\\ para '\\'\n");
                exit(EXIT_USAGE);
            }
        }
        *w++ = *r++;
    }
    if(*r != ':') {
        fprintf(stderr, "-a: falta la clave (formato usuario:clave)\n");
        exit(EXIT_USAGE);
    }
    *w    = '\0';   // w <= r: no pisa la clave, que empieza en r + 1
    *user = s;
    *pass = r + 1;

    const size_t ulen = strlen(*user);
    const size_t plen = strlen(*pass);
    if(ulen == 0 || plen == 0 || ulen > CREDENTIAL_MAX || plen > CREDENTIAL_MAX) {
        fprintf(stderr, "-a: usuario y clave tienen que tener entre 1 y %d bytes\n",
                CREDENTIAL_MAX);
        exit(EXIT_USAGE);
    }
    if(strchr(*user, ' ') != NULL) {
        fprintf(stderr, "-a: el usuario no puede tener espacios\n");
        exit(EXIT_USAGE);
    }
}

/** true si `s' tiene CR o LF (partiría la línea en dos comandos) */
static bool
has_line_break(const char *s) {
    return strpbrk(s, "\r\n") != NULL;
}

/* ---------------------------------------------------------------------------
 * Subcomandos: validación y traducción al protocolo
 */

/**
 * Usuario o clave de un subcomando: de 1 a CREDENTIAL_MAX bytes, sin saltos
 * de línea y, si `allow_space' es false, sin espacios (sección 9).
 */
static bool
check_credential(const char *what, const char *s, const bool allow_space) {
    const size_t len = strlen(s);
    if(len == 0 || len > CREDENTIAL_MAX) {
        fprintf(stderr, "%s: tiene que tener entre 1 y %d bytes\n", what, CREDENTIAL_MAX);
        return false;
    }
    if(has_line_break(s)) {
        fprintf(stderr, "%s: no puede tener saltos de línea\n", what);
        return false;
    }
    if(!allow_space && strchr(s, ' ') != NULL) {
        fprintf(stderr, "%s: no puede tener espacios\n", what);
        return false;
    }
    return true;
}

/** número decimal sin signo; el rango lo valida el servidor (501) */
static bool
check_number(const char *what, const char *s) {
    if(*s == '\0') {
        fprintf(stderr, "%s: falta el número\n", what);
        return false;
    }
    for(const char *p = s; *p != '\0'; p++) {
        if(!isdigit((unsigned char) *p)) {
            fprintf(stderr, "%s: tiene que ser un número sin signo: %s\n", what, s);
            return false;
        }
    }
    return true;
}

static bool
build_stats(char **args, char *command) {
    (void) args;
    snprintf(command, LINE_MAX_LEN, "STATS");
    return true;
}

static bool
build_users(char **args, char *command) {
    (void) args;
    snprintf(command, LINE_MAX_LEN, "USERS");
    return true;
}

static bool
build_add_user(char **args, char *command) {
    if(!check_credential("usuario", args[0], false)
       || !check_credential("clave", args[1], true)) {
        return false;
    }
    snprintf(command, LINE_MAX_LEN, "ADDUSER %s %s", args[0], args[1]);
    return true;
}

static bool
build_del_user(char **args, char *command) {
    // en DELUSER el usuario es el resto de la línea: puede tener espacios
    if(!check_credential("usuario", args[0], true)) {
        return false;
    }
    snprintf(command, LINE_MAX_LEN, "DELUSER %s", args[0]);
    return true;
}

static bool
build_set_buffer(char **args, char *command) {
    if(!check_number("bytes", args[0])) {
        return false;
    }
    snprintf(command, LINE_MAX_LEN, "SET BUFFER %s", args[0]);
    return true;
}

static bool
build_set_timeout(char **args, char *command) {
    static const char *const types[] = { "CONNECT", "IDLE", "HANDSHAKE" };
    const char *type = NULL;
    for(size_t i = 0; i < sizeof(types) / sizeof(types[0]); i++) {
        if(strcasecmp(args[0], types[i]) == 0) {
            type = types[i];
        }
    }
    if(type == NULL) {
        fprintf(stderr, "tipo de timeout inválido: %s (connect, idle o handshake)\n", args[0]);
        return false;
    }
    if(!check_number("segundos", args[1])) {
        return false;
    }
    snprintf(command, LINE_MAX_LEN, "SET TIMEOUT %s %s", type, args[1]);
    return true;
}

static bool
build_config(char **args, char *command) {
    (void) args;
    snprintf(command, LINE_MAX_LEN, "GET CONFIG");
    return true;
}

static const struct subcommand *
find_subcommand(const char *name) {
    for(size_t i = 0; i < N_SUBCOMMANDS; i++) {
        if(strcmp(subcommands[i].name, name) == 0) {
            return &subcommands[i];
        }
    }
    return NULL;
}

/* ---------------------------------------------------------------------------
 * Conexión y lectura de respuestas
 */

/** prueba cada dirección de getaddrinfo; retorna el fd o -1 (con mensaje) */
static int
connect_to(const char *host, const char *port) {
    const struct addrinfo hints = {
        .ai_family   = AF_UNSPEC,
        .ai_socktype = SOCK_STREAM,
        .ai_protocol = IPPROTO_TCP,
        .ai_flags    = AI_NUMERICSERV,
    };
    struct addrinfo *res = NULL;
    const int        gai = getaddrinfo(host, port, &hints, &res);
    if(gai != 0) {
        fprintf(stderr, "%s: %s\n", host, gai_strerror(gai));
        return -1;
    }

    int fd        = -1;
    int saved_err = 0;
    for(struct addrinfo *ai = res; ai != NULL && fd == -1; ai = ai->ai_next) {
        fd = socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
        if(fd == -1) {
            saved_err = errno;
            continue;
        }
        if(connect(fd, ai->ai_addr, ai->ai_addrlen) == -1) {
            saved_err = errno;
            close(fd);
            fd = -1;
        }
    }
    freeaddrinfo(res);
    if(fd == -1) {
        fprintf(stderr, "no se pudo conectar a %s:%s: %s\n", host, port, strerror(saved_err));
        return -1;
    }

    // si el servidor no responde, recv y send fallan en vez de colgarse
    const struct timeval tv = { .tv_sec = IO_TIMEOUT_S, .tv_usec = 0 };
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    return fd;
}

/** manda `line' y CR LF (en loop: send puede mandar menos) */
static bool
send_line(const int fd, const char *line) {
    char      buf[LINE_MAX_LEN + 1];
    const int written = snprintf(buf, sizeof(buf), "%s\r\n", line);
    if(written < 0 || (size_t) written >= sizeof(buf)) {
        // truncada: mandarla partiría el comando, así que no se manda nada
        fprintf(stderr, "la línea pasa de %d bytes: no se envió\n", LINE_MAX_LEN);
        return false;
    }
    const size_t len = (size_t) written;

    for(size_t off = 0; off < len; ) {
        const ssize_t n = send(fd, buf + off, len - off, MSG_NOSIGNAL);
        if(n == -1) {
            if(errno == EINTR) {
                continue;
            }
            fprintf(stderr, "error al enviar: %s\n", strerror(errno));
            return false;
        }
        off += (size_t) n;
    }
    return true;
}

/** lo recibido que todavía no formó una línea */
struct reader {
    int    fd;
    char   buf[REPLY_MAX_LEN];
    size_t len;
};

/**
 * Deja en `line' (sin CR LF) la próxima línea. Un recv puede traer media
 * línea o varias: lo que sobra queda en el reader.
 */
static bool
read_line(struct reader *r, char *line, const size_t max) {
    while(true) {
        char *lf = memchr(r->buf, '\n', r->len);
        if(lf != NULL) {
            const size_t consumed = (size_t) (lf - r->buf) + 1;
            size_t       len      = consumed - 1;
            if(len > 0 && r->buf[len - 1] == '\r') {
                len--;
            }
            if(len >= max) {
                fprintf(stderr, "línea de respuesta demasiado larga\n");
                return false;
            }
            memcpy(line, r->buf, len);
            line[len] = '\0';
            memmove(r->buf, r->buf + consumed, r->len - consumed);
            r->len -= consumed;
            return true;
        }
        if(r->len == sizeof(r->buf)) {
            fprintf(stderr, "línea de respuesta demasiado larga\n");
            return false;
        }
        const ssize_t n = recv(r->fd, r->buf + r->len, sizeof(r->buf) - r->len, 0);
        if(n > 0) {
            r->len += (size_t) n;
        } else if(n == 0) {
            fprintf(stderr, "el servidor cerró la conexión\n");
            return false;
        } else if(errno != EINTR) {
            fprintf(stderr, "error al leer: %s\n",
                    (errno == EAGAIN || errno == EWOULDBLOCK) ? "el servidor no responde"
                                                              : strerror(errno));
            return false;
        }
    }
}

/** una respuesta entera, con el texto de cada línea sin "NNN-" ni "NNN " */
struct reply {
    int     code;
    char  **lines;
    size_t  n;
};

static void
reply_free(struct reply *rep) {
    for(size_t i = 0; i < rep->n; i++) {
        free(rep->lines[i]);
    }
    free(rep->lines);
    rep->lines = NULL;
    rep->n     = 0;
}

/**
 * Lee una respuesta entera ("NNN-..." hasta "NNN ...", sección 4.3) y la
 * deja en `rep' (que hay que liberar con reply_free). false ante un error.
 */
static bool
read_reply(struct reader *r, struct reply *rep) {
    char   line[REPLY_MAX_LEN];
    size_t cap = 0;

    *rep = (struct reply) { .code = -1, .lines = NULL, .n = 0 };
    while(true) {
        if(!read_line(r, line, sizeof(line))) {
            goto fail;
        }
        if(strlen(line) < 4 || line[0] < '2' || line[0] > '5'
           || line[1] < '0' || line[1] > '9' || line[2] < '0' || line[2] > '9'
           || (line[3] != ' ' && line[3] != '-')) {
            fprintf(stderr, "respuesta con formato inválido: %s\n", line);
            goto fail;
        }
        const int this_code = (line[0] - '0') * 100 + (line[1] - '0') * 10 + (line[2] - '0');
        if(rep->code != -1 && this_code != rep->code) {
            fprintf(stderr, "respuesta con códigos distintos: %s\n", line);
            goto fail;
        }
        rep->code = this_code;

        if(rep->n == cap) {
            cap = cap == 0 ? 16 : cap * 2;
            char **grown = realloc(rep->lines, cap * sizeof(*grown));
            if(grown == NULL) {
                fprintf(stderr, "sin memoria\n");
                goto fail;
            }
            rep->lines = grown;
        }
        rep->lines[rep->n] = strdup(line + 4);
        if(rep->lines[rep->n] == NULL) {
            fprintf(stderr, "sin memoria\n");
            goto fail;
        }
        rep->n++;

        if(line[3] == ' ') {
            return true;
        }
    }

fail:
    reply_free(rep);
    return false;
}

/** "clave valor" en dos columnas: la clave ocupa lo que la más larga */
static void
print_table(char *const *lines, const size_t n) {
    int width = 0;
    for(size_t i = 0; i < n; i++) {
        const char *sp  = strchr(lines[i], ' ');
        const int   len = (int) (sp != NULL ? (size_t) (sp - lines[i]) : strlen(lines[i]));
        if(len > width) {
            width = len;
        }
    }
    for(size_t i = 0; i < n; i++) {
        const char *sp = strchr(lines[i], ' ');
        if(sp == NULL) {
            printf("%s\n", lines[i]);
        } else {
            printf("%-*.*s  %s\n", width, (int) (sp - lines[i]), lines[i], sp + 1);
        }
    }
}

/**
 * Muestra la respuesta sin los códigos: los errores por stderr, el resto
 * por stdout según `out'. La línea final de una respuesta con datos ("OK",
 * "2 users") no se muestra, salvo que no haya datos.
 */
static void
print_reply(const struct reply *rep, const enum output out) {
    if(rep->code < 200 || rep->code >= 300) {
        for(size_t i = 0; i < rep->n; i++) {
            fprintf(stderr, "error: %s\n", rep->lines[i]);
        }
        return;
    }
    const size_t data = rep->n - 1;     // líneas antes de la final
    if(out == OUT_MESSAGE || data == 0) {
        printf("%s\n", rep->lines[rep->n - 1]);
    } else if(out == OUT_LIST) {
        for(size_t i = 0; i < data; i++) {
            printf("%s\n", rep->lines[i]);
        }
    } else {
        print_table(rep->lines, data);
    }
}

/** true si el código hace que el servidor cierre la conexión (sección 4.4) */
static bool
closes_connection(const int code) {
    return code == 221 || (code >= 400 && code < 500);
}

/**
 * Manda `command', muestra la respuesta según `out' y retorna su código, o
 * -1 ante un error de conexión.
 */
static int
run_command(struct reader *r, const char *command, const enum output out) {
    struct reply rep;
    if(!send_line(r->fd, command) || !read_reply(r, &rep)) {
        return -1;
    }
    print_reply(&rep, out);
    fflush(stdout);
    const int code = rep.code;
    reply_free(&rep);
    return code;
}

/* ---------------------------------------------------------------------------
 * Sesión: varios subcomandos en la misma conexión
 */

/**
 * Lee de stdin una línea, sin el LF (ni el CR de un CR LF). false en fin de
 * archivo. Si no entra en `max' bytes descarta el resto y marca *too_long.
 */
static bool
read_command(char *line, const size_t max, bool *too_long) {
    *too_long = false;
    if(fgets(line, (int) max, stdin) == NULL) {
        return false;
    }
    size_t len = strlen(line);
    if(len > 0 && line[len - 1] == '\n') {
        line[--len] = '\0';
        if(len > 0 && line[len - 1] == '\r') {
            line[--len] = '\0';
        }
    } else if(!feof(stdin)) {
        int c;
        while((c = getchar()) != EOF && c != '\n') {
            // descarta el resto de la línea
        }
        *too_long = true;
    }
    return true;
}

/** separa la palabra que empieza en `p' y retorna dónde empieza la siguiente */
static char *
cut_word(char *p) {
    p += strcspn(p, " \t");
    if(*p != '\0') {
        *p++ = '\0';
        p += strspn(p, " \t");
    }
    return p;
}

/**
 * Arma en `command' el comando de una línea de la sesión. La primera palabra
 * es el subcomando y el último argumento es el resto de la línea, así una
 * clave puede tener espacios sin comillas. Modifica `line'. Retorna el
 * subcomando, o NULL si la línea no sirve (ya se imprimió por qué).
 */
static const struct subcommand *
parse_session_line(char *line, char *command) {
    char *name = line + strspn(line, " \t");
    char *p    = cut_word(name);

    const struct subcommand *sc = find_subcommand(name);
    if(sc == NULL) {
        fprintf(stderr, "subcomando desconocido: %s (help muestra la lista)\n", name);
        return NULL;
    }
    char *args[2];      // ningún subcomando lleva más
    int   n = 0;
    while(n < sc->nargs && *p != '\0') {
        args[n] = p;
        p       = (n < sc->nargs - 1) ? cut_word(p) : p + strlen(p);
        n++;
    }
    if(n != sc->nargs || *p != '\0') {
        fprintf(stderr, "uso: %s %s\n", sc->name, sc->args);
        return NULL;
    }
    return sc->build(args, command) ? sc : NULL;
}

/**
 * Si el servidor mandó algo sin que se le pidiera (un 421 por un plazo
 * vencido mientras el usuario no escribía), lo muestra. Retorna el código, 0
 * si no había nada, o -1 ante un error.
 */
static int
read_unsolicited(struct reader *r) {
    struct pollfd p = { .fd = r->fd, .events = POLLIN };
    if(r->len == 0 && poll(&p, 1, 0) <= 0) {
        return 0;
    }
    struct reply rep;
    if(!read_reply(r, &rep)) {
        return -1;
    }
    print_reply(&rep, OUT_MESSAGE);
    const int code = rep.code;
    reply_free(&rep);
    return code;
}

/**
 * Un subcomando por línea de stdin hasta quit o fin de archivo. Retorna el
 * código de salida; *closed queda en true si el servidor ya cerró.
 */
static int
run_session(struct reader *r, const char *user, bool *closed) {
    const bool interactive = isatty(STDIN_FILENO);
    bool       any_error   = false;
    char       line[LINE_MAX_LEN];
    char       command[LINE_MAX_LEN];

    *closed = false;
    if(interactive) {
        fprintf(stderr, "¡Bienvenido, %s! Un subcomando por línea; help muestra la lista, "
                        "quit o Ctrl-D sale.\n", user);
    }
    while(true) {
        if(interactive) {
            fputs("> ", stdout);
            fflush(stdout);
        }
        bool too_long;
        if(!read_command(line, sizeof(line), &too_long)) {
            break;                          // fin de archivo
        }
        if(too_long) {
            fprintf(stderr, "la línea pasa de %d bytes: no se envió\n", LINE_MAX_LEN - 2);
            any_error = true;
            continue;
        }
        char first[16] = "";
        if(sscanf(line, "%15s", first) != 1) {
            continue;                       // línea vacía
        }
        if(strcmp(first, "quit") == 0 || strcmp(first, "exit") == 0) {
            break;
        }
        if(strcmp(first, "help") == 0) {
            print_subcommands(stdout);
            continue;
        }

        const struct subcommand *sc = parse_session_line(line, command);
        if(sc == NULL) {
            any_error = true;
            continue;
        }
        int code = read_unsolicited(r);
        if(code == 0) {
            code = run_command(r, command, sc->output);
        }
        if(code == -1) {
            *closed = true;
            return EXIT_USAGE;
        }
        if(code < 200 || code >= 300) {
            any_error = true;
        }
        if(closes_connection(code)) {
            *closed = true;
            break;
        }
    }
    return any_error ? EXIT_REPLY_ERROR : 0;
}

int
main(const int argc, char **argv) {
    const char *host = "127.0.0.1";
    const char *port = "8080";
    char       *cred = NULL;
    int         c;

    // '+': las opciones terminan en el subcomando (una clave "-x" no es opción)
    while((c = getopt(argc, argv, "+a:hL:P:v")) != -1) {
        switch(c) {
            case 'a':
                cred = optarg;
                break;
            case 'h':
                usage(argv[0], stdout);
                return 0;
            case 'L':
                host = optarg;
                break;
            case 'P':
                port = check_port(optarg);
                break;
            case 'v':
                version();
                return 0;
            default:
                usage(argv[0], stderr);
                return EXIT_USAGE;
        }
    }
    if(cred == NULL) {
        fprintf(stderr, "falta -a usuario:clave (%s -h muestra la ayuda)\n", argv[0]);
        return EXIT_USAGE;
    }
    if(optind >= argc) {
        fprintf(stderr, "falta el subcomando (%s -h muestra la lista)\n", argv[0]);
        return EXIT_USAGE;
    }

    // el subcomando y sus argumentos se validan antes de conectarse
    const int                nargs   = argc - optind - 1;
    const bool               session = strcmp(argv[optind], "session") == 0;
    const struct subcommand *sc      = NULL;
    char                     command[LINE_MAX_LEN];
    if(session) {
        if(nargs != 0) {
            fprintf(stderr, "uso: %s -a <usuario>:<clave> session\n", argv[0]);
            return EXIT_USAGE;
        }
    } else {
        sc = find_subcommand(argv[optind]);
        if(sc == NULL) {
            fprintf(stderr, "subcomando desconocido: %s (%s -h muestra la lista)\n",
                    argv[optind], argv[0]);
            return EXIT_USAGE;
        }
        if(nargs != sc->nargs) {
            fprintf(stderr, "uso: %s -a <usuario>:<clave> %s %s\n", argv[0], sc->name, sc->args);
            return EXIT_USAGE;
        }
        if(!sc->build(argv + optind + 1, command)) {
            return EXIT_USAGE;
        }
    }

    char *user;
    char *pass;
    split_credentials(cred, &user, &pass);
    if(has_line_break(user) || has_line_break(pass)) {
        fprintf(stderr, "-a: el usuario y la clave no pueden tener saltos de línea\n");
        return EXIT_USAGE;
    }

    const int fd = connect_to(host, port);
    if(fd == -1) {
        return EXIT_USAGE;
    }

    struct reader r   = { .fd = fd, .len = 0 };
    struct reply  rep = { .code = -1, .lines = NULL, .n = 0 };
    int           ret = EXIT_USAGE;
    char          auth[LINE_MAX_LEN];
    snprintf(auth, sizeof(auth), "AUTH %s %s", user, pass);

    // 0. el saludo del servidor (con el cupo lleno llega 421 en su lugar)
    if(!read_reply(&r, &rep)) {
        goto finally;
    }
    if(rep.code != 220) {
        fprintf(stderr, "el servidor rechazó la conexión: %s\n", rep.lines[rep.n - 1]);
        ret = EXIT_REPLY_ERROR;
        goto finally;
    }
    reply_free(&rep);

    // 1. autenticarse (si falla, o llega un 421, se muestra y se termina)
    if(!send_line(fd, auth) || !read_reply(&r, &rep)) {
        goto finally;
    }
    if(rep.code != 235) {
        fprintf(stderr, "no se pudo autenticar: %s\n", rep.lines[rep.n - 1]);
        ret = EXIT_REPLY_ERROR;
        goto finally;
    }
    reply_free(&rep);

    // 2. el comando (o los de la sesión), con las respuestas sin los códigos
    bool closed = false;
    if(session) {
        ret = run_session(&r, user, &closed);
    } else {
        const int code = run_command(&r, command, sc->output);
        if(code == -1) {
            goto finally;
        }
        ret    = (code >= 200 && code < 300) ? 0 : EXIT_REPLY_ERROR;
        closed = closes_connection(code);
    }

    // 3. despedirse (si falla da igual: las respuestas ya se mostraron)
    if(!closed && send_line(fd, "QUIT") && read_reply(&r, &rep)) {
        reply_free(&rep);
    }

finally:
    reply_free(&rep);
    close(fd);
    return ret;
}
