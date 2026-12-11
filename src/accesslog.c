/**
 * accesslog.c - registro de accesos (ver accesslog.h)
 */
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <poll.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include <arpa/inet.h>
#include <netinet/in.h>

#include "accesslog.h"
#include "buffer.h"
#include "metrics.h"

/**
 * largo máximo que se toma del usuario y del destino. RFC 1929 y RFC 1928
 * los limitan a 255 bytes; se corta igual por si algún llamador no lo hace.
 */
#define FIELD_MAX 255

/**
 * largo máximo de una línea: el usuario y el destino ocupan hasta 4 veces
 * su largo si todos sus bytes se escapan (\xHH). Los 256 restantes alcanzan
 * de sobra para el resto de los campos (unos 130 bytes como máximo).
 */
#define LINE_SIZE (2 * 4 * FIELD_MAX + 256)

/** al cerrar, cuánto se espera a que la salida acepte más datos (ms) */
#define CLOSE_TIMEOUT_MS 5000

/** fd de salida; -1 si el registro no está iniciado */
static int         log_fd = -1;
/** flags que tenía log_fd antes de accesslog_init, para devolvérselos */
static int         log_fd_flags;
/** selector donde está registrado log_fd; NULL si no lo está */
static fd_selector log_selector = NULL;
/** la salida dio un error permanente (por ejemplo EPIPE): no se escribe más */
static bool        log_broken = false;

/** líneas que esperan a que se pueda escribir */
static uint8_t     log_raw[ACCESSLOG_BUFFER_SIZE];
static buffer      log_buf;

////////////////////////////////////////////////////////////////////////////////
// Armado de la línea
////////////////////////////////////////////////////////////////////////////////

/** línea en construcción: `len' bytes usados de `size' */
struct line {
    char  *data;
    size_t len;
    size_t size;
};

/** agrega texto con formato a la línea; si no entra, se corta */
static void
line_printf(struct line *l, const char *fmt, ...) {
    if(l->len + 1 >= l->size) {
        return;
    }
    va_list ap;
    va_start(ap, fmt);
    const int n = vsnprintf(l->data + l->len, l->size - l->len, fmt, ap);
    va_end(ap);
    if(n > 0) {
        const size_t left = l->size - l->len - 1;
        l->len += ((size_t) n <= left) ? (size_t) n : left;
    }
}

/**
 * agrega un campo que manda el cliente (usuario o destino), escapando los
 * bytes de control y la barra invertida como \xHH
 */
static void
line_escaped(struct line *l, const char *s) {
    for(size_t i = 0; s[i] != '\0' && i < FIELD_MAX; i++) {
        const unsigned char c = (unsigned char) s[i];
        if(c < 0x20 || c == 0x7f || c == '\\') {
            line_printf(l, "\\x%02x", c);
        } else {
            line_printf(l, "%c", c);
        }
    }
}

/** agrega ip y puerto separados por un tab */
static void
line_addr(struct line *l, const struct sockaddr *addr) {
    char ip[INET6_ADDRSTRLEN] = "?";
    unsigned port = 0;

    if(addr != NULL && addr->sa_family == AF_INET) {
        const struct sockaddr_in *in = (const struct sockaddr_in *) addr;
        inet_ntop(AF_INET, &in->sin_addr, ip, sizeof(ip));
        port = ntohs(in->sin_port);
    } else if(addr != NULL && addr->sa_family == AF_INET6) {
        const struct sockaddr_in6 *in6 = (const struct sockaddr_in6 *) addr;
        if(IN6_IS_ADDR_V4MAPPED(&in6->sin6_addr)) {
            // cliente IPv4 en el socket dual stack (::ffff:a.b.c.d): se
            // muestra como IPv4, que es lo que conoce el administrador
            inet_ntop(AF_INET, &in6->sin6_addr.s6_addr[12], ip, sizeof(ip));
        } else {
            inet_ntop(AF_INET6, &in6->sin6_addr, ip, sizeof(ip));
        }
        port = ntohs(in6->sin6_port);
    }
    line_printf(l, "%s\t%u", ip, port);
}

/** arma la línea de `r' en `out' y devuelve su largo (termina en '\n') */
static size_t
line_format(const struct access_record *r, char *out, const size_t size) {
    struct line l = { .data = out, .len = 0, .size = size };

    char date[sizeof("2026-11-26T19:22:03Z")] = "?";
    struct tm tm;
    if(gmtime_r(&r->when, &tm) != NULL) {
        strftime(date, sizeof(date), "%Y-%m-%dT%H:%M:%SZ", &tm);
    }
    line_printf(&l, "%s\t", date);

    if(r->username == NULL) {
        line_printf(&l, "-");
    } else {
        line_escaped(&l, r->username);
    }

    const bool failed = r->type == ACCESS_AUTH_FAILED;
    line_printf(&l, "\t%c\t", failed ? 'F' : 'A');
    line_addr(&l, r->client);

    if(failed) {
        line_printf(&l, "\t-\t-\t-");
    } else {
        line_printf(&l, "\t");
        line_escaped(&l, r->dest_host == NULL ? "?" : r->dest_host);
        line_printf(&l, "\t%u\t%u", (unsigned) r->dest_port,
                    (unsigned) r->status);
    }
    line_printf(&l, "\t%" PRIu64 "\t%" PRIu64 "\n",
                r->bytes_to_origin, r->bytes_to_client);
    return l.len;
}

////////////////////////////////////////////////////////////////////////////////
// Escritura
////////////////////////////////////////////////////////////////////////////////

/**
 * la salida no se puede usar más: lo pendiente se pierde y cada línea se
 * cuenta como descartada, igual que las que lleguen después
 */
static void
log_break(void) {
    size_t n;
    const uint8_t *p = buffer_read_ptr(&log_buf, &n);
    for(size_t i = 0; i < n; i++) {
        if(p[i] == '\n') {
            metrics_log_line_dropped();
        }
    }
    buffer_reset(&log_buf);
    log_broken = true;
}

/** escribe lo pendiente que acepte la salida, sin bloquear */
static void
log_flush_some(void) {
    size_t n;
    uint8_t *p = buffer_read_ptr(&log_buf, &n);
    if(n == 0) {
        return;
    }
    const ssize_t w = write(log_fd, p, n);
    if(w > 0) {
        buffer_read_adv(&log_buf, w);
    } else if(w == -1 && errno != EAGAIN && errno != EWOULDBLOCK
              && errno != EINTR) {
        log_break();
    }
}

/** el selector avisa que log_fd acepta datos */
static void
log_write(struct selector_key *key) {
    log_flush_some();
    if(!buffer_can_read(&log_buf)) {
        // nada pendiente: si se dejara OP_WRITE, pselect avisaría siempre
        selector_set_interest_key(key, OP_NOOP);
    }
}

/** el selector soltó log_fd (por ejemplo en selector_destroy) */
static void
log_close(struct selector_key *key) {
    (void) key;
    log_selector = NULL;
}

static const struct fd_handler log_handler = {
    .handle_read  = NULL,
    .handle_write = log_write,
    .handle_close = log_close,
};

////////////////////////////////////////////////////////////////////////////////
// Interfaz
////////////////////////////////////////////////////////////////////////////////

selector_status
accesslog_init(fd_selector s, const int fd) {
    const int flags = fcntl(fd, F_GETFL, 0);
    if(flags == -1 || fcntl(fd, F_SETFL, flags | O_NONBLOCK) == -1) {
        return SELECTOR_IO;
    }
    const selector_status ss = selector_register(s, fd, &log_handler,
                                                 OP_NOOP, NULL);
    if(ss != SELECTOR_SUCCESS) {
        fcntl(fd, F_SETFL, flags);
        return ss;
    }
    log_fd       = fd;
    log_fd_flags = flags;
    log_selector = s;
    log_broken   = false;
    buffer_init(&log_buf, sizeof(log_raw), log_raw);
    return SELECTOR_SUCCESS;
}

void
accesslog_register(const struct access_record *r) {
    if(log_fd == -1) {
        return;
    }
    if(log_broken) {
        metrics_log_line_dropped();
        return;
    }
    char line[LINE_SIZE];
    const size_t len = line_format(r, line, sizeof(line));

    size_t space;
    uint8_t *p = buffer_write_ptr(&log_buf, &space);
    if(space < len) {
        // lo ya escrito deja lugar al principio del buffer
        buffer_compact(&log_buf);
        p = buffer_write_ptr(&log_buf, &space);
    }
    if(space < len) {
        // la salida va más lenta que el tráfico: descartar antes que bloquear
        metrics_log_line_dropped();
        return;
    }
    memcpy(p, line, len);
    buffer_write_adv(&log_buf, (ssize_t) len);

    if(log_selector != NULL) {
        selector_set_interest(log_selector, log_fd, OP_WRITE);
    }
}

void
accesslog_close(void) {
    if(log_fd == -1) {
        return;
    }
    if(log_selector != NULL) {
        // no se llamó después de selector_destroy: soltar el fd igual
        selector_unregister_fd(log_selector, log_fd);
        log_selector = NULL;
    }
    // El servidor está cerrando: se espera a que la salida acepte lo
    // pendiente, pero con un límite, para no quedar colgado si nadie la lee.
    while(!log_broken && buffer_can_read(&log_buf)) {
        struct pollfd pfd = { .fd = log_fd, .events = POLLOUT };
        const int ready = poll(&pfd, 1, CLOSE_TIMEOUT_MS);
        if(ready == 0 || (ready == -1 && errno != EINTR)) {
            log_break();
        } else if(ready > 0) {
            log_flush_some();
        }
    }
    fcntl(log_fd, F_SETFL, log_fd_flags);
    log_fd = -1;
}
