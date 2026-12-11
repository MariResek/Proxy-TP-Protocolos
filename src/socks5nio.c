/**
 * socks5nio.c - controla el flujo de un proxy SOCKSv5 (sockets no bloqueantes)
 *
 * Basado en el ejemplo de la cátedra (examples/socks5nio.c, J. F. Codagnone).
 *
 * Cada conexión aceptada tiene un `struct socks5' con dos buffers y una
 * máquina de estados (stm.c). El fd del cliente y, cuando existe, el fd del
 * origen se registran en el selector con el mismo `struct socks5' y el mismo
 * handler: cada evento se le pasa al estado actual.
 *
 * Cada estado se queda donde está mientras su mensaje no esté completo: así
 * se manejan las lecturas y escrituras parciales.
 *
 * Lo que se lee se escribe en el acto (select -> recv -> send): las
 * respuestas del saludo y lo que llega en COPY se mandan sin esperar otra
 * vuelta del selector, y solo si el send no manda todo se espera OP_WRITE.
 * Si el cliente manda varios mensajes del saludo juntos, lo que sobra de
 * uno queda en el buffer y se procesa enseguida (ver handshake_pending).
 *
 *   HELLO_READ -> HELLO_WRITE -> [AUTH_READ -> AUTH_WRITE] -> REQUEST_READ
 *     -> [RESOLV] -> CONNECTING -> REQUEST_WRITE -> COPY -> DONE
 *   ERROR desde cualquier estado.
 *
 * Cómo se resuelve cada parte:
 *  - HELLO elige 0x02 (usuario/contraseña) si hay usuarios cargados y 0x00
 *    si no hay ninguno. AUTH_READ y AUTH_WRITE implementan RFC 1929.
 *  - RESOLV: getaddrinfo corre en un hilo aparte que avisa al selector con
 *    selector_notify_block. Se prueban las direcciones de a una: si un
 *    connect falla (en el acto o en CONNECTING) se pasa a la siguiente.
 *  - Las fallas responden el código de RFC 1928 que corresponde: 0x03 a 0x06
 *    según el errno del connect (errno_to_status), 0x04 si el FQDN no
 *    resuelve, 0x07 para BIND y UDP ASSOCIATE y 0x08 para un ATYP
 *    desconocido. 0x01 queda para fallas propias del servidor.
 *  - COPY: half-close. Al EOF de un lado se termina de mandar lo que
 *    quedaba hacia el otro y se le hace shutdown(SHUT_WR); la conexión se
 *    cierra cuando terminaron los dos sentidos.
 *  - Timeouts (config.h): cada intento de connect tiene connect_timeout_s;
 *    si vence se prueba la siguiente dirección o se responde 0x06. Una
 *    conexión sin E/S por idle_timeout_s se cierra (0 = sin timeout). Una
 *    que no completa el saludo (HELLO, AUTH y REQUEST) en
 *    handshake_timeout_s desde el accept también se cierra.
 *    RESOLV no se corta: ver socksv5_check_timeouts.
 *  - Log de accesos (accesslog.h): request_reply y auth_process guardan los
 *    datos en s->access, copy_send suma los bytes y la línea se escribe en
 *    socks5_destroy, al soltar la conexión.
 */
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include <arpa/inet.h>
#include <netdb.h>
#include <sys/socket.h>
#include <unistd.h>

#include "accesslog.h"
#include "auth.h"
#include "buffer.h"
#include "config.h"
#include "hello.h"
#include "metrics.h"
#include "request.h"
#include "selector.h"
#include "socks5nio.h"
#include "stm.h"
#include "users.h"

#define N(x) (sizeof(x)/sizeof((x)[0]))

/** maquina de estados general */
enum socks_v5state {
    /**
     * recibe el mensaje `hello' del cliente, y lo procesa
     *
     * Intereses:
     *     - OP_READ sobre client_fd
     *
     * Transiciones:
     *   - HELLO_READ  mientras el mensaje no esté completo
     *   - HELLO_WRITE cuando está completo
     *   - ERROR       ante cualquier error (IO/parseo)
     */
    HELLO_READ,

    /**
     * envía la respuesta del `hello' al cliente.
     *
     * Intereses:
     *     - OP_WRITE sobre client_fd
     *
     * Transiciones:
     *   - HELLO_WRITE  mientras queden bytes por enviar
     *   - REQUEST_READ cuando se enviaron todos los bytes (método 0x00)
     *   - AUTH_READ    cuando se enviaron todos los bytes (método 0x02)
     *   - ERROR        si no hubo método aceptable, o ante error de IO
     */
    HELLO_WRITE,

    /**
     * recibe usuario y clave (RFC 1929).
     *
     * Intereses:
     *     - OP_READ sobre client_fd
     *
     * Transiciones:
     *   - AUTH_READ  mientras el mensaje no esté completo
     *   - AUTH_WRITE cuando está completo
     *   - ERROR      ante cualquier error (IO/parseo)
     */
    AUTH_READ,

    /**
     * responde si la autenticación fue exitosa.
     *
     * Intereses:
     *     - OP_WRITE sobre client_fd
     *
     * Transiciones:
     *   - AUTH_WRITE   mientras queden bytes por enviar
     *   - REQUEST_READ si la autenticación fue exitosa
     *   - ERROR        si falló, o ante error de IO
     */
    AUTH_WRITE,

    /**
     * recibe el pedido del cliente y lo procesa
     *
     * Intereses:
     *     - OP_READ sobre client_fd
     *
     * Transiciones:
     *   - REQUEST_READ  mientras el mensaje no esté completo
     *   - RESOLV        si el destino es un FQDN
     *   - CONNECTING    si el destino es una IP y el connect está en curso
     *   - REQUEST_WRITE si el pedido no se puede atender (se responde error)
     *   - ERROR         ante cualquier error de IO
     */
    REQUEST_READ,

    /**
     * espera la resolución de nombres
     *
     * Intereses:
     *     - OP_NOOP sobre client_fd. Espera un evento de que la tarea
     *       bloqueante terminó.
     *
     * Transiciones:
     *   - CONNECTING    si la resolución dio al menos una dirección
     *   - REQUEST_WRITE si no se pudo resolver (se responde error)
     */
    RESOLV,

    /**
     * espera que termine el connect() no bloqueante al origen
     *
     * Intereses:
     *     - OP_NOOP  sobre client_fd
     *     - OP_WRITE sobre origin_fd
     *
     * Transiciones:
     *   - REQUEST_WRITE cuando el connect termina, bien o mal
     */
    CONNECTING,

    /**
     * envía la respuesta del pedido al cliente
     *
     * Intereses:
     *     - OP_WRITE sobre client_fd
     *     - OP_NOOP  sobre origin_fd
     *
     * Transiciones:
     *   - REQUEST_WRITE mientras queden bytes por enviar
     *   - COPY          si el pedido fue exitoso
     *   - ERROR         si se respondió un error, o ante error de IO
     */
    REQUEST_WRITE,

    /**
     * copia bytes entre client_fd y origin_fd.
     *
     * Intereses: (tanto para client_fd y origin_fd)
     *   - OP_READ  si hay espacio para escribir en el buffer de lectura
     *   - OP_WRITE si hay bytes para leer en el buffer de escritura
     *
     * Transicion:
     *   - DONE  cuando los dos sentidos terminaron (EOF y shutdown)
     *   - ERROR ante error de IO
     */
    COPY,

    // estados terminales
    DONE,
    ERROR,
};

////////////////////////////////////////////////////////////////////
// Definición de variables para cada estado

/** usado por HELLO_READ, HELLO_WRITE */
struct hello_st {
    /** buffer utilizado para I/O */
    buffer             *rb, *wb;
    struct hello_parser parser;
    /** el método de autenticación seleccionado */
    uint8_t             method;
};

/** usado por AUTH_READ, AUTH_WRITE */
struct auth_st {
    buffer            *rb, *wb;
    struct auth_parser parser;
    /** respuesta que se le va a mandar al cliente (AUTH_STATUS_…) */
    uint8_t            status;
};

/** usado por REQUEST_READ, RESOLV, CONNECTING y REQUEST_WRITE */
struct request_st {
    buffer                 *rb, *wb;
    struct request          request;
    struct request_parser   parser;
    /** respuesta que se le va a mandar al cliente */
    enum socks_reply_status status;
};

/** usado por CONNECTING (sobre origin_fd) */
struct connecting {
    buffer *wb;
};

/** usado por COPY, uno para cada fd */
struct copy {
    /** el fd de este lado */
    int         *fd;
    /** de acá se lee lo que llega por `fd' */
    buffer      *rb;
    /** de acá se escribe lo que sale por `fd' */
    buffer      *wb;
    /** qué operaciones siguen abiertas en este lado (OP_READ | OP_WRITE) */
    fd_interest  duplex;
    struct copy *other;
};

/*
 * Si bien cada estado tiene su propio struct que le da un alcance
 * acotado, disponemos de la siguiente estructura para hacer una única
 * alocación cuando recibimos la conexión.
 *
 * Se utiliza un contador de referencias (references) para saber cuando debemos
 * liberarlo finalmente, y un pool para reusar alocaciones previas.
 */
struct socks5 {
    /** información del cliente */
    struct sockaddr_storage client_addr;
    socklen_t               client_addr_len;
    int                     client_fd;

    /**
     * resolución de la dirección del origin server. La escribe el hilo de
     * resolución antes de avisar al selector; después solo la usa el hilo
     * del selector. NULL si el destino no es un FQDN o no se pudo resolver.
     */
    struct addrinfo        *origin_resolution;
    /** código de getaddrinfo (0 si resolvió) */
    int                     origin_resolution_error;
    /** dirección de origin_resolution a la que se está conectando */
    struct addrinfo        *origin_resolution_current;

    /** información del origin server */
    struct sockaddr_storage origin_addr;
    socklen_t               origin_addr_len;
    int                     origin_domain;
    int                     origin_fd;

    /**
     * usuario autenticado, NULL si no hubo autenticación. Apunta a
     * username_buf: el parser de AUTH vive en la union `client', que se
     * pisa al pasar a REQUEST, así que el nombre se copia acá para que
     * siga disponible para el log de accesos. Si la autenticación falla,
     * username queda en NULL y username_buf guarda el usuario que se
     * intentó, para la línea F del log.
     */
    const char             *username;
    char                    username_buf[AUTH_FIELD_MAX + 1];

    /**
     * datos para la línea del log de accesos (accesslog.h). La línea se
     * escribe al soltar la conexión (socks5_destroy), cuando ya se saben
     * los bytes. Los datos del pedido se copian acá porque viven en la
     * union `client', que se pisa al pasar a COPY.
     */
    struct {
        /** hay una línea para escribir al soltar la conexión */
        bool             pending;
        enum access_type type;
        /** cuándo se respondió el pedido o falló la autenticación */
        time_t           when;
        /** destino como lo pidió el cliente (FQDN o IP en texto) */
        char             dest_host[SOCKS_FQDN_MAX + 1];
        uint16_t         dest_port;
        /** REP de RFC 1928 */
        uint8_t          status;
        /** bytes que el proxy le escribió a cada lado en COPY */
        uint64_t         bytes_to_origin;
        uint64_t         bytes_to_client;
    } access;

    /** maquinas de estados */
    struct state_machine    stm;

    /** estados para el client_fd */
    union {
        struct hello_st   hello;
        struct auth_st    auth;
        struct request_st request;
        struct copy       copy;
    } client;
    /** estados para el origin_fd */
    union {
        struct connecting conn;
        struct copy       copy;
    } orig;

    /** buffers para ser usados read_buffer, write_buffer.*/
    uint8_t *raw_buff_a, *raw_buff_b;
    size_t   raw_buff_size;
    buffer   read_buffer, write_buffer;

    /** cantidad de referencias a este objeto. si es uno se debe destruir */
    unsigned references;

    /**
     * timeouts, en segundos. Se copian de config.h al aceptar la conexión:
     * un cambio de configuración aplica a las conexiones nuevas.
     * 0 en idle_timeout_s y handshake_timeout_s es sin timeout.
     */
    unsigned connect_timeout_s;
    unsigned idle_timeout_s;
    unsigned handshake_timeout_s;
    /** cuándo se aceptó la conexión (reloj monotónico, segundos) */
    time_t   accepted_at;
    /** último evento de E/S de esta conexión (reloj monotónico, segundos) */
    time_t   last_activity;
    /** inicio del intento de connect() en curso (reloj monotónico) */
    time_t   connect_started;
    /** el intento en curso venció: CONNECTING lo trata como ETIMEDOUT */
    bool     connect_timed_out;

    /** lista de conexiones activas, para revisar los timeouts */
    struct socks5 *active_prev, *active_next;

    /** siguiente en el pool */
    struct socks5 *next;
};

/**
 * Pool de `struct socks5', para ser reusados.
 *
 * Como tenemos un unico hilo que emite eventos no necesitamos barreras de
 * contención.
 */
static const unsigned max_pool  = 50; // tamaño máximo
static unsigned       pool_size = 0;  // tamaño actual
static struct socks5 *pool      = 0;  // pool propiamente dicho

static const struct state_definition *
socks5_describe_states(void);

/*
 * Timeouts.
 *
 * No hay un timer por conexión: socksv5_check_timeouts (llamado en cada
 * vuelta del loop principal) recorre las conexiones activas a lo sumo una
 * vez por segundo. Para eso las conexiones vivas están en una lista doble,
 * con alta y baja en O(1).
 *
 * Se usa CLOCK_MONOTONIC: no salta si cambia la hora del sistema. La hora
 * se toma una vez por vuelta y se guarda en `now'; los handlers anotan la
 * actividad con ese valor sin llamar a clock_gettime por cada evento.
 */
static struct socks5 *active = NULL;
static time_t         now    = 0;

/** segundos del reloj monotónico */
static time_t
monotonic_now(void) {
    struct timespec ts;
    if(clock_gettime(CLOCK_MONOTONIC, &ts) == -1) {
        return now;  // no debería pasar; se sigue con el último valor
    }
    return ts.tv_sec;
}

static void
active_add(struct socks5 *s) {
    s->active_prev = NULL;
    s->active_next = active;
    if(active != NULL) {
        active->active_prev = s;
    }
    active = s;
}

static void
active_remove(struct socks5 *s) {
    if(s->active_prev != NULL) {
        s->active_prev->active_next = s->active_next;
    } else if(active == s) {
        active = s->active_next;
    }
    if(s->active_next != NULL) {
        s->active_next->active_prev = s->active_prev;
    }
    s->active_prev = s->active_next = NULL;
}

/** crea un nuevo `struct socks5' */
static struct socks5 *
socks5_new(const int client_fd) {
    struct socks5 *ret;
    const size_t   buff_size = config_get()->buffer_size;

    if(pool == NULL) {
        ret = calloc(1, sizeof(*ret));
    } else {
        ret       = pool;
        pool      = pool->next;
        pool_size--;
        // se conservan los buffers ya alocados
        uint8_t *a = ret->raw_buff_a, *b = ret->raw_buff_b;
        const size_t size = ret->raw_buff_size;
        memset(ret, 0x00, sizeof(*ret));
        ret->raw_buff_a    = a;
        ret->raw_buff_b    = b;
        ret->raw_buff_size = size;
    }
    if(ret == NULL) {
        goto finally;
    }

    // si cambió el tamaño de buffer por configuración, se realoca
    if(ret->raw_buff_size != buff_size) {
        free(ret->raw_buff_a);
        free(ret->raw_buff_b);
        ret->raw_buff_a    = malloc(buff_size);
        ret->raw_buff_b    = malloc(buff_size);
        ret->raw_buff_size = buff_size;
        if(ret->raw_buff_a == NULL || ret->raw_buff_b == NULL) {
            free(ret->raw_buff_a);
            free(ret->raw_buff_b);
            free(ret);
            ret = NULL;
            goto finally;
        }
    }

    ret->origin_fd       = -1;
    ret->client_fd       = client_fd;
    ret->client_addr_len = sizeof(ret->client_addr);

    ret->stm.initial   = HELLO_READ;
    ret->stm.max_state = ERROR;
    ret->stm.states    = socks5_describe_states();
    stm_init(&ret->stm);

    buffer_init(&ret->read_buffer,  ret->raw_buff_size, ret->raw_buff_a);
    buffer_init(&ret->write_buffer, ret->raw_buff_size, ret->raw_buff_b);

    // la hora se actualiza acá también: puede ser la primera conexión, antes
    // de que el loop principal haya llamado a socksv5_check_timeouts
    now                    = monotonic_now();
    ret->accepted_at       = now;
    ret->last_activity     = now;
    ret->connect_timeout_s = config_get()->connect_timeout_s;
    ret->idle_timeout_s    = config_get()->idle_timeout_s;
    ret->handshake_timeout_s = config_get()->handshake_timeout_s;
    active_add(ret);

    ret->references = 1;
finally:
    return ret;
}

/** realmente destruye */
static void
socks5_destroy_(struct socks5 *s) {
    free(s->raw_buff_a);
    free(s->raw_buff_b);
    free(s);
}

/** escribe la línea pendiente del log de accesos de `s', si hay una */
static void
access_log_write(struct socks5 *s) {
    if(!s->access.pending) {
        return;
    }
    const bool failed = s->access.type == ACCESS_AUTH_FAILED;
    const struct access_record r = {
        .type            = s->access.type,
        .when            = s->access.when,
        .username        = failed ? s->username_buf : s->username,
        .client          = (const struct sockaddr *) &s->client_addr,
        .dest_host       = s->access.dest_host,
        .dest_port       = s->access.dest_port,
        .status          = s->access.status,
        .bytes_to_origin = s->access.bytes_to_origin,
        .bytes_to_client = s->access.bytes_to_client,
    };
    accesslog_register(&r);
    s->access.pending = false;
}

/**
 * destruye un  `struct socks5', tiene en cuenta las referencias
 * y el pool de objetos.
 *
 * Al soltar la última referencia escribe la línea del log de accesos: todas
 * las conexiones pasan por acá al terminar (cierre normal, error, timeout o
 * selector_destroy al apagar el servidor).
 */
static void
socks5_destroy(struct socks5 *s) {
    if(s == NULL) {
        // nada para hacer
    } else if(s->references == 1) {
        access_log_write(s);
        active_remove(s);
        if(s->origin_resolution != NULL) {
            freeaddrinfo(s->origin_resolution);
            s->origin_resolution = NULL;
        }
        if(pool_size < max_pool) {
            s->next = pool;
            pool    = s;
            pool_size++;
        } else {
            socks5_destroy_(s);
        }
    } else {
        s->references -= 1;
    }
}

static void
spare_fd_close(void);

void
socksv5_pool_destroy(void) {
    struct socks5 *next, *s;
    for(s = pool; s != NULL; s = next) {
        next = s->next;
        socks5_destroy_(s);
    }
    pool      = NULL;
    pool_size = 0;
    spare_fd_close();
}

/**
 * fd de reserva para cuando se acaban los fds (ver reject_when_no_fds).
 * Se abre en el primer accept, cuando todavía sobran, y se cierra al terminar.
 */
static int spare_fd = -1;

static void
spare_fd_open(void) {
    if(spare_fd == -1) {
        spare_fd = open("/dev/null", O_RDONLY | O_CLOEXEC);
    }
}

static void
spare_fd_close(void) {
    if(spare_fd != -1) {
        close(spare_fd);
        spare_fd = -1;
    }
}

/**
 * accept() falló porque el proceso no tiene más fds (EMFILE/ENFILE).
 *
 * La conexión sigue en la cola del socket pasivo, así que pselect lo vuelve
 * a marcar como listo en cada vuelta: el servidor giraría al 100% de CPU sin
 * atender a nadie y el cliente esperaría para siempre. Se libera el fd de
 * reserva, se acepta la conexión y se la cierra en el acto (el cliente se
 * entera de que no hay lugar), y se vuelve a tomar la reserva.
 */
static void
reject_when_no_fds(const int passive_fd) {
    if(spare_fd == -1) {
        return;
    }
    close(spare_fd);
    spare_fd = -1;
    const int fd = accept(passive_fd, NULL, NULL);
    if(fd != -1) {
        close(fd);
    }
    spare_fd_open();
}

/** obtiene el struct (socks5 *) desde la llave de selección  */
#define ATTACHMENT(key) ( (struct socks5 *)(key)->data)

/* declaración forward de los handlers de selección de una conexión
 * establecida entre un cliente y el proxy.
 */
static void socksv5_read   (struct selector_key *key);
static void socksv5_write  (struct selector_key *key);
static void socksv5_block  (struct selector_key *key);
static void socksv5_close  (struct selector_key *key);
static const struct fd_handler socks5_handler = {
    .handle_read   = socksv5_read,
    .handle_write  = socksv5_write,
    .handle_close  = socksv5_close,
    .handle_block  = socksv5_block,
};

/** Intenta aceptar la nueva conexión entrante*/
void
socksv5_passive_accept(struct selector_key *key) {
    struct sockaddr_storage client_addr;
    socklen_t               client_addr_len = sizeof(client_addr);
    struct socks5          *state           = NULL;

    spare_fd_open();
    const int client = accept(key->fd, (struct sockaddr *) &client_addr,
                              &client_addr_len);
    if(client == -1) {
        if(errno == EMFILE || errno == ENFILE) {
            reject_when_no_fds(key->fd);
        }
        goto fail;
    }
    if(selector_fd_set_nio(client) == -1) {
        goto fail;
    }
    state = socks5_new(client);
    if(state == NULL) {
        // sin un estado, nos es imposible manejarlo.
        // tal vez deberiamos apagar accept() hasta que detectemos
        // que se liberó alguna conexión.
        goto fail;
    }
    memcpy(&state->client_addr, &client_addr, client_addr_len);
    state->client_addr_len = client_addr_len;

    if(SELECTOR_SUCCESS != selector_register(key->s, client, &socks5_handler,
                                             OP_READ, state)) {
        goto fail;
    }
    metrics_connection_opened();
    return;
fail:
    if(client != -1) {
        close(client);
    }
    socks5_destroy(state);
}

/** true si el error de recv/send solo significa "probá de nuevo más tarde" */
static bool
io_would_block(void) {
    return errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR;
}

////////////////////////////////////////////////////////////////////////////////
// HELLO
////////////////////////////////////////////////////////////////////////////////

/**
 * callback del parser utilizado en `hello_read': se llama una vez por cada
 * método que ofrece el cliente.
 *
 * Decisión: si hay usuarios cargados, el único método aceptable es
 * usuario/contraseña (0x02); si no, sin autenticación (0x00). Así un cliente
 * no puede saltearse la autenticación ofreciendo solo 0x00, y sin usuarios
 * no se pide una clave que nunca podría ser válida. Si el cliente no ofrece
 * el método buscado, `selected' queda en 0xFF y se responde eso.
 */
static void
on_hello_method(struct hello_parser *p, const uint8_t method) {
    uint8_t *selected = p->data;

    const uint8_t wanted = users_count() > 0
                         ? SOCKS_HELLO_USERNAME_PASSWORD
                         : SOCKS_HELLO_NOAUTHENTICATION_REQUIRED;
    if(method == wanted) {
        *selected = method;
    }
}

/** inicializa las variables de los estados HELLO_… */
static void
hello_read_init(const unsigned state, struct selector_key *key) {
    (void) state;
    struct hello_st *d = &ATTACHMENT(key)->client.hello;

    d->rb                              = &(ATTACHMENT(key)->read_buffer);
    d->wb                              = &(ATTACHMENT(key)->write_buffer);
    d->method                          = SOCKS_HELLO_NO_ACCEPTABLE_METHODS;
    d->parser.data                     = &d->method;
    d->parser.on_authentication_method = on_hello_method;
    hello_parser_init(&d->parser);
}

/** procesamiento del mensaje `hello' */
static unsigned
hello_process(const struct hello_st *d) {
    // con 0xFF igual se responde: el cliente tiene que enterarse
    if(-1 == hello_marshall(d->wb, d->method)) {
        return ERROR;
    }
    return HELLO_WRITE;
}

/**
 * Lectura de los mensajes del saludo (HELLO, AUTH y REQUEST): agrega a `rb'
 * lo que haya en el socket del cliente, sin bloquear.
 *
 * TCP no respeta los límites de los mensajes: un cliente que no espera las
 * respuestas puede mandar varios juntos, y lo que sobra de uno queda en
 * `rb' para el siguiente. Por eso EAGAIN no es motivo para cortar: quien
 * llama igual procesa lo que ya estaba en el buffer. Lo mismo con el EOF
 * (*eof en true): el último mensaje puede haber llegado entero antes.
 * false ante un error de lectura.
 */
static bool
handshake_recv(struct selector_key *key, buffer *rb, bool *eof) {
    size_t   count;
    uint8_t *ptr = buffer_write_ptr(rb, &count);

    *eof = false;
    if(count == 0) {
        // buffer lleno: un recv de 0 bytes se confundiría con EOF
        return true;
    }
    const ssize_t n = recv(ATTACHMENT(key)->client_fd, ptr, count, 0);
    if(n > 0) {
        buffer_write_adv(rb, n);
    } else if(n == 0) {
        *eof = true;
    } else if(!io_would_block()) {
        return false;
    }
    return true;
}

static unsigned
hello_write(struct selector_key *key);

/**
 * lee el mensaje `hello' y, si llegó completo, responde en el acto:
 * select -> recv -> send, sin esperar otra vuelta del selector
 */
static unsigned
hello_read(struct selector_key *key) {
    struct hello_st *d     = &ATTACHMENT(key)->client.hello;
    bool             error = false;
    bool             eof;

    if(!handshake_recv(key, d->rb, &eof)) {
        return ERROR;
    }
    const enum hello_state st = hello_consume(d->rb, &d->parser, &error);
    if(error) {
        return ERROR;
    }
    if(!hello_is_done(st, NULL)) {
        return eof ? ERROR : HELLO_READ;
    }
    if(SELECTOR_SUCCESS != selector_set_interest_key(key, OP_WRITE)) {
        return ERROR;
    }
    const unsigned ret = hello_process(d);
    return (ret == HELLO_WRITE) ? hello_write(key) : ret;
}

/** escribe todos los bytes de la respuesta al mensaje `hello' */
static unsigned
hello_write(struct selector_key *key) {
    struct hello_st *d   = &ATTACHMENT(key)->client.hello;
    unsigned         ret = HELLO_WRITE;
    size_t           count;

    uint8_t *ptr = buffer_read_ptr(d->wb, &count);
    const ssize_t n = send(key->fd, ptr, count, MSG_NOSIGNAL);
    if(n == -1) {
        ret = io_would_block() ? HELLO_WRITE : ERROR;
    } else {
        buffer_read_adv(d->wb, n);
        if(!buffer_can_read(d->wb)) {
            if(d->method == SOCKS_HELLO_NO_ACCEPTABLE_METHODS) {
                ret = ERROR;  // RFC 1928: el cliente debe cerrar; cerramos
            } else if(SELECTOR_SUCCESS != selector_set_interest_key(key, OP_READ)) {
                ret = ERROR;
            } else if(d->method == SOCKS_HELLO_USERNAME_PASSWORD) {
                ret = AUTH_READ;
            } else {
                ret = REQUEST_READ;
            }
        }
    }
    return ret;
}

////////////////////////////////////////////////////////////////////////////////
// AUTH
////////////////////////////////////////////////////////////////////////////////

/** inicializa las variables de los estados AUTH_… */
static void
auth_read_init(const unsigned state, struct selector_key *key) {
    (void) state;
    struct auth_st *d = &ATTACHMENT(key)->client.auth;

    d->rb     = &(ATTACHMENT(key)->read_buffer);
    d->wb     = &(ATTACHMENT(key)->write_buffer);
    d->status = AUTH_STATUS_FAILURE;
    auth_parser_init(&d->parser);
}

/**
 * valida usuario y clave contra la tabla de usuarios y arma la respuesta.
 * Copia el nombre en el `struct socks5' para el log: si es válido, como
 * usuario de la conexión; si no, para la línea F (autenticación fallida).
 */
static unsigned
auth_process(struct selector_key *key, struct auth_st *d) {
    struct socks5 *s = ATTACHMENT(key);

    // los dos arreglos miden AUTH_FIELD_MAX + 1 y username termina en '\0'
    memcpy(s->username_buf, d->parser.username, sizeof(s->username_buf));
    if(users_validate(d->parser.username, d->parser.password)) {
        d->status   = AUTH_STATUS_SUCCESS;
        s->username = s->username_buf;
    } else {
        d->status = AUTH_STATUS_FAILURE;
        // RFC 1929: después de la falla se cierra la conexión, y al soltarla
        // se escribe la línea F con el usuario que se intentó
        s->access.pending = true;
        s->access.type    = ACCESS_AUTH_FAILED;
        s->access.when    = time(NULL);
    }
    // la clave ya no hace falta: no dejarla en memoria
    memset(d->parser.password, 0, sizeof(d->parser.password));

    if(-1 == auth_marshall(d->wb, d->status)) {
        return ERROR;
    }
    return AUTH_WRITE;
}

static unsigned
auth_write(struct selector_key *key);

/**
 * lee el mensaje de autenticación y, si llegó completo, responde en el
 * acto (ver hello_read)
 */
static unsigned
auth_read(struct selector_key *key) {
    struct auth_st *d     = &ATTACHMENT(key)->client.auth;
    bool            error = false;
    bool            eof;

    if(!handshake_recv(key, d->rb, &eof)) {
        return ERROR;
    }
    const enum auth_state st = auth_consume(d->rb, &d->parser, &error);
    if(error) {
        return ERROR;
    }
    if(!auth_is_done(st, NULL)) {
        return eof ? ERROR : AUTH_READ;
    }
    if(SELECTOR_SUCCESS != selector_set_interest_key(key, OP_WRITE)) {
        return ERROR;
    }
    const unsigned ret = auth_process(key, d);
    return (ret == AUTH_WRITE) ? auth_write(key) : ret;
}

/** escribe todos los bytes de la respuesta a la autenticación */
static unsigned
auth_write(struct selector_key *key) {
    struct auth_st *d   = &ATTACHMENT(key)->client.auth;
    unsigned        ret = AUTH_WRITE;
    size_t          count;

    uint8_t *ptr = buffer_read_ptr(d->wb, &count);
    const ssize_t n = send(key->fd, ptr, count, MSG_NOSIGNAL);
    if(n == -1) {
        ret = io_would_block() ? AUTH_WRITE : ERROR;
    } else {
        buffer_read_adv(d->wb, n);
        if(!buffer_can_read(d->wb)) {
            if(d->status != AUTH_STATUS_SUCCESS) {
                ret = ERROR;  // RFC 1929: ante una falla se cierra la conexión
            } else if(SELECTOR_SUCCESS != selector_set_interest_key(key, OP_READ)) {
                ret = ERROR;
            } else {
                ret = REQUEST_READ;
            }
        }
    }
    return ret;
}

////////////////////////////////////////////////////////////////////////////////
// REQUEST
////////////////////////////////////////////////////////////////////////////////

/** inicializa las variables de los estados REQUEST_… */
static void
request_init(const unsigned state, struct selector_key *key) {
    (void) state;
    struct request_st *d = &ATTACHMENT(key)->client.request;

    d->rb             = &(ATTACHMENT(key)->read_buffer);
    d->wb             = &(ATTACHMENT(key)->write_buffer);
    d->status         = status_general_socks_server_failure;
    d->parser.request = &d->request;
    request_parser_init(&d->parser);
}

static unsigned
request_write(struct selector_key *key);

/**
 * Arma la respuesta al pedido, la cuenta en métricas, guarda los datos para
 * el log de accesos (la línea se escribe al soltar la conexión, ver
 * socks5_destroy) y deja al cliente esperando para escribirla.
 *
 * `bnd' es la dirección local del socket al origen, o NULL si falló.
 */
static unsigned
request_reply(struct selector_key *key, const enum socks_reply_status status,
              const struct sockaddr *bnd) {
    struct socks5     *s = ATTACHMENT(key);
    struct request_st *d = &s->client.request;

    d->status = status;
    if(-1 == request_marshall(d->wb, status, bnd)) {
        return ERROR;
    }
    metrics_reply(status);

    s->access.pending   = true;
    s->access.type      = ACCESS_REQUEST;
    s->access.when      = time(NULL);
    s->access.dest_port = ntohs(d->request.dest_port);
    s->access.status    = status;

    char        *host      = s->access.dest_host;
    const size_t host_size = sizeof(s->access.dest_host);
    strcpy(host, "?");  // ATYP desconocido
    switch(d->request.dest_addr_type) {
        case socks_req_addrtype_ipv4:
            inet_ntop(AF_INET, &d->request.dest_addr.ipv4.sin_addr,
                      host, host_size);
            break;
        case socks_req_addrtype_ipv6:
            inet_ntop(AF_INET6, &d->request.dest_addr.ipv6.sin6_addr,
                      host, host_size);
            break;
        case socks_req_addrtype_domain:
            memcpy(host, d->request.dest_addr.fqdn, host_size);
            break;
    }

    if(SELECTOR_SUCCESS != selector_set_interest(key->s, s->client_fd, OP_WRITE)) {
        return ERROR;
    }
    // se manda en el acto, sin esperar otra vuelta del selector. `key' puede
    // ser la del origen (connecting_done), por eso request_write escribe
    // siempre en client_fd
    return request_write(key);
}

/**
 * Traduce el errno de un socket()/connect() al origen a la respuesta de
 * RFC 1928 (sección 6). Lo que no depende del destino (falta de memoria o
 * de fds, por ejemplo) es falla general.
 */
static enum socks_reply_status
errno_to_status(const int e) {
    switch(e) {
        case ECONNREFUSED:
            // el host respondió con RST: no hay nadie escuchando en ese puerto
            return status_connection_refused;
        case EACCES:
        case EPERM:
            // lo prohíbe una regla local (firewall, por ejemplo) o el destino
            // es una dirección de broadcast
            return status_connection_not_allowed_by_ruleset;
        case ENETUNREACH:
        case ENETDOWN:
        case EAFNOSUPPORT:  // destino IPv6 en una máquina sin IPv6
            return status_network_unreachable;
        case EHOSTUNREACH:
#ifdef EHOSTDOWN
        case EHOSTDOWN:
#endif
            return status_host_unreachable;
        case ETIMEDOUT:
            // RFC 1928 no tiene un código de timeout: el más cercano es TTL
            return status_ttl_expired;
        default:
            return status_general_socks_server_failure;
    }
}

/** copia una dirección de la resolución como destino del próximo intento */
static void
origin_set_address(struct socks5 *s, const struct addrinfo *ai) {
    s->origin_domain   = ai->ai_family;
    s->origin_addr_len = ai->ai_addrlen;
    memcpy(&s->origin_addr, ai->ai_addr, ai->ai_addrlen);
}

/**
 * Pasa a la siguiente dirección de la resolución del FQDN.
 * false si no hay más, o si el destino era una IP literal (un solo intento).
 */
static bool
origin_next_address(struct socks5 *s) {
    if(s->origin_resolution_current == NULL) {
        return false;
    }
    s->origin_resolution_current = s->origin_resolution_current->ai_next;
    if(s->origin_resolution_current == NULL) {
        return false;
    }
    origin_set_address(s, s->origin_resolution_current);
    return true;
}

/**
 * Empieza el connect() no bloqueante a s->origin_addr. Si queda en curso,
 * deja el fd del origen registrado esperando OP_WRITE y retorna 0; si falla
 * en el acto, retorna el errno, o -1 si la falla es nuestra y no del destino
 * (errno_to_status la responde como falla general).
 */
static int
origin_connect_start(struct selector_key *key) {
    struct socks5 *s = ATTACHMENT(key);
    int            err;

    const int fd = socket(s->origin_domain, SOCK_STREAM, IPPROTO_TCP);
    if(fd == -1) {
        return errno;
    }
    if(selector_fd_set_nio(fd) == -1) {
        err = errno;
        goto fail;
    }

    // en no bloqueante connect() devuelve EINPROGRESS; EINTR también deja la
    // conexión en curso (POSIX), no hay que repetir el connect()
    if(connect(fd, (const struct sockaddr *) &s->origin_addr,
               s->origin_addr_len) == -1
       && errno != EINPROGRESS && errno != EINTR) {
        err = errno;
        goto fail;
    }
    // en curso (o ya conectado): esperamos que el socket quede escribible.
    // getsockopt(SO_ERROR) en CONNECTING dice cómo terminó.
    if(SELECTOR_SUCCESS != selector_register(key->s, fd, &socks5_handler,
                                             OP_WRITE, s)) {
        err = -1;  // fd >= FD_SETSIZE o sin memoria: falla nuestra
        goto fail;
    }
    s->origin_fd = fd;
    s->references += 1;
    // cada dirección tiene su propio plazo: si vence, se prueba la siguiente
    s->connect_started   = monotonic_now();
    s->connect_timed_out = false;
    return 0;

fail:
    close(fd);
    return err;
}

/**
 * Se conecta al origen: prueba la dirección actual y, si falla en el acto,
 * las siguientes del FQDN (requerimiento 4 del enunciado). Si un intento
 * queda en curso pasa a CONNECTING, que sigue probando si ese falla. Si no
 * queda ninguna dirección, responde el error del último intento.
 */
static unsigned
request_connect(struct selector_key *key) {
    struct socks5 *s = ATTACHMENT(key);

    for(;;) {
        const int err = origin_connect_start(key);
        if(err == 0) {
            if(SELECTOR_SUCCESS != selector_set_interest(key->s, s->client_fd,
                                                         OP_NOOP)) {
                return ERROR;
            }
            return CONNECTING;
        }
        if(!origin_next_address(s)) {
            return request_reply(key, errno_to_status(err), NULL);
        }
    }
}

/**
 * Descarta el fd de un intento de conexión que falló. Al desregistrarlo, el
 * selector llama a socksv5_close, que baja la referencia que tenía.
 */
static void
origin_discard(struct selector_key *key) {
    struct socks5 *s  = ATTACHMENT(key);
    const int      fd = s->origin_fd;

    s->origin_fd = -1;
    selector_unregister_fd(key->s, fd);
    close(fd);
}

static unsigned
request_resolv(struct selector_key *key, struct request_st *d);

/** procesa un pedido ya parseado */
static unsigned
request_process(struct selector_key *key, struct request_st *d) {
    struct socks5 *s = ATTACHMENT(key);

    if(d->request.cmd != socks_req_cmd_connect) {
        // solo CONNECT: BIND (0x02) y UDP ASSOCIATE (0x03) no se implementan
        return request_reply(key, status_command_not_supported, NULL);
    }

    switch(d->request.dest_addr_type) {
        case socks_req_addrtype_ipv4:
            s->origin_domain   = AF_INET;
            s->origin_addr_len = sizeof(d->request.dest_addr.ipv4);
            memcpy(&s->origin_addr, &d->request.dest_addr.ipv4,
                   sizeof(d->request.dest_addr.ipv4));
            return request_connect(key);

        case socks_req_addrtype_ipv6:
            s->origin_domain   = AF_INET6;
            s->origin_addr_len = sizeof(d->request.dest_addr.ipv6);
            memcpy(&s->origin_addr, &d->request.dest_addr.ipv6,
                   sizeof(d->request.dest_addr.ipv6));
            return request_connect(key);

        case socks_req_addrtype_domain:
            return request_resolv(key, d);
    }
    // el parser ya rechaza otros ATYP; esto es por si cambia
    return request_reply(key, status_address_type_not_supported, NULL);
}

/**
 * lee el pedido y, si llegó completo, lo procesa. Lo que el cliente haya
 * mandado después (datos para el origen) queda en read_buffer para COPY.
 */
static unsigned
request_read(struct selector_key *key) {
    struct request_st *d     = &ATTACHMENT(key)->client.request;
    bool               error = false;
    bool               eof;

    if(!handshake_recv(key, d->rb, &eof)) {
        return ERROR;
    }
    const enum request_state st = request_consume(d->rb, &d->parser, &error);
    if(!request_is_done(st, NULL)) {
        return eof ? ERROR : REQUEST_READ;
    }
    if(error) {
        // ATYP desconocido tiene su código; el resto (versión distinta de 5,
        // FQDN vacío) no tiene uno propio en RFC 1928
        const enum socks_reply_status status =
            (st == request_error_unsupported_atyp)
            ? status_address_type_not_supported
            : status_general_socks_server_failure;
        return request_reply(key, status, NULL);
    }
    return request_process(key, d);
}

////////////////////////////////////////////////////////////////////////////////
// RESOLV
////////////////////////////////////////////////////////////////////////////////

/*
 * getaddrinfo(3) bloquea, así que no puede correr en el hilo del selector.
 * Por cada FQDN se lanza un hilo que resuelve y avisa con
 * selector_notify_block; el selector llama a on_block_ready de RESOLV en
 * su propio hilo, así que el resto del código no tiene concurrencia.
 *
 * Mientras el hilo corre:
 *  - client_fd queda en OP_NOOP: no hay eventos de esta conexión, así que
 *    nadie la cierra ni reusa su fd antes del aviso.
 *  - la conexión tiene una referencia extra para que el `struct socks5' no
 *    vuelva al pool (lo libera request_resolv_done).
 *  - el hilo solo lee su `struct resolv_job' y escribe origin_resolution y
 *    origin_resolution_error. El mutex de selector_notify_block hace que el
 *    hilo del selector vea esas escrituras.
 */

/** lo que necesita el hilo de resolución; es del hilo y lo libera él */
struct resolv_job {
    fd_selector    selector;
    int            client_fd;
    struct socks5 *s;
    char           host[SOCKS_FQDN_MAX + 1];
    /** puerto en texto, "65535" como máximo */
    char           port[6];
};

/** cuerpo del hilo de resolución */
static void *
request_resolv_blocking(void *data) {
    struct resolv_job *job = data;

    const struct addrinfo hints = {
        .ai_family   = AF_UNSPEC,       // IPv4 o IPv6
        .ai_socktype = SOCK_STREAM,
        .ai_protocol = IPPROTO_TCP,
        // AI_ADDRCONFIG: solo familias que la máquina puede usar (sin IPv6
        // configurado no devuelve AAAA a las que no se puede conectar)
        .ai_flags    = AI_NUMERICSERV | AI_ADDRCONFIG,
    };
    struct addrinfo *res = NULL;
    const int err = getaddrinfo(job->host, job->port, &hints, &res);

    job->s->origin_resolution       = (err == 0) ? res : NULL;
    job->s->origin_resolution_error = err;

    // si no hay memoria para el aviso, la conexión queda esperando: no hay
    // forma de avisarle al selector sin él
    selector_notify_block(job->selector, job->client_fd);
    free(job);
    return NULL;
}

/**
 * Lanza la resolución del FQDN del pedido en otro hilo y pasa a RESOLV.
 * Si no se puede lanzar, responde falla general.
 */
static unsigned
request_resolv(struct selector_key *key, struct request_st *d) {
    struct socks5 *s = ATTACHMENT(key);

    struct resolv_job *job = malloc(sizeof(*job));
    if(job == NULL) {
        return request_reply(key, status_general_socks_server_failure, NULL);
    }
    job->selector  = key->s;
    job->client_fd = s->client_fd;
    job->s         = s;
    memcpy(job->host, d->request.dest_addr.fqdn, sizeof(job->host));
    snprintf(job->port, sizeof(job->port), "%u",
             (unsigned) ntohs(d->request.dest_port));

    if(SELECTOR_SUCCESS != selector_set_interest_key(key, OP_NOOP)) {
        free(job);
        return ERROR;
    }

    pthread_attr_t attr;
    pthread_t      tid;
    int            err = pthread_attr_init(&attr);
    if(err == 0) {
        // nadie hace join: el hilo libera sus recursos al terminar
        pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
        s->references += 1;
        err = pthread_create(&tid, &attr, request_resolv_blocking, job);
        pthread_attr_destroy(&attr);
        if(err != 0) {
            s->references -= 1;
        }
    }
    if(err != 0) {
        free(job);
        return request_reply(key, status_general_socks_server_failure, NULL);
    }
    return RESOLV;
}

/** traduce el error de getaddrinfo a una respuesta de RFC 1928 */
static enum socks_reply_status
resolv_error_status(const int gai_error) {
    switch(gai_error) {
        case EAI_MEMORY:
        case EAI_SYSTEM:
            // falla nuestra, no del destino
            return status_general_socks_server_failure;
        default:
            // EAI_NONAME, EAI_AGAIN, EAI_FAIL...: no se llega al host
            return status_host_unreachable;
    }
}

/**
 * El hilo de resolución terminó: conectarse a las direcciones en el orden
 * en que las devolvió getaddrinfo (RFC 6724), una a la vez.
 */
static unsigned
request_resolv_done(struct selector_key *key) {
    struct socks5 *s = ATTACHMENT(key);

    s->references -= 1;  // la del hilo, que ya terminó

    struct addrinfo *ai = s->origin_resolution;
    if(ai == NULL) {
        return request_reply(key, resolv_error_status(s->origin_resolution_error),
                             NULL);
    }
    s->origin_resolution_current = ai;
    origin_set_address(s, ai);
    return request_connect(key);
}

////////////////////////////////////////////////////////////////////////////////
// CONNECTING
////////////////////////////////////////////////////////////////////////////////

static void
connecting_init(const unsigned state, struct selector_key *key) {
    (void) state;
    struct socks5 *s = ATTACHMENT(key);
    s->orig.conn.wb = &s->write_buffer;
}

/** el connect() al origen terminó: ver cómo */
static unsigned
connecting_done(struct selector_key *key) {
    struct socks5 *s     = ATTACHMENT(key);
    int            error = 0;
    socklen_t      len   = sizeof(error);

    if(s->connect_timed_out) {
        // lo llama socksv5_check_timeouts: el intento superó
        // connect_timeout_s y se trata como si connect hubiera dado
        // ETIMEDOUT (siguiente dirección, o respuesta 0x06)
        s->connect_timed_out = false;
        error = ETIMEDOUT;
    } else if(getsockopt(s->origin_fd, SOL_SOCKET, SO_ERROR, &error, &len) == -1) {
        error = errno;
    }
    if(error == 0) {
        // SO_ERROR también vale 0 mientras el connect sigue en curso. Puede
        // llegar un evento viejo si el número de fd se reusó en la misma
        // vuelta del selector: si todavía no hay par, seguimos esperando.
        struct sockaddr_storage peer;
        socklen_t               peer_len = sizeof(peer);
        if(getpeername(s->origin_fd, (struct sockaddr *) &peer, &peer_len) == -1
           && errno == ENOTCONN) {
            return CONNECTING;
        }
    }
    if(error != 0) {
        // este intento falló: se descarta su fd y, si el FQDN tiene más
        // direcciones, se prueba la siguiente
        origin_discard(key);
        if(origin_next_address(s)) {
            return request_connect(key);
        }
        return request_reply(key, errno_to_status(error), NULL);
    }
    if(SELECTOR_SUCCESS != selector_set_interest(key->s, s->origin_fd, OP_NOOP)) {
        return ERROR;
    }

    struct sockaddr_storage local;
    socklen_t               local_len = sizeof(local);
    if(getsockname(s->origin_fd, (struct sockaddr *) &local, &local_len) == -1) {
        return request_reply(key, status_general_socks_server_failure, NULL);
    }
    return request_reply(key, status_succeeded, (struct sockaddr *) &local);
}

////////////////////////////////////////////////////////////////////////////////
// REQUEST_WRITE
////////////////////////////////////////////////////////////////////////////////

/**
 * escribe todos los bytes de la respuesta al pedido. Va siempre a
 * client_fd y no a key->fd: request_reply la llama también con la clave del
 * origen, cuando termina el connect.
 */
static unsigned
request_write(struct selector_key *key) {
    struct request_st *d   = &ATTACHMENT(key)->client.request;
    unsigned           ret = REQUEST_WRITE;
    size_t             count;

    uint8_t *ptr = buffer_read_ptr(d->wb, &count);
    const ssize_t n = send(ATTACHMENT(key)->client_fd, ptr, count, MSG_NOSIGNAL);
    if(n == -1) {
        ret = io_would_block() ? REQUEST_WRITE : ERROR;
    } else {
        buffer_read_adv(d->wb, n);
        if(!buffer_can_read(d->wb)) {
            ret = (d->status == status_succeeded) ? COPY : ERROR;
        }
    }
    return ret;
}

////////////////////////////////////////////////////////////////////////////////
// COPY
////////////////////////////////////////////////////////////////////////////////

static void
copy_init(const unsigned state, struct selector_key *key);

static unsigned
copy_r(struct selector_key *key);

static unsigned
copy_w(struct selector_key *key);

static bool
copy_send(struct socks5 *s, struct copy *d);

/** obtiene el `struct copy' del lado de `key->fd' */
static struct copy *
copy_ptr(struct selector_key *key) {
    struct socks5 *s = ATTACHMENT(key);
    return (key->fd == s->client_fd) ? &s->client.copy : &s->orig.copy;
}

/** calcula el interés de un lado según lo que tiene en los buffers */
static selector_status
copy_compute_interests(fd_selector s, struct copy *d) {
    fd_interest ret = OP_NOOP;
    if((d->duplex & OP_READ) && buffer_can_write(d->rb)) {
        ret |= OP_READ;
    }
    if((d->duplex & OP_WRITE) && buffer_can_read(d->wb)) {
        ret |= OP_WRITE;
    }
    return selector_set_interest(s, *d->fd, ret);
}

static void
copy_init(const unsigned state, struct selector_key *key) {
    (void) state;
    struct socks5 *s = ATTACHMENT(key);

    struct copy *d = &s->client.copy;
    d->fd     = &s->client_fd;
    d->rb     = &s->read_buffer;
    d->wb     = &s->write_buffer;
    d->duplex = OP_READ | OP_WRITE;
    d->other  = &s->orig.copy;

    d         = &s->orig.copy;
    d->fd     = &s->origin_fd;
    d->rb     = &s->write_buffer;
    d->wb     = &s->read_buffer;
    d->duplex = OP_READ | OP_WRITE;
    d->other  = &s->client.copy;

    // si el cliente mandó datos junto con el pedido, ya están en
    // read_buffer: se intentan mandar al origen ya, y si no sale todo el
    // origen queda con interés de escritura. Un error de envío lo ve el
    // próximo send o recv de ese lado.
    copy_send(s, &s->orig.copy);
    copy_compute_interests(key->s, &s->client.copy);
    copy_compute_interests(key->s, &s->orig.copy);
}

/**
 * Half-close de un sentido: si `from' ya mandó EOF y todo lo que mandó ya
 * se le escribió al otro lado, se le pasa el EOF con shutdown(SHUT_WR).
 *
 * Así un cliente que cierra su lado de escritura (por ejemplo `nc -N', o
 * un protocolo que manda el pedido y hace shutdown) igual recibe la
 * respuesta completa: el otro sentido sigue abierto hasta su propio EOF.
 */
static void
copy_half_close(struct copy *from) {
    struct copy *to = from->other;

    // from->rb es to->wb: lo que llegó por `from' y falta mandar por `to'
    if(!(from->duplex & OP_READ) && (to->duplex & OP_WRITE)
       && !buffer_can_read(to->wb)) {
        // si falla (el otro lado ya se fue) no hay nada que hacer: en ese
        // caso su próximo recv o send da error o EOF
        shutdown(*to->fd, SHUT_WR);
        to->duplex &= ~OP_WRITE;
    }
}

/**
 * Decide cómo sigue la copia después de leer o escribir.
 *
 * Cada sentido (cliente -> origen y origen -> cliente) termina por separado:
 * EOF de un lado, se vacía su buffer y se hace shutdown(SHUT_WR) del otro.
 * La conexión termina (DONE) cuando terminaron los dos sentidos, o sea,
 * cuando ningún lado tiene operaciones abiertas.
 */
static unsigned
copy_next(struct selector_key *key) {
    struct socks5 *s      = ATTACHMENT(key);
    struct copy   *client = &s->client.copy;
    struct copy   *origin = &s->orig.copy;

    copy_half_close(client);
    copy_half_close(origin);
    if(client->duplex == OP_NOOP && origin->duplex == OP_NOOP) {
        return DONE;
    }
    if(SELECTOR_SUCCESS != copy_compute_interests(key->s, client)
       || SELECTOR_SUCCESS != copy_compute_interests(key->s, origin)) {
        return ERROR;
    }
    return COPY;
}

/**
 * Manda por `d' lo que tiene encolado en d->wb, sin esperar al selector.
 * Si el socket no acepta todo (o nada: EAGAIN), lo que queda se manda
 * cuando el selector avise que se puede escribir: copy_compute_interests
 * pone OP_WRITE mientras d->wb tenga datos. false ante un error de envío.
 */
static bool
copy_send(struct socks5 *s, struct copy *d) {
    size_t   size;
    uint8_t *ptr = buffer_read_ptr(d->wb, &size);
    if(size == 0 || !(d->duplex & OP_WRITE)) {
        return true;
    }
    const ssize_t n = send(*d->fd, ptr, size, MSG_NOSIGNAL);
    if(n == -1) {
        return io_would_block();
    }
    buffer_read_adv(d->wb, n);
    // en las métricas globales y en los de esta conexión, para el log
    if(*d->fd == s->client_fd) {
        metrics_add_bytes(METRICS_TO_CLIENT, (size_t) n);
        s->access.bytes_to_client += (uint64_t) n;
    } else {
        metrics_add_bytes(METRICS_TO_ORIGIN, (size_t) n);
        s->access.bytes_to_origin += (uint64_t) n;
    }
    return true;
}

/**
 * Lee bytes de un socket y los manda enseguida por el otro.
 *
 * El ciclo es select -> recv -> send: no se espera otra vuelta del selector
 * para escribir, porque casi siempre el otro socket tiene lugar en su cola
 * de envío. Solo si el send no manda todo se espera OP_WRITE en el otro.
 */
static unsigned
copy_r(struct selector_key *key) {
    struct copy *d = copy_ptr(key);
    assert(*d->fd == key->fd);

    size_t   size;
    uint8_t *ptr = buffer_write_ptr(d->rb, &size);
    if(size == 0) {
        // buffer lleno: un recv de 0 bytes se confundiría con EOF
        return copy_next(key);
    }
    const ssize_t n = recv(key->fd, ptr, size, 0);
    if(n > 0) {
        buffer_write_adv(d->rb, n);
        // d->rb es d->other->wb: lo que acaba de llegar va al otro lado
        if(!copy_send(ATTACHMENT(key), d->other)) {
            return ERROR;
        }
    } else if(n == 0) {
        d->duplex &= ~OP_READ;  // EOF: no hay más nada que leer de este lado
    } else if(!io_would_block()) {
        return ERROR;
    }
    return copy_next(key);
}

/** escribe lo que quedó de un send anterior que no mandó todo */
static unsigned
copy_w(struct selector_key *key) {
    struct copy *d = copy_ptr(key);
    assert(*d->fd == key->fd);

    if(!copy_send(ATTACHMENT(key), d)) {
        return ERROR;
    }
    return copy_next(key);
}

/** definición de handlers para cada estado */
static const struct state_definition client_statbl[] = {
    {
        .state            = HELLO_READ,
        .on_arrival       = hello_read_init,
        .on_read_ready    = hello_read,
    },
    {
        .state            = HELLO_WRITE,
        .on_write_ready   = hello_write,
    },
    {
        .state            = AUTH_READ,
        .on_arrival       = auth_read_init,
        .on_read_ready    = auth_read,
    },
    {
        .state            = AUTH_WRITE,
        .on_write_ready   = auth_write,
    },
    {
        .state            = REQUEST_READ,
        .on_arrival       = request_init,
        .on_read_ready    = request_read,
    },
    {
        .state            = RESOLV,
        .on_block_ready   = request_resolv_done,
    },
    {
        .state            = CONNECTING,
        .on_arrival       = connecting_init,
        .on_write_ready   = connecting_done,
    },
    {
        .state            = REQUEST_WRITE,
        .on_write_ready   = request_write,
    },
    {
        .state            = COPY,
        .on_arrival       = copy_init,
        .on_read_ready    = copy_r,
        .on_write_ready   = copy_w,
    },
    {
        .state            = DONE,
    },
    {
        .state            = ERROR,
    },
};

static const struct state_definition *
socks5_describe_states(void) {
    return client_statbl;
}

///////////////////////////////////////////////////////////////////////////////
// Handlers top level de la conexión pasiva.
// son los que emiten los eventos a la maquina de estados.
static void
socksv5_done(struct selector_key *key);

// Cada evento cuenta como actividad para el timeout de inactividad. Se usa
// la hora guardada en la vuelta del loop (`now'), sin llamar al reloj.

/**
 * Mensajes del saludo que llegaron juntos.
 *
 * Si el cliente mandó, por ejemplo, el hello y la autenticación en una sola
 * escritura, el primer recv trae los dos: hello_read consume solo el hello
 * y el resto queda en read_buffer. Al pasar a AUTH_READ esos bytes ya no
 * están en el socket, así que el selector no va a avisar nada y la conexión
 * quedaría esperando para siempre. Por eso, después de cada evento, mientras
 * la conexión esté en un estado de lectura del saludo y queden bytes en el
 * buffer, se corre el handler de lectura de ese estado. Esto pasa después
 * del cambio de estado de la stm, así que el parser del estado nuevo ya
 * está inicializado (on_arrival).
 *
 * Termina siempre: cada vuelta consume el buffer o cambia de estado; si el
 * estado no cambia, el mensaje está incompleto y faltan bytes del socket.
 */
static enum socks_v5state
handshake_pending(struct selector_key *key, enum socks_v5state st) {
    struct socks5      *s      = ATTACHMENT(key);
    struct selector_key client = {
        .s = key->s, .fd = s->client_fd, .data = s,
    };

    while((st == HELLO_READ || st == AUTH_READ || st == REQUEST_READ)
          && buffer_can_read(&s->read_buffer)) {
        const enum socks_v5state prev = st;
        st = stm_handler_read(&s->stm, &client);
        if(st == prev) {
            break;
        }
    }
    return st;
}

static void
socksv5_read(struct selector_key *key) {
    ATTACHMENT(key)->last_activity = now;
    struct state_machine *stm = &ATTACHMENT(key)->stm;
    enum socks_v5state    st  = stm_handler_read(stm, key);

    st = handshake_pending(key, st);
    if(ERROR == st || DONE == st) {
        socksv5_done(key);
    }
}

static void
socksv5_write(struct selector_key *key) {
    ATTACHMENT(key)->last_activity = now;
    struct state_machine *stm = &ATTACHMENT(key)->stm;
    enum socks_v5state    st  = stm_handler_write(stm, key);

    st = handshake_pending(key, st);
    if(ERROR == st || DONE == st) {
        socksv5_done(key);
    }
}

static void
socksv5_block(struct selector_key *key) {
    ATTACHMENT(key)->last_activity = now;
    struct state_machine    *stm = &ATTACHMENT(key)->stm;
    const enum socks_v5state st  = stm_handler_block(stm, key);

    if(ERROR == st || DONE == st) {
        socksv5_done(key);
    }
}

static void
socksv5_close(struct selector_key *key) {
    socks5_destroy(ATTACHMENT(key));
}

/** cierra los dos fds; al desregistrar el último se libera el struct */
static void
socksv5_done(struct selector_key *key) {
    const int fds[] = {
        ATTACHMENT(key)->client_fd,
        ATTACHMENT(key)->origin_fd,
    };
    metrics_connection_closed();
    for(unsigned i = 0; i < N(fds); i++) {
        if(fds[i] != -1) {
            if(SELECTOR_SUCCESS != selector_unregister_fd(key->s, fds[i])) {
                abort();
            }
            close(fds[i]);
        }
    }
}

/**
 * true en los estados del saludo, hasta que llegó el pedido completo.
 * RESOLV y CONNECTING no cuentan: dependen del origen y tienen sus propios
 * plazos (los de getaddrinfo y connect_timeout_s).
 */
static bool
in_handshake(const unsigned st) {
    return st == HELLO_READ || st == HELLO_WRITE
        || st == AUTH_READ  || st == AUTH_WRITE
        || st == REQUEST_READ;
}

void
socksv5_check_timeouts(fd_selector selector) {
    static time_t last_check = 0;

    now = monotonic_now();
    if(now - last_check < 1) {
        return;  // a lo sumo un recorrido por segundo
    }
    last_check = now;

    struct socks5 *next;
    for(struct socks5 *s = active; s != NULL; s = next) {
        // atender un timeout puede liberar `s' (vuelve al pool)
        next = s->active_next;

        const unsigned st = stm_state(&s->stm);
        if(st == CONNECTING) {
            // el intento de conexión al origen tiene su propio plazo
            if(s->origin_fd != -1
               && now - s->connect_started >= (time_t) s->connect_timeout_s) {
                // se pasa por la máquina de estados como un evento de
                // escritura del origen: connecting_done ve connect_timed_out
                s->connect_timed_out = true;
                struct selector_key key = {
                    .s = selector, .fd = s->origin_fd, .data = s,
                };
                socksv5_write(&key);
            }
        } else if(st == RESOLV) {
            // nunca: el hilo de resolución sigue corriendo y va a avisar a
            // client_fd. Si se cerrara, ese número de fd podría pasar a otra
            // conexión y el aviso le llegaría a ella. getaddrinfo tiene sus
            // propios timeouts (resolv.conf).
        } else if(in_handshake(st) && s->handshake_timeout_s > 0
                  && now - s->accepted_at >= (time_t) s->handshake_timeout_s) {
            // se mide desde el accept y no desde el último byte: si no, un
            // cliente que manda un byte cada tanto no se cortaría nunca
            struct selector_key key = {
                .s = selector, .fd = s->client_fd, .data = s,
            };
            socksv5_done(&key);
        } else if(s->idle_timeout_s > 0
                  && now - s->last_activity >= (time_t) s->idle_timeout_s) {
            struct selector_key key = {
                .s = selector, .fd = s->client_fd, .data = s,
            };
            socksv5_done(&key);
        }
    }
}
