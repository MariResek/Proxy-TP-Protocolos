/**
 * admin.c - servidor del protocolo de administración
 *
 * Especificación y códigos de respuesta: doc/protocolo-admin.md (los
 * números de sección de los comentarios son de ese documento).
 *
 * Cada conexión es una máquina de estados (stm.c), como en socks5nio.c:
 *
 * La conexión arranca en ADMIN_WRITE, con el saludo 220 en write_buf.
 *
 *   estado         qué pasó                                  estado nuevo
 *   -------------  ----------------------------------------  -------------
 *   ADMIN_READ     falta el resto de la línea                ADMIN_READ
 *   ADMIN_READ     llegó una línea y tiene respuesta         ADMIN_WRITE
 *   ADMIN_READ     QUIT, tercer AUTH fallido o línea larga   ADMIN_CLOSING
 *   ADMIN_READ     el cliente cerró (EOF)                    ADMIN_DONE
 *   ADMIN_WRITE    falta mandar parte de la respuesta        ADMIN_WRITE
 *   ADMIN_WRITE    salió todo y ya había otra línea          como READ
 *   ADMIN_WRITE    salió todo y no hay otra línea entera     ADMIN_READ
 *   ADMIN_CLOSING  falta mandar parte de la respuesta        ADMIN_CLOSING
 *   ADMIN_CLOSING  salió todo                                ADMIN_DRAIN
 *   ADMIN_DRAIN    llegan datos (se descartan)               ADMIN_DRAIN
 *   ADMIN_DRAIN    el cliente cerró, o se descartó demasiado ADMIN_DONE
 *   cualquiera     error de recv o send                      ADMIN_ERROR
 *
 * "como READ": la línea que ya estaba se atiende como si acabara de llegar
 * (pipelining). Al pasar de READ a WRITE o CLOSING la respuesta se intenta
 * mandar en el acto, sin esperar otra vuelta del selector: solo si el
 * socket no la acepta entera se queda en ese estado esperando OP_WRITE.
 * En DONE y ERROR se libera la conexión. Los plazos los
 * revisa admin_check_timeouts (sección 3).
 */
#include <errno.h>
#include <fcntl.h>
#include <stdbool.h>
#include <stdlib.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#include "admin.h"
#include "admin_conn.h"
#include "admin_io.h"
#include "admin_reply.h"
#include "buffer.h"
#include "selector.h"
#include "stm.h"

//Conexiones admin activas
static struct admin *slots[ADMIN_MAX_CONNECTIONS];


//Handlers de cada conexion aceptada. 
static void admin_read(struct selector_key *key);
static void admin_write(struct selector_key *key);
static void admin_close(struct selector_key *key);

//Asignacion de handlers a cada evento del selector.
static const struct fd_handler admin_handler = {
    .handle_read  = admin_read,
    .handle_write = admin_write,
    .handle_close = admin_close,
    .handle_block = NULL,       // admin no resuelve nada en otro hilo
};

//Asignacion de estados a cada evento de la maquina de estados
/** en el orden de enum admin_state */
static const struct state_definition admin_states[] = {
    {
        .state          = ADMIN_READ,
        .on_read_ready  = admin_read_ready,
    },
    {
        .state          = ADMIN_WRITE,
        .on_write_ready = admin_write_ready,
    },
    {
        .state          = ADMIN_CLOSING,
        .on_write_ready = admin_closing_ready,
    },
    {
        .state          = ADMIN_DRAIN,
        .on_read_ready  = admin_drain_ready,
    },
    {
        .state          = ADMIN_DONE,
    },
    {
        .state          = ADMIN_ERROR,
    },
};

// Inicializa una nueva conexión admin
static struct admin *
admin_new(const int fd, const unsigned slot) {
    struct admin *adm = calloc(1, sizeof(*adm));
    if(adm == NULL) {
        return NULL;
    }

    adm->fd            = fd;
    adm->slot          = slot;  //Posición en el array de conexiones
    adm->accepted_at   = admin_clock(); // Seg de aceptada la conexion
    adm->last_activity = adm->accepted_at;
    buffer_init(&adm->read_buf,  sizeof(adm->raw_read),  adm->raw_read);
    buffer_init(&adm->write_buf, sizeof(adm->raw_write), adm->raw_write);

    //Habla primero el servidor: se arranca mandando el saludo (sección 3)
    admin_replyf(adm, 220, false, "Welcome to the proxy admin service");
    adm->stm.initial   = ADMIN_WRITE;
    adm->stm.max_state = ADMIN_ERROR;
    adm->stm.states    = admin_states;
    stm_init(&adm->stm);
    return adm;
}

/** primer lugar libre de `slots' (solo con admin_conn_count() < máximo) */
static unsigned
admin_free_slot(void) {
    unsigned i = 0;
    while(slots[i] != NULL) {
        i++;
    }
    return i;
}

/**
 * fd de reserva de admin para cuando se acaban los fds (ver
 * reject_when_no_fds). Es el mismo mecanismo que socks5nio.c, con una
 * reserva propia: se toma en la primera vuelta del loop principal
 * (admin_check_timeouts), cuando todavía sobran fds, y se libera al
 * terminar el proceso.
 */
static int spare_fd = -1;

static void
spare_fd_open(void) {
    if(spare_fd == -1) {
        spare_fd = open("/dev/null", O_RDONLY | O_CLOEXEC);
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

//Acepta una nueva conexión y la registra en el selector.
void
admin_passive_accept(struct selector_key *key) {
    struct sockaddr_storage addr;
    socklen_t               len = sizeof(addr);
    struct admin           *adm = NULL;

    // reserva para poder rechazar conexiones si se acaban los fds
    spare_fd_open();
    const int fd = accept(key->fd, (struct sockaddr *) &addr, &len);
    if(fd < 0) {
        // sin fds la conexión queda en la cola y pselect avisaría siempre
        if(errno == EMFILE || errno == ENFILE) {
            reject_when_no_fds(key->fd);
        }
        goto fail;
    }

    if(admin_conn_count() >= ADMIN_MAX_CONNECTIONS) {
        //Solo me conecto para avisar que esta lleno y cerrar
        static const char busy[] = "421 Too many admin connections, closing connection\r\n";
        send(fd, busy, sizeof(busy) - 1, MSG_DONTWAIT | MSG_NOSIGNAL);
        goto fail;
    }

    //El fd de accept es bloqueante aunque el pasivo no lo sea
    if(selector_fd_set_nio(fd) == -1) {
        goto fail;
    }
    const unsigned slot = admin_free_slot();
    adm = admin_new(fd, slot);
    if(adm == NULL) {
        goto fail;
    }

    // OP_WRITE: lo primero es mandar el saludo
    if(SELECTOR_SUCCESS != selector_register(key->s, fd, &admin_handler, OP_WRITE, adm)) {
        goto fail;
    }
    slots[slot] = adm;
    admin_conn_count_inc();
    return;

fail:
    if(fd >= 0) {
        close(fd);
    }
    free(adm);
}

//Elimina la registración del fd, lo que dispara admin_close.
static void
admin_done(struct selector_key *key) {
    if(SELECTOR_SUCCESS != selector_unregister_fd(key->s, key->fd)) {
        abort();
    }
}

//Sincroniza maquina de estados y selector.
static void
admin_next(struct selector_key *key, const unsigned state) {
    struct admin *adm = ADMIN_ATTACHMENT(key);
    fd_interest   interest;

    switch(state) {
        case ADMIN_READ:
        case ADMIN_DRAIN:
            interest = OP_READ;
            break;
        case ADMIN_WRITE:
        case ADMIN_CLOSING:
            interest = OP_WRITE;
            break;
        default:             // ADMIN_DONE o ADMIN_ERROR
            admin_done(key);
            return;
    }
    // Si se pasa a CLOSING o DRAIN, se marca que se empezó a cerrar la conexión
    if((state == ADMIN_CLOSING || state == ADMIN_DRAIN) && !adm->closing) {
        adm->closing       = true;
        adm->close_started = admin_clock();
    }
    // Si falla el cambio de interés, se cierra la conexión
    if(SELECTOR_SUCCESS != selector_set_interest_key(key, interest)) {
        admin_done(key);
    }
}

//Cambio estados sin tocar el selector.
static void
admin_jump(struct selector_key *key, const unsigned state) {
    ADMIN_ATTACHMENT(key)->stm.current = &admin_states[state];
    admin_next(key, state);
}

static void
admin_read(struct selector_key *key) {
    admin_next(key, stm_handler_read(&ADMIN_ATTACHMENT(key)->stm, key));
}

static void
admin_write(struct selector_key *key) {
    admin_next(key, stm_handler_write(&ADMIN_ATTACHMENT(key)->stm, key));
}

//Cierra la conexión y libera recursos. Se llama desde el selector.
 
static void
admin_close(struct selector_key *key) {
    struct admin *adm = ADMIN_ATTACHMENT(key);
    stm_handler_close(&adm->stm, key);
    slots[adm->slot] = NULL;
    admin_conn_count_dec();
    close(adm->fd);
    free(adm);
}


void
admin_check_timeouts(fd_selector s) {
    static time_t last_check = 0;

    // se llama desde la primera vuelta del loop: toma la reserva de fds
    // mientras sobran, y la recupera si se perdió (no hace nada si ya está)
    spare_fd_open();

    const time_t now = admin_clock();
    if(now - last_check < 1) {
        return;
    }
    last_check = now;
    admin_check_timeouts_at(s, now);
}

void
admin_check_timeouts_at(fd_selector s, const time_t now) {
    for(unsigned i = 0; i < ADMIN_MAX_CONNECTIONS; i++) {
        struct admin *adm = slots[i];
        if(adm == NULL) {
            continue;
        }
        struct selector_key key = { .s = s, .fd = adm->fd, .data = adm };

        if(adm->closing) {
            // no lee la última respuesta o no cierra: se corta
            if(now - adm->close_started >= ADMIN_CLOSE_TIMEOUT_S) {
                admin_done(&key);
            }
            continue;
        }

        // sin autenticar se mide desde el accept, no desde el último byte:
        // si no, mandar un byte cada tanto la mantendría abierta
        const bool expired = adm->authenticated
            ? now - adm->last_activity >= ADMIN_IDLE_TIMEOUT_S
            : now - adm->accepted_at   >= ADMIN_AUTH_TIMEOUT_S;
        if(!expired) {
            continue;
        }

        if(stm_state(&adm->stm) == ADMIN_READ) {
            // espera un comando: write_buf está vacío, entra el 421
            buffer_reset(&adm->read_buf);
            admin_replyf(adm, 421, false, "%s, closing connection",
                         adm->authenticated ? "Idle timeout" : "Authentication timeout");
            admin_jump(&key, ADMIN_CLOSING);
        } else {
            // no lee lo que se le manda: se cierra sin avisar
            admin_done(&key);
        }
    }
}
