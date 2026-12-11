/**
 * admin_commands.c - comandos del protocolo de administración (sección 6)
 */
#include <assert.h>
#include <inttypes.h>   // PRIu64
#include <limits.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <strings.h>    // strcasecmp

#include "admin_auth.h"
#include "admin_commands.h"
#include "admin_conn.h"
#include "admin_parse.h"
#include "admin_reply.h"
#include "buffer.h"
#include "config.h"
#include "metrics.h"
#include "users.h"

// Max AUTH fallidos por conexión (sección 5).
#define ADMIN_MAX_AUTH_FAILURES 3

//AUTH sintaxis correcta pero credenciales incorrectas.
static unsigned
admin_auth_failed(struct admin *adm) {
    adm->auth_failures++;

    if(adm->auth_failures >= ADMIN_MAX_AUTH_FAILURES) {
        admin_replyf(adm, 421, false, "Too many authentication failures, closing connection");
        buffer_reset(&adm->read_buf);
        return ADMIN_CLOSING;
    }
    admin_replyf(adm, 535, false, "Authentication credentials invalid");
    return ADMIN_WRITE;
}

/** AUTH <usuario> <clave>: la clave es el resto de la línea (sección 5) */
static unsigned
admin_cmd_auth(struct admin *adm, char *args) {
    if(adm->authenticated) {
        admin_replyf(adm, 503, false, "Already authenticated");
        return ADMIN_WRITE;
    }

    const char *user = admin_next_word(&args);
    const char *pass = args;
    if(*user == '\0' || *pass == '\0') {
        admin_replyf(adm, 501, false, "Syntax: AUTH <user> <password>");
        return ADMIN_WRITE;
    }
    if(!admin_credentials_ok(user, pass)) {
        return admin_auth_failed(adm);
    }
    adm->authenticated = true;
    admin_replyf(adm, 235, false, "Authentication successful");
    return ADMIN_WRITE;
}

//QUIT: cierra la conexión (sección 6.1)
static unsigned
admin_cmd_quit(struct admin *adm, char *args) {
    if(*args != '\0') {
        admin_replyf(adm, 501, false, "Syntax: QUIT");
        return ADMIN_WRITE;
    }
    admin_replyf(adm, 221, false, "Bye");
    return ADMIN_CLOSING;
}


static const char *const reply_names[METRICS_REPLY_CODES] = {
    "succeeded",                        // 0x00
    "general_failure",                  // 0x01
    "not_allowed",                      // 0x02
    "network_unreachable",              // 0x03
    "host_unreachable",                 // 0x04
    "connection_refused",               // 0x05
    "ttl_expired",                      // 0x06
    "command_not_supported",            // 0x07
    "address_type_not_supported",       // 0x08
};

/** STATS (sección 6.2) */
static unsigned
admin_cmd_stats(struct admin *adm, char *args) {
    if(*args != '\0') {
        admin_replyf(adm, 501, false, "Syntax: STATS");
        return ADMIN_WRITE;
    }

    struct metrics m;
    metrics_get(&m);

    admin_replyf(adm, 250, true, "historic_connections %" PRIu64, m.historic_connections);
    admin_replyf(adm, 250, true, "current_connections %" PRIu64,  m.current_connections);
    admin_replyf(adm, 250, true, "bytes_to_origin %" PRIu64,      m.bytes_to_origin);
    admin_replyf(adm, 250, true, "bytes_to_client %" PRIu64,      m.bytes_to_client);
    for(unsigned i = 0; i < METRICS_REPLY_CODES; i++) {
        admin_replyf(adm, 250, true, "reply_%s %" PRIu64, reply_names[i], m.replies[i]);
    }
    admin_replyf(adm, 250, true, "reply_other %" PRIu64,          m.replies_other);
    admin_replyf(adm, 250, true, "log_lines_dropped %" PRIu64,    m.log_lines_dropped);
    admin_replyf(adm, 250, true, "admin_connections %u",          admin_conn_count());
    admin_replyf(adm, 250, false, "OK");
    return ADMIN_WRITE;
}

/** USERS (sección 6.3) */
static unsigned
admin_cmd_users(struct admin *adm, char *args) {
    if(*args != '\0') {
        admin_replyf(adm, 501, false, "Syntax: USERS");
        return ADMIN_WRITE;
    }

  
    const char  *names[USERS_MAX];
    const size_t n = users_list(names, USERS_MAX);
    char         escaped[4 * USERS_FIELD_MAX + 1];

    for(size_t i = 0; i < n; i++) {
        admin_escape(escaped, names[i]);
        admin_replyf(adm, 250, true, "%s", escaped);
    }
    admin_replyf(adm, 250, false, "%zu users", n);
    return ADMIN_WRITE;
}

/** ADDUSER <usuario> <clave>, separados como en AUTH (sección 6.4) */
static unsigned
admin_cmd_adduser(struct admin *adm, char *args) {
    const char *user = admin_next_word(&args);
    const char *pass = args;
    if(*user == '\0' || *pass == '\0') {
        admin_replyf(adm, 501, false, "Syntax: ADDUSER <user> <password>");
        return ADMIN_WRITE;
    }

    switch(users_add(user, pass)) {
        case USERS_OK:
            admin_replyf(adm, 250, false, "User added");
            break;
        case USERS_EXISTS:
            admin_replyf(adm, 553, false, "User already exists");
            break;
        case USERS_FULL:
            admin_replyf(adm, 552, false, "User table full (%d users)", USERS_MAX);
            break;
        default:                        // USERS_INVALID
            admin_replyf(adm, 501, false, "User and password must have 1 to %d bytes",
                         USERS_FIELD_MAX);
            break;
    }
    return ADMIN_WRITE;
}

/**
 * DELUSER <usuario>: el usuario es el resto de la línea (así se borran
 * usuarios de -u con espacios). No corta sus conexiones (sección 6.5).
 */
static unsigned
admin_cmd_deluser(struct admin *adm, char *args) {
    if(*args == '\0') {
        admin_replyf(adm, 501, false, "Syntax: DELUSER <user>");
        return ADMIN_WRITE;
    }
    if(users_remove(args) == USERS_OK) {
        admin_replyf(adm, 250, false, "User deleted");
    } else {
        admin_replyf(adm, 550, false, "No such user");
    }
    return ADMIN_WRITE;
}

/**
 * SET BUFFER <bytes> | SET TIMEOUT <CONNECT|IDLE|HANDSHAKE> <segundos>.
 * Solo afecta a las conexiones SOCKS nuevas (secciones 6.6, 6.7 y 7).
 */
static unsigned
admin_cmd_set(struct admin *adm, char *args) {
    const char        *what = admin_next_word(&args);
    unsigned long long value;

    if(strcasecmp(what, "BUFFER") == 0) {
        if(!admin_parse_number(args, SIZE_MAX, &value)) {
            admin_replyf(adm, 501, false, "Syntax: SET BUFFER <bytes>");
        } else if(!config_set_buffer_size((size_t) value)) {
            admin_replyf(adm, 501, false, "Buffer size must be between %d and %d bytes",
                         CONFIG_MIN_BUFFER_SIZE, CONFIG_MAX_BUFFER_SIZE);
        } else {
            admin_replyf(adm, 250, false, "Buffer size set for new connections");
        }
        return ADMIN_WRITE;
    }

    if(strcasecmp(what, "TIMEOUT") == 0) {
        const char *kind = admin_next_word(&args);
        bool        ok;

        if(!admin_parse_number(args, UINT_MAX, &value)) {
            admin_replyf(adm, 501, false,
                         "Syntax: SET TIMEOUT <CONNECT|IDLE|HANDSHAKE> <seconds>");
            return ADMIN_WRITE;
        }
        if(strcasecmp(kind, "CONNECT") == 0) {
            ok = config_set_connect_timeout((unsigned) value);
        } else if(strcasecmp(kind, "IDLE") == 0) {
            ok = config_set_idle_timeout((unsigned) value);
        } else if(strcasecmp(kind, "HANDSHAKE") == 0) {
            ok = config_set_handshake_timeout((unsigned) value);
        } else {
            admin_replyf(adm, 501, false,
                         "Syntax: SET TIMEOUT <CONNECT|IDLE|HANDSHAKE> <seconds>");
            return ADMIN_WRITE;
        }
        if(ok) {
            admin_replyf(adm, 250, false, "Timeout set for new connections");
        } else {
            // solo CONNECT rechaza un valor: el 0
            admin_replyf(adm, 501, false, "CONNECT timeout must be at least 1 second");
        }
        return ADMIN_WRITE;
    }

    admin_replyf(adm, 501, false,
                 "Syntax: SET BUFFER <bytes> | SET TIMEOUT <CONNECT|IDLE|HANDSHAKE> <seconds>");
    return ADMIN_WRITE;
}

/** GET CONFIG (sección 6.8) */
static unsigned
admin_cmd_get(struct admin *adm, char *args) {
    if(strcasecmp(args, "CONFIG") != 0) {
        admin_replyf(adm, 501, false, "Syntax: GET CONFIG");
        return ADMIN_WRITE;
    }

    const struct config *c = config_get();
    admin_replyf(adm, 250, true, "buffer_size %zu",        c->buffer_size);
    admin_replyf(adm, 250, true, "connect_timeout %u",     c->connect_timeout_s);
    admin_replyf(adm, 250, true, "idle_timeout %u",        c->idle_timeout_s);
    admin_replyf(adm, 250, true, "handshake_timeout %u",   c->handshake_timeout_s);
    admin_replyf(adm, 250, false, "OK");
    return ADMIN_WRITE;
}

struct admin_command {
    /** sin distinguir mayúsculas */
    const char *name;
    /** false solo para AUTH y QUIT */
    bool        needs_auth;
    /** recibe lo que vino después del nombre */
    unsigned  (*run)(struct admin *adm, char *args);
};

static const struct admin_command admin_commands[] = {
    { "AUTH",    false, admin_cmd_auth    },
    { "QUIT",    false, admin_cmd_quit    },
    { "STATS",   true,  admin_cmd_stats   },
    { "USERS",   true,  admin_cmd_users   },
    { "ADDUSER", true,  admin_cmd_adduser },
    { "DELUSER", true,  admin_cmd_deluser },
    { "SET",     true,  admin_cmd_set     },
    { "GET",     true,  admin_cmd_get     },
};

/**
 * Ejecuta una línea (sin CR LF) y deja exactamente una respuesta en
 * write_buf. Como se llama con write_buf vacío, si algo no entró se puede
 * descartar todo y responder 451. Retorna ADMIN_WRITE o ADMIN_CLOSING.
 */
unsigned
admin_process_line(struct admin *adm, char *line) {
    assert(!buffer_can_read(&adm->write_buf));

    char                       *args = line;
    const char                 *name = admin_next_word(&args);
    const struct admin_command *cmd  = NULL;
    for(size_t i = 0; i < sizeof(admin_commands) / sizeof(admin_commands[0]); i++) {
        if(strcasecmp(name, admin_commands[i].name) == 0) {
            cmd = &admin_commands[i];
            break;
        }
    }

    unsigned next = ADMIN_WRITE;
    if(cmd == NULL) {
        // también la línea vacía
        admin_replyf(adm, 500, false, "Unknown command");
    } else if(cmd->needs_auth && !adm->authenticated) {
        admin_replyf(adm, 530, false, "Authentication required");
    } else {
        next = cmd->run(adm, args);
    }

    if(adm->reply_overflow) {
        // no debería pasar: ADMIN_WRITE_MAX es para el peor caso
        buffer_reset(&adm->write_buf);
        adm->reply_overflow = false;
        admin_replyf(adm, 451, false, "Internal error: response too long");
    }
    return next;
}
