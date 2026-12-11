/**
 * auth.c - parser del mensaje de autenticación usuario/contraseña (ver auth.h)
 */

#include "auth.h"

void
auth_parser_init(struct auth_parser *p) {
    p->state       = auth_version;
    p->remaining   = 0;
    p->read        = 0;
    p->username[0] = '\0';
    p->password[0] = '\0';
}

enum auth_state
auth_parser_feed(struct auth_parser *p, const uint8_t b) {
    switch(p->state) {
        case auth_version:
            p->state = (b == AUTH_VERSION) ? auth_ulen
                                           : auth_error_unsupported_version;
            break;

        case auth_ulen:
            // b es el largo del usuario: preparamos para leer esa cantidad
            p->remaining = b;
            p->read      = 0;
            p->state     = (b == 0) ? auth_error_empty_field : auth_uname;
            break;

        case auth_uname:
            p->username[p->read++] = (char) b;
            p->remaining--;
            if(p->remaining == 0) {
                p->username[p->read] = '\0';
                p->state = auth_plen;
            }
            break;

        case auth_plen:
            // b es el largo de la clave
            p->remaining = b;
            p->read      = 0;
            p->state     = (b == 0) ? auth_error_empty_field : auth_passwd;
            break;

        case auth_passwd:
            p->password[p->read++] = (char) b;
            p->remaining--;
            if(p->remaining == 0) {
                p->password[p->read] = '\0';
                p->state = auth_done;
            }
            break;

        case auth_done:
        case auth_error_unsupported_version:
        case auth_error_empty_field:
            // nada que hacer: el mensaje ya terminó
            break;
    }
    return p->state;
}

bool
auth_is_done(const enum auth_state state, bool *errored) {
    bool done = false;
    switch(state) {
        case auth_error_unsupported_version:
        case auth_error_empty_field:
            if(errored != NULL) {
                *errored = true;
            }
            done = true;
            break;
        case auth_done:
            done = true;
            break;
        default:
            break;
    }
    return done;
}

enum auth_state
auth_consume(buffer *b, struct auth_parser *p, bool *errored) {
    enum auth_state st = p->state;

    while(!auth_is_done(st, errored) && buffer_can_read(b)) {
        st = auth_parser_feed(p, buffer_read(b));
    }
    auth_is_done(st, errored);
    return st;
}

const char *
auth_error(const struct auth_parser *p) {
    const char *ret;
    switch(p->state) {
        case auth_error_unsupported_version:
            ret = "unsupported version";
            break;
        case auth_error_empty_field:
            ret = "empty username or password";
            break;
        default:
            ret = "";
            break;
    }
    return ret;
}

int
auth_marshall(buffer *b, const uint8_t status) {
    size_t   n;
    uint8_t *buff = buffer_write_ptr(b, &n);
    if(n < 2) {
        return -1;
    }
    buff[0] = AUTH_VERSION;
    buff[1] = status;
    buffer_write_adv(b, 2);
    return 2;
}
