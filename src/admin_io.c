/**
 * admin_io.c - lectura de líneas y handlers de cada estado
 */
#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <sys/socket.h>

#include "admin_commands.h"
#include "admin_conn.h"
#include "admin_io.h"
#include "admin_reply.h"
#include "buffer.h"
#include "selector.h"

//Bytes que se descartan como mucho en ADMIN_DRAIN 
#define ADMIN_DRAIN_MAX (1024 * 1024)


/**
 * Si read_buf tiene una línea completa, la copia en `line' (ADMIN_LINE_MAX
 * + 1 bytes) sin CR LF ni LF, la saca del buffer y retorna true.
 *
 * Una línea con un '\0' se vuelve vacía: si no, "AUTH admin clave\0basura"
 * se leería como la clave "clave".
 */
static bool
admin_take_line(struct admin *adm, char *line) {
    size_t   n;
    uint8_t *ptr = buffer_read_ptr(&adm->read_buf, &n);
    uint8_t *lf  = memchr(ptr, '\n', n);
    if(lf == NULL) {
        return false;
    }

    const size_t consumed = (size_t) (lf - ptr) + 1;
    size_t       len      = consumed - 1;
    if(len > 0 && ptr[len - 1] == '\r') {
        len--;
    }
    // un CR que no es el del CR LF final se trata igual que el NUL (sección 4.1)
    if(memchr(ptr, '\0', len) != NULL || memchr(ptr, '\r', len) != NULL) {
        len = 0;
    }
    // copiar antes de avanzar: buffer_read_adv puede compactar
    memcpy(line, ptr, len);
    line[len] = '\0';
    buffer_read_adv(&adm->read_buf, (ssize_t) consumed);
    return true;
}

/**
 * Atiende la próxima línea completa, si hay. Retorna ADMIN_WRITE o
 * ADMIN_CLOSING si dejó respuesta, ADMIN_READ si falta la línea.
 *
 * De a una línea: con pipelining, la siguiente se atiende cuando salió la
 * respuesta anterior (admin_write_ready vuelve acá), así write_buf nunca
 * tiene más de una respuesta.
 *
 * read_buf lleno sin LF es línea demasiado larga: 500 y cierre, porque no
 * se sabe dónde empieza el comando siguiente.
 */
static unsigned
admin_process(struct admin *adm) {
    char line[ADMIN_LINE_MAX + 1];

    if(admin_take_line(adm, line)) {
        return admin_process_line(adm, line);
    }

    buffer_compact(&adm->read_buf);     // lugar para lo que falta
    if(!buffer_can_write(&adm->read_buf)) {
        admin_replyf(adm, 500, false, "Line too long, closing connection");
        buffer_reset(&adm->read_buf);
        return ADMIN_CLOSING;
    }
    return ADMIN_READ;
}

/** true si el error de recv o send es "probá más tarde" */
static bool
admin_would_block(void) {
    return errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR;
}

/** ADMIN_READ: agrega lo recibido a read_buf e intenta armar una línea */
unsigned
admin_read_ready(struct selector_key *key) {
    struct admin *adm = ADMIN_ATTACHMENT(key);
    size_t        space;
    uint8_t      *ptr = buffer_write_ptr(&adm->read_buf, &space);

    // en ADMIN_READ siempre hay lugar (lo garantiza admin_process)
    const ssize_t n = recv(key->fd, ptr, space, 0);
    if(n > 0) {
        adm->last_activity = admin_clock();
        buffer_write_adv(&adm->read_buf, n);
        // la respuesta se intenta mandar ya (select -> recv -> send); solo
        // si el socket no la acepta entera se espera OP_WRITE
        const unsigned st = admin_process(adm);
        if(st == ADMIN_WRITE) {
            return admin_write_ready(key);
        }
        if(st == ADMIN_CLOSING) {
            return admin_closing_ready(key);
        }
        return st;
    }
    if(n == 0) {
        return ADMIN_DONE;              // el cliente cerró
    }
    return admin_would_block() ? ADMIN_READ : ADMIN_ERROR;
}

/**
 * Manda lo que se pueda de write_buf (común a WRITE y CLOSING). false solo
 * ante un error real.
 */
static bool
admin_send(struct selector_key *key) {
    struct admin *adm = ADMIN_ATTACHMENT(key);
    size_t        n;
    uint8_t      *ptr = buffer_read_ptr(&adm->write_buf, &n);

    if(n == 0) {
        return true;
    }
    const ssize_t sent = send(key->fd, ptr, n, MSG_NOSIGNAL);
    if(sent == -1) {
        return admin_would_block();
    }
    adm->last_activity = admin_clock();
    buffer_read_adv(&adm->write_buf, sent);
    return true;
}

/** ADMIN_WRITE: al vaciar write_buf atiende el próximo comando, si hay */
unsigned
admin_write_ready(struct selector_key *key) {
    struct admin *adm = ADMIN_ATTACHMENT(key);

    if(!admin_send(key)) {
        return ADMIN_ERROR;
    }
    if(buffer_can_read(&adm->write_buf)) {
        return ADMIN_WRITE;             // quedó algo: otro evento de escritura
    }
    return admin_process(adm);
}

/** ADMIN_CLOSING: al vaciar write_buf cierra la escritura y pasa a DRAIN */
unsigned
admin_closing_ready(struct selector_key *key) {
    struct admin *adm = ADMIN_ATTACHMENT(key);

    if(!admin_send(key)) {
        return ADMIN_ERROR;
    }
    if(buffer_can_read(&adm->write_buf)) {
        return ADMIN_CLOSING;
    }
    if(shutdown(key->fd, SHUT_WR) == -1) {
        return ADMIN_DONE;              // el cliente ya no está
    }
    buffer_reset(&adm->read_buf);
    return ADMIN_DRAIN;
}

/** ADMIN_DRAIN: descarta lo que llega hasta el EOF */
unsigned
admin_drain_ready(struct selector_key *key) {
    struct admin *adm = ADMIN_ATTACHMENT(key);

    // raw_read ya no se usa para comandos
    const ssize_t n = recv(key->fd, adm->raw_read, sizeof(adm->raw_read), 0);
    if(n > 0) {
        adm->drained += (size_t) n;
        return adm->drained >= ADMIN_DRAIN_MAX ? ADMIN_DONE : ADMIN_DRAIN;
    }
    if(n == 0) {
        return ADMIN_DONE;              // el cliente también cerró
    }
    return admin_would_block() ? ADMIN_DRAIN : ADMIN_ERROR;
}
