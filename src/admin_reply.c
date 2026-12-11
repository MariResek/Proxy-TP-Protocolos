/**
 * admin_reply.c - armado de respuestas en el buffer de salida
 */
#include <stdarg.h>
#include <stdbool.h>
#include <stdio.h>

#include "admin_conn.h"
#include "admin_reply.h"
#include "buffer.h"

//RESPUESTAS
//Agrega resp al buf de salida: codigo + separador + mensaje + \r\n.

bool
admin_replyf(struct admin *adm, const unsigned code, const bool more,
             const char *fmt, ...) {
    if(adm->reply_overflow) {
        return false;                   // la respuesta ya se va a descartar
    }

    size_t      space;
    char *const ptr  = (char *) buffer_write_ptr(&adm->write_buf, &space);
    const int   head = snprintf(ptr, space, "%03u%c", code, more ? '-' : ' ');
    bool        ok   = head >= 0 && (size_t) head < space;

    size_t len = 0;
    if(ok) {
        va_list ap;
        va_start(ap, fmt);
        const int body = vsnprintf(ptr + head, space - (size_t) head, fmt, ap);
        va_end(ap);
        len = (size_t) head + (size_t) body;
        ok  = body >= 0 && len + 2 <= space;
    }
    if(!ok) {
        adm->reply_overflow = true;
        return false;
    }
    ptr[len]     = '\r';               // pisa el '\0' de vsnprintf
    ptr[len + 1] = '\n';
    buffer_write_adv(&adm->write_buf, (ssize_t) (len + 2));
    return true;
}

//Escapa caracteres no imprimibles.
void
admin_escape(char *out, const char *in) {
    for(; *in != '\0'; in++) {
        const unsigned char c = (unsigned char) *in;
        if(c < 0x20 || c == 0x7f || c == '\\') {
            snprintf(out, 5, "\\x%02x", c);
            out += 4;
        } else {
            *out++ = (char) c;
        }
    }
    *out = '\0';
}
