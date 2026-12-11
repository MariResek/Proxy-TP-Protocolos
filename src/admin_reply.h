#ifndef ADMIN_REPLY_H
#define ADMIN_REPLY_H

/**
 * admin_reply.h - armado de respuestas en el buffer de salida
 */
#include <stdbool.h>

struct admin;

/**
 * Agrega una línea de respuesta a write_buf. false si no entró: queda
 * marcado reply_overflow y las siguientes también se descartan.
 */
bool
admin_replyf(struct admin *adm, unsigned code, bool more,
             const char *fmt, ...) __attribute__((format(printf, 4, 5)));

/** copia `in' en `out' escapando los no imprimibles (hasta 4 bytes c/u) */
void
admin_escape(char *out, const char *in);

#endif
