#ifndef ADMIN_COMMANDS_H
#define ADMIN_COMMANDS_H

/**
 * admin_commands.h - comandos del protocolo de administración (sección 6)
 */

struct admin;

/**
 * Ejecuta una línea (sin CR LF) y deja una respuesta en write_buf, que
 * tiene que estar vacío. Retorna ADMIN_WRITE o ADMIN_CLOSING.
 */
unsigned
admin_process_line(struct admin *adm, char *line);

#endif
