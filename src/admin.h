#ifndef ADMIN_H_Vt5nRw2cLx8PqZ0kYhJ3sGmB7eDf
#define ADMIN_H_Vt5nRw2cLx8PqZ0kYhJ3sGmB7eDf

/**
 * admin.h - servidor del protocolo de administración
 *
 * El socket pasivo (-L, -P) se registra en el selector con
 * admin_passive_accept; cada conexión aceptada es una máquina de estados.
 * Especificación: doc/protocolo-admin.md.
 */
#include <stdbool.h>
#include <time.h>

#include "selector.h"

/** largo máximo de usuario y de clave del administrador */
#define ADMIN_CREDENTIAL_MAX 255

/** conexiones de admin a la vez; las que sobran reciben 421 (protocolo, 3) */
#define ADMIN_MAX_CONNECTIONS 16

/** segundos desde el accept para autenticarse */
#define ADMIN_AUTH_TIMEOUT_S  30

/** segundos sin tráfico de una conexión autenticada */
#define ADMIN_IDLE_TIMEOUT_S  300

/** segundos que se espera a que el cliente cierre tras la última respuesta */
#define ADMIN_CLOSE_TIMEOUT_S 5

/**
 * Copia las credenciales de -a. Con user o pass en NULL no hay
 * administrador: todo AUTH falla.
 *
 * false si alguno está vacío o pasa de ADMIN_CREDENTIAL_MAX bytes, o si el
 * usuario tiene un espacio (AUTH no podría separarlo).
 */
bool
admin_init(const char *user, const char *pass);

/** handler de lectura del socket pasivo de administración */
void
admin_passive_accept(struct selector_key *key);

/**
 * Cierra las conexiones con plazos vencidos. Llamar en cada vuelta del loop
 * principal; recorre a lo sumo una vez por segundo.
 */
void
admin_check_timeouts(fd_selector s);

/** igual, con la hora dada (segundos de CLOCK_MONOTONIC); para los tests */
void
admin_check_timeouts_at(fd_selector s, time_t now);

#endif
