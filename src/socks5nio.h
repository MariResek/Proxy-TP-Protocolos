#ifndef SOCKS5NIO_H_Qm8vXcY3rT1sLpWz6KjN0aHbE4dG
#define SOCKS5NIO_H_Qm8vXcY3rT1sLpWz6KjN0aHbE4dG

/**
 * socks5nio.h - atención de conexiones SOCKSv5 con sockets no bloqueantes
 *
 * Cada conexión aceptada tiene su `struct socks5' con dos buffers y una
 * máquina de estados (ver socks5nio.c). Todo corre en el hilo del selector.
 */
#include "selector.h"

/** handler de lectura del socket pasivo SOCKS: acepta una conexión nueva */
void
socksv5_passive_accept(struct selector_key *key);

/**
 * Revisa los timeouts de conexión al origen y de inactividad (config.h).
 * Llamar en cada vuelta del loop principal, después de selector_select:
 * recorre las conexiones a lo sumo una vez por segundo, así que la
 * precisión de los timeouts es de un segundo más el timeout del selector.
 */
void
socksv5_check_timeouts(fd_selector s);

/**
 * libera el pool de `struct socks5' reusables y el fd de reserva.
 * Llamar al terminar.
 */
void
socksv5_pool_destroy(void);

#endif
