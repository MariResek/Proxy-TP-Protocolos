#ifndef ADMIN_IO_H
#define ADMIN_IO_H

/**
 * admin_io.h - lectura de líneas y handlers de cada estado
 *
 * Son los on_read_ready / on_write_ready de la tabla admin_states de
 * admin.c. Cada uno retorna el próximo estado (enum admin_state).
 */

struct selector_key;

/** ADMIN_READ */
unsigned
admin_read_ready(struct selector_key *key);

/** ADMIN_WRITE */
unsigned
admin_write_ready(struct selector_key *key);

/** ADMIN_CLOSING */
unsigned
admin_closing_ready(struct selector_key *key);

/** ADMIN_DRAIN */
unsigned
admin_drain_ready(struct selector_key *key);

#endif
