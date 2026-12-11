#ifndef ADMIN_CONN_H
#define ADMIN_CONN_H

/**
 * admin_conn.h - estado de una conexión de administración
 *
 * Tipos y constantes que comparten los módulos de admin, el reloj y la API
 * del contador de conexiones activas (admin_conn.c es el único que lo toca).
 */
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <time.h>

#include "buffer.h"
#include "stm.h"
#include "users.h"

// Largo máximo de una línea con su CR LF (sección 4.1).
#define ADMIN_LINE_MAX 1024

//Peor escenario línea de USERS: "250-", nombre escapado y CR LF
#define ADMIN_USER_LINE_MAX (4 + 4 * USERS_FIELD_MAX + 2)

//Buffer de salida. (seccion 4.3)
#define ADMIN_WRITE_MAX (USERS_MAX * ADMIN_USER_LINE_MAX + 512)

//Estados de una conexion
enum admin_state {
    ADMIN_READ, //Espera una linea completa write_buf vacio
    ADMIN_WRITE, //Envia la respuesta de write_buf (o el saludo, al empezar)
    ADMIN_CLOSING, //Manda la ultima respuesta
    ADMIN_DRAIN, //Descarta lo que llegue hasta EOF o ADMIN_DRAIN_MAX
    ADMIN_DONE, // libera la conexion
    ADMIN_ERROR,
};

// Estado de una conexión: tiene que sobrevivir entre eventos 
struct admin {
    int                  fd;
    struct state_machine stm;
    buffer               read_buf;
    buffer               write_buf;
    bool                 authenticated;
    /** AUTH incorrectos en esta conexión (los 501 no cuentan) */
    unsigned             auth_failures;
    unsigned             slot; //Posicion en slots, para liberar rápido al cerrar la conexión
    time_t               accepted_at; //Segundos de CLOCK_MONOTONIC cuando se aceptó la conexión
    time_t               last_activity;
    bool                 closing; // true si se está cerrando
    time_t               close_started; //Segundos de CLOCK_MONOTONIC cuando se empezó a cerrar la conexión

    size_t               drained; //Bytes descartados
    bool                 reply_overflow; // true si la respuesta no entró en write_buf
    uint8_t              raw_read[ADMIN_LINE_MAX];
    uint8_t              raw_write[ADMIN_WRITE_MAX];
};

#define ADMIN_ATTACHMENT(key) ((struct admin *) (key)->data)

/** segundos de CLOCK_MONOTONIC (0 si falla) */
time_t
admin_clock(void);

/** cantidad de conexiones de admin activas */
unsigned
admin_conn_count(void);

/** suma una conexión al contador (al registrar una nueva en el selector) */
void
admin_conn_count_inc(void);

/** resta una conexión del contador (al cerrarla) */
void
admin_conn_count_dec(void);

#endif
