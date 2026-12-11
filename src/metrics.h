#ifndef METRICS_H_Ls2dFq9wXv5nBk1tPz7cRm4yHj0g
#define METRICS_H_Ls2dFq9wXv5nBk1tPz7cRm4yHj0g

/**
 * metrics.h - métricas volátiles del servidor
 *
 * Son contadores en memoria: si se reinicia el servidor se pierden (el
 * enunciado lo permite). Solo se usan desde el hilo del selector, por eso
 * no tienen locks.
 */
#include <stddef.h>
#include <stdint.h>

/** cantidad de códigos REP de RFC 1928 (0x00 a 0x08) */
#define METRICS_REPLY_CODES 9

enum metrics_direction {
    /** bytes que el proxy le escribió al origen */
    METRICS_TO_ORIGIN,
    /** bytes que el proxy le escribió al cliente */
    METRICS_TO_CLIENT,
};

struct metrics {
    /** conexiones aceptadas desde que arrancó el servidor */
    uint64_t historic_connections;
    /** conexiones abiertas en este momento */
    uint64_t current_connections;
    uint64_t bytes_to_origin;
    uint64_t bytes_to_client;
    /** respuestas a REQUEST enviadas, por código REP */
    uint64_t replies[METRICS_REPLY_CODES];
    /** respuestas con un código fuera de 0x00..0x08 */
    uint64_t replies_other;
    /**
     * líneas del registro de accesos que se perdieron porque la salida iba
     * más lenta que el tráfico (buffer lleno) o dio un error
     */
    uint64_t log_lines_dropped;
};

/** pone todo en cero */
void
metrics_init(void);

void
metrics_connection_opened(void);

void
metrics_connection_closed(void);

void
metrics_add_bytes(enum metrics_direction direction, size_t n);

/** cuenta una respuesta a REQUEST con código `rep' */
void
metrics_reply(uint8_t rep);

/** cuenta una línea del registro de accesos que no se pudo escribir */
void
metrics_log_line_dropped(void);

/** copia el estado actual en `out' */
void
metrics_get(struct metrics *out);

#endif
