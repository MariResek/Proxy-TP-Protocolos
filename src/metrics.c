/**
 * metrics.c - métricas volátiles del servidor
 */
#include <string.h>

#include "metrics.h"

static struct metrics m;

void
metrics_init(void) {
    memset(&m, 0, sizeof(m));
}

void
metrics_connection_opened(void) {
    m.historic_connections++;
    m.current_connections++;
}

void
metrics_connection_closed(void) {
    if(m.current_connections > 0) {
        m.current_connections--;
    }
}

void
metrics_add_bytes(const enum metrics_direction direction, const size_t n) {
    if(direction == METRICS_TO_ORIGIN) {
        m.bytes_to_origin += n;
    } else {
        m.bytes_to_client += n;
    }
}

void
metrics_reply(const uint8_t rep) {
    if(rep < METRICS_REPLY_CODES) {
        m.replies[rep]++;
    } else {
        m.replies_other++;
    }
}

void
metrics_log_line_dropped(void) {
    m.log_lines_dropped++;
}

void
metrics_get(struct metrics *out) {
    memcpy(out, &m, sizeof(*out));
}
