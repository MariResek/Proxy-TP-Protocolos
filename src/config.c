/**
 * config.c - configuración en tiempo de ejecución (ver config.h)
 */
#include "config.h"

static struct config current;

void
config_init(void) {
    current.buffer_size       = CONFIG_DEFAULT_BUFFER_SIZE;
    current.connect_timeout_s = CONFIG_DEFAULT_CONNECT_TIMEOUT_S;
    current.idle_timeout_s    = CONFIG_DEFAULT_IDLE_TIMEOUT_S;
    current.handshake_timeout_s = CONFIG_DEFAULT_HANDSHAKE_TIMEOUT_S;
}

const struct config *
config_get(void) {
    return &current;
}

bool
config_set_buffer_size(const size_t size) {
    if(size < CONFIG_MIN_BUFFER_SIZE || size > CONFIG_MAX_BUFFER_SIZE) {
        return false;
    }
    current.buffer_size = size;
    return true;
}

bool
config_set_connect_timeout(const unsigned seconds) {
    if(seconds == 0) {
        return false;
    }
    current.connect_timeout_s = seconds;
    return true;
}

bool
config_set_idle_timeout(const unsigned seconds) {
    current.idle_timeout_s = seconds;
    return true;
}

bool
config_set_handshake_timeout(const unsigned seconds) {
    current.handshake_timeout_s = seconds;
    return true;
}
