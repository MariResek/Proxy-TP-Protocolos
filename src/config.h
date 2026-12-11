#ifndef CONFIG_H_Rk6bNv1xPq8mTz3wLc0hYs5jFd9g
#define CONFIG_H_Rk6bNv1xPq8mTz3wLc0hYs5jFd9g

/**
 * config.h - configuración que se puede cambiar en tiempo de ejecución
 *
 * Los cambios aplican a las conexiones nuevas; las abiertas siguen con lo
 * que tenían, porque socks5_new copia todos los valores al aceptar la
 * conexión (doc/protocolo-admin.md, sección 7). Solo se usa desde el hilo
 * del selector, por eso no tiene locks.
 */
#include <stdbool.h>
#include <stddef.h>

#define CONFIG_MIN_BUFFER_SIZE           512
#define CONFIG_MAX_BUFFER_SIZE           (1024 * 1024)

/**
 * tamaño de cada uno de los 2 buffers por conexión. 32 KB según
 * tests/stress.sh: con 500 clientes rinde unas 3 veces más que 4 KB y ocupa
 * como mucho 33 MB (2 * 32 KB * 508 conexiones). Se puede fijar al compilar
 * con make BUFFER_SIZE=<bytes>, y cambiar en ejecución con el comando
 * SET BUFFER del protocolo de administración (doc/protocolo-admin.md).
 */
#ifndef CONFIG_DEFAULT_BUFFER_SIZE
#define CONFIG_DEFAULT_BUFFER_SIZE       (32 * 1024)
#endif
#if CONFIG_DEFAULT_BUFFER_SIZE < CONFIG_MIN_BUFFER_SIZE \
    || CONFIG_DEFAULT_BUFFER_SIZE > CONFIG_MAX_BUFFER_SIZE
#error "CONFIG_DEFAULT_BUFFER_SIZE fuera de [CONFIG_MIN_BUFFER_SIZE, CONFIG_MAX_BUFFER_SIZE]"
#endif

/** segundos para conectarse al origen */
#define CONFIG_DEFAULT_CONNECT_TIMEOUT_S 10
/** segundos sin tráfico antes de cerrar una conexión; 0 = sin timeout */
#define CONFIG_DEFAULT_IDLE_TIMEOUT_S    0
/**
 * segundos para completar el saludo (HELLO, AUTH y REQUEST) desde que se
 * acepta la conexión; 0 = sin timeout. Un cliente real lo hace en
 * milisegundos: el límite evita que conexiones que no mandan nada (o que
 * mandan un byte cada tanto) ocupen fds para siempre.
 */
#define CONFIG_DEFAULT_HANDSHAKE_TIMEOUT_S 10

struct config {
    size_t   buffer_size;
    unsigned connect_timeout_s;
    unsigned idle_timeout_s;
    unsigned handshake_timeout_s;
};

/** carga los valores por defecto */
void
config_init(void);

/** configuración actual (solo lectura) */
const struct config *
config_get(void);

/** false si `size' está fuera de [CONFIG_MIN_BUFFER_SIZE, CONFIG_MAX_BUFFER_SIZE] */
bool
config_set_buffer_size(size_t size);

/** false si `seconds' es 0 */
bool
config_set_connect_timeout(unsigned seconds);

/** 0 desactiva el timeout */
bool
config_set_idle_timeout(unsigned seconds);

/** 0 desactiva el timeout */
bool
config_set_handshake_timeout(unsigned seconds);

#endif
