#ifndef ACCESSLOG_H_Wc7mTz3kQp0vNx5rHb2sLf9jDg4y
#define ACCESSLOG_H_Wc7mTz3kQp0vNx5rHb2sLf9jDg4y

/**
 * accesslog.h - registro de accesos
 *
 * Sirve para contestar "quién se conectó a tal sitio y cuándo" (punto 8 del
 * enunciado). Hay una línea por conexión y se escribe cuando la conexión
 * termina, porque recién ahí se saben los bytes (igual que el access.log de
 * Squid o de Apache). Campos separados por tabs:
 *
 *   fecha  usuario  tipo  ip cliente  puerto cliente  destino  puerto destino
 *   status  bytes al origen  bytes al cliente
 *
 *   2026-11-29T19:07:35Z	ana	A	127.0.0.1	45772	example.com	80	0	78	1048893
 *   2026-11-29T19:08:10Z	ana	F	127.0.0.1	45790	-	-	-	0	0
 *
 * Tipos de línea:
 *   A  pedido (REQUEST) respondido. La fecha es la de la respuesta al
 *      pedido. El destino va como lo pidió el cliente (nombre o IP) y el
 *      status es el REP de RFC 1928 en decimal. El usuario es "-" si la
 *      conexión no se autenticó.
 *   F  autenticación fallida (RFC 1929). El usuario es el que se intentó;
 *      la clave nunca se registra. Como no hubo pedido, destino, puerto y
 *      status van en "-".
 *
 * La fecha está en ISO 8601, en UTC. En el usuario y el destino, los bytes
 * de control (menores a 0x20 y 0x7f) y la barra invertida se escriben como
 * \xHH: esos campos los manda el cliente, y sin escaparlos un tab o un fin
 * de línea podría inventar campos o líneas falsas en el registro.
 *
 * Escritura no bloqueante: las líneas se arman en un buffer de tamaño fijo
 * (ACCESSLOG_BUFFER_SIZE) y el fd de salida se registra en el selector, que
 * avisa cuando se puede escribir. Si la salida va más lenta que el tráfico
 * y el buffer se llena, la línea se descarta y se cuenta en las métricas
 * (log_lines_dropped). Así el registro nunca traba al selector ni hace
 * crecer la memoria.
 */
#include <stdint.h>
#include <time.h>

#include <sys/socket.h>

#include "selector.h"

/** bytes de líneas que pueden quedar esperando a que se pueda escribir */
#define ACCESSLOG_BUFFER_SIZE (64 * 1024)

enum access_type {
    /** pedido respondido (línea A) */
    ACCESS_REQUEST,
    /** autenticación fallida (línea F) */
    ACCESS_AUTH_FAILED,
};

struct access_record {
    enum access_type       type;
    time_t                 when;
    /** NULL si no hubo autenticación */
    const char            *username;
    const struct sockaddr *client;
    /** FQDN o IP en texto, como lo pidió el cliente. No se usa en F. */
    const char            *dest_host;
    /** en orden de host. No se usa en F. */
    uint16_t               dest_port;
    /** REP de RFC 1928. No se usa en F. */
    uint8_t                status;
    /** bytes que el proxy le escribió al origen y al cliente en COPY */
    uint64_t               bytes_to_origin;
    uint64_t               bytes_to_client;
};

/**
 * Empieza a registrar en `fd' (por ejemplo STDOUT_FILENO): lo pone en modo
 * no bloqueante y lo registra en el selector `s'. El fd no se cierra en
 * accesslog_close.
 *
 * @return SELECTOR_SUCCESS si pudo. SELECTOR_IO deja el detalle en errno.
 */
selector_status
accesslog_init(fd_selector s, int fd);

/** registra un acceso. Si el registro no está iniciado, no hace nada. */
void
accesslog_register(const struct access_record *r);

/**
 * Termina el registro: escribe lo pendiente y le devuelve al fd sus flags
 * originales. Llamar después de selector_destroy, para que también se
 * escriban las líneas de las conexiones que se cierran ahí.
 */
void
accesslog_close(void);

#endif
