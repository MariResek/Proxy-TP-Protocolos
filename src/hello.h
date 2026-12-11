#ifndef HELLO_H_Tg3mXc8vNq1zLp6wRk0bYs4jHf7d
#define HELLO_H_Tg3mXc8vNq1zLp6wRk0bYs4jHf7d

/**
 * hello.h - parser del mensaje de negociación de métodos (RFC 1928, sec. 3)
 *
 *   +----+----------+----------+
 *   |VER | NMETHODS | METHODS  |
 *   +----+----------+----------+
 *   | 1  |    1     | 1 to 255 |
 *   +----+----------+----------+
 *
 * El parser se alimenta de a un byte, así que funciona igual si el mensaje
 * llega entero o partido en varias lecturas. Por cada método que ofrece el
 * cliente llama a `on_authentication_method'; quien lo usa decide cuál elige.
 */
#include <stdbool.h>
#include <stdint.h>

#include "buffer.h"

#define SOCKS_VERSION                         0x05

/** métodos de autenticación (RFC 1928, sec. 3) */
#define SOCKS_HELLO_NOAUTHENTICATION_REQUIRED 0x00
#define SOCKS_HELLO_USERNAME_PASSWORD         0x02
#define SOCKS_HELLO_NO_ACCEPTABLE_METHODS     0xFF

enum hello_state {
    hello_version,
    /** debemos leer la cantidad de métodos */
    hello_nmethods,
    /** nos encontramos leyendo los métodos */
    hello_methods,
    hello_done,
    hello_error_unsupported_version,
};

struct hello_parser {
    /** se llama por cada método que ofrece el cliente */
    void (*on_authentication_method)(struct hello_parser *parser,
                                     const uint8_t method);
    /** dato del usuario del parser */
    void *data;

    /******** zona privada *****************/
    enum hello_state state;
    /** cantidad de métodos que faltan leer */
    uint8_t remaining;
};

/** inicializa el parser (no toca `on_authentication_method' ni `data') */
void
hello_parser_init(struct hello_parser *p);

/** entrega un byte al parser. retorna el nuevo estado */
enum hello_state
hello_parser_feed(struct hello_parser *p, uint8_t b);

/**
 * consume los bytes del buffer hasta que el mensaje termina o se acaba el
 * buffer. Los bytes que siguen al mensaje quedan en el buffer.
 *
 * @param errored si no es NULL, queda en true si hubo un error de parseo
 */
enum hello_state
hello_consume(buffer *b, struct hello_parser *p, bool *errored);

/**
 * true si el mensaje terminó (bien o con error).
 *
 * @param errored si no es NULL, queda en true si terminó con error
 */
bool
hello_is_done(const enum hello_state state, bool *errored);

/** descripción humana del error del parser */
const char *
hello_error(const struct hello_parser *p);

/**
 * serializa en `b' la respuesta con el método elegido:
 *
 *   +----+--------+
 *   |VER | METHOD |
 *   +----+--------+
 *
 * retorna la cantidad de bytes escritos, o -1 si no hay lugar.
 */
int
hello_marshall(buffer *b, const uint8_t method);

#endif
