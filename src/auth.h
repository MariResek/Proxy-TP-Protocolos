#ifndef AUTH_H_Qm7vRz2kXp9cLw4nTb1sYh6jDf3g
#define AUTH_H_Qm7vRz2kXp9cLw4nTb1sYh6jDf3g

/**
 * auth.h - parser del mensaje de autenticación usuario/contraseña (RFC 1929)
 *
 *   +----+------+----------+------+----------+
 *   |VER | ULEN |  UNAME   | PLEN |  PASSWD  |
 *   +----+------+----------+------+----------+
 *   | 1  |  1   | 1 to 255 |  1   | 1 to 255 |
 *   +----+------+----------+------+----------+
 *
 * Igual que hello.h: el parser se alimenta de a un byte, así que funciona
 * igual si el mensaje llega entero o partido en varias lecturas. Al terminar
 * deja el usuario y la clave como strings terminados en '\0'.
 */
#include <stdbool.h>
#include <stdint.h>

#include "buffer.h"

/** versión del subprotocolo de RFC 1929 (no es la versión de SOCKS) */
#define AUTH_VERSION        0x01

/** RFC 1929: usuario y clave tienen entre 1 y 255 bytes */
#define AUTH_FIELD_MAX      255

/** respuestas (RFC 1929: 0x00 es éxito, cualquier otro valor es falla) */
#define AUTH_STATUS_SUCCESS 0x00
#define AUTH_STATUS_FAILURE 0x01

enum auth_state {
    /** esperando VER */
    auth_version,
    /** esperando ULEN */
    auth_ulen,
    /** leyendo los bytes de UNAME */
    auth_uname,
    /** esperando PLEN */
    auth_plen,
    /** leyendo los bytes de PASSWD */
    auth_passwd,
    auth_done,
    /** VER distinto de 0x01 */
    auth_error_unsupported_version,
    /** ULEN o PLEN en 0 (RFC 1929 pide entre 1 y 255) */
    auth_error_empty_field,
};

struct auth_parser {
    /** usuario y clave leídos, terminados en '\0' */
    char username[AUTH_FIELD_MAX + 1];
    char password[AUTH_FIELD_MAX + 1];

    /******** zona privada *****************/
    enum auth_state state;
    /** bytes que faltan leer del campo actual */
    uint8_t remaining;
    /** bytes ya leídos del campo actual */
    uint8_t read;
};

/** inicializa el parser */
void
auth_parser_init(struct auth_parser *p);

/** entrega un byte al parser. retorna el nuevo estado */
enum auth_state
auth_parser_feed(struct auth_parser *p, uint8_t b);

/**
 * consume los bytes del buffer hasta que el mensaje termina o se acaba el
 * buffer. Los bytes que siguen al mensaje quedan en el buffer.
 *
 * @param errored si no es NULL, queda en true si hubo un error de parseo
 */
enum auth_state
auth_consume(buffer *b, struct auth_parser *p, bool *errored);

/**
 * true si el mensaje terminó (bien o con error).
 *
 * @param errored si no es NULL, queda en true si terminó con error
 */
bool
auth_is_done(enum auth_state state, bool *errored);

/** descripción humana del error del parser */
const char *
auth_error(const struct auth_parser *p);

/**
 * serializa en `b' la respuesta:
 *
 *   +----+--------+
 *   |VER | STATUS |
 *   +----+--------+
 *
 * retorna la cantidad de bytes escritos, o -1 si no hay lugar.
 */
int
auth_marshall(buffer *b, uint8_t status);

#endif
