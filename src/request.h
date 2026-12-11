#ifndef REQUEST_H_Zp5kWv2nQx9mLc1tRb7sHj4yGd0f
#define REQUEST_H_Zp5kWv2nQx9mLc1tRb7sHj4yGd0f

/**
 * request.h - parser del pedido del cliente y armado de la respuesta
 *             (RFC 1928, secciones 4, 5 y 6)
 *
 *   +----+-----+-------+------+----------+----------+
 *   |VER | CMD |  RSV  | ATYP | DST.ADDR | DST.PORT |
 *   +----+-----+-------+------+----------+----------+
 *   | 1  |  1  | X'00' |  1   | Variable |    2     |
 *   +----+-----+-------+------+----------+----------+
 *
 * El parser se alimenta de a un byte, así que funciona igual si el pedido
 * llega entero o partido. Las direcciones IPv4 e IPv6 quedan armadas como
 * sockaddr listas para connect(); el puerto queda en orden de red.
 */
#include <stdbool.h>
#include <stdint.h>

#include <netinet/in.h>
#include <sys/socket.h>

#include "buffer.h"

/** CMD */
enum socks_req_cmd {
    socks_req_cmd_connect   = 0x01,
    socks_req_cmd_bind      = 0x02,
    socks_req_cmd_associate = 0x03,
};

/** ATYP */
enum socks_addr_type {
    socks_req_addrtype_ipv4   = 0x01,
    socks_req_addrtype_domain = 0x03,
    socks_req_addrtype_ipv6   = 0x04,
};

/** REP (RFC 1928, sec. 6) */
enum socks_reply_status {
    status_succeeded                          = 0x00,
    status_general_socks_server_failure       = 0x01,
    status_connection_not_allowed_by_ruleset  = 0x02,
    status_network_unreachable                = 0x03,
    status_host_unreachable                   = 0x04,
    status_connection_refused                 = 0x05,
    status_ttl_expired                        = 0x06,
    status_command_not_supported              = 0x07,
    status_address_type_not_supported         = 0x08,
};

/** largo máximo de un FQDN en el pedido (un byte de largo) */
#define SOCKS_FQDN_MAX 0xFF

union socks_addr {
    /** terminado en '\0' */
    char                fqdn[SOCKS_FQDN_MAX + 1];
    struct sockaddr_in  ipv4;
    struct sockaddr_in6 ipv6;
};

struct request {
    enum socks_req_cmd   cmd;
    enum socks_addr_type dest_addr_type;
    union socks_addr     dest_addr;
    /** en orden de red */
    in_port_t            dest_port;
};

enum request_state {
    request_version,
    request_cmd,
    request_rsv,
    request_atyp,
    /** largo del FQDN */
    request_dstaddr_fqdn,
    request_dstaddr,
    request_dstport,

    // apartir de aca están done
    request_done,

    // y apartir de aca son considerado con error
    request_error,
    request_error_unsupported_version,
    request_error_unsupported_atyp,
};

struct request_parser {
    /** donde queda el pedido parseado. Lo provee quien usa el parser. */
    struct request *request;

    /******** zona privada *****************/
    enum request_state state;
    /** cantidad de bytes que tenemos que leer de la dirección */
    uint8_t n;
    /** cuantos bytes ya leimos */
    uint8_t i;
};

/** inicializa el parser (no toca `request', pero sí lo blanquea) */
void
request_parser_init(struct request_parser *p);

/** entrega un byte al parser. retorna el nuevo estado */
enum request_state
request_parser_feed(struct request_parser *p, const uint8_t c);

/**
 * consume los bytes del buffer hasta que el pedido termina o se acaba el
 * buffer. Los bytes que siguen al pedido quedan en el buffer (por ejemplo
 * datos que el cliente mandó sin esperar la respuesta).
 *
 * @param errored si no es NULL, queda en true si hubo un error de parseo
 */
enum request_state
request_consume(buffer *b, struct request_parser *p, bool *errored);

/**
 * true si el pedido terminó (bien o con error).
 *
 * @param errored si no es NULL, queda en true si terminó con error
 */
bool
request_is_done(const enum request_state st, bool *errored);

/**
 * serializa en `b' la respuesta al pedido:
 *
 *   +----+-----+-------+------+----------+----------+
 *   |VER | REP |  RSV  | ATYP | BND.ADDR | BND.PORT |
 *   +----+-----+-------+------+----------+----------+
 *
 * `bnd' es la dirección local del socket al origen (getsockname). Si es
 * NULL se responde 0.0.0.0:0, como corresponde a una falla.
 *
 * retorna la cantidad de bytes escritos, o -1 si no hay lugar.
 */
int
request_marshall(buffer *b, const enum socks_reply_status status,
                 const struct sockaddr *bnd);

#endif
