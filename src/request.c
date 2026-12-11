/**
 * request.c - parser del pedido del cliente (ver request.h)
 */
#include <string.h>

#include "hello.h"     // SOCKS_VERSION
#include "request.h"

void
request_parser_init(struct request_parser *p) {
    p->state = request_version;
    p->n     = 0;
    p->i     = 0;
    memset(p->request, 0, sizeof(*p->request));
}

/** prepara la lectura de DST.ADDR según ATYP */
static enum request_state
atyp(struct request_parser *p, const uint8_t c) {
    enum request_state next;

    p->request->dest_addr_type = c;
    p->i = 0;
    switch(c) {
        case socks_req_addrtype_ipv4:
            p->n = sizeof(p->request->dest_addr.ipv4.sin_addr);
            p->request->dest_addr.ipv4.sin_family = AF_INET;
            next = request_dstaddr;
            break;
        case socks_req_addrtype_ipv6:
            p->n = sizeof(p->request->dest_addr.ipv6.sin6_addr);
            p->request->dest_addr.ipv6.sin6_family = AF_INET6;
            next = request_dstaddr;
            break;
        case socks_req_addrtype_domain:
            next = request_dstaddr_fqdn;
            break;
        default:
            next = request_error_unsupported_atyp;
            break;
    }
    return next;
}

/** guarda un byte de DST.ADDR */
static enum request_state
dstaddr(struct request_parser *p, const uint8_t c) {
    struct request *r = p->request;

    switch(r->dest_addr_type) {
        case socks_req_addrtype_ipv4:
            ((uint8_t *) &r->dest_addr.ipv4.sin_addr)[p->i] = c;
            break;
        case socks_req_addrtype_ipv6:
            r->dest_addr.ipv6.sin6_addr.s6_addr[p->i] = c;
            break;
        case socks_req_addrtype_domain:
            r->dest_addr.fqdn[p->i] = (char) c;
            break;
    }
    p->i++;

    if(p->i < p->n) {
        return request_dstaddr;
    }
    if(r->dest_addr_type == socks_req_addrtype_domain) {
        r->dest_addr.fqdn[p->i] = '\0';
    }
    p->i = 0;
    return request_dstport;
}

/** guarda un byte de DST.PORT (queda en orden de red) */
static enum request_state
dstport(struct request_parser *p, const uint8_t c) {
    ((uint8_t *) &p->request->dest_port)[p->i] = c;
    p->i++;
    if(p->i < sizeof(p->request->dest_port)) {
        return request_dstport;
    }

    // dejamos el puerto también en el sockaddr para el connect()
    if(p->request->dest_addr_type == socks_req_addrtype_ipv4) {
        p->request->dest_addr.ipv4.sin_port = p->request->dest_port;
    } else if(p->request->dest_addr_type == socks_req_addrtype_ipv6) {
        p->request->dest_addr.ipv6.sin6_port = p->request->dest_port;
    }
    return request_done;
}

enum request_state
request_parser_feed(struct request_parser *p, const uint8_t c) {
    enum request_state next;

    switch(p->state) {
        case request_version:
            next = (c == SOCKS_VERSION) ? request_cmd
                                        : request_error_unsupported_version;
            break;
        case request_cmd:
            p->request->cmd = c;
            next = request_rsv;
            break;
        case request_rsv:
            // RFC 1928 dice X'00'; no rechazamos otros valores
            next = request_atyp;
            break;
        case request_atyp:
            next = atyp(p, c);
            break;
        case request_dstaddr_fqdn:
            p->n = c;
            p->i = 0;
            // un FQDN vacío no se puede resolver
            next = (c == 0) ? request_error : request_dstaddr;
            break;
        case request_dstaddr:
            next = dstaddr(p, c);
            break;
        case request_dstport:
            next = dstport(p, c);
            break;
        default:
            // done o error: el pedido ya terminó
            next = p->state;
            break;
    }
    p->state = next;
    return next;
}

bool
request_is_done(const enum request_state st, bool *errored) {
    if(st >= request_error && errored != NULL) {
        *errored = true;
    }
    return st >= request_done;
}

enum request_state
request_consume(buffer *b, struct request_parser *p, bool *errored) {
    enum request_state st = p->state;

    while(!request_is_done(st, errored) && buffer_can_read(b)) {
        st = request_parser_feed(p, buffer_read(b));
    }
    request_is_done(st, errored);
    return st;
}

int
request_marshall(buffer *b, const enum socks_reply_status status,
                 const struct sockaddr *bnd) {
    static const uint8_t zeros[4] = { 0 };

    uint8_t        atyp_out = socks_req_addrtype_ipv4;
    const uint8_t *addr     = zeros;
    size_t         addr_len = 4;
    const uint8_t *port     = zeros;

    if(bnd != NULL && bnd->sa_family == AF_INET) {
        const struct sockaddr_in *in = (const struct sockaddr_in *) bnd;
        addr = (const uint8_t *) &in->sin_addr;
        port = (const uint8_t *) &in->sin_port;
    } else if(bnd != NULL && bnd->sa_family == AF_INET6) {
        const struct sockaddr_in6 *in6 = (const struct sockaddr_in6 *) bnd;
        atyp_out = socks_req_addrtype_ipv6;
        addr     = in6->sin6_addr.s6_addr;
        addr_len = sizeof(in6->sin6_addr.s6_addr);
        port     = (const uint8_t *) &in6->sin6_port;
    }

    const size_t len = 4 + addr_len + 2;
    size_t   n;
    uint8_t *buff = buffer_write_ptr(b, &n);
    if(n < len) {
        return -1;
    }
    buff[0] = SOCKS_VERSION;
    buff[1] = status;
    buff[2] = 0x00;
    buff[3] = atyp_out;
    memcpy(buff + 4, addr, addr_len);
    memcpy(buff + 4 + addr_len, port, 2);
    buffer_write_adv(b, len);
    return (int) len;
}
