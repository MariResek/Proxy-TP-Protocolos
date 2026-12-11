#include <stdlib.h>
#include <string.h>
#include <check.h>

#include <arpa/inet.h>

#include "request.h"
#include "tests.h"

#define FIXBUF(b, data) buffer_init(&(b), N(data), (data)); \
                        buffer_write_adv(&(b), N(data))

START_TEST (test_request_connect_ipv4) {
    struct request request;
    struct request_parser parser = { .request = &request };
    request_parser_init(&parser);
    uint8_t data[] = {
        0x05, 0x01, 0x00, 0x01,
        0x01, 0x01, 0x01, 0x01,   // 1.1.1.1
        0x00, 0x50,               // 80
    };
    buffer b; FIXBUF(b, data);
    bool errored = false;
    const enum request_state st = request_consume(&b, &parser, &errored);

    ck_assert(!errored);
    ck_assert_uint_eq(request_done, st);
    ck_assert_uint_eq(socks_req_cmd_connect, request.cmd);
    ck_assert_uint_eq(socks_req_addrtype_ipv4, request.dest_addr_type);
    ck_assert_uint_eq(AF_INET, request.dest_addr.ipv4.sin_family);
    ck_assert_uint_eq(htonl(0x01010101), request.dest_addr.ipv4.sin_addr.s_addr);
    ck_assert_uint_eq(htons(80), request.dest_port);
    ck_assert_uint_eq(htons(80), request.dest_addr.ipv4.sin_port);
}
END_TEST

/** el pedido llega de a un byte y no se adelanta a terminar */
START_TEST (test_request_connect_fqdn_byte_by_byte) {
    struct request request;
    struct request_parser parser = { .request = &request };
    request_parser_init(&parser);
    const uint8_t data[] = {
        0x05, 0x01, 0x00, 0x03,
        0x0b, 'e', 'x', 'a', 'm', 'p', 'l', 'e', '.', 'o', 'r', 'g',
        0x01, 0xbb,               // 443
    };
    bool errored = false;
    for(unsigned i = 0; i < N(data); i++) {
        uint8_t one[] = { data[i] };
        buffer b; FIXBUF(b, one);
        const enum request_state st = request_consume(&b, &parser, &errored);
        ck_assert_uint_eq(i + 1 == N(data), request_is_done(st, NULL));
    }
    ck_assert(!errored);
    ck_assert_uint_eq(socks_req_addrtype_domain, request.dest_addr_type);
    ck_assert_str_eq("example.org", request.dest_addr.fqdn);
    ck_assert_uint_eq(htons(443), request.dest_port);
}
END_TEST

START_TEST (test_request_connect_ipv6) {
    struct request request;
    struct request_parser parser = { .request = &request };
    request_parser_init(&parser);
    uint8_t data[] = {
        0x05, 0x01, 0x00, 0x04,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01,   // ::1
        0x1f, 0x90,                                       // 8080
        'G',                                              // datos que siguen
    };
    buffer b; FIXBUF(b, data);
    bool errored = false;
    ck_assert_uint_eq(request_done, request_consume(&b, &parser, &errored));
    ck_assert(!errored);
    ck_assert_uint_eq(AF_INET6, request.dest_addr.ipv6.sin6_family);
    struct in6_addr loopback = IN6ADDR_LOOPBACK_INIT;
    ck_assert_int_eq(0, memcmp(&loopback, &request.dest_addr.ipv6.sin6_addr, sizeof(loopback)));
    ck_assert_uint_eq(htons(8080), request.dest_addr.ipv6.sin6_port);
    ck_assert_uint_eq('G', buffer_read(&b));
}
END_TEST

/** le da `data' a un parser nuevo y devuelve el estado en que queda */
static enum request_state
consume_all(uint8_t *data, const size_t n, bool *errored) {
    struct request request;
    struct request_parser parser = { .request = &request };
    request_parser_init(&parser);
    buffer b;
    buffer_init(&b, n, data);
    buffer_write_adv(&b, n);
    *errored = false;
    return request_consume(&b, &parser, errored);
}

START_TEST (test_request_unsupported_version) {
    uint8_t data[] = { 0x04, 0x01, 0x00, 0x01 };
    bool errored;
    ck_assert_uint_eq(request_error_unsupported_version,
                      consume_all(data, N(data), &errored));
    ck_assert(errored);
}
END_TEST

START_TEST (test_request_unsupported_atyp) {
    uint8_t data[] = { 0x05, 0x01, 0x00, 0x02 };
    bool errored;
    ck_assert_uint_eq(request_error_unsupported_atyp,
                      consume_all(data, N(data), &errored));
    ck_assert(errored);
}
END_TEST

START_TEST (test_request_empty_fqdn) {
    uint8_t data[] = { 0x05, 0x01, 0x00, 0x03, 0x00 };
    bool errored;
    ck_assert_uint_eq(request_error, consume_all(data, N(data), &errored));
    ck_assert(errored);
}
END_TEST

START_TEST (test_request_marshall) {
    uint8_t raw[32];
    buffer b;

    // falla: 0.0.0.0:0
    buffer_init(&b, N(raw), raw);
    ck_assert_int_eq(10, request_marshall(&b, status_general_socks_server_failure, NULL));
    const uint8_t fail[] = { 0x05, 0x01, 0x00, 0x01, 0, 0, 0, 0, 0, 0 };
    ck_assert_int_eq(0, memcmp(fail, raw, sizeof(fail)));

    // éxito con dirección IPv6
    struct sockaddr_in6 bnd = { .sin6_family = AF_INET6, .sin6_port = htons(1080) };
    bnd.sin6_addr = (struct in6_addr) IN6ADDR_LOOPBACK_INIT;
    buffer_init(&b, N(raw), raw);
    ck_assert_int_eq(22, request_marshall(&b, status_succeeded, (struct sockaddr *) &bnd));
    ck_assert_uint_eq(0x00, raw[1]);
    ck_assert_uint_eq(0x04, raw[3]);
    ck_assert_uint_eq(0x01, raw[19]);
    ck_assert_uint_eq(0x04, raw[20]);   // 1080 = 0x0438
    ck_assert_uint_eq(0x38, raw[21]);

    // sin lugar no escribe
    uint8_t small[9];
    buffer_init(&b, N(small), small);
    ck_assert_int_eq(-1, request_marshall(&b, status_succeeded, NULL));
}
END_TEST

Suite *
suite(void) {
    Suite *s  = suite_create("request");
    TCase *tc = tcase_create("request");
    tcase_add_test(tc, test_request_connect_ipv4);
    tcase_add_test(tc, test_request_connect_fqdn_byte_by_byte);
    tcase_add_test(tc, test_request_connect_ipv6);
    tcase_add_test(tc, test_request_unsupported_version);
    tcase_add_test(tc, test_request_unsupported_atyp);
    tcase_add_test(tc, test_request_empty_fqdn);
    tcase_add_test(tc, test_request_marshall);
    suite_add_tcase(s, tc);
    return s;
}

int
main(void) {
    SRunner *sr = srunner_create(suite());
    srunner_run_all(sr, CK_NORMAL);
    const int number_failed = srunner_ntests_failed(sr);
    srunner_free(sr);
    return (number_failed == 0) ? EXIT_SUCCESS : EXIT_FAILURE;
}
