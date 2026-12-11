#include <stdlib.h>
#include <string.h>
#include <check.h>

#include "auth.h"
#include "tests.h"

#define FIXBUF(b, data) buffer_init(&(b), N(data), (data)); \
                        buffer_write_adv(&(b), N(data))

/** usuario "ana", clave "1234" */
START_TEST (test_auth_normal) {
    struct auth_parser parser;
    auth_parser_init(&parser);
    uint8_t data[] = { 0x01, 0x03, 'a', 'n', 'a', 0x04, '1', '2', '3', '4',
                       0x42 };  // 0x42 ya no es del mensaje
    buffer b; FIXBUF(b, data);
    bool errored = false;
    const enum auth_state st = auth_consume(&b, &parser, &errored);

    ck_assert(!errored);
    ck_assert_uint_eq(auth_done, st);
    ck_assert_str_eq("ana",  parser.username);
    ck_assert_str_eq("1234", parser.password);
    // el byte que sigue al mensaje queda en el buffer
    ck_assert(buffer_can_read(&b));
    ck_assert_uint_eq(0x42, buffer_read(&b));
}
END_TEST

/** el mismo mensaje entregado de a un byte por vez */
START_TEST (test_auth_byte_by_byte) {
    struct auth_parser parser;
    auth_parser_init(&parser);
    const uint8_t data[] = { 0x01, 0x01, 'u', 0x02, 'p', 'w' };
    bool errored = false;
    for(unsigned i = 0; i < N(data); i++) {
        uint8_t one[] = { data[i] };
        buffer b; FIXBUF(b, one);
        const enum auth_state st = auth_consume(&b, &parser, &errored);
        ck_assert_uint_eq(i + 1 == N(data), auth_is_done(st, NULL));
    }
    ck_assert(!errored);
    ck_assert_str_eq("u",  parser.username);
    ck_assert_str_eq("pw", parser.password);
}
END_TEST

/** usuario y clave del largo máximo (255 bytes cada uno) */
START_TEST (test_auth_max_length) {
    struct auth_parser parser;
    auth_parser_init(&parser);
    uint8_t data[1 + 1 + 255 + 1 + 255];
    size_t i = 0;
    data[i++] = 0x01;
    data[i++] = 255;
    for(unsigned j = 0; j < 255; j++) data[i++] = 'u';
    data[i++] = 255;
    for(unsigned j = 0; j < 255; j++) data[i++] = 'p';
    buffer b; FIXBUF(b, data);
    bool errored = false;

    ck_assert_uint_eq(auth_done, auth_consume(&b, &parser, &errored));
    ck_assert(!errored);
    ck_assert_uint_eq(255, strlen(parser.username));
    ck_assert_uint_eq(255, strlen(parser.password));
}
END_TEST

START_TEST (test_auth_unsupported_version) {
    struct auth_parser parser;
    auth_parser_init(&parser);
    uint8_t data[] = { 0x05, 0x01, 'u', 0x01, 'p' };
    buffer b; FIXBUF(b, data);
    bool errored = false;
    ck_assert_uint_eq(auth_error_unsupported_version,
                      auth_consume(&b, &parser, &errored));
    ck_assert(errored);
}
END_TEST

START_TEST (test_auth_empty_username) {
    struct auth_parser parser;
    auth_parser_init(&parser);
    uint8_t data[] = { 0x01, 0x00, 0x01, 'p' };
    buffer b; FIXBUF(b, data);
    bool errored = false;
    ck_assert_uint_eq(auth_error_empty_field, auth_consume(&b, &parser, &errored));
    ck_assert(errored);
}
END_TEST

START_TEST (test_auth_empty_password) {
    struct auth_parser parser;
    auth_parser_init(&parser);
    uint8_t data[] = { 0x01, 0x01, 'u', 0x00 };
    buffer b; FIXBUF(b, data);
    bool errored = false;
    ck_assert_uint_eq(auth_error_empty_field, auth_consume(&b, &parser, &errored));
    ck_assert(errored);
}
END_TEST

START_TEST (test_auth_marshall_success) {
    uint8_t raw[2] = { 0xAA, 0xAA };
    buffer b;
    buffer_init(&b, N(raw), raw);
    ck_assert_int_eq(2, auth_marshall(&b, AUTH_STATUS_SUCCESS));
    ck_assert_uint_eq(0x01, raw[0]);
    ck_assert_uint_eq(0x00, raw[1]);
}
END_TEST

START_TEST (test_auth_marshall_failure) {
    uint8_t raw[2] = { 0xAA, 0xAA };
    buffer b;
    buffer_init(&b, N(raw), raw);
    ck_assert_int_eq(2, auth_marshall(&b, AUTH_STATUS_FAILURE));
    ck_assert_uint_eq(0x01, raw[0]);
    ck_assert_uint_eq(0x01, raw[1]);
}
END_TEST

/** si no hay lugar para los 2 bytes no escribe nada */
START_TEST (test_auth_marshall_no_space) {
    uint8_t raw[1] = { 0xAA };
    buffer b;
    buffer_init(&b, N(raw), raw);
    ck_assert_int_eq(-1, auth_marshall(&b, AUTH_STATUS_SUCCESS));
    ck_assert_uint_eq(0xAA, raw[0]);
    ck_assert(!buffer_can_read(&b));
}
END_TEST

Suite *
suite(void) {
    Suite *s  = suite_create("auth");
    TCase *tc = tcase_create("auth");
    tcase_add_test(tc, test_auth_normal);
    tcase_add_test(tc, test_auth_byte_by_byte);
    tcase_add_test(tc, test_auth_max_length);
    tcase_add_test(tc, test_auth_unsupported_version);
    tcase_add_test(tc, test_auth_empty_username);
    tcase_add_test(tc, test_auth_empty_password);
    tcase_add_test(tc, test_auth_marshall_success);
    tcase_add_test(tc, test_auth_marshall_failure);
    tcase_add_test(tc, test_auth_marshall_no_space);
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
