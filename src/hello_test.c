#include <stdlib.h>
#include <check.h>

#include "hello.h"
#include "tests.h"

#define FIXBUF(b, data) buffer_init(&(b), N(data), (data)); \
                        buffer_write_adv(&(b), N(data))

static void
on_method(struct hello_parser *p, const uint8_t method) {
    uint8_t *methods = p->data;
    methods[method] = 1;
}

START_TEST (test_hello_normal) {
    uint8_t methods[256] = { 0 };
    struct hello_parser parser = {
        .data                     = methods,
        .on_authentication_method = on_method,
    };
    hello_parser_init(&parser);
    uint8_t data[] = { 0x05, 0x02, 0x00, 0x02, 0x42 };  // 0x42 ya no es del hello
    buffer b; FIXBUF(b, data);
    bool errored = false;
    const enum hello_state st = hello_consume(&b, &parser, &errored);

    ck_assert(!errored);
    ck_assert_uint_eq(hello_done, st);
    ck_assert_uint_eq(1, methods[0x00]);
    ck_assert_uint_eq(1, methods[0x02]);
    ck_assert_uint_eq(0, methods[0x01]);
    // el byte que sigue al mensaje queda en el buffer
    ck_assert(buffer_can_read(&b));
    ck_assert_uint_eq(0x42, buffer_read(&b));
}
END_TEST

/** el mismo mensaje entregado de a un byte por vez */
START_TEST (test_hello_byte_by_byte) {
    uint8_t methods[256] = { 0 };
    struct hello_parser parser = {
        .data                     = methods,
        .on_authentication_method = on_method,
    };
    hello_parser_init(&parser);
    const uint8_t data[] = { 0x05, 0x01, 0x00 };
    bool errored = false;
    for(unsigned i = 0; i < N(data); i++) {
        uint8_t one[] = { data[i] };
        buffer b; FIXBUF(b, one);
        const enum hello_state st = hello_consume(&b, &parser, &errored);
        ck_assert_uint_eq(i + 1 == N(data), hello_is_done(st, NULL));
    }
    ck_assert(!errored);
    ck_assert_uint_eq(1, methods[0x00]);
}
END_TEST

START_TEST (test_hello_no_methods) {
    struct hello_parser parser = { .on_authentication_method = NULL };
    hello_parser_init(&parser);
    uint8_t data[] = { 0x05, 0x00 };
    buffer b; FIXBUF(b, data);
    bool errored = false;
    ck_assert_uint_eq(hello_done, hello_consume(&b, &parser, &errored));
    ck_assert(!errored);
}
END_TEST

START_TEST (test_hello_unsupported_version) {
    struct hello_parser parser = { .on_authentication_method = NULL };
    hello_parser_init(&parser);
    uint8_t data[] = { 0x04, 0x01, 0x00 };
    buffer b; FIXBUF(b, data);
    bool errored = false;
    const enum hello_state st = hello_consume(&b, &parser, &errored);
    ck_assert(errored);
    ck_assert_uint_eq(hello_error_unsupported_version, st);
}
END_TEST

START_TEST (test_hello_marshall) {
    uint8_t raw[2];
    buffer b;
    buffer_init(&b, N(raw), raw);
    ck_assert_int_eq(2, hello_marshall(&b, SOCKS_HELLO_NO_ACCEPTABLE_METHODS));
    ck_assert_uint_eq(0x05, raw[0]);
    ck_assert_uint_eq(0xFF, raw[1]);
    // sin lugar no escribe
    ck_assert_int_eq(-1, hello_marshall(&b, 0x00));
}
END_TEST

Suite *
suite(void) {
    Suite *s  = suite_create("hello");
    TCase *tc = tcase_create("hello");
    tcase_add_test(tc, test_hello_normal);
    tcase_add_test(tc, test_hello_byte_by_byte);
    tcase_add_test(tc, test_hello_no_methods);
    tcase_add_test(tc, test_hello_unsupported_version);
    tcase_add_test(tc, test_hello_marshall);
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
