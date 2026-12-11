#include <stdlib.h>
#include <check.h>

#include "config.h"

START_TEST (test_config_defaults_and_bounds) {
    config_init();
    ck_assert_uint_eq(CONFIG_DEFAULT_BUFFER_SIZE, config_get()->buffer_size);
    ck_assert_uint_eq(CONFIG_DEFAULT_CONNECT_TIMEOUT_S, config_get()->connect_timeout_s);
    ck_assert_uint_eq(CONFIG_DEFAULT_IDLE_TIMEOUT_S, config_get()->idle_timeout_s);

    ck_assert(config_set_buffer_size(16 * 1024));
    ck_assert_uint_eq(16 * 1024, config_get()->buffer_size);
    ck_assert(!config_set_buffer_size(CONFIG_MIN_BUFFER_SIZE - 1));
    ck_assert(!config_set_buffer_size(CONFIG_MAX_BUFFER_SIZE + 1));
    ck_assert_uint_eq(16 * 1024, config_get()->buffer_size);

    ck_assert(config_set_connect_timeout(3));
    ck_assert_uint_eq(3, config_get()->connect_timeout_s);
    // 0 se rechaza y el valor anterior queda
    ck_assert(!config_set_connect_timeout(0));
    ck_assert_uint_eq(3, config_get()->connect_timeout_s);

    ck_assert(config_set_idle_timeout(30));
    ck_assert_uint_eq(30, config_get()->idle_timeout_s);
    // 0 desactiva el timeout de inactividad
    ck_assert(config_set_idle_timeout(0));
    ck_assert_uint_eq(0, config_get()->idle_timeout_s);
}
END_TEST

START_TEST (test_config_handshake_timeout) {
    config_init();
    ck_assert_uint_eq(CONFIG_DEFAULT_HANDSHAKE_TIMEOUT_S,
                      config_get()->handshake_timeout_s);
    ck_assert(config_set_handshake_timeout(3));
    ck_assert_uint_eq(3, config_get()->handshake_timeout_s);
    // 0 lo desactiva
    ck_assert(config_set_handshake_timeout(0));
    ck_assert_uint_eq(0, config_get()->handshake_timeout_s);
}
END_TEST

Suite *
suite(void) {
    Suite *s  = suite_create("config");
    TCase *tc = tcase_create("config");
    tcase_add_test(tc, test_config_defaults_and_bounds);
    tcase_add_test(tc, test_config_handshake_timeout);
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
