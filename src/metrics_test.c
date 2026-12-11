#include <stdlib.h>
#include <check.h>

#include "metrics.h"

START_TEST (test_metrics_counters) {
    struct metrics m;
    metrics_init();
    metrics_connection_opened();
    metrics_connection_opened();
    metrics_connection_closed();
    metrics_add_bytes(METRICS_TO_ORIGIN, 10);
    metrics_add_bytes(METRICS_TO_CLIENT, 1000);
    metrics_add_bytes(METRICS_TO_CLIENT, 24);
    metrics_reply(0x00);
    metrics_reply(0x05);
    metrics_reply(0x05);
    metrics_reply(0x42);
    metrics_log_line_dropped();
    metrics_get(&m);

    ck_assert_uint_eq(2, m.historic_connections);
    ck_assert_uint_eq(1, m.current_connections);
    ck_assert_uint_eq(10, m.bytes_to_origin);
    ck_assert_uint_eq(1024, m.bytes_to_client);
    ck_assert_uint_eq(1, m.replies[0x00]);
    ck_assert_uint_eq(2, m.replies[0x05]);
    ck_assert_uint_eq(1, m.replies_other);
    ck_assert_uint_eq(1, m.log_lines_dropped);

    // cerrar de más no deja el contador negativo
    metrics_connection_closed();
    metrics_connection_closed();
    metrics_get(&m);
    ck_assert_uint_eq(0, m.current_connections);
}
END_TEST

Suite *
suite(void) {
    Suite *s  = suite_create("metrics");
    TCase *tc = tcase_create("metrics");
    tcase_add_test(tc, test_metrics_counters);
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
