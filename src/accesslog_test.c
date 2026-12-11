#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <check.h>

#include <arpa/inet.h>
#include <netinet/in.h>

#include "accesslog.h"
#include "metrics.h"
#include "selector.h"

/** 2026-11-26T19:22:03Z */
#define WHEN 1795720923

/** crea un selector y empieza a registrar en `fd' */
static fd_selector
log_start(const int fd) {
    const struct selector_init conf = {
        .signal         = SIGALRM,
        .select_timeout = { .tv_sec = 1, .tv_nsec = 0 },
    };
    ck_assert_int_eq(0, selector_init(&conf));
    fd_selector s = selector_new(16);
    ck_assert_ptr_nonnull(s);
    ck_assert_int_eq(SELECTOR_SUCCESS, accesslog_init(s, fd));
    return s;
}

/** cierra como main.c: primero el selector, después el registro */
static void
log_end(fd_selector s) {
    selector_destroy(s);
    accesslog_close();
    selector_close();
}

/** registra `r' en un archivo temporal y deja la línea escrita en `line' */
static void
register_one(const struct access_record *r, char *line, const size_t size) {
    FILE *out = tmpfile();
    ck_assert_ptr_nonnull(out);
    fd_selector s = log_start(fileno(out));
    accesslog_register(r);
    log_end(s);

    rewind(out);
    ck_assert_ptr_nonnull(fgets(line, (int) size, out));
    fclose(out);
}

static struct sockaddr_in
ipv4_client(void) {
    struct sockaddr_in client = {
        .sin_family = AF_INET,
        .sin_port   = htons(53422),
    };
    inet_pton(AF_INET, "127.0.0.1", &client.sin_addr);
    return client;
}

START_TEST (test_accesslog_line) {
    const struct sockaddr_in client = ipv4_client();
    const struct access_record r = {
        .when            = WHEN,
        .username        = NULL,
        .client          = (const struct sockaddr *) &client,
        .dest_host       = "1.1.1.1",
        .dest_port       = 80,
        .status          = 0,
        .bytes_to_origin = 78,
        .bytes_to_client = 1048893,
    };
    char line[256] = { 0 };
    register_one(&r, line, sizeof(line));
    ck_assert_str_eq("2026-11-26T19:22:03Z\t-\tA\t127.0.0.1\t53422\t1.1.1.1\t80\t0\t78\t1048893\n", line);
}
END_TEST

/** registra una conexión desde `ip' (IPv6) y devuelve la línea en `line' */
static void
register_from_ipv6(const char *ip, char *line, const size_t size) {
    struct sockaddr_in6 client = {
        .sin6_family = AF_INET6,
        .sin6_port   = htons(53422),
    };
    ck_assert_int_eq(1, inet_pton(AF_INET6, ip, &client.sin6_addr));

    const struct access_record r = {
        .when      = WHEN,
        .username  = "ana",
        .client    = (struct sockaddr *) &client,
        .dest_host = "example.com",
        .dest_port = 443,
        .status    = 0,
    };
    register_one(&r, line, size);
}

START_TEST (test_accesslog_ipv6) {
    char line[256] = { 0 };
    register_from_ipv6("2001:db8::1", line, sizeof(line));
    ck_assert_str_eq("2026-11-26T19:22:03Z\tana\tA\t2001:db8::1\t53422\texample.com\t443\t0\t0\t0\n", line);
}
END_TEST

/** un cliente IPv4 que entró por el socket dual stack se muestra como IPv4 */
START_TEST (test_accesslog_ipv4_mapped) {
    char line[256] = { 0 };
    register_from_ipv6("::ffff:192.0.2.7", line, sizeof(line));
    ck_assert_str_eq("2026-11-26T19:22:03Z\tana\tA\t192.0.2.7\t53422\texample.com\t443\t0\t0\t0\n", line);
}
END_TEST

/** autenticación fallida: línea F, sin destino ni status */
START_TEST (test_accesslog_auth_failed) {
    const struct sockaddr_in client = ipv4_client();
    const struct access_record r = {
        .type     = ACCESS_AUTH_FAILED,
        .when     = WHEN,
        .username = "ana",
        .client   = (const struct sockaddr *) &client,
    };
    char line[256] = { 0 };
    register_one(&r, line, sizeof(line));
    ck_assert_str_eq("2026-11-26T19:22:03Z\tana\tF\t127.0.0.1\t53422\t-\t-\t-\t0\t0\n", line);
}
END_TEST

/** un tab o un fin de línea del cliente no puede inventar campos ni líneas */
START_TEST (test_accesslog_escape) {
    const struct sockaddr_in client = ipv4_client();
    const struct access_record r = {
        .when      = WHEN,
        .username  = "a\tb",
        .client    = (const struct sockaddr *) &client,
        .dest_host = "x\ny\\z",
        .dest_port = 80,
    };
    char line[256] = { 0 };
    register_one(&r, line, sizeof(line));
    ck_assert_str_eq("2026-11-26T19:22:03Z\ta\\x09b\tA\t127.0.0.1\t53422\tx\\x0ay\\x5cz\t80\t0\t0\t0\n", line);
}
END_TEST

/** la línea se escribe recién cuando el selector avisa que se puede */
START_TEST (test_accesslog_written_by_selector) {
    int p[2];
    ck_assert_int_eq(0, pipe(p));
    ck_assert_int_ne(-1, fcntl(p[0], F_SETFL, O_NONBLOCK));
    fd_selector s = log_start(p[1]);

    const struct sockaddr_in client = ipv4_client();
    const struct access_record r = {
        .when      = WHEN,
        .client    = (const struct sockaddr *) &client,
        .dest_host = "1.1.1.1",
        .dest_port = 80,
    };
    accesslog_register(&r);

    // todavía no se escribió nada: register no hace E/S
    char line[256] = { 0 };
    const ssize_t n   = read(p[0], line, sizeof(line));
    const int     err = errno;   // los ck_assert pueden cambiar errno
    ck_assert_int_eq(-1, n);
    ck_assert_int_eq(EAGAIN, err);

    ck_assert_int_eq(SELECTOR_SUCCESS, selector_select(s));
    ck_assert_int_gt(read(p[0], line, sizeof(line) - 1), 0);
    ck_assert_str_eq("2026-11-26T19:22:03Z\t-\tA\t127.0.0.1\t53422\t1.1.1.1\t80\t0\t0\t0\n", line);

    log_end(s);
    close(p[0]);
    close(p[1]);
}
END_TEST

/** con el buffer lleno las líneas se descartan y se cuentan, no se bloquea */
START_TEST (test_accesslog_full_buffer) {
    FILE *out = tmpfile();
    ck_assert_ptr_nonnull(out);
    metrics_init();
    fd_selector s = log_start(fileno(out));

    const struct sockaddr_in client = ipv4_client();
    const struct access_record r = {
        .when      = WHEN,
        .client    = (const struct sockaddr *) &client,
        .dest_host = "1.1.1.1",
        .dest_port = 80,
    };
    const size_t len  = strlen("2026-11-26T19:22:03Z\t-\tA\t127.0.0.1\t53422\t1.1.1.1\t80\t0\t0\t0\n");
    const size_t kept = ACCESSLOG_BUFFER_SIZE / len;
    const size_t sent = 2 * kept + 5;
    // sin selector_select en el medio, nada se escribe y el buffer se llena
    for(size_t i = 0; i < sent; i++) {
        accesslog_register(&r);
    }
    struct metrics m;
    metrics_get(&m);
    ck_assert_uint_eq(sent - kept, m.log_lines_dropped);

    // al cerrar se escribe lo que había entrado
    log_end(s);
    rewind(out);
    char   line[256];
    size_t lines = 0;
    while(fgets(line, sizeof(line), out) != NULL) {
        lines++;
    }
    ck_assert_uint_eq(kept, lines);
    fclose(out);
}
END_TEST

/** si la salida se rompe (nadie lee el pipe), se cuenta lo que se pierde */
START_TEST (test_accesslog_broken_output) {
    signal(SIGPIPE, SIG_IGN);   // como main.c: write devuelve EPIPE
    int p[2];
    ck_assert_int_eq(0, pipe(p));
    close(p[0]);
    metrics_init();
    fd_selector s = log_start(p[1]);

    const struct sockaddr_in client = ipv4_client();
    const struct access_record r = {
        .when      = WHEN,
        .client    = (const struct sockaddr *) &client,
        .dest_host = "1.1.1.1",
        .dest_port = 80,
    };
    accesslog_register(&r);
    accesslog_register(&r);
    ck_assert_int_eq(SELECTOR_SUCCESS, selector_select(s));  // EPIPE
    accesslog_register(&r);

    struct metrics m;
    metrics_get(&m);
    ck_assert_uint_eq(3, m.log_lines_dropped);

    log_end(s);
    close(p[1]);
}
END_TEST

Suite *
suite(void) {
    Suite *s  = suite_create("accesslog");
    TCase *tc = tcase_create("accesslog");
    tcase_add_test(tc, test_accesslog_line);
    tcase_add_test(tc, test_accesslog_ipv6);
    tcase_add_test(tc, test_accesslog_ipv4_mapped);
    tcase_add_test(tc, test_accesslog_auth_failed);
    tcase_add_test(tc, test_accesslog_escape);
    tcase_add_test(tc, test_accesslog_written_by_selector);
    tcase_add_test(tc, test_accesslog_full_buffer);
    tcase_add_test(tc, test_accesslog_broken_output);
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
