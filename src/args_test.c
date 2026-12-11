#include <stdlib.h>
#include <string.h>
#include <check.h>

// incluye el .c para probar user(), que es static (ver Makefile)
#include "args.c"

/* user() modifica el string en el lugar: hace falta una copia escribible */
#define PARSE(literal, u)                                   \
    char buf[] = literal;                                   \
    struct users u = { 0 };                                 \
    user(buf, &u)

START_TEST (test_user_plain) {
    PARSE("admin:clave", u);
    ck_assert_str_eq("admin", u.name);
    ck_assert_str_eq("clave", u.pass);
}
END_TEST

/* el nombre termina en el primer ':' sin escapar; la clave va tal cual */
START_TEST (test_user_colon_in_password) {
    PARSE("admin:cla:ve", u);
    ck_assert_str_eq("admin", u.name);
    ck_assert_str_eq("cla:ve", u.pass);
}
END_TEST

START_TEST (test_user_escaped_colon) {
    PARSE("ad\\:min:clave", u);
    ck_assert_str_eq("ad:min", u.name);
    ck_assert_str_eq("clave", u.pass);
}
END_TEST

START_TEST (test_user_escaped_colons_both_sides) {
    PARSE("\\:a\\:\\::x:y", u);
    ck_assert_str_eq(":a::", u.name);
    ck_assert_str_eq("x:y", u.pass);
}
END_TEST

/* "\\" es una barra en el nombre, y el ':' que sigue ya separa */
START_TEST (test_user_escaped_backslash) {
    PARSE("dom\\\\user:clave", u);
    ck_assert_str_eq("dom\\user", u.name);
    ck_assert_str_eq("clave", u.pass);
}
END_TEST

START_TEST (test_user_backslash_in_password_is_literal) {
    PARSE("admin:c\\:l\\ave", u);
    ck_assert_str_eq("admin", u.name);
    ck_assert_str_eq("c\\:l\\ave", u.pass);
}
END_TEST

/* nombre o clave vacíos se aceptan acá; los valida quien los usa */
START_TEST (test_user_empty_fields) {
    PARSE(":", u);
    ck_assert_str_eq("", u.name);
    ck_assert_str_eq("", u.pass);
}
END_TEST

/* los que siguen terminan el proceso con exit(1) */

START_TEST (test_user_no_colon) {
    PARSE("admin", u);
}
END_TEST

/* el único ':' está escapado: no hay separador */
START_TEST (test_user_only_escaped_colon) {
    PARSE("ad\\:min", u);
}
END_TEST

START_TEST (test_user_invalid_escape) {
    PARSE("ad\\min:clave", u);
}
END_TEST

/* barra al final del string: escape incompleto */
START_TEST (test_user_trailing_backslash) {
    PARSE("admin\\", u);
}
END_TEST

START_TEST (test_parse_args_admin) {
    char  prog[] = "socks5d";
    char  opt[]  = "-a";
    char  val[]  = "ad\\:min:cla:ve";
    char *argv[] = { prog, opt, val, NULL };
    struct socks5args args;

    parse_args(3, argv, &args);
    ck_assert_str_eq("ad:min", args.admin.name);
    ck_assert_str_eq("cla:ve", args.admin.pass);
    ck_assert_ptr_null(args.users[0].name);
}
END_TEST

START_TEST (test_parse_args_no_admin) {
    char  prog[] = "socks5d";
    char *argv[] = { prog, NULL };
    struct socks5args args;

    parse_args(1, argv, &args);
    ck_assert_ptr_null(args.admin.name);
    ck_assert_ptr_null(args.admin.pass);
}
END_TEST

Suite * suite(void) {
    Suite *s  = suite_create("args");
    TCase *tc = tcase_create("args");
    tcase_add_test(tc, test_user_plain);
    tcase_add_test(tc, test_user_colon_in_password);
    tcase_add_test(tc, test_user_escaped_colon);
    tcase_add_test(tc, test_user_escaped_colons_both_sides);
    tcase_add_test(tc, test_user_escaped_backslash);
    tcase_add_test(tc, test_user_backslash_in_password_is_literal);
    tcase_add_test(tc, test_user_empty_fields);
    tcase_add_exit_test(tc, test_user_no_colon, 1);
    tcase_add_exit_test(tc, test_user_only_escaped_colon, 1);
    tcase_add_exit_test(tc, test_user_invalid_escape, 1);
    tcase_add_exit_test(tc, test_user_trailing_backslash, 1);
    tcase_add_test(tc, test_parse_args_admin);
    tcase_add_test(tc, test_parse_args_no_admin);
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
