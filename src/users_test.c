#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <check.h>

#include "users.h"

static struct users initial[MAX_USERS] = {
    { .name = "ana",  .pass = "clave1" },
    { .name = NULL,   .pass = NULL     },  // los huecos se ignoran
    { .name = "beto", .pass = "clave2" },
};

START_TEST (test_users_validate) {
    users_init(initial, MAX_USERS);
    ck_assert_uint_eq(2, users_count());
    ck_assert(users_validate("ana", "clave1"));
    ck_assert(users_validate("beto", "clave2"));
    ck_assert(!users_validate("ana", "clave2"));
    ck_assert(!users_validate("carla", "clave1"));
    ck_assert(!users_validate("an", "clave1"));
    users_destroy();
}
END_TEST

START_TEST (test_users_list_remove) {
    users_init(initial, MAX_USERS);
    const char *names[USERS_MAX];
    ck_assert_uint_eq(2, users_list(names, USERS_MAX));
    ck_assert_str_eq("ana", names[0]);
    ck_assert_str_eq("beto", names[1]);

    ck_assert_int_eq(USERS_OK, users_remove("ana"));
    ck_assert_int_eq(USERS_NOT_FOUND, users_remove("ana"));
    ck_assert(!users_validate("ana", "clave1"));
    ck_assert(users_validate("beto", "clave2"));
    ck_assert_uint_eq(1, users_count());
    users_destroy();
    ck_assert_uint_eq(0, users_count());
}
END_TEST

START_TEST (test_users_add) {
    users_init(initial, MAX_USERS);
    ck_assert_int_eq(USERS_OK, users_add("carla", "clave3"));
    ck_assert(users_validate("carla", "clave3"));
    ck_assert_uint_eq(3, users_count());

    ck_assert_int_eq(USERS_EXISTS,  users_add("carla", "otra"));
    ck_assert(users_validate("carla", "clave3"));  // no se pisó la clave
    ck_assert_int_eq(USERS_INVALID, users_add("", "x"));
    ck_assert_int_eq(USERS_INVALID, users_add("x", ""));
    ck_assert_int_eq(USERS_INVALID, users_add(NULL, "x"));
    ck_assert_uint_eq(3, users_count());
    users_destroy();
}
END_TEST

/** la tabla guarda copias: cambiar el original no cambia el usuario */
START_TEST (test_users_own_copies) {
    users_init(NULL, 0);
    char name[] = "dani", pass[] = "secreta";
    ck_assert_int_eq(USERS_OK, users_add(name, pass));
    name[0] = 'X';
    pass[0] = 'X';
    ck_assert(users_validate("dani", "secreta"));
    users_destroy();
}
END_TEST

/** RFC 1929: hasta 255 bytes; 256 ya no entra */
START_TEST (test_users_field_length) {
    users_init(NULL, 0);
    char max[USERS_FIELD_MAX + 1], over[USERS_FIELD_MAX + 2];
    memset(max,  'a', USERS_FIELD_MAX);     max[USERS_FIELD_MAX]      = '\0';
    memset(over, 'b', USERS_FIELD_MAX + 1); over[USERS_FIELD_MAX + 1] = '\0';

    ck_assert_int_eq(USERS_OK,      users_add(max, max));
    ck_assert(users_validate(max, max));
    ck_assert_int_eq(USERS_INVALID, users_add(over, "x"));
    ck_assert_int_eq(USERS_INVALID, users_add("x", over));
    users_destroy();
}
END_TEST

START_TEST (test_users_full) {
    users_init(NULL, 0);
    char name[16];
    for(unsigned i = 0; i < USERS_MAX; i++) {
        snprintf(name, sizeof(name), "u%u", i);
        ck_assert_int_eq(USERS_OK, users_add(name, "p"));
    }
    ck_assert_int_eq(USERS_FULL, users_add("uno_mas", "p"));
    // al borrar uno vuelve a haber lugar
    ck_assert_int_eq(USERS_OK, users_remove("u0"));
    ck_assert_int_eq(USERS_OK, users_add("uno_mas", "p"));
    users_destroy();
}
END_TEST

/** borrar del medio no deja huecos y mantiene el orden */
START_TEST (test_users_remove_keeps_order) {
    users_init(NULL, 0);
    users_add("a", "1");
    users_add("b", "2");
    users_add("c", "3");
    ck_assert_int_eq(USERS_OK, users_remove("b"));

    const char *names[USERS_MAX];
    ck_assert_uint_eq(2, users_list(names, USERS_MAX));
    ck_assert_str_eq("a", names[0]);
    ck_assert_str_eq("c", names[1]);
    ck_assert(users_validate("c", "3"));
    users_destroy();
}
END_TEST

Suite *
suite(void) {
    Suite *s  = suite_create("users");
    TCase *tc = tcase_create("users");
    tcase_add_test(tc, test_users_validate);
    tcase_add_test(tc, test_users_list_remove);
    tcase_add_test(tc, test_users_add);
    tcase_add_test(tc, test_users_own_copies);
    tcase_add_test(tc, test_users_field_length);
    tcase_add_test(tc, test_users_full);
    tcase_add_test(tc, test_users_remove_keeps_order);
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
