/**
 * users.c - usuarios habilitados (ver users.h)
 *
 * Tabla fija de USERS_MAX lugares. Los usuarios ocupan los primeros `count'
 * lugares, en el orden en que se agregaron; al borrar se corren los que
 * siguen para no dejar huecos y mantener el orden del listado.
 */
#include <stdio.h>
#include <string.h>

#include "users.h"

struct user {
    char name[USERS_FIELD_MAX + 1];
    char pass[USERS_FIELD_MAX + 1];
};

static struct user table[USERS_MAX];
static size_t      count = 0;

/** true si `s' tiene entre 1 y USERS_FIELD_MAX bytes */
static bool
valid_field(const char *s) {
    if(s == NULL) {
        return false;
    }
    const size_t n = strnlen(s, USERS_FIELD_MAX + 1);
    return n >= 1 && n <= USERS_FIELD_MAX;
}

/** posición de `name' en la tabla, o -1 si no está */
static long
find(const char *name) {
    for(size_t i = 0; i < count; i++) {
        if(strcmp(table[i].name, name) == 0) {
            return (long) i;
        }
    }
    return -1;
}

void
users_init(const struct users *list, const size_t n) {
    users_destroy();
    for(size_t i = 0; i < n; i++) {
        if(list[i].name == NULL) {
            continue;  // hueco del arreglo de parse_args
        }
        const enum users_status st = users_add(list[i].name, list[i].pass);
        if(st == USERS_EXISTS) {
            fprintf(stderr, "usuario repetido en -u, se ignora: %s\n",
                    list[i].name);
        } else if(st != USERS_OK) {
            fprintf(stderr, "usuario inválido en -u, se ignora: %s\n",
                    list[i].name);
        }
    }
}

bool
users_validate(const char *name, const char *pass) {
    if(name == NULL || pass == NULL) {
        return false;
    }
    const long i = find(name);
    return i >= 0 && strcmp(table[i].pass, pass) == 0;
}

enum users_status
users_add(const char *name, const char *pass) {
    if(!valid_field(name) || !valid_field(pass)) {
        return USERS_INVALID;
    }
    if(find(name) >= 0) {
        return USERS_EXISTS;
    }
    if(count == USERS_MAX) {
        return USERS_FULL;
    }
    // valid_field garantiza que entran con su '\0'
    strcpy(table[count].name, name);
    strcpy(table[count].pass, pass);
    count++;
    return USERS_OK;
}

enum users_status
users_remove(const char *name) {
    if(name == NULL) {
        return USERS_NOT_FOUND;
    }
    const long i = find(name);
    if(i < 0) {
        return USERS_NOT_FOUND;
    }
    // correr los que siguen un lugar hacia adelante
    memmove(&table[i], &table[i + 1], (count - (size_t) i - 1) * sizeof(table[0]));
    count--;
    // no dejar la clave del último lugar en memoria
    memset(&table[count], 0, sizeof(table[count]));
    return USERS_OK;
}

size_t
users_count(void) {
    return count;
}

size_t
users_list(const char **names, const size_t max) {
    size_t i;
    for(i = 0; i < count && i < max; i++) {
        names[i] = table[i].name;
    }
    return i;
}

void
users_destroy(void) {
    // borra también las claves de memoria
    memset(table, 0, sizeof(table));
    count = 0;
}
