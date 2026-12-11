#ifndef USERS_H_Hn4kPq8sWz1xLc6vRt0mYj3bGf7d
#define USERS_H_Hn4kPq8sWz1xLc6vRt0mYj3bGf7d

/**
 * users.h - usuarios habilitados para usar el proxy (RFC 1929)
 *
 * La tabla arranca con los usuarios de -u y el protocolo de administración
 * puede agregar, borrar y listar en tiempo de ejecución. Solo se usa desde
 * el hilo del selector, por eso no tiene locks.
 *
 * Decisión: tabla de tamaño fijo con copias propias de nombre y clave (sin
 * malloc). Ocupa USERS_MAX * 2 * (USERS_FIELD_MAX + 1) bytes, unos 50 KB,
 * a cambio de no poder tener fugas ni punteros colgados, y de que el alta
 * no falle por falta de memoria.
 */
#include <stdbool.h>
#include <stddef.h>

#include "args.h"

/**
 * tope de usuarios de la tabla (los de -u más los que se agreguen por
 * administración). -u admite hasta MAX_USERS, que es menor.
 */
#define USERS_MAX       100

/** RFC 1929: usuario y clave tienen entre 1 y 255 bytes */
#define USERS_FIELD_MAX 255

enum users_status {
    USERS_OK = 0,
    /** ya existe un usuario con ese nombre */
    USERS_EXISTS,
    /** no existe un usuario con ese nombre */
    USERS_NOT_FOUND,
    /** se llegó a USERS_MAX */
    USERS_FULL,
    /** nombre o clave vacíos o de más de USERS_FIELD_MAX bytes */
    USERS_INVALID,
};

/**
 * Carga los usuarios iniciales. `list' tiene `n' posiciones; las que tienen
 * name == NULL se ignoran (así viene el arreglo de parse_args).
 */
void
users_init(const struct users *list, size_t n);

/** true si existe el usuario y la clave coincide */
bool
users_validate(const char *name, const char *pass);

/** agrega un usuario */
enum users_status
users_add(const char *name, const char *pass);

/** borra un usuario */
enum users_status
users_remove(const char *name);

/** cantidad de usuarios cargados */
size_t
users_count(void);

/**
 * Copia en `names' hasta `max' nombres de usuario y retorna cuántos copió.
 * Los punteros son válidos hasta la próxima alta o baja.
 */
size_t
users_list(const char **names, size_t max);

/** libera la tabla. Llamar al terminar. */
void
users_destroy(void);

#endif
