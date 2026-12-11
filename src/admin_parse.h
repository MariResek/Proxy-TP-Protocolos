#ifndef ADMIN_PARSE_H
#define ADMIN_PARSE_H

/**
 * admin_parse.h - parseo de los argumentos de los comandos
 */
#include <stdbool.h>

/**
 * Corta la primera palabra de *args (hasta el primer espacio, que se pisa
 * con '\0') y deja *args apuntando a lo que sigue.
 */
char *
admin_next_word(char **args);

/** parsea un número decimal sin signo en `out'; false si no es válido */
bool
admin_parse_number(const char *s, unsigned long long max,
                   unsigned long long *out);

#endif
