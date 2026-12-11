/**
 * admin_parse.c - parseo de los argumentos de los comandos
 */
#include <stdbool.h>
#include <string.h>

#include "admin_parse.h"

//PARSEO
char *
admin_next_word(char **args) {
    char *word  = *args;
    char *space = strchr(word, ' ');
    if(space == NULL) {
        *args = word + strlen(word);
    } else {
        *space = '\0';
        *args  = space + 1;
    }
    return word;
}
//PARSEO
/** true si `s' son solo dígitos (al menos uno) y no pasa de `max' */
bool
admin_parse_number(const char *s, const unsigned long long max,
                   unsigned long long *out) {
    if(*s == '\0') {
        return false;
    }
    unsigned long long v = 0;
    for(; *s != '\0'; s++) {
        if(*s < '0' || *s > '9') {
            return false;
        }
        const unsigned d = (unsigned) (*s - '0');
        if(d > max || v > (max - d) / 10) {
            return false;               // se pasaría de max
        }
        v = v * 10 + d;
    }
    *out = v;
    return true;
}
