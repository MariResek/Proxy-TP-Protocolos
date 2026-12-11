/**
 * admin_auth.c - credenciales del administrador (-a)
 */
#include <stdbool.h>
#include <string.h>

#include "admin.h"
#include "admin_auth.h"

// Credenciales de -a, copiadas para no depender de argv
static char admin_user[ADMIN_CREDENTIAL_MAX + 1];
static char admin_pass[ADMIN_CREDENTIAL_MAX + 1];
//false sin -a: ningún AUTH puede ser correcto 
static bool admin_configured = false;


// Inicializa las credenciales de -a. 
bool admin_init(const char *user, const char *pass) {
    admin_configured = false;
    if(user == NULL || pass == NULL) {
        return true;                    // sin -a: válido, pero nadie entra
    }

    const size_t ulen = strlen(user);
    const size_t plen = strlen(pass);
    if(ulen == 0 || plen == 0 || ulen > ADMIN_CREDENTIAL_MAX || plen > ADMIN_CREDENTIAL_MAX) {
        return false;
    }
    // AUTH corta el usuario en el primer espacio; la clave sí puede tenerlos
    if(strchr(user, ' ') != NULL) {
        return false;
    }
    memcpy(admin_user, user, ulen + 1);  
    memcpy(admin_pass, pass, plen + 1);
    admin_configured = true;
    return true;
}


bool
admin_credentials_ok(const char *user, const char *pass) {
    return admin_configured && strcmp(user, admin_user) == 0 && strcmp(pass, admin_pass) == 0;
}
