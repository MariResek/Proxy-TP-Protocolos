#ifndef ADMIN_AUTH_H
#define ADMIN_AUTH_H

/**
 * admin_auth.h - credenciales del administrador (-a)
 *
 * admin_init, que las carga, está declarada en admin.h (API pública).
 */
#include <stdbool.h>

// true si user y pass son las credenciales de -a (false si no hay -a) 
bool
admin_credentials_ok(const char *user, const char *pass);

#endif
