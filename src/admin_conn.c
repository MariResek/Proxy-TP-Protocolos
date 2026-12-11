/**
 * admin_conn.c - reloj y contador de conexiones de administración
 *
 * El contador es static: el resto de los módulos lo consulta y lo modifica
 * solo a través de admin_conn_count, admin_conn_count_inc y
 * admin_conn_count_dec.
 */
#include <time.h>

#include "admin_conn.h"

_Static_assert(ADMIN_WRITE_MAX >= 4096,
               "el buffer de salida tiene que alcanzar para STATS y GET CONFIG");

//Conexiones admin activas
static unsigned admin_count = 0;

//TIME
//Segundos de Clock_monotic 
time_t admin_clock(void) {
    struct timespec ts;
    if(clock_gettime(CLOCK_MONOTONIC, &ts) == -1) {
        return 0;
    }
    return ts.tv_sec;
}

unsigned
admin_conn_count(void) {
    return admin_count;
}

void
admin_conn_count_inc(void) {
    admin_count++;
}

void
admin_conn_count_dec(void) {
    admin_count--;
}
