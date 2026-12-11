#include <errno.h>
#include <signal.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <check.h>

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

#include "admin.h"
#include "config.h"
#include "metrics.h"
#include "selector.h"
#include "users.h"

#define ADMIN_USER "admin"
#define ADMIN_PASS "s3cret"

/* socket pasivo en localhost (puerto libre) y un cliente conectado, sin accept */
static void listen_connect(int *server, int *client ){
    *server  = socket(AF_INET, SOCK_STREAM, 0);
    ck_assert_int_ge(*server, 0);
    //puerto 0: el sistema elige uno libre
    struct sockaddr_in addr = { .sin_family = AF_INET, .sin_port = 0 };
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    ck_assert_int_eq(0, bind(*server, (struct sockaddr *) &addr, sizeof(addr)));
    ck_assert_int_eq(0, listen(*server, 1));
    socklen_t len= sizeof(addr);
    //averiguar qué puerto quedó
    ck_assert_int_eq(0, getsockname(*server, (struct sockaddr *) &addr, &len));

    *client = socket(AF_INET, SOCK_STREAM, 0);
    ck_assert_int_eq(0, connect(*client, (struct sockaddr *) &addr, sizeof(addr)));

}

START_TEST (test_admin_reg_fail_close){
    int server, client;
    listen_connect(&server, &client);

    //como si el selector avisara que key->fd es legible
    struct selector_key key = {.s = NULL, .fd = server, .data = NULL };

    admin_passive_accept(&key);

    char c;
    //sin selector no puede registrarla: la cierra y el cliente ve EOF
    ck_assert_int_eq(0, recv(client, &c, 1, 0));
    close(client);
    close(server);
}
END_TEST

/* selector real como el de main.c; timeout corto para no colgar un test */
static fd_selector new_selector(void) {
    const struct selector_init conf = {
        .signal         = SIGALRM,
        .select_timeout = { .tv_sec = 1, .tv_nsec = 0 },
    };
    ck_assert_int_eq(SELECTOR_SUCCESS, selector_init(&conf));
    fd_selector s = selector_new(1024);
    ck_assert_ptr_nonnull(s);
    return s;
}

/** con un selector real, la conexión queda abierta y se libera al desregistrarla */
START_TEST (test_admin_keeps_connection_open) {
    int server, client;
    listen_connect(&server, &client);

    fd_selector s = new_selector();
    struct selector_key key = { .s = s, .fd = server, .data = NULL };
    admin_passive_accept(&key);

    // sigue abierta: sin vuelta del selector el saludo no salió, y no hay EOF
    char c;
    errno = 0;
    ck_assert_int_eq(-1, recv(client, &c, 1, MSG_DONTWAIT));
    ck_assert(errno == EAGAIN || errno == EWOULDBLOCK);

    // desregistrar pasa por admin_close (close + free): ahora sí hay EOF
    selector_destroy(s);
    ck_assert_int_eq(0, recv(client, &c, 1, 0));

    selector_close();
    close(client);
    close(server);
}
END_TEST

/* ------------------------------------------------------------------------
 * Autenticación (-a) y límite de intentos
 * ---------------------------------------------------------------------- */

/* una conexión de administración aceptada y registrada en un selector real */
struct session {
    fd_selector s;
    int         server;
    int         client;
};

static void expect(struct session *ss, const char *cmd, const char *code);

/* abre la sesión y se come el saludo 220 (sección 3) */
static void session_open(struct session *ss) {
    // estado global conocido (sin esto config queda en 0)
    config_init();
    metrics_init();
    users_init(NULL, 0);

    listen_connect(&ss->server, &ss->client);
    ss->s = new_selector();
    struct selector_key key = { .s = ss->s, .fd = ss->server, .data = NULL };
    admin_passive_accept(&key);
    expect(ss, NULL, "220 ");
}

static void session_close(struct session *ss) {
    selector_destroy(ss->s);
    selector_close();
    close(ss->client);
    close(ss->server);
}

static void send_str(struct session *ss, const char *str) {
    const ssize_t len = (ssize_t) strlen(str);
    ck_assert_int_eq(len, send(ss->client, str, (size_t) len, 0));
}

/**
 * Corre el selector hasta recibir una línea y la deja en `out' sin CR LF.
 * Lee de a un byte para no comerse la respuesta siguiente.
 */
static void read_reply(struct session *ss, char *out, size_t max) {
    size_t len = 0;
    for(int rounds = 0; rounds < 50; ) {
        char          c;
        const ssize_t n = recv(ss->client, &c, 1, MSG_DONTWAIT);
        if(n == 1) {
            ck_assert_uint_lt(len, max - 1);
            out[len++] = c;
            if(len >= 2 && out[len - 2] == '\r' && out[len - 1] == '\n') {
                out[len - 2] = '\0';
                return;
            }
            continue;
        }
        ck_assert_msg(n == -1, "EOF antes de terminar la respuesta");
        ck_assert_int_eq(SELECTOR_SUCCESS, selector_select(ss->s));
        rounds++;
    }
    ck_abort_msg("no llegó respuesta");
}

/* manda una línea y verifica que la respuesta empiece con `code' */
static void expect(struct session *ss, const char *cmd, const char *code) {
    char reply[256];
    if(cmd != NULL) {
        send_str(ss, cmd);
    }
    read_reply(ss, reply, sizeof(reply));
    ck_assert_msg(strncmp(reply, code, strlen(code)) == 0,
                  "para '%s' se esperaba %s y llegó '%s'", cmd, code, reply);
}

/* corre el selector hasta que el servidor cierra la conexión */
static void expect_eof(struct session *ss) {
    for(int rounds = 0; rounds < 50; rounds++) {
        char          c;
        const ssize_t n = recv(ss->client, &c, 1, MSG_DONTWAIT);
        if(n == 0) {
            return;
        }
        ck_assert_msg(n == -1, "llegaron datos en vez de EOF");
        ck_assert_int_eq(SELECTOR_SUCCESS, selector_select(ss->s));
    }
    ck_abort_msg("el servidor no cerró la conexión");
}

/* alcanza para la línea más larga de USERS (1026 bytes) */
#define LINE_LEN 1100

/* lee una respuesta entera (sección 4.3); guarda hasta `max' líneas y
 * retorna cuántas llegaron */
static size_t read_response(struct session *ss, char (*lines)[LINE_LEN], size_t max) {
    char   line[LINE_LEN];
    size_t count = 0;
    while(true) {
        read_reply(ss, line, sizeof(line));
        ck_assert_msg(strlen(line) >= 4, "línea de respuesta corta: '%s'", line);
        if(count < max) {
            strcpy(lines[count], line);
        }
        count++;
        if(line[3] == ' ') {
            return count;
        }
        ck_assert_msg(line[3] == '-', "falta '-' o ' ' después del código: '%s'", line);
    }
}

/* true si alguna de las `n' líneas es exactamente `want' */
static bool has_line(char (*lines)[LINE_LEN], size_t n, const char *want) {
    for(size_t i = 0; i < n; i++) {
        if(strcmp(lines[i], want) == 0) {
            return true;
        }
    }
    return false;
}

/* otro cliente conectado al mismo socket pasivo, ya aceptado por admin */
static int session_add_client(struct session *ss) {
    struct sockaddr_in addr;
    socklen_t          len = sizeof(addr);
    ck_assert_int_eq(0, getsockname(ss->server, (struct sockaddr *) &addr, &len));
    const int client = socket(AF_INET, SOCK_STREAM, 0);
    ck_assert_int_eq(0, connect(client, (struct sockaddr *) &addr, sizeof(addr)));
    struct selector_key key = { .s = ss->s, .fd = ss->server, .data = NULL };
    admin_passive_accept(&key);

    struct session tmp = *ss;
    tmp.client = client;
    expect(&tmp, NULL, "220 ");                 // el saludo
    return client;
}

/* el mismo reloj que usa admin.c para los plazos */
static time_t mono_now(void) {
    struct timespec ts;
    ck_assert_int_eq(0, clock_gettime(CLOCK_MONOTONIC, &ts));
    return ts.tv_sec;
}

START_TEST (test_admin_auth_ok) {
    ck_assert(admin_init(ADMIN_USER, ADMIN_PASS));
    struct session ss;
    session_open(&ss);

    char lines[32][LINE_LEN];
    expect(&ss, "AUTH admin s3cret\r\n", "235");
    // ya autenticado: los comandos de administración responden
    send_str(&ss, "STATS\r\n");
    read_response(&ss, lines, 32);
    ck_assert_str_eq("250-historic_connections 0", lines[0]);
    expect(&ss, "AUTH admin s3cret\r\n", "503");
    expect(&ss, "QUIT\r\n", "221");
    expect_eof(&ss);

    session_close(&ss);
}
END_TEST

START_TEST (test_admin_requires_auth) {
    ck_assert(admin_init(ADMIN_USER, ADMIN_PASS));
    struct session ss;
    session_open(&ss);

    expect(&ss, "STATS\r\n", "530");
    expect(&ss, "users\r\n", "530");
    expect(&ss, "\r\n", "500");                 // línea vacía: comando desconocido
    expect(&ss, "AUTH admin s3cret\r\n", "235");

    session_close(&ss);
}
END_TEST

/* el tercer AUTH incorrecto responde 421 y cierra */
START_TEST (test_admin_auth_limit) {
    ck_assert(admin_init(ADMIN_USER, ADMIN_PASS));
    struct session ss;
    session_open(&ss);

    expect(&ss, "AUTH admin mal\r\n", "535");
    expect(&ss, "AUTH otro s3cret\r\n", "535");
    expect(&ss, "AUTH admin S3CRET\r\n", "421");
    expect_eof(&ss);

    session_close(&ss);
}
END_TEST

/* después de dos fallos todavía se puede entrar con la clave correcta */
START_TEST (test_admin_auth_ok_after_failures) {
    ck_assert(admin_init(ADMIN_USER, ADMIN_PASS));
    struct session ss;
    session_open(&ss);

    expect(&ss, "AUTH admin mal\r\n", "535");
    expect(&ss, "AUTH admin mal\r\n", "535");
    expect(&ss, "AUTH admin s3cret\r\n", "235");

    session_close(&ss);
}
END_TEST

/* los errores de sintaxis no cuentan como intento */
START_TEST (test_admin_syntax_errors_dont_count) {
    ck_assert(admin_init(ADMIN_USER, ADMIN_PASS));
    struct session ss;
    session_open(&ss);

    expect(&ss, "AUTH\r\n", "501");
    expect(&ss, "AUTH admin\r\n", "501");
    expect(&ss, "AUTH admin \r\n", "501");
    expect(&ss, "AUTH  s3cret\r\n", "501");
    expect(&ss, "AUTH admin mal\r\n", "535");
    expect(&ss, "AUTH admin s3cret\r\n", "235");

    session_close(&ss);
}
END_TEST

/* comandos pegados detrás del tercer fallo no se ejecutan */
START_TEST (test_admin_auth_limit_pipelined) {
    ck_assert(admin_init(ADMIN_USER, ADMIN_PASS));
    struct session ss;
    session_open(&ss);

    send_str(&ss, "AUTH a b\r\nAUTH a b\r\nAUTH a b\r\nAUTH admin s3cret\r\nQUIT\r\n");
    expect(&ss, NULL, "535");
    expect(&ss, NULL, "535");
    expect(&ss, NULL, "421");
    expect_eof(&ss);                    // ni 235 ni 221

    session_close(&ss);
}
END_TEST

/* clave = resto de la línea; sin distinguir mayúsculas; LF solo; línea partida */
START_TEST (test_admin_auth_parsing) {
    ck_assert(admin_init("root", "clave con espacios"));
    struct session ss;
    session_open(&ss);

    send_str(&ss, "au");
    ck_assert_int_eq(SELECTOR_SUCCESS, selector_select(ss.s));
    send_str(&ss, "th root clave con");
    ck_assert_int_eq(SELECTOR_SUCCESS, selector_select(ss.s));
    expect(&ss, " espacios\n", "235");

    session_close(&ss);
}
END_TEST

/* -a 'ad\:min:clave' deja el usuario "ad:min", que en AUTH va sin escapar */
START_TEST (test_admin_auth_user_with_colon) {
    ck_assert(admin_init("ad:min", "cla:ve"));
    struct session ss;
    session_open(&ss);

    expect(&ss, "AUTH ad min:cla:ve\r\n", "535");
    expect(&ss, "AUTH ad:min cla:ve\r\n", "235");

    session_close(&ss);
}
END_TEST

/* un '\0' en el medio no puede cortar la clave */
START_TEST (test_admin_auth_embedded_nul) {
    ck_assert(admin_init(ADMIN_USER, ADMIN_PASS));
    struct session ss;
    session_open(&ss);

    static const char line[] = "AUTH admin s3cret\0basura\r\n";
    ck_assert_int_eq(sizeof(line) - 1, send(ss.client, line, sizeof(line) - 1, 0));
    expect(&ss, NULL, "500");                   // se trata como línea vacía
    expect(&ss, "STATS\r\n", "530");

    session_close(&ss);
}
END_TEST

/* sin -a nadie entra, y los intentos cuentan igual */
START_TEST (test_admin_no_admin_configured) {
    ck_assert(admin_init(NULL, NULL));
    struct session ss;
    session_open(&ss);

    expect(&ss, "AUTH admin s3cret\r\n", "535");
    expect(&ss, "AUTH a b\r\n", "535");
    expect(&ss, "AUTH a b\r\n", "421");
    expect_eof(&ss);

    session_close(&ss);
}
END_TEST

START_TEST (test_admin_line_too_long) {
    ck_assert(admin_init(ADMIN_USER, ADMIN_PASS));
    struct session ss;
    session_open(&ss);

    char big[2048];
    memset(big, 'A', sizeof(big));
    // puede que no entre todo: el servidor cierra apenas llena su buffer
    send(ss.client, big, sizeof(big), MSG_DONTWAIT);
    expect(&ss, NULL, "500");
    expect_eof(&ss);

    session_close(&ss);
}
END_TEST

/* EOF con una línea a medias: el servidor cierra sin responder */
START_TEST (test_admin_client_eof) {
    ck_assert(admin_init(ADMIN_USER, ADMIN_PASS));
    struct session ss;
    session_open(&ss);

    send_str(&ss, "AUTH adm");
    ck_assert_int_eq(0, shutdown(ss.client, SHUT_WR));
    expect_eof(&ss);

    session_close(&ss);
}
END_TEST

START_TEST (test_admin_init_validation) {
    char long_str[ADMIN_CREDENTIAL_MAX + 2];
    memset(long_str, 'x', sizeof(long_str) - 1);
    long_str[sizeof(long_str) - 1] = '\0';

    ck_assert(!admin_init("", "clave"));
    ck_assert(!admin_init("admin", ""));
    ck_assert(!admin_init(long_str, "clave"));
    ck_assert(!admin_init("admin", long_str));
    ck_assert(!admin_init("ad min", "clave"));   // AUTH no podría separarlo

    ck_assert(admin_init("ad:min", "clave con espacios"));

    long_str[ADMIN_CREDENTIAL_MAX] = '\0';      // justo el máximo
    ck_assert(admin_init(long_str, long_str));
}
END_TEST

/* ------------------------------------------------------------------------
 * Formato de línea
 * ---------------------------------------------------------------------- */

/* 1024 bytes con el CR LF entran justo; 1024 sin LF ya es línea larga */
START_TEST (test_admin_line_limit_boundary) {
    ck_assert(admin_init(ADMIN_USER, ADMIN_PASS));
    struct session ss;
    session_open(&ss);

    char line[1025];
    memset(line, 'X', 1022);
    memcpy(line + 1022, "\r\n", 2);
    ck_assert_int_eq(1024, send(ss.client, line, 1024, 0));
    expect(&ss, NULL, "500 Unknown command");   // entró y se atendió

    memset(line, 'X', 1023);
    line[1023] = '\n';
    ck_assert_int_eq(1024, send(ss.client, line, 1024, 0));
    expect(&ss, NULL, "500 Unknown command");

    memset(line, 'X', 1024);
    ck_assert_int_eq(1024, send(ss.client, line, 1024, 0));
    expect(&ss, NULL, "500 Line too long");
    expect_eof(&ss);

    session_close(&ss);
}
END_TEST

/* el comando llega de a un byte, con una vuelta del selector entre cada uno */
START_TEST (test_admin_byte_by_byte) {
    ck_assert(admin_init(ADMIN_USER, ADMIN_PASS));
    struct session ss;
    session_open(&ss);

    const char *cmd = "AUTH admin s3cret\r\n";
    for(const char *p = cmd; *p != '\0'; p++) {
        ck_assert_int_eq(1, send(ss.client, p, 1, 0));
        ck_assert_int_eq(SELECTOR_SUCCESS, selector_select(ss.s));
    }
    expect(&ss, NULL, "235");

    session_close(&ss);
}
END_TEST

/* varios comandos en un solo envío: las respuestas salen en orden */
START_TEST (test_admin_pipelined_commands) {
    ck_assert(admin_init(ADMIN_USER, ADMIN_PASS));
    struct session ss;
    session_open(&ss);

    char lines[16][LINE_LEN];
    send_str(&ss, "AUTH admin s3cret\r\nADDUSER ana x\r\nUSERS\r\nGET CONFIG\r\nQUIT\r\n");
    expect(&ss, NULL, "235");
    expect(&ss, NULL, "250 User added");
    ck_assert_uint_eq(2, read_response(&ss, lines, 16));
    ck_assert_str_eq("250-ana", lines[0]);
    ck_assert_uint_eq(5, read_response(&ss, lines, 16));
    expect(&ss, NULL, "221");
    expect_eof(&ss);

    session_close(&ss);
}
END_TEST

/* desconocido es 500 con o sin autenticar; conocido sin autenticar, 530 */
START_TEST (test_admin_unknown_command) {
    ck_assert(admin_init(ADMIN_USER, ADMIN_PASS));
    struct session ss;
    session_open(&ss);

    expect(&ss, "FOO\r\n", "500");
    expect(&ss, "GET CONFIG\r\n", "530");
    expect(&ss, "AUTH admin s3cret\r\n", "235");
    expect(&ss, "FOO bar\r\n", "500");
    expect(&ss, " STATS\r\n", "500");           // con un espacio adelante no es STATS
    expect(&ss, "QUIT now\r\n", "501");

    session_close(&ss);
}
END_TEST

/* ------------------------------------------------------------------------
 * STATS
 * ---------------------------------------------------------------------- */

START_TEST (test_admin_stats) {
    ck_assert(admin_init(ADMIN_USER, ADMIN_PASS));
    struct session ss;
    session_open(&ss);

    metrics_connection_opened();
    metrics_connection_opened();
    metrics_connection_closed();
    metrics_add_bytes(METRICS_TO_ORIGIN, 78);
    metrics_add_bytes(METRICS_TO_CLIENT, 1048893);
    metrics_reply(0x00);
    metrics_reply(0x05);
    metrics_reply(0x05);
    metrics_reply(0x42);

    char lines[32][LINE_LEN];
    expect(&ss, "AUTH admin s3cret\r\n", "235");
    send_str(&ss, "stats\r\n");
    const size_t n = read_response(&ss, lines, 32);
    // 4 contadores + 9 códigos REP + reply_other + log + admin + "250 OK"
    ck_assert_uint_eq(17, n);
    ck_assert(has_line(lines, n, "250-historic_connections 2"));
    ck_assert(has_line(lines, n, "250-current_connections 1"));
    ck_assert(has_line(lines, n, "250-bytes_to_origin 78"));
    ck_assert(has_line(lines, n, "250-bytes_to_client 1048893"));
    ck_assert(has_line(lines, n, "250-reply_succeeded 1"));
    ck_assert(has_line(lines, n, "250-reply_general_failure 0"));
    ck_assert(has_line(lines, n, "250-reply_connection_refused 2"));
    ck_assert(has_line(lines, n, "250-reply_address_type_not_supported 0"));
    ck_assert(has_line(lines, n, "250-reply_other 1"));
    ck_assert(has_line(lines, n, "250-log_lines_dropped 0"));
    ck_assert(has_line(lines, n, "250-admin_connections 1"));
    ck_assert_str_eq("250 OK", lines[n - 1]);

    expect(&ss, "STATS now\r\n", "501");

    session_close(&ss);
}
END_TEST

/* ------------------------------------------------------------------------
 * USERS, ADDUSER, DELUSER
 * ---------------------------------------------------------------------- */

START_TEST (test_admin_users_add_del) {
    ck_assert(admin_init(ADMIN_USER, ADMIN_PASS));
    struct session ss;
    session_open(&ss);

    char lines[8][LINE_LEN];
    expect(&ss, "AUTH admin s3cret\r\n", "235");

    send_str(&ss, "USERS\r\n");
    ck_assert_uint_eq(1, read_response(&ss, lines, 8));
    ck_assert_str_eq("250 0 users", lines[0]);

    expect(&ss, "ADDUSER ana secreto\r\n", "250");
    expect(&ss, "ADDUSER ana otra\r\n", "553");
    expect(&ss, "ADDUSER bob clave con espacios\r\n", "250");
    ck_assert(users_validate("bob", "clave con espacios"));

    send_str(&ss, "USERS\r\n");
    ck_assert_uint_eq(3, read_response(&ss, lines, 8));
    ck_assert_str_eq("250-ana", lines[0]);
    ck_assert_str_eq("250-bob", lines[1]);
    ck_assert_str_eq("250 2 users", lines[2]);

    expect(&ss, "DELUSER ana\r\n", "250");
    expect(&ss, "DELUSER ana\r\n", "550");
    ck_assert(!users_validate("ana", "secreto"));

    send_str(&ss, "USERS\r\n");
    ck_assert_uint_eq(2, read_response(&ss, lines, 8));
    ck_assert_str_eq("250-bob", lines[0]);

    // sintaxis: no cambian nada
    expect(&ss, "ADDUSER\r\n", "501");
    expect(&ss, "ADDUSER carla\r\n", "501");
    expect(&ss, "ADDUSER carla \r\n", "501");
    expect(&ss, "ADDUSER  clave\r\n", "501");
    expect(&ss, "DELUSER\r\n", "501");
    expect(&ss, "USERS all\r\n", "501");
    ck_assert_uint_eq(1, users_count());

    session_close(&ss);
}
END_TEST

/* DELUSER toma el resto de la línea: se puede borrar un usuario de -u con espacios */
START_TEST (test_admin_deluser_with_spaces) {
    ck_assert(admin_init(ADMIN_USER, ADMIN_PASS));
    struct session ss;
    session_open(&ss);
    ck_assert_int_eq(USERS_OK, users_add("juan perez", "x"));

    expect(&ss, "AUTH admin s3cret\r\n", "235");
    expect(&ss, "DELUSER juan\r\n", "550");
    expect(&ss, "DELUSER juan perez\r\n", "250");
    ck_assert_uint_eq(0, users_count());

    session_close(&ss);
}
END_TEST

START_TEST (test_admin_users_full_and_invalid) {
    ck_assert(admin_init(ADMIN_USER, ADMIN_PASS));
    struct session ss;
    session_open(&ss);

    char name[16];
    for(int i = 0; i < USERS_MAX; i++) {
        snprintf(name, sizeof(name), "u%d", i);
        ck_assert_int_eq(USERS_OK, users_add(name, "x"));
    }

    expect(&ss, "AUTH admin s3cret\r\n", "235");
    expect(&ss, "ADDUSER otro x\r\n", "552");

    // más de USERS_FIELD_MAX bytes de clave
    char line[600];
    strcpy(line, "DELUSER u0\r\n");
    send_str(&ss, line);
    expect(&ss, NULL, "250");
    strcpy(line, "ADDUSER largo ");
    memset(line + strlen(line), 'c', USERS_FIELD_MAX + 1);
    strcpy(line + strlen("ADDUSER largo ") + USERS_FIELD_MAX + 1, "\r\n");
    expect(&ss, line, "501");

    session_close(&ss);
}
END_TEST

/* un nombre de -u con CR LF no puede partir la respuesta ni simular una línea */
START_TEST (test_admin_users_escaped) {
    ck_assert(admin_init(ADMIN_USER, ADMIN_PASS));
    struct session ss;
    session_open(&ss);
    ck_assert_int_eq(USERS_OK, users_add("a\r\n250 fake", "x"));
    ck_assert_int_eq(USERS_OK, users_add("b\\c", "x"));

    char lines[8][LINE_LEN];
    expect(&ss, "AUTH admin s3cret\r\n", "235");
    send_str(&ss, "USERS\r\n");
    ck_assert_uint_eq(3, read_response(&ss, lines, 8));
    ck_assert_str_eq("250-a\\x0d\\x0a250 fake", lines[0]);
    ck_assert_str_eq("250-b\\x5cc", lines[1]);
    ck_assert_str_eq("250 2 users", lines[2]);

    session_close(&ss);
}
END_TEST

/* peor caso de USERS (tabla llena, todo escapado, ~100 KB): llega entera
 * aunque salga en varios send parciales */
START_TEST (test_admin_users_worst_case) {
    ck_assert(admin_init(ADMIN_USER, ADMIN_PASS));
    struct session ss;
    session_open(&ss);

    char name[USERS_FIELD_MAX + 1];
    for(int i = 0; i < USERS_MAX; i++) {
        memset(name, 0x01, USERS_FIELD_MAX);
        name[0] = (char) (1 + i / 31);          // todos bytes de control,
        name[1] = (char) (1 + i % 31);          // distintos entre sí
        name[USERS_FIELD_MAX] = '\0';
        ck_assert_int_eq(USERS_OK, users_add(name, "x"));
    }

    static char lines[USERS_MAX + 1][LINE_LEN];
    expect(&ss, "AUTH admin s3cret\r\n", "235");
    send_str(&ss, "USERS\r\n");
    ck_assert_uint_eq(USERS_MAX + 1, read_response(&ss, lines, USERS_MAX + 1));
    ck_assert_uint_eq(4 + 4 * USERS_FIELD_MAX, strlen(lines[0]));
    ck_assert(strncmp(lines[0], "250-\\x01\\x01\\x01", 16) == 0);
    char last[32];
    snprintf(last, sizeof(last), "250 %d users", USERS_MAX);
    ck_assert_str_eq(last, lines[USERS_MAX]);

    // la conexión sigue andando después
    expect(&ss, "QUIT\r\n", "221");

    session_close(&ss);
}
END_TEST

/* ------------------------------------------------------------------------
 * SET BUFFER, SET TIMEOUT, GET CONFIG
 * ---------------------------------------------------------------------- */

START_TEST (test_admin_set_get_config) {
    ck_assert(admin_init(ADMIN_USER, ADMIN_PASS));
    struct session ss;
    session_open(&ss);

    char lines[8][LINE_LEN];
    char want[64];
    expect(&ss, "AUTH admin s3cret\r\n", "235");

    send_str(&ss, "GET CONFIG\r\n");
    ck_assert_uint_eq(5, read_response(&ss, lines, 8));
    snprintf(want, sizeof(want), "250-buffer_size %d", CONFIG_DEFAULT_BUFFER_SIZE);
    ck_assert_str_eq(want, lines[0]);
    snprintf(want, sizeof(want), "250-connect_timeout %d", CONFIG_DEFAULT_CONNECT_TIMEOUT_S);
    ck_assert_str_eq(want, lines[1]);
    ck_assert_str_eq("250 OK", lines[4]);

    expect(&ss, "SET BUFFER 4096\r\n", "250");
    expect(&ss, "set timeout idle 30\r\n", "250");
    expect(&ss, "SET TIMEOUT HANDSHAKE 0\r\n", "250");
    expect(&ss, "SET TIMEOUT CONNECT 7\r\n", "250");

    // valores inválidos: no cambian nada
    expect(&ss, "SET BUFFER 511\r\n", "501");
    expect(&ss, "SET BUFFER 1048577\r\n", "501");
    expect(&ss, "SET BUFFER abc\r\n", "501");
    expect(&ss, "SET BUFFER +4096\r\n", "501");
    expect(&ss, "SET BUFFER 4096 \r\n", "501");
    expect(&ss, "SET BUFFER 99999999999999999999999\r\n", "501");
    expect(&ss, "SET BUFFER\r\n", "501");
    expect(&ss, "SET TIMEOUT CONNECT 0\r\n", "501");
    expect(&ss, "SET TIMEOUT IDLE -1\r\n", "501");
    expect(&ss, "SET TIMEOUT IDLE 4294967296\r\n", "501");
    expect(&ss, "SET TIMEOUT FOO 3\r\n", "501");
    expect(&ss, "SET TIMEOUT IDLE\r\n", "501");
    expect(&ss, "SET FOO 3\r\n", "501");
    expect(&ss, "SET\r\n", "501");
    expect(&ss, "GET\r\n", "501");
    expect(&ss, "GET CONFIG now\r\n", "501");

    send_str(&ss, "get config\r\n");
    ck_assert_uint_eq(5, read_response(&ss, lines, 8));
    ck_assert_str_eq("250-buffer_size 4096", lines[0]);
    ck_assert_str_eq("250-connect_timeout 7", lines[1]);
    ck_assert_str_eq("250-idle_timeout 30", lines[2]);
    ck_assert_str_eq("250-handshake_timeout 0", lines[3]);

    ck_assert_uint_eq(4096, config_get()->buffer_size);
    ck_assert_uint_eq(30, config_get()->idle_timeout_s);

    session_close(&ss);
}
END_TEST

/* ------------------------------------------------------------------------
 * Cupo de conexiones y plazos (sección 3 del protocolo)
 * ---------------------------------------------------------------------- */

/* con el cupo lleno, la conexión siguiente recibe 421 y se cierra */
START_TEST (test_admin_connection_limit) {
    ck_assert(admin_init(ADMIN_USER, ADMIN_PASS));
    config_init();

    const int server = socket(AF_INET, SOCK_STREAM, 0);
    ck_assert_int_ge(server, 0);
    struct sockaddr_in addr = { .sin_family = AF_INET, .sin_port = 0 };
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    ck_assert_int_eq(0, bind(server, (struct sockaddr *) &addr, sizeof(addr)));
    ck_assert_int_eq(0, listen(server, 64));
    socklen_t len = sizeof(addr);
    ck_assert_int_eq(0, getsockname(server, (struct sockaddr *) &addr, &len));

    struct session ss = { .s = new_selector(), .server = server };
    struct selector_key key = { .s = ss.s, .fd = server, .data = NULL };
    int clients[ADMIN_MAX_CONNECTIONS + 2];

    for(int i = 0; i <= ADMIN_MAX_CONNECTIONS; i++) {
        clients[i] = socket(AF_INET, SOCK_STREAM, 0);
        ck_assert_int_eq(0, connect(clients[i], (struct sockaddr *) &addr, sizeof(addr)));
        admin_passive_accept(&key);
    }

    // la última quedó afuera
    ss.client = clients[ADMIN_MAX_CONNECTIONS];
    char reply[128];
    ssize_t n = recv(ss.client, reply, sizeof(reply) - 1, 0);
    ck_assert_int_gt(n, 0);
    reply[n] = '\0';
    ck_assert(strncmp(reply, "421 Too many admin connections", 30) == 0);
    ck_assert_int_eq(0, recv(ss.client, reply, sizeof(reply), 0));
    close(ss.client);

    // las otras siguen atendidas
    ss.client = clients[0];
    expect(&ss, NULL, "220 ");
    expect(&ss, "FOO\r\n", "500");

    // al cerrarse una, hay lugar para otra
    close(clients[0]);
    for(int i = 0; i < 2; i++) {               // el servidor ve el EOF y libera
        ck_assert_int_eq(SELECTOR_SUCCESS, selector_select(ss.s));
    }
    clients[ADMIN_MAX_CONNECTIONS + 1] = socket(AF_INET, SOCK_STREAM, 0);
    ss.client = clients[ADMIN_MAX_CONNECTIONS + 1];
    ck_assert_int_eq(0, connect(ss.client, (struct sockaddr *) &addr, sizeof(addr)));
    admin_passive_accept(&key);
    expect(&ss, NULL, "220 ");
    expect(&ss, "FOO\r\n", "500");

    selector_destroy(ss.s);
    selector_close();
    for(int i = 1; i < ADMIN_MAX_CONNECTIONS; i++) {
        close(clients[i]);
    }
    close(clients[ADMIN_MAX_CONNECTIONS + 1]);
    close(server);
}
END_TEST

/* sin autenticarse a tiempo: 421 y cierre */
START_TEST (test_admin_auth_timeout) {
    ck_assert(admin_init(ADMIN_USER, ADMIN_PASS));
    struct session ss;
    session_open(&ss);

    // mandar bytes no alcanza: el plazo corre desde el accept
    send_str(&ss, "AUTH adm");
    ck_assert_int_eq(SELECTOR_SUCCESS, selector_select(ss.s));

    const time_t now = mono_now();
    admin_check_timeouts_at(ss.s, now + ADMIN_AUTH_TIMEOUT_S - 2);
    char c;
    errno = 0;
    ck_assert_int_eq(-1, recv(ss.client, &c, 1, MSG_DONTWAIT));   // todavía nada

    admin_check_timeouts_at(ss.s, now + ADMIN_AUTH_TIMEOUT_S + 1);
    expect(&ss, NULL, "421 Authentication timeout");
    expect_eof(&ss);

    session_close(&ss);
}
END_TEST

/* autenticada y sin tráfico: 421 después de ADMIN_IDLE_TIMEOUT_S */
START_TEST (test_admin_idle_timeout) {
    ck_assert(admin_init(ADMIN_USER, ADMIN_PASS));
    struct session ss;
    session_open(&ss);

    expect(&ss, "AUTH admin s3cret\r\n", "235");
    const time_t now = mono_now();

    // ya autenticada, el plazo de AUTH no aplica
    admin_check_timeouts_at(ss.s, now + ADMIN_AUTH_TIMEOUT_S + 1);
    expect(&ss, "FOO\r\n", "500");

    admin_check_timeouts_at(ss.s, mono_now() + ADMIN_IDLE_TIMEOUT_S + 1);
    expect(&ss, NULL, "421 Idle timeout");
    expect_eof(&ss);

    session_close(&ss);
}
END_TEST

/* tras el 221 el servidor espera que el cliente cierre; si no, corta a los
 * ADMIN_CLOSE_TIMEOUT_S */
START_TEST (test_admin_close_timeout) {
    ck_assert(admin_init(ADMIN_USER, ADMIN_PASS));
    struct session ss;
    session_open(&ss);

    expect(&ss, "QUIT\r\n", "221");
    expect_eof(&ss);                            // shutdown: el cliente ve EOF

    // otra conexión para mirar cuántas quedan abiertas
    struct session other = ss;
    other.client = session_add_client(&ss);
    char lines[32][LINE_LEN];
    expect(&other, "AUTH admin s3cret\r\n", "235");
    send_str(&other, "STATS\r\n");
    size_t n = read_response(&other, lines, 32);
    ck_assert(has_line(lines, n, "250-admin_connections 2"));

    admin_check_timeouts_at(ss.s, mono_now() + ADMIN_CLOSE_TIMEOUT_S + 1);
    send_str(&other, "STATS\r\n");
    n = read_response(&other, lines, 32);
    ck_assert(has_line(lines, n, "250-admin_connections 1"));

    close(other.client);
    session_close(&ss);
}
END_TEST

/* con datos sin leer, un close directo manda RST y se pierde el 421; el
 * cierre en dos pasos lo evita */
START_TEST (test_admin_last_reply_survives_extra_data) {
    ck_assert(admin_init(ADMIN_USER, ADMIN_PASS));
    struct session ss;
    session_open(&ss);

    static char garbage[64 * 1024];
    memset(garbage, 'Z', sizeof(garbage));
    send_str(&ss, "AUTH a b\r\nAUTH a b\r\nAUTH a b\r\n");
    send(ss.client, garbage, sizeof(garbage), MSG_DONTWAIT);
    expect(&ss, NULL, "535");
    expect(&ss, NULL, "535");
    expect(&ss, NULL, "421");
    expect_eof(&ss);

    session_close(&ss);
}
END_TEST


Suite * suite(void) {
    Suite *s  = suite_create("admin");
    TCase *tc = tcase_create("admin");
    tcase_add_test(tc, test_admin_reg_fail_close);
    tcase_add_test(tc, test_admin_keeps_connection_open);
    tcase_add_test(tc, test_admin_auth_ok);
    tcase_add_test(tc, test_admin_requires_auth);
    tcase_add_test(tc, test_admin_auth_limit);
    tcase_add_test(tc, test_admin_auth_ok_after_failures);
    tcase_add_test(tc, test_admin_syntax_errors_dont_count);
    tcase_add_test(tc, test_admin_auth_limit_pipelined);
    tcase_add_test(tc, test_admin_auth_parsing);
    tcase_add_test(tc, test_admin_auth_user_with_colon);
    tcase_add_test(tc, test_admin_auth_embedded_nul);
    tcase_add_test(tc, test_admin_no_admin_configured);
    tcase_add_test(tc, test_admin_line_too_long);
    tcase_add_test(tc, test_admin_client_eof);
    tcase_add_test(tc, test_admin_init_validation);
    tcase_add_test(tc, test_admin_line_limit_boundary);
    tcase_add_test(tc, test_admin_byte_by_byte);
    tcase_add_test(tc, test_admin_pipelined_commands);
    tcase_add_test(tc, test_admin_unknown_command);
    tcase_add_test(tc, test_admin_stats);
    tcase_add_test(tc, test_admin_users_add_del);
    tcase_add_test(tc, test_admin_deluser_with_spaces);
    tcase_add_test(tc, test_admin_users_full_and_invalid);
    tcase_add_test(tc, test_admin_users_escaped);
    tcase_add_test(tc, test_admin_users_worst_case);
    tcase_add_test(tc, test_admin_set_get_config);
    tcase_add_test(tc, test_admin_connection_limit);
    tcase_add_test(tc, test_admin_auth_timeout);
    tcase_add_test(tc, test_admin_idle_timeout);
    tcase_add_test(tc, test_admin_close_timeout);
    tcase_add_test(tc, test_admin_last_reply_survives_extra_data);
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
