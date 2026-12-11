#!/usr/bin/env bash
#
# tests/monitoring_cli.sh - CLI de monitoreo y configuración (bin/client)
#
# Levanta el servidor con un administrador y un usuario, y un origen HTTP
# local (bin/tools/origin). Para cada caso corre bin/client y revisa el
# código de salida (0 bien, 1 error del servidor, 2 error de uso o de
# conexión), qué sale por stdout y qué por stderr:
#   1. stats, config y users: sin los códigos del protocolo, en columnas
#   2. add-user y del-user: el usuario nuevo entra por el proxy y, después
#      de borrarlo, ya no; claves con espacios, ':' y que empiezan con '-'
#   3. set-buffer y set-timeout: los límites, y que config los refleje
#   4. errores del servidor (usuario repetido, rango) por stderr, sin código
#   5. errores de uso que el cliente detecta sin conectarse
#   6. tabla de usuarios llena y cupo de sesiones de administración lleno
#
# Uso (desde cualquier carpeta, después de `make`):
#   tests/monitoring_cli.sh               prueba bin/socks5d y bin/client
#   VALGRIND=1 tests/monitoring_cli.sh    servidor y cliente bajo valgrind;
#                                         falla si hay errores o fugas
#
# Requiere: curl, nc. Opcional: valgrind.
set -u

ROOT=$(cd "$(dirname "$0")/.." && pwd)
BIN=${BIN:-$ROOT/bin/socks5d}
CLIENT=${CLIENT:-$ROOT/bin/client}
TOOLS=${TOOLS:-$ROOT/bin/tools}
SOCKS_PORT=${SOCKS_PORT:-21086}
ADMIN_PORT=${ADMIN_PORT:-28086}
HTTP_PORT=${HTTP_PORT:-28007}
WORK=$(mktemp -d)

SRV=""
HTTP=""
cleanup() {
    [ -n "$SRV" ]  && kill "$SRV"  2>/dev/null
    [ -n "$HTTP" ] && kill "$HTTP" 2>/dev/null
    rm -rf "$WORK"
}
trap cleanup EXIT

fail() {
    echo "monitoring_cli: FALLA: $*"
    [ -f "$WORK/server.err" ] && { echo "--- stderr del servidor"; cat "$WORK/server.err"; }
    exit 1
}

wait_port() {
    for _ in $(seq 1 $(( $2 * 10 ))); do
        nc -z 127.0.0.1 "$1" 2>/dev/null && return 0
        sleep 0.1
    done
    return 1
}

# el cliente, bajo valgrind si VALGRIND=1: un error o una fuga lo hace
# salir con 42, que ningún caso espera, así que el caso falla
run_client() {
    if [ "${VALGRIND:-0}" = "1" ]; then
        valgrind -q --leak-check=full --show-leak-kinds=definite,indirect \
                 --errors-for-leak-kinds=definite,indirect --error-exitcode=42 \
                 "$CLIENT" "$@"
    else
        "$CLIENT" "$@"
    fi
}

# el cliente contra nuestro servidor, con la credencial de administrador
admin() {
    run_client -P "$ADMIN_PORT" -a 'admin:s3cr3t' "$@"
}

# coincide "$2" (regex extendida) con el contenido de "$1"; "" = vacío
matches() {
    if [ -z "$2" ]; then
        [ ! -s "$1" ]
    else
        grep -qE -- "$2" "$1"
    fi
}

# check "descripción" salida_esperada regex_stdout regex_stderr -- args...
# corre bin/client con args (sin agregar -P ni -a) y compara
check() {
    local desc=$1 want=$2 out=$3 err=$4
    shift 5
    run_client "$@" >"$WORK/out" 2>"$WORK/err"
    local rc=$?
    if [ "$rc" -ne "$want" ] || ! matches "$WORK/out" "$out" \
       || ! matches "$WORK/err" "$err"; then
        echo "--- stdout"; cat "$WORK/out"
        echo "--- stderr"; cat "$WORK/err"
        fail "$desc (salió con $rc, se esperaba $want)"
    fi
}

# check con -P y -a del administrador
check_admin() {
    local desc=$1 want=$2 out=$3 err=$4
    shift 5
    check "$desc" "$want" "$out" "$err" -- -P "$ADMIN_PORT" -a 'admin:s3cr3t' "$@"
}

# código HTTP de una descarga por el proxy con usuario y clave
via_proxy() {
    curl -s -o /dev/null -w '%{http_code}' --max-time 10 \
         -x "socks5h://127.0.0.1:$SOCKS_PORT" -U "$1:$2" \
         "http://127.0.0.1:$HTTP_PORT/"
}

[ -x "$BIN" ]          || fail "no existe $BIN (correr make)"
[ -x "$CLIENT" ]       || fail "no existe $CLIENT (correr make)"
[ -x "$TOOLS/origin" ] || fail "no existe $TOOLS/origin (correr make)"

# origen HTTP y proxy con un administrador y un usuario
head -c 100000 /dev/urandom > "$WORK/file.bin"
"$TOOLS/origin" -l 127.0.0.1 -p "$HTTP_PORT" -f "$WORK/file.bin" >/dev/null 2>&1 &
HTTP=$!
wait_port "$HTTP_PORT" 5 || fail "no levantó el origen HTTP"

if [ "${VALGRIND:-0}" = "1" ]; then
    command -v valgrind >/dev/null || fail "no está valgrind"
    valgrind --leak-check=full --show-leak-kinds=definite,indirect \
             --error-exitcode=42 --log-file="$WORK/valgrind.log" \
             "$BIN" -p "$SOCKS_PORT" -P "$ADMIN_PORT" -a 'admin:s3cr3t' -u ana:secreto \
             >"$WORK/access.log" 2>"$WORK/server.err" &
    TIMEOUT=30
else
    "$BIN" -p "$SOCKS_PORT" -P "$ADMIN_PORT" -a 'admin:s3cr3t' -u ana:secreto \
           >"$WORK/access.log" 2>"$WORK/server.err" &
    TIMEOUT=5
fi
SRV=$!
wait_port "$SOCKS_PORT" "$TIMEOUT" || fail "no levantó el proxy"
wait_port "$ADMIN_PORT" "$TIMEOUT" || fail "no levantó el servicio de administración"

[ "$(via_proxy ana secreto)" = 200 ] || fail "ana no pudo bajar el archivo"

# 1. consultas: sin "250-" ni "250 OK", stats y config en dos columnas
check_admin "stats" 0 '^reply_succeeded +1$' "" -- stats
grep -q '^250' "$WORK/out" && fail "stats muestra códigos del protocolo"
grep -q '^OK$' "$WORK/out" && fail "stats muestra la línea final OK"
# alineados: el valor (lo último de la línea) empieza en la misma columna
[ "$(awk '{ match($0, /[^ ]+$/); print RSTART }' "$WORK/out" | sort -u | wc -l)" -eq 1 ] \
    || fail "los valores de stats no están alineados"
check_admin "config" 0 '^buffer_size +[0-9]+$' "" -- config
check_admin "users"  0 '^ana$' "" -- users
[ "$(wc -l < "$WORK/out")" -eq 1 ] || fail "users muestra más que el usuario"
echo "monitoring_cli: stats, config y users sin códigos y en columnas"

# 2. usuarios: el nuevo entra por el proxy; borrado, ya no
check_admin "add-user" 0 '^User added$' "" -- add-user pablito pass1234
[ "$(via_proxy pablito pass1234)" = 200 ] || fail "pablito no entra después de add-user"
check_admin "add-user clave con espacios y ':'" 0 '^User added$' "" -- add-user bob 'a:b c'
[ "$(via_proxy bob 'a:b c')" = 200 ] || fail "bob no entra con la clave con espacios"
check_admin "add-user clave que empieza con -" 0 '^User added$' "" -- add-user guion -x
[ "$(via_proxy guion -x)" = 200 ] || fail "guion no entra con la clave -x"
check_admin "users con los nuevos" 0 '^pablito$' "" -- users
[ "$(wc -l < "$WORK/out")" -eq 4 ] || fail "users no lista los 4 usuarios"
check_admin "add-user repetido" 1 "" '^error: User already exists$' -- add-user pablito otra
check_admin "del-user" 0 '^User deleted$' "" -- del-user pablito
[ "$(via_proxy pablito pass1234)" = 200 ] && fail "pablito sigue entrando después de del-user"
check_admin "del-user inexistente" 1 "" '^error: No such user$' -- del-user pablito
admin del-user bob >/dev/null && admin del-user guion >/dev/null || fail "no se pudo limpiar"
echo "monitoring_cli: add-user y del-user cambian quién entra por el proxy"

# 3. configuración: límites y que config los refleje
check_admin "set-buffer mínimo" 0 '^Buffer size set' "" -- set-buffer 512
check_admin "set-buffer máximo" 0 '^Buffer size set' "" -- set-buffer 1048576
check_admin "set-buffer fuera de rango" 1 "" '^error: Buffer size must be between' -- set-buffer 1048577
check_admin "set-timeout" 0 '^Timeout set' "" -- set-timeout Handshake 7
check_admin "set-timeout connect 0" 1 "" '^error: CONNECT timeout' -- set-timeout connect 0
check_admin "config refleja los cambios" 0 '^handshake_timeout +7$' "" -- config
grep -qE '^buffer_size +1048576$' "$WORK/out" || fail "config no refleja set-buffer"
[ "$(via_proxy ana secreto)" = 200 ] || fail "ana no baja con el buffer nuevo"
echo "monitoring_cli: set-buffer y set-timeout con sus límites"

# 4. errores de uso: el cliente los detecta sin conectarse (sale con 2)
L256=$(head -c 256 /dev/zero | tr '\0' u)
check_admin "subcomando desconocido"   2 "" 'subcomando desconocido' -- foo
check_admin "comando del protocolo"    2 "" 'subcomando desconocido' -- ADDUSER x y
check_admin "falta el subcomando"      2 "" 'falta el subcomando'
check_admin "argumentos de menos"      2 "" '^uso: .* add-user <usuario> <clave>' -- add-user solo
check_admin "argumentos de más"        2 "" '^uso: .* stats' -- stats extra
check_admin "usuario con espacio"      2 "" 'no puede tener espacios' -- add-user 'a b' x
check_admin "usuario de 256"           2 "" 'entre 1 y 255' -- add-user "$L256" x
check_admin "clave con salto de línea" 2 "" 'saltos de línea' -- add-user u "$(printf 'x\nQUIT')"
check_admin "set-buffer no numérico"   2 "" 'sin signo' -- set-buffer +512
check_admin "tipo de timeout inválido" 2 "" 'connect, idle o handshake' -- set-timeout foo 3
check "falta -a"           2 "" 'falta -a' -- -P "$ADMIN_PORT" stats
check "puerto inválido"    2 "" 'puerto inválido' -- -P 70000 -a admin:s3cr3t stats
check "servidor caído"     2 "" 'no se pudo conectar' -- -P 1 -a admin:s3cr3t stats
check "clave de admin mala" 1 "" '^no se pudo autenticar: Authentication credentials invalid$' \
      -- -P "$ADMIN_PORT" -a admin:mala stats
check "-h por stdout"      0 'add-user' "" -- -h
echo "monitoring_cli: errores de uso y de autenticación"

# 5. tabla de usuarios llena (100) y vacía
n=$(admin users | wc -l)
for i in $(seq $(( n + 1 )) 100); do
    admin add-user "u$i" x >/dev/null || fail "no se pudo agregar u$i"
done
check_admin "users con la tabla llena" 0 '^u100$' "" -- users
[ "$(wc -l < "$WORK/out")" -eq 100 ] || fail "users no muestra los 100"
check_admin "tabla llena" 1 "" '^error: User table full' -- add-user otro x
for u in $(admin users); do
    admin del-user "$u" >/dev/null || fail "no se pudo borrar $u"
done
check_admin "users vacío" 0 '^0 users$' "" -- users
echo "monitoring_cli: tabla de usuarios llena y vacía"

# 6. cupo de administración (16 sesiones): la siguiente recibe el 421
for _ in $(seq 1 16); do
    (sleep 3 | nc -q 0 127.0.0.1 "$ADMIN_PORT" >/dev/null 2>&1) &
done
sleep 1     # que el servidor acepte las 16 antes del cliente
check_admin "cupo de administración lleno" 1 "" 'Too many admin connections' -- stats
wait $(jobs -p | grep -v -e "^$SRV$" -e "^$HTTP$")   # que cierren las 16
check_admin "cupo libre otra vez" 0 '^reply_succeeded' "" -- stats
echo "monitoring_cli: cupo de sesiones de administración"

kill -INT "$SRV"
wait "$SRV"
status=$?
SRV=""
if [ "${VALGRIND:-0}" = "1" ]; then
    grep -E "definitely lost|indirectly lost|ERROR SUMMARY|All heap blocks" \
         "$WORK/valgrind.log" | sed 's/^==[0-9]*== /valgrind: /'
    [ "$status" -eq 0 ] || fail "valgrind encontró errores o fugas en el servidor (exit $status)"
    echo "monitoring_cli: cliente y servidor sin errores ni fugas en valgrind"
else
    [ "$status" -eq 0 ] || fail "el servidor salió con $status"
fi
echo "monitoring_cli: OK"
