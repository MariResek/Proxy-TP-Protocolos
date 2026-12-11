#!/usr/bin/env bash
#
# tests/pipelining.sh - mensajes del saludo que llegan juntos (pipelining)
#
# TCP no respeta los límites de los mensajes: un cliente que no espera las
# respuestas puede mandar hello, autenticación, pedido y hasta los datos
# para el origen en una sola escritura. Prueba, con printf y nc:
#   1. hello + autenticación juntos: responde 05 02 y 01 00
#   2. hello + autenticación + pedido + GET juntos: responde todo y llega la
#      respuesta del origen
#   3. lo mismo sin autenticación (otro servidor, sin usuarios)
#   4. hello + clave incorrecta + pedido juntos: responde 01 01 y cierra sin
#      responder el pedido
#   5. todo junto y el cliente cierra su escritura (nc -N): igual responde
# Apaga todo con SIGINT.
#
# Uso (desde cualquier carpeta, después de `make`):
#   tests/pipelining.sh                 prueba bin/socks5d
#   VALGRIND=1 tests/pipelining.sh      lo mismo bajo valgrind; falla si hay fugas
#
# Requiere: nc (netcat-openbsd, por -q y -N), od. Opcional: valgrind.
set -u

ROOT=$(cd "$(dirname "$0")/.." && pwd)
BIN=${BIN:-$ROOT/bin/socks5d}
TOOLS=${TOOLS:-$ROOT/bin/tools}
AUTH_PORT=${AUTH_PORT:-21084}
NOAUTH_PORT=${NOAUTH_PORT:-21085}
HTTP_PORT=${HTTP_PORT:-28006}
WORK=$(mktemp -d)

SRV_AUTH=""
SRV_NOAUTH=""
HTTP=""
cleanup() {
    [ -n "$SRV_AUTH" ]   && kill "$SRV_AUTH"   2>/dev/null
    [ -n "$SRV_NOAUTH" ] && kill "$SRV_NOAUTH" 2>/dev/null
    [ -n "$HTTP" ]       && kill "$HTTP"       2>/dev/null
    rm -rf "$WORK"
}
trap cleanup EXIT

fail() {
    echo "pipelining: FALLA: $*"
    for f in "$WORK"/*.err; do
        [ -s "$f" ] && { echo "--- $f"; cat "$f"; }
    done
    exit 1
}

wait_port() {
    for _ in $(seq 1 $(( $2 * 10 ))); do
        nc -z 127.0.0.1 "$1" 2>/dev/null && return 0
        sleep 0.1
    done
    return 1
}

# levanta el proxy en el puerto $1 (admin en $2) con el resto de los
# argumentos; deja el pid en la variable cuyo nombre es $3
start_proxy() {
    local port=$1 admin=$2 var=$3
    shift 3
    if [ "${VALGRIND:-0}" = "1" ]; then
        valgrind --leak-check=full --show-leak-kinds=definite,indirect \
                 --error-exitcode=42 --log-file="$WORK/valgrind-$port.log" \
                 "$BIN" -p "$port" -P "$admin" "$@" \
                 >"$WORK/access-$port.log" 2>"$WORK/server-$port.err" &
    else
        "$BIN" -p "$port" -P "$admin" "$@" \
               >"$WORK/access-$port.log" 2>"$WORK/server-$port.err" &
    fi
    printf -v "$var" '%s' "$!"
    wait_port "$port" "$TIMEOUT" || fail "no levantó el proxy en $port"
}

# apaga el proxy cuyo pid es $1 y, con valgrind, revisa su log ($2: puerto)
stop_proxy() {
    kill -INT "$1"
    wait "$1"
    local status=$?
    if [ "${VALGRIND:-0}" = "1" ]; then
        grep -E "definitely lost|indirectly lost|ERROR SUMMARY|All heap blocks" \
             "$WORK/valgrind-$2.log" | sed 's/^==[0-9]*== /valgrind: /'
        [ "$status" -eq 0 ] || fail "valgrind encontró errores o fugas en $2 (exit $status)"
    else
        [ "$status" -eq 0 ] || fail "el servidor de $2 salió con $status"
    fi
}

# manda $2 (hex escapado para printf) en una sola escritura al puerto $1 y
# deja la respuesta cruda en $WORK/out; imprime sus primeros $3 bytes en hex
send_all() {
    (printf "$2"; sleep 1) | nc -q 2 127.0.0.1 "$1" > "$WORK/out"
    head -c "$3" "$WORK/out" | od -An -tx1 | tr -s ' \n' ' ' | sed 's/^ //; s/ $//'
}

[ -x "$BIN" ] || fail "no existe $BIN (correr make)"
[ -x "$TOOLS/origin" ] || fail "no existe $TOOLS/origin (correr make)"
[ "${VALGRIND:-0}" = "1" ] && TIMEOUT=30 || TIMEOUT=5

# origen HTTP que sirve "hola"
echo hola > "$WORK/f"
"$TOOLS/origin" -l 127.0.0.1 -p "$HTTP_PORT" -f "$WORK/f" >/dev/null 2>&1 &
HTTP=$!
wait_port "$HTTP_PORT" 5 || fail "no levantó el origen HTTP"

start_proxy "$AUTH_PORT"   28084 SRV_AUTH -u hola:123
start_proxy "$NOAUTH_PORT" 28085 SRV_NOAUTH

HELLO_AUTH='\x05\x01\x02'
AUTH_OK='\x01\x04hola\x03123'
AUTH_BAD='\x01\x04hola\x03xyz'
HELLO_NOAUTH='\x05\x01\x00'
# CONNECT a 127.0.0.1:$HTTP_PORT
REQUEST=$(printf '\\x05\\x01\\x00\\x01\\x7f\\x00\\x00\\x01\\x%02x\\x%02x' \
                 $(( HTTP_PORT >> 8 )) $(( HTTP_PORT & 255 )))
GET='GET / HTTP/1.0\r\n\r\n'

# 1. hello + autenticación (el caso de la corrección)
got=$(send_all "$AUTH_PORT" "$HELLO_AUTH$AUTH_OK" 4)
[ "$got" = "05 02 01 00" ] || fail "hello + auth respondió '$got' en vez de '05 02 01 00'"
echo "pipelining: hello + autenticación OK"

# 2. hello + autenticación + pedido + GET
got=$(send_all "$AUTH_PORT" "$HELLO_AUTH$AUTH_OK$REQUEST$GET" 6)
[ "$got" = "05 02 01 00 05 00" ] || fail "con auth respondió '$got' en vez de '05 02 01 00 05 00'"
grep -aq '^hola$' "$WORK/out" || fail "con auth no llegó la respuesta del origen"
echo "pipelining: hello + autenticación + pedido + datos OK"

# 3. sin autenticación: hello + pedido + GET
got=$(send_all "$NOAUTH_PORT" "$HELLO_NOAUTH$REQUEST$GET" 4)
[ "$got" = "05 00 05 00" ] || fail "sin auth respondió '$got' en vez de '05 00 05 00'"
grep -aq '^hola$' "$WORK/out" || fail "sin auth no llegó la respuesta del origen"
echo "pipelining: hello + pedido + datos (sin autenticación) OK"

# 4. clave incorrecta: 01 01 y nada más
got=$(send_all "$AUTH_PORT" "$HELLO_AUTH$AUTH_BAD$REQUEST" 16)
[ "$got" = "05 02 01 01" ] || fail "clave incorrecta respondió '$got' en vez de '05 02 01 01'"
echo "pipelining: clave incorrecta responde 01 01 y cierra"

# 5. todo junto y el cliente cierra su escritura enseguida
printf "$HELLO_NOAUTH$REQUEST$GET" | nc -N -w 5 127.0.0.1 "$NOAUTH_PORT" > "$WORK/out"
grep -aq '^hola$' "$WORK/out" || fail "con nc -N no llegó la respuesta del origen"
echo "pipelining: todo junto y cierre de escritura OK"

stop_proxy "$SRV_AUTH" "$AUTH_PORT";     SRV_AUTH=""
stop_proxy "$SRV_NOAUTH" "$NOAUTH_PORT"; SRV_NOAUTH=""
echo "pipelining: OK"
