#!/usr/bin/env bash
#
# tests/timeout.sh - timeout del saludo (src/config.h, 10 s por defecto)
#
# Levanta el servidor y un origen HTTP local (bin/tools/origin) y prueba, a
# la vez:
#   1. una conexión que no manda nada se cierra a los ~10 s del accept
#   2. una conexión que manda el hello de a un byte cada 4 s (no llega a
#      terminar el saludo) también se cierra a los ~10 s: se cuenta desde
#      el accept, no desde el último byte
#   3. una conexión que ya terminó el saludo y queda quieta 12 s (más que
#      el timeout) no se corta: después pide y recibe la respuesta
# Apaga todo con SIGINT. Tarda unos 15 s.
#
# Uso (desde cualquier carpeta, después de `make`):
#   tests/timeout.sh                 prueba bin/socks5d
#   VALGRIND=1 tests/timeout.sh      lo mismo bajo valgrind; falla si hay fugas
#
# Requiere: bash (por /dev/tcp), nc (netcat-openbsd, por -X y -N), timeout.
# Opcional: valgrind.
set -u

ROOT=$(cd "$(dirname "$0")/.." && pwd)
BIN=${BIN:-$ROOT/bin/socks5d}
TOOLS=${TOOLS:-$ROOT/bin/tools}
SOCKS_PORT=${SOCKS_PORT:-21084}
ADMIN_PORT=${ADMIN_PORT:-28084}
HTTP_PORT=${HTTP_PORT:-28005}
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
    echo "timeout: FALLA: $*"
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

# se conecta al proxy, le manda lo que lee de stdin y escribe en el archivo
# $1 cuántos segundos pasaron hasta que el proxy cerró (o "nunca" si a los
# 20 s seguía abierta). Quien llama mantiene stdin abierto menos de 20 s.
# (nc no sirve: con stdin abierto no termina cuando el otro lado cierra; cat
# sí termina apenas lee el fin de la conexión)
seconds_until_closed() {
    local start feeder rc
    exec 3<>"/dev/tcp/127.0.0.1/$SOCKS_PORT" || { echo "sin conexión" > "$1"; return; }
    start=$(date +%s)
    cat >&3 2>/dev/null &
    feeder=$!
    timeout 20 cat <&3 >/dev/null 2>&1
    rc=$?
    # 124: timeout lo cortó, el proxy nunca cerró. Cualquier otro valor
    # (0 por fin de conexión, 1 por un reset) es que cerró.
    if [ "$rc" -eq 124 ]; then
        echo nunca > "$1"
    else
        echo $(( $(date +%s) - start )) > "$1"
    fi
    kill "$feeder" 2>/dev/null
    exec 3>&-
}

[ -x "$BIN" ] || fail "no existe $BIN (correr make)"
[ -x "$TOOLS/origin" ] || fail "no existe $TOOLS/origin (correr make)"

# 1. origen HTTP
echo hola > "$WORK/f"
"$TOOLS/origin" -l 127.0.0.1 -p "$HTTP_PORT" -f "$WORK/f" >/dev/null 2>&1 &
HTTP=$!
wait_port "$HTTP_PORT" 5 || fail "no levantó el origen HTTP"

# 2. el proxy, con o sin valgrind
if [ "${VALGRIND:-0}" = "1" ]; then
    valgrind --leak-check=full --show-leak-kinds=definite,indirect \
             --error-exitcode=42 --log-file="$WORK/valgrind.log" \
             "$BIN" -p "$SOCKS_PORT" -P "$ADMIN_PORT" \
             >"$WORK/access.log" 2>"$WORK/server.err" &
    TIMEOUT=30
else
    "$BIN" -p "$SOCKS_PORT" -P "$ADMIN_PORT" \
           >"$WORK/access.log" 2>"$WORK/server.err" &
    TIMEOUT=5
fi
SRV=$!
wait_port "$SOCKS_PORT" "$TIMEOUT" || fail "no levantó el proxy"

# 3. las tres conexiones a la vez
# muda: stdin abierto 15 s sin mandar nada
sleep 15 | seconds_until_closed "$WORK/muda" &
MUDA=$!
# lenta: hello con 3 métodos (05 03 00 01 02), un byte cada 4 s; el saludo
# recién terminaría a los 16 s
(printf '\x05'; sleep 4; printf '\x03'; sleep 4; printf '\x00'; sleep 4
 printf '\x01'; sleep 3) 2>/dev/null | seconds_until_closed "$WORK/lenta" &
LENTA=$!
# quieta: nc hace el saludo SOCKS enseguida, después espera 12 s y pide
(sleep 12; printf 'GET / HTTP/1.0\r\n\r\n') \
    | nc -N -w 20 -X 5 -x "127.0.0.1:$SOCKS_PORT" 127.0.0.1 "$HTTP_PORT" \
    > "$WORK/quieta" &
QUIETA=$!
wait "$MUDA" "$LENTA" "$QUIETA"

# el timeout se revisa una vez por segundo: se acepta de 9 a 12 s
in_range() { [ "$1" != nunca ] && [ "$1" -ge 9 ] && [ "$1" -le 12 ]; }

got=$(cat "$WORK/muda")
in_range "$got" || fail "la conexión muda se cerró a los '$got' s (se esperaba ~10)"
echo "timeout: conexión muda cerrada a los $got s"

got=$(cat "$WORK/lenta")
in_range "$got" || fail "la conexión lenta se cerró a los '$got' s (se esperaba ~10)"
echo "timeout: conexión lenta cerrada a los $got s"

got=$(tail -1 "$WORK/quieta")
[ "$got" = "hola" ] || fail "la conexión quieta se cortó ('$got')"
echo "timeout: conexión quieta 12 s después del saludo sigue andando"

# 4. apagar con SIGINT
kill -INT "$SRV"
wait "$SRV"
status=$?
SRV=""
if [ "${VALGRIND:-0}" = "1" ]; then
    grep -E "definitely lost|indirectly lost|ERROR SUMMARY|All heap blocks" \
         "$WORK/valgrind.log" | sed 's/^==[0-9]*== /valgrind: /'
    [ "$status" -eq 0 ] || fail "valgrind encontró errores o fugas (exit $status)"
else
    [ "$status" -eq 0 ] || fail "el servidor salió con $status"
fi
echo "timeout: OK"
