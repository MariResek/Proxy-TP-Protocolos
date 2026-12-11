#!/usr/bin/env bash
#
# tests/sigint.sh - cierre del servidor con señales (ver src/main.c)
#
# Levanta un origen HTTP local (bin/tools/origin) y, en cada caso, un proxy
# con una descarga lenta en curso (curl --limit-rate):
#   1. un SIGINT: el proxy deja de aceptar conexiones (SOCKS y admin) pero
#      la descarga termina completa (mismo sha256), queda en el log de
#      accesos y recién ahí el proxy sale solo, con 0
#   2. dos SIGINT: el segundo corta la descarga y el proxy sale enseguida
#   3. SIGTERM: corta la descarga y el proxy sale enseguida
# Tarda unos 10 s.
#
# Uso (desde cualquier carpeta, después de `make`):
#   tests/sigint.sh                 prueba bin/socks5d
#   VALGRIND=1 tests/sigint.sh      lo mismo bajo valgrind; falla si hay fugas
#
# Requiere: curl, nc. Opcional: valgrind.
set -u

ROOT=$(cd "$(dirname "$0")/.." && pwd)
BIN=${BIN:-$ROOT/bin/socks5d}
TOOLS=${TOOLS:-$ROOT/bin/tools}
SOCKS_PORT=${SOCKS_PORT:-21085}
ADMIN_PORT=${ADMIN_PORT:-28085}
HTTP_PORT=${HTTP_PORT:-28006}
# 40 MB a 8 MB/s: la descarga dura unos 5 s. Tiene que ser bastante más
# grande que los buffers de los sockets (en loopback, varios MB): si no, el
# proxy ya pasó todo al kernel cuando llega la señal y cortarlo no corta nada
SIZE=40M
RATE=8M
WORK=$(mktemp -d)

SRV=""
HTTP=""
CURL=""
cleanup() {
    [ -n "$CURL" ] && kill "$CURL" 2>/dev/null
    [ -n "$SRV" ]  && kill "$SRV"  2>/dev/null
    [ -n "$HTTP" ] && kill "$HTTP" 2>/dev/null
    rm -rf "$WORK"
}
trap cleanup EXIT

fail() {
    echo "sigint: FALLA: $*"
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

# espera hasta $2 segundos a que termine el proceso $1; 1 si sigue vivo
wait_exit() {
    for _ in $(seq 1 $(( $2 * 10 ))); do
        kill -0 "$1" 2>/dev/null || return 0
        sleep 0.1
    done
    return 1
}

# levanta el proxy (con o sin valgrind) y deja su pid en SRV
start_server() {
    if [ "${VALGRIND:-0}" = "1" ]; then
        valgrind --leak-check=full --show-leak-kinds=definite,indirect \
                 --error-exitcode=42 --log-file="$WORK/valgrind.log" \
                 "$BIN" -p "$SOCKS_PORT" -P "$ADMIN_PORT" \
                 >"$WORK/access.log" 2>"$WORK/server.err" &
    else
        "$BIN" -p "$SOCKS_PORT" -P "$ADMIN_PORT" \
               >"$WORK/access.log" 2>"$WORK/server.err" &
    fi
    SRV=$!
    wait_port "$SOCKS_PORT" "$TIMEOUT" || fail "no levantó el proxy"
}

# arranca la descarga lenta, deja su pid en CURL y espera a que lleguen los
# primeros bytes: así la conexión ya está aceptada cuando llega la señal
start_download() {
    rm -f "$WORK/got.bin"
    curl -sS --max-time 60 --limit-rate "$RATE" \
         --socks5 "127.0.0.1:$SOCKS_PORT" \
         "http://127.0.0.1:$HTTP_PORT/file.bin" -o "$WORK/got.bin" \
         2>/dev/null &
    CURL=$!
    for _ in $(seq 1 50); do
        [ -s "$WORK/got.bin" ] && return 0
        sleep 0.1
    done
    fail "la descarga no empezó"
}

# espera a que el proxy salga y revisa el código (y valgrind si corresponde)
check_server_exit() {
    wait "$SRV"
    local status=$?
    SRV=""
    if [ "${VALGRIND:-0}" = "1" ]; then
        grep -E "definitely lost|indirectly lost|ERROR SUMMARY|All heap blocks" \
             "$WORK/valgrind.log" | sed 's/^==[0-9]*== /valgrind: /'
        [ "$status" -eq 0 ] || fail "valgrind encontró errores o fugas (exit $status)"
    else
        [ "$status" -eq 0 ] || fail "el servidor salió con $status"
    fi
}

[ -x "$BIN" ] || fail "no existe $BIN (correr make)"
[ -x "$TOOLS/origin" ] || fail "no existe $TOOLS/origin (correr make)"

if [ "${VALGRIND:-0}" = "1" ]; then
    TIMEOUT=30
else
    TIMEOUT=5
fi

# origen: un archivo al azar servido por HTTP
head -c "$SIZE" /dev/urandom > "$WORK/file.bin"
"$TOOLS/origin" -l 127.0.0.1 -p "$HTTP_PORT" -f "$WORK/file.bin" \
    >/dev/null 2>&1 &
HTTP=$!
wait_port "$HTTP_PORT" 5 || fail "no levantó el origen HTTP"

# 1. un SIGINT: deja de aceptar, espera a la descarga y sale solo
start_server
start_download
kill -INT "$SRV"
sleep 0.5
kill -0 "$CURL" 2>/dev/null \
    || fail "la descarga terminó antes de la señal; la prueba no sirve"
kill -0 "$SRV" 2>/dev/null || fail "el proxy salió sin esperar la descarga"
nc -z 127.0.0.1 "$SOCKS_PORT" 2>/dev/null \
    && fail "el proxy sigue aceptando conexiones SOCKS después de SIGINT"
nc -z 127.0.0.1 "$ADMIN_PORT" 2>/dev/null \
    && fail "el proxy sigue aceptando conexiones de admin después de SIGINT"
echo "sigint: después de SIGINT no acepta conexiones nuevas y sigue vivo"

wait "$CURL" || fail "la descarga se cortó (curl salió con $?)"
CURL=""
want=$(sha256sum < "$WORK/file.bin" | cut -d' ' -f1)
got=$(sha256sum < "$WORK/got.bin" | cut -d' ' -f1)
[ "$want" = "$got" ] || fail "sha256 distinto ($want vs $got)"
echo "sigint: la descarga en curso terminó completa, sha256 OK"

wait_exit "$SRV" "$TIMEOUT" \
    || fail "el proxy no salió después de terminar la descarga"
check_server_exit
echo "sigint: el proxy salió solo al terminar la descarga"

# la descarga quedó en el log de accesos (campos en src/accesslog.h)
awk -F'\t' -v port="$HTTP_PORT" '$3 == "A" && $7 == port && $8 == 0' \
    "$WORK/access.log" | grep -q . \
    || fail "falta la línea de la descarga en el log de accesos"
echo "sigint: la descarga está en el log de accesos"

# 2. dos SIGINT: el segundo corta sin esperar
start_server
start_download
kill -INT "$SRV"
sleep 0.5
kill -0 "$SRV" 2>/dev/null || fail "el proxy salió con el primer SIGINT"
kill -INT "$SRV"
wait_exit "$SRV" "$TIMEOUT" || fail "el proxy no salió con el segundo SIGINT"
check_server_exit
wait "$CURL" && fail "la descarga terminó bien aunque se cortó el proxy"
CURL=""
echo "sigint: con un segundo SIGINT corta la descarga y sale enseguida"

# 3. SIGTERM: corta sin esperar
start_server
start_download
kill -TERM "$SRV"
wait_exit "$SRV" "$TIMEOUT" || fail "el proxy no salió con SIGTERM"
check_server_exit
wait "$CURL" && fail "la descarga terminó bien aunque se cortó el proxy"
CURL=""
echo "sigint: con SIGTERM corta la descarga y sale enseguida"

echo "sigint: OK"
