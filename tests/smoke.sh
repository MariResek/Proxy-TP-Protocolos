#!/usr/bin/env bash
#
# tests/smoke.sh - prueba de humo del proxy
#
# Levanta el servidor, baja un archivo por el proxy desde un servidor HTTP
# local (bin/tools/origin), compara el sha256, corre bin/tools/partial
# (mensajes de a un byte), apaga todo con SIGINT y revisa que el log de
# accesos tenga la descarga con sus bytes.
#
# Uso (desde cualquier carpeta, después de `make`):
#   tests/smoke.sh                 prueba bin/socks5d
#   VALGRIND=1 tests/smoke.sh      lo mismo bajo valgrind; falla si hay fugas
#   SIZE=200M tests/smoke.sh       tamaño del archivo (por defecto 20M)
#
# Requiere: curl, nc. Opcional: valgrind.
set -u

ROOT=$(cd "$(dirname "$0")/.." && pwd)
BIN=${BIN:-$ROOT/bin/socks5d}
TOOLS=${TOOLS:-$ROOT/bin/tools}
SIZE=${SIZE:-20M}
SOCKS_PORT=${SOCKS_PORT:-21080}
ADMIN_PORT=${ADMIN_PORT:-28080}
HTTP_PORT=${HTTP_PORT:-28000}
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
    echo "smoke: FALLA: $*"
    [ -f "$WORK/server.err" ] && { echo "--- stderr del servidor"; cat "$WORK/server.err"; }
    exit 1
}

# espera hasta que haya algo escuchando en 127.0.0.1:$1 (máximo $2 segundos)
wait_port() {
    for _ in $(seq 1 $(( $2 * 10 ))); do
        nc -z 127.0.0.1 "$1" 2>/dev/null && return 0
        sleep 0.1
    done
    return 1
}

[ -x "$BIN" ] || fail "no existe $BIN (correr make)"
[ -x "$TOOLS/origin" ] && [ -x "$TOOLS/partial" ] \
    || fail "no existen las herramientas de $TOOLS (correr make)"

# 1. origen: un archivo al azar servido por HTTP
mkdir -p "$WORK/www"
head -c "$SIZE" /dev/urandom > "$WORK/www/file.bin"
"$TOOLS/origin" -l 127.0.0.1 -p "$HTTP_PORT" -f "$WORK/www/file.bin" \
    >/dev/null 2>&1 &
HTTP=$!
wait_port "$HTTP_PORT" 5 || fail "no levantó el servidor HTTP"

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

# 3. bajar el archivo por el proxy y comparar
curl -sS --max-time 300 --socks5 "127.0.0.1:$SOCKS_PORT" \
     "http://127.0.0.1:$HTTP_PORT/file.bin" -o "$WORK/got.bin" \
    || fail "curl por el proxy"
want=$(sha256sum < "$WORK/www/file.bin" | cut -d' ' -f1)
got=$(sha256sum < "$WORK/got.bin" | cut -d' ' -f1)
[ "$want" = "$got" ] || fail "sha256 distinto ($want vs $got)"
echo "smoke: $SIZE por el proxy, sha256 OK"

# 4. mensajes partidos de a un byte
"$TOOLS/partial" -x "127.0.0.1:$SOCKS_PORT" \
    || fail "bin/tools/partial"

# 5. apagar con SIGINT: tiene que salir con 0 (y sin fugas con valgrind)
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

# 6. log de accesos (campos en src/accesslog.h): la línea de la descarga
# tiene status 0, el pedido de curl hacia el origen y, hacia el cliente, al
# menos el archivo entero (más los encabezados HTTP)
line=$(awk -F'\t' -v port="$HTTP_PORT" \
           '$3 == "A" && $7 == port && $8 == 0' "$WORK/access.log" | head -1)
[ -n "$line" ] || fail "falta la línea de la descarga en el log de accesos"
size=$(wc -c < "$WORK/www/file.bin")
# un campo que falta cuenta como 0
to_origin=$(printf '%s\n' "$line" | cut -s -f9)
to_origin=${to_origin:-0}
to_client=$(printf '%s\n' "$line" | cut -s -f10)
to_client=${to_client:-0}
[ "$to_origin" -gt 0 ] || fail "el log dice 0 bytes al origen"
[ "$to_client" -ge "$size" ] \
    || fail "el log dice $to_client bytes al cliente y el archivo tiene $size"
echo "smoke: log de accesos OK ($to_origin bytes al origen, $to_client al cliente)"
echo "smoke: OK"
