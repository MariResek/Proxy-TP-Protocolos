#!/usr/bin/env bash
#
# tests/fqdn.sh - destinos por nombre (ATYP 0x03), resueltos por el proxy
#
# Levanta el servidor y un origen HTTP local (bin/tools/origin), y con
# curl --socks5-hostname (el proxy resuelve el nombre) prueba:
#   1. bajar un archivo de http://localhost y comparar el sha256
#   2. varios pedidos con FQDN a la vez (el selector no se traba)
#   3. un host inexistente responde 0x04 (host unreachable)
# Apaga todo con SIGINT y revisa el log de accesos.
#
# Uso (desde cualquier carpeta, después de `make`):
#   tests/fqdn.sh                 prueba bin/socks5d
#   VALGRIND=1 tests/fqdn.sh      lo mismo bajo valgrind; falla si hay fugas
#
# Requiere: curl, nc. Opcional: valgrind.
set -u

ROOT=$(cd "$(dirname "$0")/.." && pwd)
BIN=${BIN:-$ROOT/bin/socks5d}
TOOLS=${TOOLS:-$ROOT/bin/tools}
SOCKS_PORT=${SOCKS_PORT:-21081}
ADMIN_PORT=${ADMIN_PORT:-28081}
HTTP_PORT=${HTTP_PORT:-28001}
PARALLEL=${PARALLEL:-20}
WORK=$(mktemp -d)

SRV=""
HTTP4=""
HTTP6=""
cleanup() {
    [ -n "$SRV" ]   && kill "$SRV"   2>/dev/null
    [ -n "$HTTP4" ] && kill "$HTTP4" 2>/dev/null
    [ -n "$HTTP6" ] && kill "$HTTP6" 2>/dev/null
    rm -rf "$WORK"
}
trap cleanup EXIT

fail() {
    echo "fqdn: FALLA: $*"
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

[ -x "$BIN" ] || fail "no existe $BIN (correr make)"
[ -x "$TOOLS/origin" ] || fail "no existe $TOOLS/origin (correr make)"

# 1. origen HTTP. "localhost" puede resolver a 127.0.0.1 o a ::1 según la
#    máquina, así que se escucha en las dos. Si no hay IPv6, el de ::1 no
#    levanta y no pasa nada.
mkdir -p "$WORK/www"
head -c 2M /dev/urandom > "$WORK/www/file.bin"
"$TOOLS/origin" -l 127.0.0.1 -p "$HTTP_PORT" -f "$WORK/www/file.bin" \
    >/dev/null 2>&1 &
HTTP4=$!
"$TOOLS/origin" -l ::1 -p "$HTTP_PORT" -f "$WORK/www/file.bin" \
    >/dev/null 2>&1 &
HTTP6=$!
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

PROXY="127.0.0.1:$SOCKS_PORT"

# 3. un archivo por nombre
curl -sS --max-time 60 --socks5-hostname "$PROXY" \
     "http://localhost:$HTTP_PORT/file.bin" -o "$WORK/got.bin" \
    || fail "curl a localhost por el proxy"
want=$(sha256sum < "$WORK/www/file.bin" | cut -d' ' -f1)
got=$(sha256sum < "$WORK/got.bin" | cut -d' ' -f1)
[ "$want" = "$got" ] || fail "sha256 distinto ($want vs $got)"
echo "fqdn: localhost por el proxy, sha256 OK"

# 4. varios a la vez: cada uno con su hilo de resolución
pids=""
for i in $(seq 1 "$PARALLEL"); do
    curl -sS --max-time 60 --socks5-hostname "$PROXY" \
         "http://localhost:$HTTP_PORT/file.bin" -o "$WORK/par$i.bin" &
    pids="$pids $!"
done
for p in $pids; do
    wait "$p" || fail "uno de los $PARALLEL curl en paralelo"
done
for i in $(seq 1 "$PARALLEL"); do
    got=$(sha256sum < "$WORK/par$i.bin" | cut -d' ' -f1)
    [ "$want" = "$got" ] || fail "sha256 distinto en el curl $i"
done
echo "fqdn: $PARALLEL pedidos en paralelo OK"

# 5. host inexistente: .invalid nunca resuelve (RFC 2606)
if curl -sS --max-time 30 --socks5-hostname "$PROXY" \
        "http://noexiste.invalid/" -o /dev/null 2>"$WORK/curl.err"; then
    fail "noexiste.invalid no debería andar"
fi
echo "fqdn: noexiste.invalid falla como debe ($(tr -d '\n' < "$WORK/curl.err"))"

# 6. apagar con SIGINT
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

# el log guarda el nombre como lo pidió el cliente, el puerto y el código
grep -q "localhost	$HTTP_PORT	0" "$WORK/access.log" \
    || fail "falta la línea de localhost en el log de accesos"
grep -q "noexiste.invalid	80	4" "$WORK/access.log" \
    || fail "noexiste.invalid no respondió 0x04 (ver log de accesos)"
echo "fqdn: OK"
