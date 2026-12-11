#!/usr/bin/env bash
#
# tests/origen.sh - conexión al origen: códigos de error, reintento entre IPs
#                   y half-close
#
# Levanta el servidor y un origen HTTP local (bin/tools/origin) y prueba:
#   1. puerto cerrado responde 0x05 (connection refused)
#   2. CMD BIND (0x02) responde 0x07 (command not supported)
#   3. ATYP desconocido (0x05) responde 0x08 (address type not supported)
#   4. half-close: el cliente cierra su lado de escritura (nc -N) y la
#      respuesta del origen llega igual
#   5. reintento: un nombre con dos IPs, la primera sin nadie escuchando,
#      conecta a la segunda. Necesita poder escribir /etc/hosts: sin root,
#      el script se vuelve a ejecutar con unshare sobre una copia propia de
#      /etc/hosts (no toca el sistema); si tampoco se puede, se saltea.
# Apaga todo con SIGINT y revisa el log de accesos.
#
# Uso (desde cualquier carpeta, después de `make`):
#   tests/origen.sh                 prueba bin/socks5d
#   VALGRIND=1 tests/origen.sh      lo mismo bajo valgrind; falla si hay fugas
#
# Requiere: curl, nc (netcat-openbsd, por -X y -N), od. Opcional: valgrind.
set -u

# Sin root /etc/hosts no se puede escribir y el reintento se saltearía. Si
# el kernel lo permite, el script se vuelve a ejecutar con `unshare -rm`
# (espacio de nombres de usuario y de montaje): adentro es "root" y
# /etc/hosts es una copia montada encima, así que el sistema no se toca.
if [ ! -w /etc/hosts ] && [ -z "${ORIGEN_UNSHARED:-}" ] \
   && unshare -rm true 2>/dev/null; then
    HOSTS_COPY=$(mktemp)
    cp /etc/hosts "$HOSTS_COPY"
    ORIGEN_UNSHARED=1 unshare -rm sh -c \
        'mount --bind "$1" /etc/hosts && shift && exec "$@"' \
        sh "$HOSTS_COPY" "$0" "$@"
    status=$?
    rm -f "$HOSTS_COPY"
    exit "$status"
fi

ROOT=$(cd "$(dirname "$0")/.." && pwd)
BIN=${BIN:-$ROOT/bin/socks5d}
TOOLS=${TOOLS:-$ROOT/bin/tools}
SOCKS_PORT=${SOCKS_PORT:-21082}
ADMIN_PORT=${ADMIN_PORT:-28082}
HTTP_PORT=${HTTP_PORT:-28002}
CLOSED_PORT=${CLOSED_PORT:-28003}
WORK=$(mktemp -d)

SRV=""
HTTP=""
HTTP2=""
HOSTS_ADDED=0
cleanup() {
    [ -n "$SRV" ]   && kill "$SRV"   2>/dev/null
    [ -n "$HTTP" ]  && kill "$HTTP"  2>/dev/null
    [ -n "$HTTP2" ] && kill "$HTTP2" 2>/dev/null
    [ "$HOSTS_ADDED" = "1" ] && sed -i '/reintento\.test/d' /etc/hosts 2>/dev/null
    rm -rf "$WORK"
}
trap cleanup EXIT

fail() {
    echo "origen: FALLA: $*"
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

# manda hello + request (hex escapado para printf) y devuelve el REP, el
# segundo byte de la respuesta al request, en hex
socks_rep() {
    (printf '\x05\x01\x00'; sleep 0.5; printf "$1"; sleep 1) \
        | nc -q 1 127.0.0.1 "$SOCKS_PORT" | od -An -tx1 | tr -s ' \n' ' ' \
        | awk '{ print $4 }'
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
PROXY="127.0.0.1:$SOCKS_PORT"

# 3. puerto cerrado: 0x05
if curl -sS --max-time 10 --socks5 "$PROXY" "http://127.0.0.1:$CLOSED_PORT/" \
        -o /dev/null 2>"$WORK/curl.err"; then
    fail "el puerto $CLOSED_PORT no debería estar abierto"
fi
grep -q "(5)" "$WORK/curl.err" || fail "puerto cerrado: $(cat "$WORK/curl.err")"
echo "origen: puerto cerrado responde 0x05"

# 4. CMD BIND: 0x07. ATYP 0x05: 0x08
rep=$(socks_rep '\x05\x02\x00\x01\x7f\x00\x00\x01\x00\x50')
[ "$rep" = "07" ] || fail "CMD 0x02 respondió $rep en vez de 07"
echo "origen: BIND responde 0x07"
rep=$(socks_rep '\x05\x01\x00\x05\x7f\x00\x00\x01\x00\x50')
[ "$rep" = "08" ] || fail "ATYP 0x05 respondió $rep en vez de 08"
echo "origen: ATYP desconocido responde 0x08"

# 5. half-close: nc -N cierra su escritura después de mandar el pedido
got=$(printf 'GET / HTTP/1.0\r\n\r\n' \
      | nc -N -w 10 -X 5 -x "$PROXY" 127.0.0.1 "$HTTP_PORT" | tail -1)
[ "$got" = "hola" ] || fail "half-close: no llegó la respuesta ('$got')"
echo "origen: half-close OK"

# 6. reintento entre IPs (solo si se puede escribir /etc/hosts)
if [ -w /etc/hosts ]; then
    # 127.0.0.1 va primero (RFC 6724) y en ese puerto no hay nadie; el
    # origen escucha en 127.0.0.2
    printf '127.0.0.1 reintento.test\n127.0.0.2 reintento.test\n' >> /etc/hosts
    HOSTS_ADDED=1
    "$TOOLS/origin" -l 127.0.0.2 -p "$CLOSED_PORT" -f "$WORK/f" >/dev/null 2>&1 &
    HTTP2=$!
    sleep 0.3
    got=$(curl -sS --max-time 10 --socks5-hostname "$PROXY" \
               "http://reintento.test:$CLOSED_PORT/") \
        || fail "reintento: curl falló"
    [ "$got" = "hola" ] || fail "reintento: respuesta '$got'"
    echo "origen: reintento a la segunda IP OK"
else
    echo "origen: (se saltea el reintento: /etc/hosts no se puede escribir)"
fi

# 7. apagar con SIGINT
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

grep -q "127.0.0.1	$CLOSED_PORT	5" "$WORK/access.log" \
    || fail "falta la línea del puerto cerrado (5) en el log de accesos"
echo "origen: OK"
