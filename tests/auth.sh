#!/usr/bin/env bash
#
# tests/auth.sh - autenticación usuario/contraseña (RFC 1929) y su registro
#
# Levanta el servidor con un usuario (-u ana:secreto) y un origen HTTP local
# (bin/tools/origin), y prueba:
#   1. clave correcta: curl baja el archivo entero
#   2. clave incorrecta: el servidor responde 01 01 (VER 1, STATUS falla)
#   3. un cliente que solo ofrece "sin autenticación" (0x00) recibe 05 FF
#      (ningún método aceptable)
# Apaga todo con SIGINT y revisa el log de accesos: una línea A de ana con
# los bytes de la descarga, una línea F de ana por la clave incorrecta y
# ninguna clave escrita.
#
# Uso (desde cualquier carpeta, después de `make`):
#   tests/auth.sh                 prueba bin/socks5d
#   VALGRIND=1 tests/auth.sh      lo mismo bajo valgrind; falla si hay fugas
#
# Requiere: curl, nc, od. Opcional: valgrind.
set -u

ROOT=$(cd "$(dirname "$0")/.." && pwd)
BIN=${BIN:-$ROOT/bin/socks5d}
TOOLS=${TOOLS:-$ROOT/bin/tools}
SOCKS_PORT=${SOCKS_PORT:-21083}
ADMIN_PORT=${ADMIN_PORT:-28083}
HTTP_PORT=${HTTP_PORT:-28004}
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
    echo "auth: FALLA: $*"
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

# manda bytes crudos (escapados para printf) al proxy, $1 primero y $2 medio
# segundo después, y devuelve en hex todo lo que respondió, por ejemplo
# "05 02 01 01"
socks_raw() {
    (printf "$1"; sleep 0.5; printf "${2:-}"; sleep 1) \
        | nc -q 1 127.0.0.1 "$SOCKS_PORT" | od -An -tx1 | tr -s ' \n' ' ' \
        | sed 's/^ //; s/ $//'
}

[ -x "$BIN" ] || fail "no existe $BIN (correr make)"
[ -x "$TOOLS/origin" ] || fail "no existe $TOOLS/origin (correr make)"

# 1. origen HTTP con un archivo al azar
head -c 1M /dev/urandom > "$WORK/file.bin"
"$TOOLS/origin" -l 127.0.0.1 -p "$HTTP_PORT" -f "$WORK/file.bin" >/dev/null 2>&1 &
HTTP=$!
wait_port "$HTTP_PORT" 5 || fail "no levantó el origen HTTP"

# 2. el proxy con un usuario, con o sin valgrind
if [ "${VALGRIND:-0}" = "1" ]; then
    valgrind --leak-check=full --show-leak-kinds=definite,indirect \
             --error-exitcode=42 --log-file="$WORK/valgrind.log" \
             "$BIN" -p "$SOCKS_PORT" -P "$ADMIN_PORT" -u ana:secreto \
             >"$WORK/access.log" 2>"$WORK/server.err" &
    TIMEOUT=30
else
    "$BIN" -p "$SOCKS_PORT" -P "$ADMIN_PORT" -u ana:secreto \
           >"$WORK/access.log" 2>"$WORK/server.err" &
    TIMEOUT=5
fi
SRV=$!
wait_port "$SOCKS_PORT" "$TIMEOUT" || fail "no levantó el proxy"

# 3. clave correcta: baja el archivo entero
curl -sS --max-time 30 --socks5 "ana:secreto@127.0.0.1:$SOCKS_PORT" \
     "http://127.0.0.1:$HTTP_PORT/" -o "$WORK/got.bin" \
    || fail "curl con la clave correcta"
cmp -s "$WORK/file.bin" "$WORK/got.bin" || fail "el archivo llegó distinto"
echo "auth: clave correcta, archivo OK"

# 4. clave incorrecta. hello: VER 5, 1 método, 0x02 (usuario/contraseña);
# auth: VER 1, ULEN 3, "ana", PLEN 4, "mala". Respuestas: 05 02 y 01 01.
got=$(socks_raw '\x05\x01\x02' '\x01\x03ana\x04mala')
[ "$got" = "05 02 01 01" ] || fail "clave incorrecta respondió '$got' en vez de '05 02 01 01'"
echo "auth: clave incorrecta responde 01 01"

# 5. sin ofrecer usuario/contraseña (solo 0x00) cuando el servidor los pide
got=$(socks_raw '\x05\x01\x00')
[ "$got" = "05 ff" ] || fail "sin método aceptable respondió '$got' en vez de '05 ff'"
echo "auth: sin método aceptable responde 05 FF"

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

# 7. log de accesos (campos en src/accesslog.h)
line=$(awk -F'\t' -v port="$HTTP_PORT" \
           '$2 == "ana" && $3 == "A" && $7 == port && $8 == 0' "$WORK/access.log")
[ "$(printf '%s' "$line" | grep -c .)" -eq 1 ] \
    || fail "se esperaba una línea A de ana con status 0"
size=$(wc -c < "$WORK/file.bin")
to_client=$(printf '%s\n' "$line" | cut -s -f10)
[ "${to_client:-0}" -ge "$size" ] \
    || fail "la línea A no tiene los bytes de la descarga"

failed=$(awk -F'\t' '$2 == "ana" && $3 == "F" && $6 == "-" && $8 == "-"' \
             "$WORK/access.log" | grep -c .)
[ "$failed" -eq 1 ] || fail "se esperaba una línea F de ana y hay $failed"

grep -q -e secreto -e mala "$WORK/access.log" \
    && fail "una clave quedó escrita en el log de accesos"
echo "auth: log de accesos OK (A con bytes, F por la clave incorrecta, sin claves)"
echo "auth: OK"
