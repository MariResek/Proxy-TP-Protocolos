#!/usr/bin/env bash
#
# tests/stress.sh - stress test del proxy, para el informe
#
# Con bin/tools/stress (las columnas están en tests/stress.c) mide:
#   1. concurrencia: N conexiones abiertas a la vez (NS)
#   2. throughput: K descargas en paralelo que suman TOTAL bytes (KS), con
#      cada tamaño de buffer (SIZES)
#   3. memoria del proxy con MEM_K descargas. Sale del throughput porque ahí
#      los buffers se llenan; con conexiones quietas casi no se usan.
# Cada punto es la mediana de REPS corridas, cada una con un proxy nuevo; en
# throughput también va el rango, para ver el ruido. Las tablas quedan en
# bin/stress/resultados.txt.
#
# El buffer se elige al compilar, con una variante por tamaño en
# bin/stress/<bytes>/.
#
# Uso, después de make (tarda unos 10 minutos):
#   tests/stress.sh
#   NS="100 500" KS="1 100" SIZES="4096" REPS=1 tests/stress.sh   más corto
set -u

ROOT=$(cd "$(dirname "$0")/.." && pwd)
TOOLS=${TOOLS:-$ROOT/bin/tools}
SOCKS_PORT=${SOCKS_PORT:-21090}
ADMIN_PORT=${ADMIN_PORT:-28090}
NS=${NS:-100 250 500 750 1000}
KS=${KS:-1 10 100 500}
SIZES=${SIZES:-1024 4096 16384 32768 65536}
REPS=${REPS:-3}
MEM_K=${MEM_K:-500}
TOTAL=${TOTAL:-1073741824}
OUT=$ROOT/bin/stress
WORK=$(mktemp -d)

SRV=""
cleanup() {
    [ -n "$SRV" ] && kill "$SRV" 2>/dev/null
    rm -rf "$WORK"
}
trap cleanup EXIT

fail() {
    echo "stress: FALLA: $*"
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

# levanta el proxy $1 y deja su pid en SRV
start_proxy() {
    "$1" -p "$SOCKS_PORT" -P "$ADMIN_PORT" \
         >"$WORK/access.log" 2>"$WORK/server.err" &
    SRV=$!
    wait_port "$SOCKS_PORT" 5 || fail "no levantó el proxy $1"
}

# después de la carga, SIGINT tiene que cerrarlo con 0
stop_proxy() {
    kill -INT "$SRV"
    wait "$SRV"
    local status=$?
    SRV=""
    [ "$status" -eq 0 ] || fail "el proxy salió con $status"
}

# measure <proxy> <columna> <argumentos de stress>: mide REPS veces y deja en
# MEDIAN la corrida del medio según <columna> y en RANGE su "min-max"
measure() {
    local bin=$1 col=$2 line
    shift 2
    : > "$WORK/reps.tsv"
    for _ in $(seq 1 "$REPS"); do
        start_proxy "$bin"
        line=$("$TOOLS/stress" -x "127.0.0.1:$SOCKS_PORT" -m "$SRV" "$@") \
            || fail "stress $* (proxy $bin)"
        stop_proxy
        printf '%s\n' "$line" >> "$WORK/reps.tsv"
    done
    MEDIAN=$(sort -t "$(printf '\t')" -k "$col,$col" -g "$WORK/reps.tsv" \
             | sed -n "$(( (REPS + 1) / 2 ))p")
    RANGE=$(awk -F'\t' -v c="$col" 'NR == 1 { lo = hi = $c }
                                    { if($c < lo) lo = $c; if($c > hi) hi = $c }
                                    END { print lo "-" hi }' "$WORK/reps.tsv")
}

table() {
    if command -v column >/dev/null; then column -t -s "$(printf '\t')"; else cat; fi
}

[ -x "$ROOT/bin/socks5d" ] || fail "no existe bin/socks5d (correr make)"
[ -x "$TOOLS/stress" ] || fail "no existe $TOOLS/stress (correr make)"

for b in $SIZES; do
    make -s -C "$ROOT" OUT="bin/stress/$b" BUFFER_SIZE="$b" "bin/stress/$b/socks5d" \
        || fail "no compiló la variante de $b bytes"
done

mkdir -p "$OUT"
exec 3>&1 > >(tee "$OUT/resultados.txt")
TEE=$!

echo "# stress test, $(date -u +%Y-%m-%dT%H:%M:%SZ)"
echo "# $(uname -srm) | $(gcc --version | head -1) | $(nproc) núcleos | ulimit -n $(ulimit -n)"
echo "# proxy, cliente y origen en la misma máquina (loopback)"
echo "# cada punto: mediana de $REPS corridas"

echo
echo "## 1. Concurrencia (bin/socks5d, buffer por defecto)"
# se mide fuera del pipe de table: dentro de un pipe, fail y cleanup no
# verían el proxy
for n in $NS; do
    measure "$ROOT/bin/socks5d" 3 -c "$n"
    printf '%s\n' "$MEDIAN" >> "$WORK/concurrency.tsv"
done
{
    printf 'N\testablecidas\tvivas\tcerradas\trep_error\tsin_respuesta\trss_kb\trecupera\n'
    cat "$WORK/concurrency.tsv"
} | table

echo
echo "## 2. Throughput ($TOTAL bytes repartidos entre K descargas; MB = 10^6 bytes)"
for b in $SIZES; do
    for k in $KS; do
        measure "$OUT/$b/socks5d" 4 -t "$k" -b "$TOTAL"
        printf '%s\t%s\t%s\n' "$b" "$MEDIAN" "$RANGE" >> "$WORK/throughput.tsv"
    done
done
{
    printf 'buffer\tK\tbytes\tsegundos\tMBps_total\tMBps_min\tMBps_prom\trss_kb\trango_MBps_total\n'
    cat "$WORK/throughput.tsv"
} | table

echo
echo "## 3. Memoria del proxy con $MEM_K descargas en paralelo (de la tabla 2)"
{
    printf 'buffer\tK\trss_kb\tMBps_total\n'
    awk -F'\t' -v k="$MEM_K" '$2 == k { print $1 "\t" $2 "\t" $8 "\t" $5 }' \
        "$WORK/throughput.tsv"
} | table

exec 1>&3 3>&-
wait "$TEE"
echo "stress: resultados en bin/stress/resultados.txt"
