# TP Especial Protocolos de Comunicación 2026/2 - Grupo 15

Servidor proxy SOCKSv5 ([RFC 1928](https://www.rfc-editor.org/rfc/rfc1928)) con autenticación usuario/contraseña ([RFC 1929](https://www.rfc-editor.org/rfc/rfc1929)), métricas, registro de accesos y un protocolo de administración.

El informe está en [doc/Informe TPE - Grupo 15.pdf](<doc/Informe TPE - Grupo 15.pdf>) y la especificación del protocolo de administración, en [doc/protocolo-admin.md](doc/protocolo-admin.md).

## Compilar

Requiere Linux (probado en Ubuntu 22.04 con gcc 11.4), `make` y, para los tests, la biblioteca `check`:

```sh
sudo apt install build-essential check pkg-config
make            # compila bin/socks5d y el cliente de administración bin/client
make test       # compila y corre los tests unitarios
make debug      # compila con ASan y UBSan en bin/debug/
make clean
```

## Ejecutar

```sh
./bin/socks5d [-l dirección] [-p puerto] [-L dirección] [-P puerto] [-a usuario:clave] [-u usuario:clave]...
```

| Opción | Qué hace | Por defecto |
| --- | --- | --- |
| `-l <dirección>` | dirección donde escucha el proxy SOCKS (IPv4 o IPv6) | `::` (IPv4 e IPv6; si no hay IPv6, `0.0.0.0`) |
| `-p <puerto>` | puerto del proxy SOCKS | `1080` |
| `-L <dirección>` | dirección del servicio de administración | `127.0.0.1` |
| `-P <puerto>` | puerto del servicio de administración | `8080` |
| `-u <usuario>:<clave>` | usuario habilitado, hasta 10 | ninguno |
| `-a <usuario>:<clave>` | administrador del servicio de administración (3 intentos de login por conexión) | ninguno: nadie puede entrar |
| `-N` | deshabilita los disectores de contraseñas (2da entrega, por ahora no tiene efecto) | habilitados |
| `-h` | imprime la ayuda y termina | |
| `-v` | imprime la versión y termina | |

En `-u` y `-a` el nombre termina en el primer `:`. Si el nombre tiene un `:`, se escribe `\:`, y una barra se escribe `\\`. La clave va tal cual y puede tener `:`. Por ejemplo, `-a 'ad\:min:cla:ve'` define el usuario `ad:min` con la clave `cla:ve`.

El registro de accesos sale por la salida estándar y los mensajes del servidor por la salida de error. Ctrl+C (SIGINT) deja de aceptar conexiones nuevas y cierra el servidor cuando terminan las que están abiertas; un segundo Ctrl+C, o SIGTERM, lo cierra sin esperar. En los dos casos libera todo antes de salir.

Ejemplo:

```sh
./bin/socks5d -p 1080 -u ana:secreto > accesos.log &
curl --socks5 ana:secreto@127.0.0.1:1080 http://1.1.1.1
```

## Administración

El servidor atiende un protocolo de administración en `-L`/`-P` (por defecto `127.0.0.1:8080`). Está especificado en [doc/protocolo-admin.md](doc/protocolo-admin.md). Para usarlo hay que iniciar el servidor con `-a usuario:clave`, que es la credencial del administrador.

El cliente `bin/client` espera el saludo del servidor, se autentica, traduce el subcomando al comando del protocolo, muestra la respuesta sin los códigos y cierra. Con el subcomando `session` manda varios en la misma conexión: los lee de la entrada estándar, uno por línea (el último argumento es el resto de la línea, así que una clave puede tener espacios sin comillas), hasta `quit` o fin de archivo (Ctrl-D); `help` muestra la lista:

```sh
./bin/client [-L dirección] [-P puerto] -a usuario:clave SUBCOMANDO [ARGUMENTOS]...
./bin/client [-L dirección] [-P puerto] -a usuario:clave session
```

| Opción | Qué hace | Por defecto |
| --- | --- | --- |
| `-L <dirección>` | dirección del servicio de administración | `127.0.0.1` |
| `-P <puerto>` | puerto del servicio de administración | `8080` |
| `-a <usuario>:<clave>` | credencial del administrador (la de `-a` del servidor, con las mismas reglas de escape) | obligatoria |
| `-h` | imprime la ayuda y termina | |
| `-v` | imprime la versión y termina | |

| Subcomando | Comando del protocolo | Qué hace |
| --- | --- | --- |
| `stats` | `STATS` | métricas: conexiones históricas y actuales, bytes en cada sentido, respuestas por código REP |
| `users` | `USERS` | lista los usuarios del proxy |
| `add-user <usuario> <clave>` | `ADDUSER` | agrega un usuario (una clave con espacios va entre comillas) |
| `del-user <usuario>` | `DELUSER` | borra un usuario |
| `set-buffer <bytes>` | `SET BUFFER` | tamaño de buffer de las conexiones nuevas (512 a 1048576) |
| `set-timeout <connect\|idle\|handshake> <segundos>` | `SET TIMEOUT` | timeouts de las conexiones nuevas |
| `config` | `GET CONFIG` | configuración actual |

Los cambios de configuración los toman solo las conexiones SOCKS nuevas; las abiertas siguen con los valores con que se aceptaron. Nada se guarda: al reiniciar se vuelve a los valores por defecto.

Ejemplo:

```sh
./bin/socks5d -a admin:s3cr3t -u ana:secreto &
./bin/client -a admin:s3cr3t add-user bob 'clave de bob'
./bin/client -a admin:s3cr3t set-timeout idle 120
./bin/client -a admin:s3cr3t stats
printf 'users\nadd-user carla clave de carla\nconfig\n' | ./bin/client -a admin:s3cr3t session
```

El código de salida del cliente es 0 si todas las respuestas fueron `2xx`, 1 si el servidor respondió con algún error y 2 ante un error de uso (subcomando desconocido, argumentos de más o de menos, un número inválido) o de conexión. El protocolo también se puede usar a mano con `nc 127.0.0.1 8080`.

## Registro de accesos

Hay una línea por conexión, que se escribe cuando la conexión termina. Los campos van separados por tabs:

```
2026-11-29T19:07:35Z	ana	A	127.0.0.1	45772	example.com	80	0	78	1048893
2026-11-29T19:08:10Z	ana	F	127.0.0.1	45790	-	-	-	0	0
```

| # | Campo | Ejemplo |
| --- | --- | --- |
| 1 | fecha de la respuesta al pedido (ISO 8601, UTC) | `2026-11-29T19:07:35Z` |
| 2 | usuario (`-` si la conexión no se autenticó) | `ana` |
| 3 | tipo: `A` pedido respondido, `F` autenticación fallida | `A` |
| 4 | IP del cliente | `127.0.0.1` |
| 5 | puerto del cliente | `45772` |
| 6 | destino, como lo pidió el cliente (nombre o IP) | `example.com` |
| 7 | puerto del destino | `80` |
| 8 | código de respuesta (REP de RFC 1928, en decimal) | `0` |
| 9 | bytes enviados al origen | `78` |
| 10 | bytes enviados al cliente | `1048893` |

- En las líneas `F` no hubo pedido: destino, puerto y código van en `-`. La clave nunca se registra.
- En el usuario y el destino, los caracteres de control y la barra invertida se escriben como `\xHH`, para que un cliente no pueda meter campos o líneas falsas.
- Si la salida va más lenta que el tráfico, el servidor no se frena: descarta líneas y las cuenta en la métrica `log_lines_dropped`.

Por ejemplo, para saber quién se conectó a `example.com` y cuándo:

```sh
awk -F'\t' '$6 == "example.com" { print $1, $2, $4 }' accesos.log
```

## Pruebas

```sh
tests/smoke.sh                # baja un archivo por el proxy y compara el sha256
VALGRIND=1 tests/smoke.sh     # lo mismo bajo valgrind, falla si hay fugas
tests/fqdn.sh                 # destinos por nombre, resueltos por el proxy
tests/origen.sh               # códigos de error, reintento entre IPs, half-close
tests/auth.sh                 # usuario/contraseña y su registro en el log
tests/timeout.sh              # corta conexiones que no terminan el saludo (~15 s)
tests/pipelining.sh           # varios mensajes del saludo en una sola escritura
tests/sigint.sh               # cierre del servidor con SIGINT y SIGTERM
tests/monitoring_cli.sh       # el cliente bin/client: subcomandos, salida y errores
tests/stress.sh               # stress test para el informe (tarda unos minutos)
bin/tools/partial -x 127.0.0.1:1080      # mensajes de a un byte
```

Los scripts necesitan `curl`, `nc` y `od`. Usan las herramientas de `tests/*.c`
(origen HTTP y mensajes partidos), que `make` compila en `bin/tools/`.

## Estructura

| Carpeta | Contenido |
| --- | --- |
| `src/` | servidor; `src/*_test.c` son los tests unitarios |
| `client/` | cliente de administración (`client.c`) |
| `tests/` | pruebas de punta a punta |
| `doc/` | `Informe TPE - Grupo 15.pdf` (informe del trabajo) y `protocolo-admin.md` (especificación del protocolo de administración) |
| `bin/` | lo que genera `make` (no se versiona): `socks5d`, `client`, `tests/`, `tools/` |

Los módulos `buffer`, `netutils`, `parser`, `parser_utils`, `selector` y `stm` son código publicado por la cátedra (J. F. Codagnone) e incorporado con `git am`; `socks5nio.c` está basado en su ejemplo. Los cambios que les hicimos están en el commit "cátedra: arreglos mínimos para compilar sin warnings".
