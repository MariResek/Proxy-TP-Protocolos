# Protocolo de administración y monitoreo del proxy SOCKSv5

**Versión 1** · Protocolos de Comunicación 2026/2 · ITBA · Grupo 15 · Diciembre 2026

Protocolo de texto sobre TCP, orientado a líneas y con códigos de respuesta al estilo de SMTP. Con él, un administrador monitorea y configura en tiempo de ejecución el proxy `bin/socks5d`. Lo implementa el cliente `bin/client`.

## Contenido

1. [Introducción](#1-introducción)
2. [Convenciones](#2-convenciones)
3. [Transporte y conexiones](#3-transporte-y-conexiones)
4. [Formato de los mensajes](#4-formato-de-los-mensajes)
   - 4.1 Comandos · 4.2 Respuestas · 4.3 Respuestas de varias líneas · 4.4 Códigos de respuesta
5. [Autenticación](#5-autenticación)
6. [Comandos](#6-comandos)
   - 6.1 QUIT · 6.2 STATS · 6.3 USERS · 6.4 ADDUSER · 6.5 DELUSER · 6.6 SET BUFFER · 6.7 SET TIMEOUT · 6.8 GET CONFIG
7. [Aplicación de los cambios de configuración](#7-aplicación-de-los-cambios-de-configuración)
8. [Cierre de la conexión](#8-cierre-de-la-conexión)
9. [Resumen de la sintaxis](#9-resumen-de-la-sintaxis)
10. [Sesión de ejemplo](#10-sesión-de-ejemplo)
11. [Consideraciones de seguridad](#11-consideraciones-de-seguridad)
12. [Referencias](#12-referencias)

---

## 1. Introducción

El servidor atiende dos servicios en el mismo proceso: el proxy SOCKSv5 [RFC1928], con autenticación usuario/contraseña [RFC1929], y este servicio de administración. Con él, un administrador puede:

- consultar las métricas del proxy (`STATS`);
- listar, agregar y borrar los usuarios del proxy (`USERS`, `ADDUSER`, `DELUSER`);
- consultar y cambiar el tamaño de los buffers y los plazos de las conexiones SOCKS (`GET CONFIG`, `SET BUFFER`, `SET TIMEOUT`).

Los cambios se aplican sin reiniciar el servidor y son volátiles: al reiniciarlo se vuelve a la configuración por defecto y a los usuarios de `-u`.

El protocolo está pensado para dos usos. Se puede usar a mano con `nc(1)`, y un programa lo puede leer sin ambigüedades: cada comando es una línea, cada respuesta empieza con un código de tres dígitos y las respuestas de varias líneas tienen un final explícito.

## 2. Convenciones

- **DEBE**, **NO DEBE**, **DEBERÍA**, **NO DEBERÍA** y **PUEDE** equivalen a MUST, MUST NOT, SHOULD, SHOULD NOT y MAY de [RFC2119].
- En los ejemplos, `C:` es una línea del cliente y `S:` una del servidor. No se muestra el CR LF final.
- Un *octeto* es un byte de 8 bits. SP = espacio (0x20), CR = 0x0D, LF = 0x0A.
- En la sintaxis de los comandos, las palabras en mayúsculas se escriben tal cual (sin distinguir mayúsculas), las palabras entre `<` y `>` son valores y cada espacio es un único SP. Por ejemplo, `SET BUFFER <octetos>` se escribe `SET BUFFER 16384`.

## 3. Transporte y conexiones

El protocolo usa **TCP**. El servidor escucha en la dirección y el puerto de las opciones `-L` y `-P` de `bin/socks5d`, por defecto `127.0.0.1:8080`, con IPv4 o IPv6. `bin/client` acepta las mismas opciones.

**Habla primero el servidor**, con un saludo:

```
220 Welcome to the proxy admin service
```

Después, el cliente manda comandos y el servidor responde cada uno con exactamente una respuesta (sección 4). El cliente DEBERÍA esperar el saludo antes del primer comando; si no lo hace, sus comandos se atienden después del saludo.

Puede haber varias conexiones de administración a la vez. El servidor atiende todo en un único hilo, así que cada comando se ejecuta entero antes que el siguiente, venga de la conexión que venga: dos administradores nunca ven un estado a medio cambiar.

Para que la administración no le quite recursos al proxy, rigen estos límites:

| Límite | Valor | Al superarse |
| --- | --- | --- |
| Cupo de conexiones | 16 a la vez | En lugar del saludo se manda `421 Too many admin connections, closing connection` y se cierra. Si el cliente ya había mandado datos, puede no recibir este 421. |
| Plazo de autenticación | 30 s desde que se aceptó la conexión | `421 Authentication timeout, closing connection` |
| Plazo de inactividad | 300 s sin datos en ningún sentido, ya autenticado | `421 Idle timeout, closing connection` |
| Plazo de cierre | 5 s después de la última respuesta | Se cierra (sección 8). |

- El plazo de autenticación corre desde la aceptación y no desde el último dato recibido. Así, un cliente que manda un octeto cada tanto no puede ocupar una conexión para siempre.
- Los 421 por plazo vencido se mandan solo si el servidor está esperando un comando. Si el plazo vence mientras el cliente no lee una respuesta pendiente, el servidor cierra sin responder.
- Si el proceso se quedó sin descriptores de archivo libres (por ejemplo, porque el proxy tiene muchas conexiones), el servidor acepta la conexión de administración y la cierra en el acto, sin responder, en lugar de dejarla esperando en la cola. El cliente ve el cierre (o un RST, si ya había mandado datos) y PUEDE reintentar más tarde.

## 4. Formato de los mensajes

### 4.1. Comandos

Un comando es una línea: el nombre del comando, opcionalmente un SP y los argumentos, y CR LF al final. El servidor también acepta una línea terminada solo en LF; los clientes DEBERÍAN usar CR LF.

- **Largo máximo: 1024 octetos**, contando el CR LF. Si el servidor recibe 1024 octetos sin un LF, responde `500 Line too long, closing connection` y cierra, porque no tiene forma segura de saber dónde empieza el comando siguiente. El límite alcanza para cualquier comando válido: el más largo, `ADDUSER` con usuario y clave de 255 octetos, ocupa 7 + 1 + 255 + 1 + 255 + 2 = **521** octetos.
- **Mayúsculas:** los nombres de los comandos y las palabras fijas (`BUFFER`, `TIMEOUT`, `CONNECT`, `IDLE`, `HANDSHAKE`, `CONFIG`) no distinguen mayúsculas: `stats`, `Stats` y `STATS` son el mismo comando. Los usuarios y las claves sí las distinguen.
- **Separador: un único SP.** Un SP al principio deja vacío el nombre del comando y se responde `500 Unknown command`. En los argumentos, dos SP seguidos o un SP al final dejan una palabra vacía, que se rechaza con `501`. Son excepción los argumentos que llegan hasta el final de la línea y por eso pueden tener SP: la clave de `AUTH` y de `ADDUSER`, y el usuario de `DELUSER`. En los comandos sin argumentos (`QUIT`, `STATS` y `USERS`) se ignora un único SP al final.
- **Octetos permitidos:** cualquiera salvo CR y LF. Una línea con un NUL (0x00), o con un CR que no sea el del final, se trata como línea vacía, para que esos octetos no puedan cortar una clave sin que se note.
- Una línea vacía, o cuya primera palabra no es un comando de este documento, se responde con `500 Unknown command`.

**Pipelining.** El cliente PUEDE mandar varios comandos sin esperar las respuestas. El servidor los atiende en orden, de a uno, y responde en el mismo orden. Si un comando termina la conexión (`QUIT`, o el tercer `AUTH` fallido), los que vengan detrás no se ejecutan.

### 4.2. Respuestas

Una respuesta de una línea es un código de tres dígitos, SP, un texto y CR LF:

```
235 Authentication successful
```

El primer dígito clasifica la respuesta:

| Clase | Significado |
| --- | --- |
| `2yz` | El comando se ejecutó. |
| `4yz` | Un problema del servidor, no un error del comando. Con `421` (cupo lleno, plazo vencido o demasiados intentos) el servidor además cierra la conexión, y el cliente PUEDE reintentar más tarde. Con `451` la conexión sigue abierta. |
| `5yz` | El comando no se ejecutó: es desconocido, tiene un error de sintaxis, un valor inválido o no se puede realizar. La conexión sigue abierta, salvo con `500 Line too long`. |


### 4.3. Respuestas de varias líneas

`STATS`, `USERS` y `GET CONFIG` devuelven datos en varias líneas, todas con el mismo código. Las líneas con datos llevan un **`-`** después del código, y la última lleva un **SP** y es un resumen sin datos:

```
250-buffer_size 32768
250-connect_timeout 10
250-idle_timeout 0
250-handshake_timeout 10
250 OK
```

Para leer una respuesta, el cliente lee líneas hasta encontrar una cuyo cuarto octeto sea SP. Una respuesta de una sola línea es el caso particular sin líneas con `-`. Una línea de respuesta mide a lo sumo 1026 octetos con su CR LF.

### 4.4. Códigos de respuesta

| Código | Significado | ¿Cierra? |
| --- | --- | --- |
| 220 | Saludo al aceptar la conexión | no |
| 221 | Respuesta a `QUIT` | sí |
| 235 | `AUTH` correcto | no |
| 250 | Comando ejecutado | no |
| 421 | Cupo lleno, plazo vencido o demasiados `AUTH` fallidos | sí |
| 451 | Error interno del servidor (no debería pasar) | no |
| 500 | Comando desconocido o línea vacía | no |
| 500 | Línea demasiado larga | sí |
| 501 | Error de sintaxis o valor inválido en los argumentos | no |
| 503 | `AUTH` estando ya autenticado | no |
| 530 | El comando requiere autenticación | no |
| 535 | Usuario o clave incorrectos | no (al tercero: 421) |
| 550 | `DELUSER`: el usuario no existe | no |
| 552 | `ADDUSER`: la tabla de usuarios está llena | no |
| 553 | `ADDUSER`: el usuario ya existe | no |

Cuando hay un código parecido en SMTP [RFC5321], se usa con el mismo sentido.

## 5. Autenticación

```
AUTH <usuario> <clave>
```

El cliente DEBE autenticarse antes de cualquier comando de administración. Hay un único administrador, definido con la opción `-a usuario:clave` de `bin/socks5d` (en `-a`, un `:` dentro del usuario se escribe `\:` y una `\` se escribe `\\`). Si el servidor se inició sin `-a`, ningún `AUTH` puede ser correcto.

- El usuario va del primer SP al segundo, así que no puede tener espacios.
- La clave es todo el resto de la línea, así que sí puede tenerlos.
- Cada uno tiene entre 1 y 255 octetos.
- Sin autenticarse solo se pueden usar `AUTH` y `QUIT`. Cualquier otro comando de este documento responde `530 Authentication required`, y un comando desconocido, `500`.

| Respuesta | Cuándo |
| --- | --- |
| 235 | Credenciales correctas; desde ahí se pueden usar todos los comandos. |
| 535 | El usuario o la clave no coinciden. Cuenta como intento fallido. |
| 421 | Tercer intento fallido en esta conexión. El servidor cierra y descarta los comandos que hayan llegado detrás. |
| 501 | Falta el usuario o la clave (`AUTH`, `AUTH admin`, `AUTH  clave`, `AUTH admin `). No cuenta como intento fallido. |
| 503 | La conexión ya estaba autenticada. No cambia nada. |

El límite de tres intentos es por conexión (ver sección 11).

## 6. Comandos

Todos los comandos de esta sección, salvo `QUIT`, requieren haber pasado `AUTH` (sección 5). Un comando sin argumentos responde `501` si se le pasa alguno.

### 6.1. QUIT

```
QUIT
```

Termina la sesión: el servidor responde `221 Bye` y cierra como describe la sección 8. Se puede usar sin autenticarse.
**Errores:** `501` si lleva argumentos.

### 6.2. STATS

```
STATS
```

Devuelve las métricas en una respuesta de varias líneas (sección 4.3). Cada línea de datos es un nombre, SP y un entero decimal sin signo, y la última es `250 OK`.

Son contadores en memoria desde que arrancó el servidor (salvo los que dicen "ahora") y se pierden al reiniciar. Se refieren a las conexiones SOCKS; las de administración solo se cuentan en `admin_connections`.

| Nombre | Valor |
| --- | --- |
| `historic_connections` | conexiones SOCKS aceptadas |
| `current_connections` | conexiones SOCKS abiertas ahora |
| `bytes_to_origin` | octetos que el proxy mandó a los orígenes durante la copia de datos |
| `bytes_to_client` | octetos que el proxy mandó a los clientes durante la copia de datos (sin la negociación SOCKS) |
| `reply_succeeded` | respuestas a REQUEST con REP 0x00 (éxito) |
| `reply_general_failure` | … con REP 0x01 |
| `reply_not_allowed` | … con REP 0x02 |
| `reply_network_unreachable` | … con REP 0x03 |
| `reply_host_unreachable` | … con REP 0x04 |
| `reply_connection_refused` | … con REP 0x05 |
| `reply_ttl_expired` | … con REP 0x06 |
| `reply_command_not_supported` | … con REP 0x07 |
| `reply_address_type_not_supported` | … con REP 0x08 |
| `reply_other` | respuestas con un REP fuera de 0x00..0x08 (debería ser 0) |
| `log_lines_dropped` | líneas del registro de accesos descartadas porque la salida iba más lenta que el tráfico |
| `admin_connections` | conexiones de administración abiertas ahora, incluida esta |

Los códigos REP son los de la sección 6 de [RFC1928]. El servidor manda las líneas en el orden de la tabla, pero los clientes DEBERÍAN buscarlas por nombre e ignorar las que no conozcan: así una versión futura puede agregar métricas sin romperlos.

```
C: STATS
S: 250-historic_connections 42
S: 250-current_connections 3
S: 250-bytes_to_origin 10872
S: 250-bytes_to_client 52630181
S: 250-reply_succeeded 38
   ...
S: 250-log_lines_dropped 0
S: 250-admin_connections 1
S: 250 OK
```

**Errores:** `501` si lleva argumentos.

### 6.3. USERS

```
USERS
```

Lista los usuarios del proxy, uno por línea y en orden de alta. La línea final es `250 <n> users`. Las claves nunca se muestran.

Un usuario de `-u` puede tener cualquier octeto [RFC1929]. Para que no pueda partir la respuesta ni simular otra línea, en el nombre los octetos 0x00 a 0x1F, el 0x7F y la `\` (0x5C) se escriben como `\xHH`, en hexadecimal en minúsculas. Por ejemplo, el usuario `a\b` se muestra como `a\x5cb`.

```
C: USERS
S: 250-ana
S: 250-bob
S: 250 2 users
```

Sin usuarios, la respuesta es solo `250 0 users`.
**Errores:** `501` si lleva argumentos.

### 6.4. ADDUSER

```
ADDUSER <usuario> <clave>
```

Agrega un usuario del proxy. Usuario y clave se separan como en `AUTH`: el usuario no puede tener espacios y la clave es el resto de la línea. Las conexiones SOCKS que se autentiquen desde ese momento ya pueden usarlo.

| Respuesta | Cuándo |
| --- | --- |
| 250 | `User added` |
| 501 | Falta el usuario o la clave, o alguno no tiene entre 1 y 255 octetos. |
| 552 | La tabla está llena (100 usuarios). |
| 553 | Ya existe un usuario con ese nombre. No se cambia su clave. |

### 6.5. DELUSER

```
DELUSER <usuario>
```

Borra un usuario del proxy. El usuario es todo el resto de la línea, así que puede tener espacios; esto permite borrar un usuario de `-u` que los tenga. Las conexiones SOCKS ya autenticadas con ese usuario siguen abiertas hasta terminar; las que intenten autenticarse después fallan.

| Respuesta | Cuándo |
| --- | --- |
| 250 | `User deleted` |
| 501 | Falta el usuario. |
| 550 | No existe un usuario con ese nombre. |

### 6.6. SET BUFFER

```
SET BUFFER <octetos>
```

Cambia el tamaño de cada uno de los dos buffers (uno por sentido) que usa una conexión SOCKS para copiar datos. El valor es un número decimal entre **512 y 1048576** (1 MiB); por defecto, 32768. Lo toman las conexiones que se acepten desde ese momento (sección 7).

| Respuesta | Cuándo |
| --- | --- |
| 250 | `Buffer size set for new connections` |
| 501 | El valor no es un número decimal sin signo o está fuera de rango. |

### 6.7. SET TIMEOUT

```
SET TIMEOUT <tipo> <segundos>
```

Cambia un plazo de las conexiones SOCKS. El valor es un número decimal de segundos entre 0 y 4294967295. Lo toman las conexiones que se acepten desde ese momento (sección 7).

| Tipo | Plazo | Defecto |
| --- | --- | --- |
| `CONNECT` | para conectarse a cada dirección del origen; al vencer se prueba la siguiente. No puede ser 0. | 10 |
| `IDLE` | sin tráfico antes de cerrar la conexión; 0 = sin plazo | 0 |
| `HANDSHAKE` | desde la aceptación para completar el saludo (versión, autenticación y pedido); 0 = sin plazo | 10 |

| Respuesta | Cuándo |
| --- | --- |
| 250 | `Timeout set for new connections` |
| 501 | El tipo no es uno de la tabla, el valor no es un número decimal sin signo o está fuera de rango, o es `CONNECT` con 0. |

### 6.8. GET CONFIG

```
GET CONFIG
```

Devuelve la configuración que toman las conexiones SOCKS nuevas, en una respuesta de varias líneas. Cada línea de datos es un nombre, SP y un número decimal: `buffer_size` en octetos, y `connect_timeout`, `idle_timeout` y `handshake_timeout` en segundos. La línea final es `250 OK`.

```
C: GET CONFIG
S: 250-buffer_size 32768
S: 250-connect_timeout 10
S: 250-idle_timeout 0
S: 250-handshake_timeout 10
S: 250 OK
```

**Errores:** `501` si falta `CONFIG` o hay algo después.

## 7. Aplicación de los cambios de configuración

Una conexión SOCKS copia el tamaño de buffer y los tres plazos al aceptarse y los usa sin cambios hasta terminar. Por eso `SET BUFFER` y `SET TIMEOUT` solo afectan a las conexiones nuevas; las abiertas siguen con los valores que tenían.

- **Buffers:** una conexión abierta ya tiene sus buffers reservados, probablemente con datos en tránsito. Cambiarles el tamaño obligaría a copiarlos o a perder datos.
- **Plazos:** siguen la misma regla. Así, cada conexión tiene un único conjunto de reglas durante toda su vida, y un cambio no corta de golpe conexiones que se abrieron con un plazo más largo.
- **Usuarios:** `ADDUSER` y `DELUSER` afectan a las autenticaciones posteriores; no cortan conexiones ya autenticadas.
- **Administración:** los buffers de las conexiones de administración son de tamaño fijo y no dependen de `SET BUFFER`.

Ningún cambio se guarda: al reiniciar se vuelve a los valores por defecto y a los usuarios de `-u`.

## 8. Cierre de la conexión

El cliente termina la sesión con `QUIT` (lo recomendado) o simplemente cerrando la conexión; en los dos casos el servidor libera todo lo que usaba. El servidor termina la conexión después de una respuesta `221`, `421` o `500 Line too long`, en cuatro pasos:

1. manda la última respuesta entera;
2. cierra su lado de escritura (half-close), y el cliente recibe EOF después de la respuesta;
3. descarta lo que el cliente siga mandando, hasta que el cliente cierre su lado, pasen 5 segundos o se haya descartado 1 MiB;
4. cierra la conexión.

**Por qué el paso 3.** Si el servidor cerrara con datos del cliente sin leer, TCP mandaría un RST en lugar de un FIN, y el sistema del cliente podría descartar la última respuesta aunque ya le hubiera llegado. Esto pasa justamente cuando el cliente siguió mandando datos, por ejemplo con pipelining después de un `QUIT` o con una línea demasiado larga.

**Por qué 1 MiB.** Es un límite de seguridad que cubre con amplitud los datos que pueden quedar pendientes en una conexión legítima (mucho más de lo que suele quedar en los buffers de TCP) sin permitir un descarte ilimitado.

Un cliente DEBERÍA cerrar la conexión cuando recibe EOF.

## 9. Resumen de la sintaxis

Esta sección junta la sintaxis de las secciones 4, 5 y 6. Describe lo que manda un cliente correcto; lo que además tolera el servidor (líneas terminadas solo en LF) está en la sección 4.1.

**Comandos.** Cada uno es una línea terminada en CR LF, de a lo sumo 1024 octetos contando el CR LF:

```
AUTH <usuario> <clave>
QUIT
STATS
USERS
ADDUSER <usuario> <clave>
DELUSER <usuario>
SET BUFFER <octetos>
SET TIMEOUT <tipo> <segundos>
GET CONFIG
```

Las palabras en mayúsculas no distinguen mayúsculas; los valores entre `<` y `>` se describen en esta tabla:

| Valor | Formato |
| --- | --- |
| `<usuario>` | De 1 a 255 octetos, sin SP, CR, LF ni NUL. En `DELUSER` es todo el resto de la línea y puede tener SP. |
| `<clave>` | De 1 a 255 octetos, sin CR, LF ni NUL. Es el resto de la línea y puede tener SP. |
| `<tipo>` | `CONNECT`, `IDLE` o `HANDSHAKE`. |
| `<octetos>` | Uno o más dígitos decimales, sin signo. Rango en la sección 6.6. |
| `<segundos>` | Uno o más dígitos decimales, sin signo. Rango en la sección 6.7. |

**Respuestas.** Cero o más líneas con el código, un `-`, el texto y CR LF, y una última con el código, un SP, el texto y CR LF. Todas llevan el mismo código, de tres dígitos con el primero entre 2 y 5. El texto no tiene octetos de control (0x00 a 0x1F, ni 0x7F).

## 10. Sesión de ejemplo

El servidor se inició con `./bin/socks5d -a admin:s3cr3t -u ana:clave`, y un administrador se conecta con `nc(1)` a `127.0.0.1:8080`:

```
S: 220 Welcome to the proxy admin service
C: STATS
S: 530 Authentication required
C: AUTH admin clave-incorrecta
S: 535 Authentication credentials invalid
C: AUTH admin s3cr3t
S: 235 Authentication successful
C: USERS
S: 250-ana
S: 250 1 users
C: ADDUSER bob clave de bob
S: 250 User added
C: ADDUSER bob otra
S: 553 User already exists
C: DELUSER carla
S: 550 No such user
C: SET BUFFER 100
S: 501 Buffer size must be between 512 and 1048576 bytes
C: SET BUFFER 16384
S: 250 Buffer size set for new connections
C: set timeout idle 120
S: 250 Timeout set for new connections
C: GET CONFIG
S: 250-buffer_size 16384
S: 250-connect_timeout 10
S: 250-idle_timeout 120
S: 250-handshake_timeout 10
S: 250 OK
C: FOO
S: 500 Unknown command
C: QUIT
S: 221 Bye
```

Después del `221`, el servidor cierra su lado y `nc(1)` recibe EOF.

## 11. Consideraciones de seguridad

- **Texto plano:** todo viaja sin cifrar, incluida la clave del administrador, y cualquiera que vea el tráfico puede leerla. Por eso el servicio escucha por defecto solo en `127.0.0.1`. Si se lo expone con `-L`, DEBERÍA ser solo en una red de confianza o por un túnel cifrado (por ejemplo, SSH).
- **Clave en la línea de comandos:** se pasa con `-a`, tanto al servidor como al cliente, y otros usuarios del sistema pueden verla en el listado de procesos.
- **Intentos por conexión:** el límite de tres intentos es por conexión, y reconectar no tiene costo, así que un atacante puede seguir probando claves, acotado solo por el cupo de 16 conexiones y por los plazos. La clave del administrador DEBERÍA ser larga y aleatoria.
- **Comparación no constante:** la comparación de credenciales no es de tiempo constante; en teoría, el tiempo de respuesta da información sobre la clave.
- **Sin roles:** hay un único administrador, con todos los permisos.
- **Recursos acotados:** el cupo de conexiones, el plazo de autenticación, el largo máximo de línea y el tamaño acotado de las respuestas evitan que la administración agote la memoria o los descriptores que necesita el proxy. Un atacante local todavía puede ocupar el cupo, de a 30 segundos por conexión, y demorar a un administrador legítimo, pero no puede dejar sin servicio al proxy.
- **Escapado en USERS:** se escapan los octetos de control de los nombres (sección 6.3), para que un usuario con CR LF en el nombre no pueda inyectar líneas falsas en la respuesta.
- **Cambios volátiles:** los cambios no se guardan, y un reinicio deshace los usuarios agregados o borrados por administración.

## 12. Referencias

- **[RFC1928]** Leech, M., et al., "SOCKS Protocol Version 5", RFC 1928, marzo de 1996.
- **[RFC1929]** Leech, M., "Username/Password Authentication for SOCKS V5", RFC 1929, marzo de 1996.
- **[RFC2119]** Bradner, S., "Key words for use in RFCs to Indicate Requirement Levels", BCP 14, RFC 2119, marzo de 1997.
- **[RFC5321]** Klensin, J., "Simple Mail Transfer Protocol", RFC 5321, octubre de 2008.
