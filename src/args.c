#include <stdio.h>     /* for printf */
#include <stdlib.h>    /* for exit */
#include <limits.h>    /* LONG_MIN et al */
#include <string.h>    /* memset */
#include <errno.h>
#include <getopt.h>

#include "args.h"

static unsigned short
port(const char* s)
{
    char* end = 0;
    const long sl = strtol(s, &end, 10);

    if (end == s || '\0' != *end
        || ((LONG_MIN == sl || LONG_MAX == sl) && ERANGE == errno)
        || sl < 0 || sl > USHRT_MAX)
    {
        fprintf(stderr, "port should in in the range of 1-65536: %s\n", s);
        exit(1);
        return 1;
    }
    return (unsigned short)sl;
}

/**
 * Separa "<nombre>:<clave>" (opciones -u y -a) modificando `s' en el lugar.
 *
 * El nombre termina en el primer ':' sin escapar. Dentro del nombre:
 *   \:  es un ':' que forma parte del nombre
 *   \\  es un '\' que forma parte del nombre
 * Cualquier otra barra invertida en el nombre es un error, para que no haya
 * dos formas de leer lo mismo (por ejemplo "a\:b" con y sin escape).
 *
 * La clave es todo lo que sigue a ese ':', tal cual: puede tener ':' y '\'
 * sin escapar, porque ya no hay nada después que se pueda confundir.
 */
static void
user(char* s, struct users* user)
{
    char* r = s;    // próximo byte a leer
    char* w = s;    // dónde va el próximo byte del nombre ya sin escapes

    while (*r != '\0' && *r != ':')
    {
        if (*r == '\\')
        {
            r++;
            if (*r != ':' && *r != '\\')
            {
                fprintf(stderr, "invalid escape in user name: use \\: for ':' "
                                "and \\\\ for '\\'\n");
                exit(1);
            }
        }
        *w++ = *r++;
    }
    if (*r != ':')
    {
        fprintf(stderr, "password not found\n");
        exit(1);
    }
    // w <= r: terminar el nombre no pisa la clave, que empieza en r + 1
    *w = '\0';
    user->name = s;
    user->pass = r + 1;
}

static void
version(void)
{
    fprintf(stderr, "socks5v version 0.0\n"
            "ITBA Protocolos de Comunicación 2026/2 -- Grupo 15\n"
            "AQUI VA LA LICENCIA\n");
}

static void
usage(const char* progname)
{
    fprintf(stderr,
            "Usage: %s [OPTION]...\n"
            "\n"
            "   -h               Imprime la ayuda y termina.\n"
            "   -a <name>:<pass> Usuario y contraseña del administrador (protocolo de management).\n"
            "   -l <SOCKS addr>  Dirección donde servirá el proxy SOCKS.\n"
            "   -L <conf  addr>  Dirección donde servirá el servicio de management.\n"
            "   -p <SOCKS port>  Puerto entrante conexiones SOCKS.\n"
            "   -P <conf port>   Puerto entrante conexiones configuracion\n"
            "   -u <name>:<pass> Usuario y contraseña de usuario que puede usar el proxy. Hasta 10.\n"
            "   -v               Imprime información sobre la versión versión y termina.\n"
            "\n"
            "En -a y -u, un ':' dentro del nombre se escribe \\: y un '\\' se escribe \\\\.\n"
            "La clave va tal cual y puede tener ':'.\n"

            "\n",
            progname);
    exit(1);
}

void
parse_args(const int argc, char** argv, struct socks5args* args)
{
    memset(args, 0, sizeof(*args)); // sobre todo para setear en null los punteros de users

    // "::" con IPV6_V6ONLY en 0 acepta IPv4 e IPv6 (ver passive_socket)
    args->socks_addr = "::";
    args->socks_port = 1080;

    args->mng_addr = "127.0.0.1";
    args->mng_port = 8080;

    args->disectors_enabled = true;

    int c;
    int nusers = 0;

    while (true)
    {
        int option_index = 0;
        static struct option long_options[] = {
            {0, 0, 0, 0}
        };

        c = getopt_long(argc, argv, "a:hl:L:Np:P:u:v", long_options, &option_index);
        if (c == -1)
            break;

        switch (c)
        {
        case 'a':
            // un solo administrador: si se repite -a, vale el último
            user(optarg, &args->admin);
            break;
        case 'h':
            usage(argv[0]);
            break;
        case 'l':
            args->socks_addr = optarg;
            break;
        case 'L':
            args->mng_addr = optarg;
            break;
        case 'N':
            args->disectors_enabled = false;
            break;
        case 'p':
            args->socks_port = port(optarg);
            break;
        case 'P':
            args->mng_port = port(optarg);
            break;
        case 'u':
            if (nusers >= MAX_USERS)
            {
                fprintf(stderr, "maximun number of command line users reached: %d.\n", MAX_USERS);
                exit(1);
            }
            else
            {
                user(optarg, args->users + nusers);
                nusers++;
            }
            break;
        case 'v':
            version();
            exit(0);
        default:
            fprintf(stderr, "unknown argument %d.\n", c);
            exit(1);
        }
    }
    if (optind < argc)
    {
        fprintf(stderr, "argument not accepted: ");
        while (optind < argc)
        {
            fprintf(stderr, "%s ", argv[optind++]);
        }
        fprintf(stderr, "\n");
        exit(1);
    }
}
