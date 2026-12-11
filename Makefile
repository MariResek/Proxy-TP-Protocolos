# Makefile - TP Especial Protocolos de Comunicación 2026/2, Grupo 15
#
#   make          compila el servidor (bin/socks5d), el cliente si hay fuentes
#                 y las herramientas de prueba de tests/ (bin/tools/)
#   make test     compila y corre los tests unitarios de src/*_test.c (usan check)
#   make debug    lo mismo que make, con ASan y UBSan, en bin/debug/
#   make clean    borra bin/
#
# Los objetos de release van a bin/obj y los de debug a bin/debug/obj, así
# cambiar de modo nunca mezcla objetos compilados con flags distintos.

CC      := gcc
CFLAGS  := -std=c11 -pedantic -Wall -Wextra -D_POSIX_C_SOURCE=200809L -pthread -MMD -MP
LDFLAGS := -pthread
LDLIBS  :=

MODE ?= release
ifeq ($(MODE),debug)
    OUT     := bin/debug
    CFLAGS  += -O0 -g -fsanitize=address,undefined -fno-omit-frame-pointer
    LDFLAGS += -fsanitize=address,undefined
else
    OUT     := bin
    CFLAGS  += -O2
endif
OBJ := $(OUT)/obj

# buffer por defecto en bytes (src/config.h); tests/stress.sh lo usa con
# OUT=bin/stress/<bytes> para armar una variante por tamaño
ifdef BUFFER_SIZE
    CFLAGS += -DCONFIG_DEFAULT_BUFFER_SIZE=$(BUFFER_SIZE)
endif

CHECK_CFLAGS := $(shell pkg-config --cflags check 2>/dev/null)
CHECK_LIBS   := $(shell pkg-config --libs check 2>/dev/null || echo -lcheck)

# Servidor: todo src/*.c salvo los tests. main.c queda fuera de la biblioteca
# para que los tests puedan linkear contra el resto.
LIB_SRC := $(filter-out src/main.c src/%_test.c,$(wildcard src/*.c))
LIB_OBJ := $(LIB_SRC:src/%.c=$(OBJ)/%.o)
LIB     := $(OBJ)/libsocks5.a
SERVER  := $(OUT)/socks5d

# Cliente de administración: se compila solo si client/ tiene fuentes.
CLIENT_SRC := $(wildcard client/*.c)
CLIENT_OBJ := $(CLIENT_SRC:client/%.c=$(OBJ)/client/%.o)
CLIENT     := $(if $(CLIENT_SRC),$(OUT)/client)

# Tests: cada src/X_test.c es un ejecutable. Algunos tests de la cátedra hacen
# #include "X.c" para probar funciones static; al linkear contra una .a el
# linker solo toma los objetos que faltan, así no hay símbolos duplicados.
TEST_SRC := $(wildcard src/*_test.c)
TEST_BIN := $(TEST_SRC:src/%.c=$(OUT)/tests/%)

# Herramientas de los scripts de tests/ (origen HTTP, mensajes partidos).
# Cada tests/X.c es un programa independiente.
TOOL_SRC := $(wildcard tests/*.c)
TOOL_BIN := $(TOOL_SRC:tests/%.c=$(OUT)/tools/%)

.PHONY: all test debug clean
.DEFAULT_GOAL := all

# no borrar los .o de los tests al terminar (evita recompilarlos cada vez)
.SECONDARY:

all: $(SERVER) $(CLIENT) $(TOOL_BIN)

debug:
	$(MAKE) MODE=debug all

test: $(TEST_BIN)
	@fail=0; \
	for t in $(TEST_BIN); do \
	    echo "== $$t"; \
	    ./$$t || fail=1; \
	done; \
	if [ $$fail -ne 0 ]; then echo "make test: hay tests que fallan"; exit 1; fi; \
	echo "make test: todos los tests pasan"

$(SERVER): $(OBJ)/main.o $(LIB) | $(OUT)
	$(CC) $(LDFLAGS) -o $@ $^ $(LDLIBS)

$(OUT)/client: $(CLIENT_OBJ) | $(OUT)
	$(CC) $(LDFLAGS) -o $@ $^ $(LDLIBS)

$(LIB): $(LIB_OBJ)
	$(AR) rcs $@ $^

$(OUT)/tests/%: $(OBJ)/%.o $(LIB) | $(OUT)/tests
	$(CC) $(LDFLAGS) -o $@ $^ $(CHECK_LIBS) $(LDLIBS)

$(OBJ)/%_test.o: src/%_test.c | $(OBJ)
	$(CC) $(CFLAGS) $(CHECK_CFLAGS) -c -o $@ $<

$(OBJ)/%.o: src/%.c | $(OBJ)
	$(CC) $(CFLAGS) -c -o $@ $<

$(OBJ)/client/%.o: client/%.c | $(OBJ)/client
	$(CC) $(CFLAGS) -Isrc -c -o $@ $<

$(OUT)/tools/%: tests/%.c | $(OUT)/tools $(OBJ)
	$(CC) $(CFLAGS) -MF $(OBJ)/tools-$*.d $(LDFLAGS) -o $@ $< $(LDLIBS)

$(OUT) $(OBJ) $(OBJ)/client $(OUT)/tests $(OUT)/tools:
	mkdir -p $@

clean:
	rm -rf bin

-include $(wildcard $(OBJ)/*.d $(OBJ)/client/*.d)
