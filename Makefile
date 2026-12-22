CC      ?= cc
CFLAGS  ?= -O2
PREFIX  ?= /usr/local
MANDIR  ?= $(PREFIX)/share/man

SRC = $(wildcard src/*.c)
LIB = $(filter-out src/main.c,$(SRC))
ALL_CFLAGS = -std=gnu99 -Wall -Wextra $(CFLAGS)

dcprobe: $(SRC) src/dcprobe.h src/dckit.h
	$(CC) $(CPPFLAGS) $(ALL_CFLAGS) $(LDFLAGS) -o $@ $(SRC)

# One file that runs on any distribution with the same architecture.
static: dcprobe-static
dcprobe-static: $(SRC) src/dcprobe.h src/dckit.h
	$(CC) $(CPPFLAGS) $(ALL_CFLAGS) -static $(LDFLAGS) -o $@ $(SRC)

debug: dcprobe-debug
dcprobe-debug: $(SRC) src/dcprobe.h src/dckit.h
	$(CC) $(CPPFLAGS) -std=gnu99 -Wall -Wextra -O1 -g -fsanitize=address,undefined -o $@ $(SRC)

# The parts do not depend on each other: make -j4 test runs them side by side.
test: test-unit test-fuzz test-cli test-ui

tests/unit: tests/unit.c $(LIB) src/dcprobe.h src/dckit.h
	$(CC) -std=gnu99 -Wall -Wextra -O1 -g -fsanitize=address,undefined -Isrc -o $@ tests/unit.c $(LIB)

test-unit: tests/unit
	./tests/unit

test-fuzz: tests/unit
	./tests/unit fuzz 1 & a=$$!; ./tests/unit fuzz 2 & b=$$!; ./tests/unit fuzz 3 & c=$$!; wait $$a && wait $$b && wait $$c

test-cli: dcprobe-debug
	sh tests/cli.sh ./dcprobe-debug

test-ui: dcprobe-debug
	sh tests/ui.sh ./dcprobe-debug

install: dcprobe
	install -Dm755 dcprobe $(DESTDIR)$(PREFIX)/bin/dcprobe
	install -Dm644 dcprobe.1 $(DESTDIR)$(MANDIR)/man1/dcprobe.1

uninstall:
	rm -f $(DESTDIR)$(PREFIX)/bin/dcprobe $(DESTDIR)$(MANDIR)/man1/dcprobe.1

clean:
	rm -f dcprobe dcprobe-debug dcprobe-static tests/unit

.PHONY: static debug test test-unit test-fuzz test-cli test-ui install uninstall clean
