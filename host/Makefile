# Linux builds of the portable core, for the tests.
CORE = ../src/core
SRC  = $(CORE)/wg.c $(CORE)/wg_crypto.c $(CORE)/wg_conf.c $(CORE)/wg_util.c $(CORE)/wg_rand.c $(CORE)/wg_selftest.c
HDR  = $(wildcard $(CORE)/*.h)
CFLAGS = -O2 -g -Wall -Wextra -I$(CORE)

all: wgtest crypto-cli selftest

wgtest: wgtest.c $(SRC) $(HDR)
	$(CC) $(CFLAGS) -o $@ wgtest.c $(SRC)
crypto-cli: crypto_cli.c $(SRC) $(HDR)
	$(CC) $(CFLAGS) -o $@ crypto_cli.c $(SRC)

selftest: selftest.c $(SRC) $(HDR)
	$(CC) $(CFLAGS) -o $@ selftest.c $(SRC)

clean:
	rm -f wgtest crypto-cli selftest
