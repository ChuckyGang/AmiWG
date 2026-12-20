/* Line-oriented front end to the crypto core for test/crypto_tests.py.
 * Each input line is "op arg...", hex arguments ("-" = empty); each
 * output line is the hex result or FAIL. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "wg_crypto.h"

static int unhex(const char *s, u8 *out, int max)
{
	int n = 0;
	if (!strcmp(s, "-")) return 0;
	while (s[0] && s[1] && n < max) {
		unsigned v;
		if (sscanf(s, "%2x", &v) != 1) return -1;
		out[n++] = (u8)v;
		s += 2;
	}
	return n;
}

static void puthex(const u8 *p, int n)
{
	int i;
	if (!n) fputc('-', stdout);
	for (i = 0; i < n; i++) printf("%02x", p[i]);
	putchar('\n');
}

#define MAXB 70000

int main(void)
{
	static char line[4 * MAXB];
	static u8 a[MAXB], b[MAXB], c[MAXB], d[MAXB], out[MAXB + 64];

	while (fgets(line, sizeof(line), stdin)) {
		char *argv[8];
		int argc = 0;
		char *p = strtok(line, " \t\r\n");
		while (p && argc < 8) { argv[argc++] = p; p = strtok(NULL, " \t\r\n"); }
		if (!argc) continue;

		if (!strcmp(argv[0], "chacha") && argc == 5) {
			int kl = unhex(argv[1], a, 32), nl = unhex(argv[2], b, 12);
			u32 ctr = (u32)strtoul(argv[3], NULL, 10);
			int dl = unhex(argv[4], c, MAXB);
			(void)kl; (void)nl;
			wg_chacha20(out, c, (u32)dl, a, b, ctr);
			puthex(out, dl);
		} else if (!strcmp(argv[0], "aead_enc") && argc == 5) {
			u64 n = strtoull(argv[2], NULL, 10);
			int adl, dl;
			unhex(argv[1], a, 32);
			adl = unhex(argv[3], b, MAXB);
			dl = unhex(argv[4], c, MAXB);
			wg_aead_encrypt(out, c, (u32)dl, b, (u32)adl, n, a);
			puthex(out, dl + 16);
		} else if (!strcmp(argv[0], "aead_dec") && argc == 5) {
			u64 n = strtoull(argv[2], NULL, 10);
			int adl, dl;
			unhex(argv[1], a, 32);
			adl = unhex(argv[3], b, MAXB);
			dl = unhex(argv[4], c, MAXB);
			if (dl < 16 || wg_aead_decrypt(out, c, (u32)(dl - 16), b, (u32)adl, n, a)) puts("FAIL");
			else puthex(out, dl - 16);
		} else if (!strcmp(argv[0], "xaead_enc") && argc == 5) {
			int adl, dl;
			unhex(argv[1], a, 32);
			unhex(argv[2], d, 24);
			adl = unhex(argv[3], b, MAXB);
			dl = unhex(argv[4], c, MAXB);
			wg_xaead_encrypt(out, c, (u32)dl, b, (u32)adl, d, a);
			puthex(out, dl + 16);
		} else if (!strcmp(argv[0], "xaead_dec") && argc == 5) {
			int adl, dl;
			unhex(argv[1], a, 32);
			unhex(argv[2], d, 24);
			adl = unhex(argv[3], b, MAXB);
			dl = unhex(argv[4], c, MAXB);
			if (dl < 16 || wg_xaead_decrypt(out, c, (u32)(dl - 16), b, (u32)adl, d, a)) puts("FAIL");
			else puthex(out, dl - 16);
		} else if (!strcmp(argv[0], "poly") && argc == 3) {
			int dl;
			unhex(argv[1], a, 32);
			dl = unhex(argv[2], b, MAXB);
			wg_poly1305(out, b, (u32)dl, a);
			puthex(out, 16);
		} else if (!strcmp(argv[0], "b2s") && argc == 4) {
			int ol = atoi(argv[1]);
			int kl = unhex(argv[2], a, 32);
			int dl = unhex(argv[3], b, MAXB);
			wg_blake2s(out, (u32)ol, a, (u32)kl, b, (u32)dl);
			puthex(out, ol);
		} else if (!strcmp(argv[0], "hmac") && argc == 3) {
			int dl;
			unhex(argv[1], a, 32);
			dl = unhex(argv[2], b, MAXB);
			wg_hmac(out, a, b, (u32)dl);
			puthex(out, 32);
		} else if (!strcmp(argv[0], "x25519") && argc == 3) {
			unhex(argv[1], a, 32);
			unhex(argv[2], b, 32);
			if (wg_x25519(out, a, b)) puts("FAIL");
			else puthex(out, 32);
		} else {
			puts("BADCMD");
		}
		fflush(stdout);
	}
	return 0;
}
