/* ChaCha20-Poly1305 through AmiSSL (OpenSSL 3 API, AmiSSL 5.1+), when it
 * is installed. AmiSSL bases belong to the task that opened them: open,
 * use and close from the same process. */
#ifndef WG_AMISSL_H
#define WG_AMISSL_H

#include <exec/types.h>
#include "wg_types.h"

typedef struct wg_amissl {
	struct Library *master;     /* amisslmaster.library, our own opener */
	struct Library *base;       /* amissl.library from OpenAmiSSLTags */
	void *ectx, *dctx;          /* EVP_CIPHER_CTX */
	const void *cipher;         /* EVP_chacha20_poly1305() */
	char version[48];           /* OpenSSL_version(OPENSSL_VERSION) */
} wg_amissl;

/* 0 = ready (and checked against the built-in code); otherwise not
 * available and s is left closed: */
#define WG_AMISSL_NO_MASTER  1      /* amisslmaster.library v5+ not found */
#define WG_AMISSL_NO_OPEN    2      /* OpenAmiSSLTags failed: AmiSSL older than 5.1? */
#define WG_AMISSL_NO_CIPHER  3      /* no ChaCha20-Poly1305 / contexts */
#define WG_AMISSL_MISMATCH   4      /* result differs from the built-in code */
int  wg_amissl_open(wg_amissl *s);
const char *wg_amissl_why(int code);
void wg_amissl_close(wg_amissl *s);

void wg_amissl_seal(wg_amissl *s, u8 *dst, const u8 *src, u32 len, u64 counter, const u8 key[32]);
int  wg_amissl_open_pkt(wg_amissl *s, u8 *dst, const u8 *src, u32 len, u64 counter, const u8 key[32]);

#endif
