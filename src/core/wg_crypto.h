/* The primitives WireGuard is fixed to: ChaCha20-Poly1305 (and the
 * XChaCha20 variant for cookies), BLAKE2s and X25519.
 *
 * Written for 68k first: only 32-bit adds/xors/rotates, and the field
 * arithmetic of X25519 multiplies 16 x 16 bits, so a 68060 never hits
 * the trapped 64-bit mulu.l. */
#ifndef WG_CRYPTO_H
#define WG_CRYPTO_H

#include "wg_types.h"

#define WG_KEY_LEN   32
#define WG_TAG_LEN   16
#define WG_HASH_LEN  32

/* ChaCha20 (RFC 8439): 32-byte key, 12-byte nonce, 32-bit block counter. */
void wg_chacha20(u8 *out, const u8 *in, u32 len, const u8 key[32], const u8 nonce[12], u32 counter);

/* AEAD_CHACHA20_POLY1305. dst may equal src. Encrypt writes len + 16
 * bytes; decrypt reads len + 16 and returns 0 on success, -1 on a bad tag
 * (dst is then garbage). The WireGuard nonce is a 64-bit counter. */
void wg_aead_encrypt(u8 *dst, const u8 *src, u32 len, const u8 *ad, u32 adlen,
                     u64 nonce, const u8 key[32]);
int  wg_aead_decrypt(u8 *dst, const u8 *src, u32 len, const u8 *ad, u32 adlen,
                     u64 nonce, const u8 key[32]);

/* XChaCha20-Poly1305 with a 24-byte nonce (cookie replies only). */
void wg_xaead_encrypt(u8 *dst, const u8 *src, u32 len, const u8 *ad, u32 adlen,
                      const u8 nonce[24], const u8 key[32]);
int  wg_xaead_decrypt(u8 *dst, const u8 *src, u32 len, const u8 *ad, u32 adlen,
                      const u8 nonce[24], const u8 key[32]);

/* Poly1305 one-shot, for the tests. */
void wg_poly1305(u8 tag[16], const u8 *m, u32 len, const u8 key[32]);

/* BLAKE2s (RFC 7693). */
typedef struct {
	u32 h[8];
	u32 t[2];
	u32 f;
	u8  buf[64];
	u32 buflen;
	u32 outlen;
} wg_blake2s_state;

void wg_blake2s_init(wg_blake2s_state *s, u32 outlen, const u8 *key, u32 keylen);
void wg_blake2s_update(wg_blake2s_state *s, const u8 *in, u32 len);
void wg_blake2s_final(wg_blake2s_state *s, u8 *out);
void wg_blake2s(u8 *out, u32 outlen, const u8 *key, u32 keylen, const u8 *in, u32 len);

/* HMAC-BLAKE2s-256. */
void wg_hmac(u8 out[32], const u8 key[32], const u8 *in, u32 len);

/* X25519 (RFC 7748). Returns -1 if the result is all zeros. */
int  wg_x25519(u8 out[32], const u8 scalar[32], const u8 point[32]);
void wg_x25519_base(u8 pub[32], const u8 priv[32]);
void wg_clamp(u8 key[32]);

#endif
