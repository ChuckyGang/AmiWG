/* ChaCha20-Poly1305, XChaCha20-Poly1305, BLAKE2s, HMAC-BLAKE2s, X25519.
 * Portable C reference versions; see wg_crypto.h. */
#include "wg_crypto.h"

#define ROTL32(v, n) (((v) << (n)) | ((v) >> (32 - (n))))

/* ------------------------------------------------------------ ChaCha20 */

#define QR(a, b, c, d) \
	a += b; d ^= a; d = ROTL32(d, 16); \
	c += d; b ^= c; b = ROTL32(b, 12); \
	a += b; d ^= a; d = ROTL32(d, 8);  \
	c += d; b ^= c; b = ROTL32(b, 7)

static void chacha_rounds(u32 x[16])
{
	int i;
	for (i = 0; i < 10; i++) {
		QR(x[0], x[4], x[8],  x[12]);
		QR(x[1], x[5], x[9],  x[13]);
		QR(x[2], x[6], x[10], x[14]);
		QR(x[3], x[7], x[11], x[15]);
		QR(x[0], x[5], x[10], x[15]);
		QR(x[1], x[6], x[11], x[12]);
		QR(x[2], x[7], x[8],  x[13]);
		QR(x[3], x[4], x[9],  x[14]);
	}
}

static void chacha_init(u32 s[16], const u8 key[32])
{
	int i;
	s[0] = 0x61707865; s[1] = 0x3320646e; s[2] = 0x79622d32; s[3] = 0x6b206574;
	for (i = 0; i < 8; i++) s[4 + i] = wg_le32(key + 4 * i);
}

static void chacha_block(u8 out[64], const u32 s[16])
{
	u32 x[16];
	int i;
	for (i = 0; i < 16; i++) x[i] = s[i];
	chacha_rounds(x);
	for (i = 0; i < 16; i++) wg_put_le32(out + 4 * i, x[i] + s[i]);
	wg_wipe(x, sizeof(x));
}

void wg_chacha20(u8 *out, const u8 *in, u32 len, const u8 key[32], const u8 nonce[12], u32 counter)
{
	u32 s[16];
	u8 ks[64];
	u32 i, n;
	chacha_init(s, key);
	s[12] = counter;
	s[13] = wg_le32(nonce);
	s[14] = wg_le32(nonce + 4);
	s[15] = wg_le32(nonce + 8);
	while (len) {
		chacha_block(ks, s);
		s[12]++;
		n = len < 64 ? len : 64;
		for (i = 0; i < n; i++) out[i] = in[i] ^ ks[i];
		out += n; in += n; len -= n;
	}
	wg_wipe(ks, sizeof(ks));
	wg_wipe(s, sizeof(s));
}

static void hchacha20(u8 out[32], const u8 key[32], const u8 nonce[16])
{
	u32 x[16];
	int i;
	chacha_init(x, key);
	for (i = 0; i < 4; i++) x[12 + i] = wg_le32(nonce + 4 * i);
	chacha_rounds(x);
	for (i = 0; i < 4; i++) {
		wg_put_le32(out + 4 * i, x[i]);
		wg_put_le32(out + 16 + 4 * i, x[12 + i]);
	}
	wg_wipe(x, sizeof(x));
}

/* ------------------------------------------------------------ Poly1305 */

typedef struct {
	u32 r[5], s[4], h[5], pad[4];
	u8  buf[16];
	u32 buflen;
} poly1305_state;

/* 32 x 32 -> 64 without the 64-bit mulu.l (trapped on the 68060):
 * gcc turns a u64 product of u32 operands into a libgcc call there, so
 * build it from 16-bit halves. Operands here are below 2^29. */
static inline u64 mul32(u32 a, u32 b)
{
#if defined(WG_AMIGA)
	u32 al = a & 0xffff, ah = a >> 16, bl = b & 0xffff, bh = b >> 16;
	u32 lo = al * bl;
	u32 mid1 = ah * bl, mid2 = al * bh;
	u64 r = (u64)(ah * bh) << 32;
	r += (u64)mid1 << 16;
	r += (u64)mid2 << 16;
	r += lo;
	return r;
#else
	return (u64)a * b;
#endif
}

static void poly_init(poly1305_state *st, const u8 key[32])
{
	st->r[0] = (wg_le32(key + 0))      & 0x3ffffff;
	st->r[1] = (wg_le32(key + 3) >> 2) & 0x3ffff03;
	st->r[2] = (wg_le32(key + 6) >> 4) & 0x3ffc0ff;
	st->r[3] = (wg_le32(key + 9) >> 6) & 0x3f03fff;
	st->r[4] = (wg_le32(key + 12) >> 8) & 0x00fffff;
	st->s[0] = st->r[1] * 5;
	st->s[1] = st->r[2] * 5;
	st->s[2] = st->r[3] * 5;
	st->s[3] = st->r[4] * 5;
	st->h[0] = st->h[1] = st->h[2] = st->h[3] = st->h[4] = 0;
	st->pad[0] = wg_le32(key + 16);
	st->pad[1] = wg_le32(key + 20);
	st->pad[2] = wg_le32(key + 24);
	st->pad[3] = wg_le32(key + 28);
	st->buflen = 0;
}

static void poly_blocks(poly1305_state *st, const u8 *m, u32 len, u32 hibit)
{
	const u32 r0 = st->r[0], r1 = st->r[1], r2 = st->r[2], r3 = st->r[3], r4 = st->r[4];
	const u32 s1 = st->s[0], s2 = st->s[1], s3 = st->s[2], s4 = st->s[3];
	u32 h0 = st->h[0], h1 = st->h[1], h2 = st->h[2], h3 = st->h[3], h4 = st->h[4];
	u64 d0, d1, d2, d3, d4;
	u32 c;

	while (len >= 16) {
		h0 += (wg_le32(m + 0))      & 0x3ffffff;
		h1 += (wg_le32(m + 3) >> 2) & 0x3ffffff;
		h2 += (wg_le32(m + 6) >> 4) & 0x3ffffff;
		h3 += (wg_le32(m + 9) >> 6) & 0x3ffffff;
		h4 += (wg_le32(m + 12) >> 8) | hibit;

		d0 = mul32(h0, r0) + mul32(h1, s4) + mul32(h2, s3) + mul32(h3, s2) + mul32(h4, s1);
		d1 = mul32(h0, r1) + mul32(h1, r0) + mul32(h2, s4) + mul32(h3, s3) + mul32(h4, s2);
		d2 = mul32(h0, r2) + mul32(h1, r1) + mul32(h2, r0) + mul32(h3, s4) + mul32(h4, s3);
		d3 = mul32(h0, r3) + mul32(h1, r2) + mul32(h2, r1) + mul32(h3, r0) + mul32(h4, s4);
		d4 = mul32(h0, r4) + mul32(h1, r3) + mul32(h2, r2) + mul32(h3, r1) + mul32(h4, r0);

		c = (u32)(d0 >> 26); h0 = (u32)d0 & 0x3ffffff;
		d1 += c; c = (u32)(d1 >> 26); h1 = (u32)d1 & 0x3ffffff;
		d2 += c; c = (u32)(d2 >> 26); h2 = (u32)d2 & 0x3ffffff;
		d3 += c; c = (u32)(d3 >> 26); h3 = (u32)d3 & 0x3ffffff;
		d4 += c; c = (u32)(d4 >> 26); h4 = (u32)d4 & 0x3ffffff;
		h0 += c * 5; c = h0 >> 26; h0 &= 0x3ffffff;
		h1 += c;

		m += 16;
		len -= 16;
	}
	st->h[0] = h0; st->h[1] = h1; st->h[2] = h2; st->h[3] = h3; st->h[4] = h4;
}

static void poly_update(poly1305_state *st, const u8 *m, u32 len)
{
	u32 n;
	if (st->buflen) {
		n = 16 - st->buflen;
		if (n > len) n = len;
		memcpy(st->buf + st->buflen, m, n);
		st->buflen += n; m += n; len -= n;
		if (st->buflen < 16) return;
		poly_blocks(st, st->buf, 16, 1u << 24);
		st->buflen = 0;
	}
	if (len >= 16) {
		n = len & ~15u;
		poly_blocks(st, m, n, 1u << 24);
		m += n; len -= n;
	}
	if (len) {
		memcpy(st->buf, m, len);
		st->buflen = len;
	}
}

/* Zero-pad to the next 16 bytes, as the AEAD construction wants. */
static void poly_pad16(poly1305_state *st)
{
	static const u8 zero[16] = { 0 };
	if (st->buflen) poly_update(st, zero, 16 - st->buflen);
}

static void poly_finish(poly1305_state *st, u8 tag[16])
{
	u32 h0, h1, h2, h3, h4, c, g0, g1, g2, g3, g4, mask;
	u64 f;

	if (st->buflen) {
		u32 i = st->buflen;
		st->buf[i++] = 1;
		while (i < 16) st->buf[i++] = 0;
		poly_blocks(st, st->buf, 16, 0);
	}
	h0 = st->h[0]; h1 = st->h[1]; h2 = st->h[2]; h3 = st->h[3]; h4 = st->h[4];

	c = h1 >> 26; h1 &= 0x3ffffff;
	h2 += c; c = h2 >> 26; h2 &= 0x3ffffff;
	h3 += c; c = h3 >> 26; h3 &= 0x3ffffff;
	h4 += c; c = h4 >> 26; h4 &= 0x3ffffff;
	h0 += c * 5; c = h0 >> 26; h0 &= 0x3ffffff;
	h1 += c;

	g0 = h0 + 5; c = g0 >> 26; g0 &= 0x3ffffff;
	g1 = h1 + c; c = g1 >> 26; g1 &= 0x3ffffff;
	g2 = h2 + c; c = g2 >> 26; g2 &= 0x3ffffff;
	g3 = h3 + c; c = g3 >> 26; g3 &= 0x3ffffff;
	g4 = h4 + c - (1u << 26);

	mask = (g4 >> 31) - 1;          /* all ones if h >= p: take g */
	g0 &= mask; g1 &= mask; g2 &= mask; g3 &= mask; g4 &= mask;
	mask = ~mask;
	h0 = (h0 & mask) | g0;
	h1 = (h1 & mask) | g1;
	h2 = (h2 & mask) | g2;
	h3 = (h3 & mask) | g3;
	h4 = (h4 & mask) | g4;

	h0 = h0 | (h1 << 26);
	h1 = (h1 >> 6) | (h2 << 20);
	h2 = (h2 >> 12) | (h3 << 14);
	h3 = (h3 >> 18) | (h4 << 8);

	f = (u64)h0 + st->pad[0];             h0 = (u32)f;
	f = (u64)h1 + st->pad[1] + (f >> 32); h1 = (u32)f;
	f = (u64)h2 + st->pad[2] + (f >> 32); h2 = (u32)f;
	f = (u64)h3 + st->pad[3] + (f >> 32); h3 = (u32)f;

	wg_put_le32(tag + 0, h0);
	wg_put_le32(tag + 4, h1);
	wg_put_le32(tag + 8, h2);
	wg_put_le32(tag + 12, h3);
	wg_wipe(st, sizeof(*st));
}

void wg_poly1305(u8 tag[16], const u8 *m, u32 len, const u8 key[32])
{
	poly1305_state st;
	poly_init(&st, key);
	poly_update(&st, m, len);
	poly_finish(&st, tag);
}

/* ---------------------------------------------------------------- AEAD */

static void aead_tag(u8 tag[16], const u8 *ct, u32 len, const u8 *ad, u32 adlen,
                     const u8 key[32], const u8 nonce[12])
{
	poly1305_state st;
	u8 otk[64], lens[16];
	static const u8 zero[64] = { 0 };

	wg_chacha20(otk, zero, 64, key, nonce, 0);
	poly_init(&st, otk);
	poly_update(&st, ad, adlen);
	poly_pad16(&st);
	poly_update(&st, ct, len);
	poly_pad16(&st);
	wg_put_le64(lens, adlen);
	wg_put_le64(lens + 8, len);
	poly_update(&st, lens, 16);
	poly_finish(&st, tag);
	wg_wipe(otk, sizeof(otk));
}

static void make_nonce(u8 n[12], u64 counter)
{
	n[0] = n[1] = n[2] = n[3] = 0;
	wg_put_le64(n + 4, counter);
}

static void aead_enc(u8 *dst, const u8 *src, u32 len, const u8 *ad, u32 adlen,
                     const u8 key[32], const u8 nonce[12])
{
	wg_chacha20(dst, src, len, key, nonce, 1);
	aead_tag(dst + len, dst, len, ad, adlen, key, nonce);
}

static int aead_dec(u8 *dst, const u8 *src, u32 len, const u8 *ad, u32 adlen,
                    const u8 key[32], const u8 nonce[12])
{
	u8 tag[16];
	int bad;
	aead_tag(tag, src, len, ad, adlen, key, nonce);
	bad = wg_memneq(tag, src + len, 16);
	wg_wipe(tag, sizeof(tag));
	if (bad) return -1;
	wg_chacha20(dst, src, len, key, nonce, 1);
	return 0;
}

void wg_aead_encrypt(u8 *dst, const u8 *src, u32 len, const u8 *ad, u32 adlen,
                     u64 nonce, const u8 key[32])
{
	u8 n[12];
	make_nonce(n, nonce);
	aead_enc(dst, src, len, ad, adlen, key, n);
}

int wg_aead_decrypt(u8 *dst, const u8 *src, u32 len, const u8 *ad, u32 adlen,
                    u64 nonce, const u8 key[32])
{
	u8 n[12];
	make_nonce(n, nonce);
	return aead_dec(dst, src, len, ad, adlen, key, n);
}

void wg_xaead_encrypt(u8 *dst, const u8 *src, u32 len, const u8 *ad, u32 adlen,
                      const u8 nonce[24], const u8 key[32])
{
	u8 sub[32], n[12];
	hchacha20(sub, key, nonce);
	n[0] = n[1] = n[2] = n[3] = 0;
	memcpy(n + 4, nonce + 16, 8);
	aead_enc(dst, src, len, ad, adlen, sub, n);
	wg_wipe(sub, sizeof(sub));
}

int wg_xaead_decrypt(u8 *dst, const u8 *src, u32 len, const u8 *ad, u32 adlen,
                     const u8 nonce[24], const u8 key[32])
{
	u8 sub[32], n[12];
	int r;
	hchacha20(sub, key, nonce);
	n[0] = n[1] = n[2] = n[3] = 0;
	memcpy(n + 4, nonce + 16, 8);
	r = aead_dec(dst, src, len, ad, adlen, sub, n);
	wg_wipe(sub, sizeof(sub));
	return r;
}

/* -------------------------------------------------------------- BLAKE2s */

static const u32 b2s_iv[8] = {
	0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A,
	0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19
};

static const u8 b2s_sigma[10][16] = {
	{  0,  1,  2,  3,  4,  5,  6,  7,  8,  9, 10, 11, 12, 13, 14, 15 },
	{ 14, 10,  4,  8,  9, 15, 13,  6,  1, 12,  0,  2, 11,  7,  5,  3 },
	{ 11,  8, 12,  0,  5,  2, 15, 13, 10, 14,  3,  6,  7,  1,  9,  4 },
	{  7,  9,  3,  1, 13, 12, 11, 14,  2,  6,  5, 10,  4,  0, 15,  8 },
	{  9,  0,  5,  7,  2,  4, 10, 15, 14,  1, 11, 12,  6,  8,  3, 13 },
	{  2, 12,  6, 10,  0, 11,  8,  3,  4, 13,  7,  5, 15, 14,  1,  9 },
	{ 12,  5,  1, 15, 14, 13,  4, 10,  0,  7,  6,  3,  9,  2,  8, 11 },
	{ 13, 11,  7, 14, 12,  1,  3,  9,  5,  0, 15,  4,  8,  6,  2, 10 },
	{  6, 15, 14,  9, 11,  3,  0,  8, 12,  2, 13,  7,  1,  4, 10,  5 },
	{ 10,  2,  8,  4,  7,  6,  1,  5, 15, 11,  9, 14,  3, 12, 13,  0 }
};

#define ROTR32(v, n) (((v) >> (n)) | ((v) << (32 - (n))))

#define B2G(a, b, c, d, x, y) \
	a = a + b + x; d = ROTR32(d ^ a, 16); \
	c = c + d;     b = ROTR32(b ^ c, 12); \
	a = a + b + y; d = ROTR32(d ^ a, 8);  \
	c = c + d;     b = ROTR32(b ^ c, 7)

static void b2s_compress(wg_blake2s_state *s, const u8 *block)
{
	u32 m[16], v[16];
	int i;
	for (i = 0; i < 16; i++) m[i] = wg_le32(block + 4 * i);
	for (i = 0; i < 8; i++) { v[i] = s->h[i]; v[i + 8] = b2s_iv[i]; }
	v[12] ^= s->t[0];
	v[13] ^= s->t[1];
	v[14] ^= s->f;
	for (i = 0; i < 10; i++) {
		const u8 *sg = b2s_sigma[i];
		B2G(v[0], v[4], v[8],  v[12], m[sg[0]],  m[sg[1]]);
		B2G(v[1], v[5], v[9],  v[13], m[sg[2]],  m[sg[3]]);
		B2G(v[2], v[6], v[10], v[14], m[sg[4]],  m[sg[5]]);
		B2G(v[3], v[7], v[11], v[15], m[sg[6]],  m[sg[7]]);
		B2G(v[0], v[5], v[10], v[15], m[sg[8]],  m[sg[9]]);
		B2G(v[1], v[6], v[11], v[12], m[sg[10]], m[sg[11]]);
		B2G(v[2], v[7], v[8],  v[13], m[sg[12]], m[sg[13]]);
		B2G(v[3], v[4], v[9],  v[14], m[sg[14]], m[sg[15]]);
	}
	for (i = 0; i < 8; i++) s->h[i] ^= v[i] ^ v[i + 8];
}

static void b2s_add_count(wg_blake2s_state *s, u32 n)
{
	s->t[0] += n;
	if (s->t[0] < n) s->t[1]++;
}

void wg_blake2s_init(wg_blake2s_state *s, u32 outlen, const u8 *key, u32 keylen)
{
	int i;
	for (i = 0; i < 8; i++) s->h[i] = b2s_iv[i];
	s->h[0] ^= 0x01010000u ^ (keylen << 8) ^ outlen;
	s->t[0] = s->t[1] = 0;
	s->f = 0;
	s->buflen = 0;
	s->outlen = outlen;
	if (keylen) {
		u8 block[64];
		memset(block, 0, sizeof(block));
		memcpy(block, key, keylen);
		wg_blake2s_update(s, block, 64);
		wg_wipe(block, sizeof(block));
	}
}

void wg_blake2s_update(wg_blake2s_state *s, const u8 *in, u32 len)
{
	while (len) {
		u32 n;
		if (s->buflen == 64) {          /* only compress once more data follows */
			b2s_add_count(s, 64);
			b2s_compress(s, s->buf);
			s->buflen = 0;
		}
		n = 64 - s->buflen;
		if (n > len) n = len;
		memcpy(s->buf + s->buflen, in, n);
		s->buflen += n;
		in += n;
		len -= n;
	}
}

void wg_blake2s_final(wg_blake2s_state *s, u8 *out)
{
	u8 full[32];
	u32 i;
	b2s_add_count(s, s->buflen);
	for (i = s->buflen; i < 64; i++) s->buf[i] = 0;
	s->f = 0xffffffffu;
	b2s_compress(s, s->buf);
	for (i = 0; i < 8; i++) wg_put_le32(full + 4 * i, s->h[i]);
	memcpy(out, full, s->outlen);
	wg_wipe(full, sizeof(full));
	wg_wipe(s, sizeof(*s));
}

void wg_blake2s(u8 *out, u32 outlen, const u8 *key, u32 keylen, const u8 *in, u32 len)
{
	wg_blake2s_state s;
	wg_blake2s_init(&s, outlen, key, keylen);
	wg_blake2s_update(&s, in, len);
	wg_blake2s_final(&s, out);
}

void wg_hmac(u8 out[32], const u8 key[32], const u8 *in, u32 len)
{
	wg_blake2s_state s;
	u8 pad[64], ih[32];
	int i;

	memset(pad, 0x36, 64);
	for (i = 0; i < 32; i++) pad[i] ^= key[i];
	wg_blake2s_init(&s, 32, NULL, 0);
	wg_blake2s_update(&s, pad, 64);
	wg_blake2s_update(&s, in, len);
	wg_blake2s_final(&s, ih);

	memset(pad, 0x5c, 64);
	for (i = 0; i < 32; i++) pad[i] ^= key[i];
	wg_blake2s_init(&s, 32, NULL, 0);
	wg_blake2s_update(&s, pad, 64);
	wg_blake2s_update(&s, ih, 32);
	wg_blake2s_final(&s, out);
	wg_wipe(pad, sizeof(pad));
	wg_wipe(ih, sizeof(ih));
}

/* --------------------------------------------------------------- X25519 */

/* Field elements mod 2^255-19 as 16 limbs of 16 bits (radix 2^16), kept
 * below 2^16 each so every limb product is one 16 x 16 multiply. */
typedef u32 fe[16];

static void fe_carry(u32 *t)
{
	int pass, i;
	u32 c;
	for (pass = 0; pass < 3; pass++) {
		for (i = 0; i < 15; i++) {
			c = t[i] >> 16;
			t[i] &= 0xffff;
			t[i + 1] += c;
		}
		c = t[15] >> 16;
		t[15] &= 0xffff;
		t[0] += c * 38;
	}
}

static void fe_add(fe o, const fe a, const fe b)
{
	int i;
	for (i = 0; i < 16; i++) o[i] = a[i] + b[i];
	fe_carry(o);
}

/* a - b + 4p: stays positive limb by limb. */
static void fe_sub(fe o, const fe a, const fe b)
{
	int i;
	o[0] = a[0] + 0x3ffb4 - b[0];
	for (i = 1; i < 15; i++) o[i] = a[i] + 0x3fffc - b[i];
	o[15] = a[15] + 0x1fffc - b[15];
	fe_carry(o);
}

#define M16(x, y) ((u32)(u16)(x) * (u32)(u16)(y))

/* Product scanning with 32-bit words only: each column of the 512-bit
 * product is summed as hi:lo (16 products of 32 bits stay below 2^36),
 * carried into 16-bit limbs, then the upper half is folded down with
 * 2^256 = 38 (mod p). No 64-bit arithmetic anywhere. */
static void fe_mul(fe o, const fe a, const fe b)
{
	u32 l[32], r[16];
	u32 c = 0;
	int k, i;

	for (k = 0; k < 31; k++) {
		u32 lo = 0, hi = 0;
		int i0 = k < 16 ? 0 : k - 15;
		int i1 = k < 16 ? k : 15;
		for (i = i0; i <= i1; i++) {
			u32 p = M16(a[i], b[k - i]);
			lo += p;
			hi += lo < p;
		}
		lo += c;
		hi += lo < c;
		l[k] = lo & 0xffff;
		c = (lo >> 16) | (hi << 16);
	}
	l[31] = c;
	for (k = 0; k < 16; k++)
		r[k] = l[k] + l[k + 16] * 38;
	fe_carry(r);
	for (k = 0; k < 16; k++) o[k] = r[k];
}

static void fe_sq(fe o, const fe a) { fe_mul(o, a, a); }

static void fe_copy(fe o, const fe a) { int i; for (i = 0; i < 16; i++) o[i] = a[i]; }

static void fe_cswap(fe p, fe q, u32 b)
{
	u32 m = 0u - b, t;
	int i;
	for (i = 0; i < 16; i++) {
		t = m & (p[i] ^ q[i]);
		p[i] ^= t;
		q[i] ^= t;
	}
}

static void fe_unpack(fe o, const u8 *n)
{
	int i;
	for (i = 0; i < 16; i++) o[i] = (u32)n[2 * i] | ((u32)n[2 * i + 1] << 8);
	o[15] &= 0x7fff;
}

static void fe_pack(u8 *o, const fe n)
{
	s32 m[16], t[16];
	int i, j;
	s32 b;
	for (i = 0; i < 16; i++) t[i] = (s32)n[i];
	for (j = 0; j < 2; j++) {
		m[0] = t[0] - 0xffed;
		for (i = 1; i < 15; i++) {
			m[i] = t[i] - 0xffff - ((m[i - 1] >> 16) & 1);
			m[i - 1] &= 0xffff;
		}
		m[15] = t[15] - 0x7fff - ((m[14] >> 16) & 1);
		b = (m[15] >> 16) & 1;
		m[14] &= 0xffff;
		/* b == 0: t >= p, take m */
		{
			s32 mask = b - 1;
			for (i = 0; i < 16; i++) t[i] ^= mask & (t[i] ^ m[i]);
		}
	}
	for (i = 0; i < 16; i++) {
		o[2 * i] = (u8)t[i];
		o[2 * i + 1] = (u8)(t[i] >> 8);
	}
}

static void fe_sqn(fe o, const fe a, int n)
{
	fe_sq(o, a);
	while (--n > 0) fe_sq(o, o);
}

/* a^(p-2) with the usual addition chain: 254 squarings, 11 multiplies. */
static void fe_invert(fe o, const fe z)
{
	fe z2, z9, z11, z2_5_0, z2_10_0, z2_20_0, z2_50_0, z2_100_0, t;

	fe_sq(z2, z);
	fe_sqn(t, z2, 2);
	fe_mul(z9, t, z);
	fe_mul(z11, z9, z2);
	fe_sq(t, z11);
	fe_mul(z2_5_0, t, z9);
	fe_sqn(t, z2_5_0, 5);
	fe_mul(z2_10_0, t, z2_5_0);
	fe_sqn(t, z2_10_0, 10);
	fe_mul(z2_20_0, t, z2_10_0);
	fe_sqn(t, z2_20_0, 20);
	fe_mul(t, t, z2_20_0);
	fe_sqn(t, t, 10);
	fe_mul(z2_50_0, t, z2_10_0);
	fe_sqn(t, z2_50_0, 50);
	fe_mul(z2_100_0, t, z2_50_0);
	fe_sqn(t, z2_100_0, 100);
	fe_mul(t, t, z2_100_0);
	fe_sqn(t, t, 50);
	fe_mul(t, t, z2_50_0);
	fe_sqn(t, t, 5);
	fe_mul(o, t, z11);
}

void wg_clamp(u8 k[32])
{
	k[0] &= 248;
	k[31] = (k[31] & 127) | 64;
}

int wg_x25519(u8 out[32], const u8 scalar[32], const u8 point[32])
{
	static const fe a24 = { 0xDB41, 1 };   /* 121665 */
	u8 k[32];
	fe x1, x2, z2, x3, z3, A, AA, B, BB, E, C, D, DA, CB;
	u32 swap = 0, bit;
	int t, i;
	u8 acc = 0;

	memcpy(k, scalar, 32);
	wg_clamp(k);
	fe_unpack(x1, point);
	for (i = 0; i < 16; i++) { x2[i] = 0; z2[i] = 0; z3[i] = 0; }
	x2[0] = 1;
	z3[0] = 1;
	fe_copy(x3, x1);

	for (t = 254; t >= 0; t--) {
		bit = (k[t >> 3] >> (t & 7)) & 1;
		swap ^= bit;
		fe_cswap(x2, x3, swap);
		fe_cswap(z2, z3, swap);
		swap = bit;

		fe_add(A, x2, z2);
		fe_sq(AA, A);
		fe_sub(B, x2, z2);
		fe_sq(BB, B);
		fe_sub(E, AA, BB);
		fe_add(C, x3, z3);
		fe_sub(D, x3, z3);
		fe_mul(DA, D, A);
		fe_mul(CB, C, B);
		fe_add(x3, DA, CB);
		fe_sq(x3, x3);
		fe_sub(z3, DA, CB);
		fe_sq(z3, z3);
		fe_mul(z3, z3, x1);
		fe_mul(x2, AA, BB);
		fe_mul(z2, a24, E);
		fe_add(z2, z2, AA);
		fe_mul(z2, z2, E);
	}
	fe_cswap(x2, x3, swap);
	fe_cswap(z2, z3, swap);

	fe_invert(z2, z2);
	fe_mul(x2, x2, z2);
	fe_pack(out, x2);

	wg_wipe(k, sizeof(k));
	wg_wipe(x2, sizeof(x2)); wg_wipe(z2, sizeof(z2));
	wg_wipe(x3, sizeof(x3)); wg_wipe(z3, sizeof(z3));
	for (i = 0; i < 32; i++) acc |= out[i];
	return acc ? 0 : -1;
}

void wg_x25519_base(u8 pub[32], const u8 priv[32])
{
	static const u8 base[32] = { 9 };
	wg_x25519(pub, priv, base);
}
