#include <proto/exec.h>
#include <utility/tagitem.h>
#include <inline/macros.h>
#include "wg_amissl.h"
#include "wg_crypto.h"
#include "wg_util.h"

/* Library offsets checked against the AmiSSL 6.2 SDK's inline headers. */
#define AMISSL_V303                21          /* AmiSSL 5.1, first OpenSSL 3 API */
#define AmiSSL_UsesOpenSSLStructs  (TAG_USER + 0x0c)
#define AmiSSL_GetAmiSSLBase       (TAG_USER + 0x0d)
#define AmiSSL_InitAmiSSL          (TAG_USER + 0x10)
#define EVP_CTRL_AEAD_SET_IVLEN    0x9
#define EVP_CTRL_AEAD_GET_TAG      0x10
#define EVP_CTRL_AEAD_SET_TAG      0x11
#define OPENSSL_VERSION            0

#define OpenAmiSSLTagList(ver, tags) \
	LP2(60, LONG, OpenAmiSSLTagList, LONG, (ver), d0, struct TagItem *, (tags), a0, , MasterBase)
#define CloseAmiSSL() \
	LP0NR(42, CloseAmiSSL, , MasterBase)

#define EVP_CIPHER_CTX_new() \
	LP0(13200, void *, EVP_CIPHER_CTX_new, , AmiSSLBase)
#define EVP_CIPHER_CTX_free(c) \
	LP1NR(13206, EVP_CIPHER_CTX_free, void *, (c), a0, , AmiSSLBase)
#define EVP_chacha20_poly1305() \
	LP0(17016, const void *, EVP_chacha20_poly1305, , AmiSSLBase)
#define EVP_EncryptInit_ex(c, ci, e, k, iv) \
	LP5(2892, LONG, EVP_EncryptInit_ex, void *, (c), a0, const void *, (ci), a1, void *, (e), a2, \
	    const u8 *, (k), a3, const u8 *, (iv), d0, , AmiSSLBase)
#define EVP_EncryptUpdate(c, o, ol, i, il) \
	LP5(2898, LONG, EVP_EncryptUpdate, void *, (c), a0, u8 *, (o), a1, LONG *, (ol), a2, \
	    const u8 *, (i), a3, LONG, (il), d0, , AmiSSLBase)
#define EVP_EncryptFinal_ex(c, o, ol) \
	LP3(2904, LONG, EVP_EncryptFinal_ex, void *, (c), a0, u8 *, (o), a1, LONG *, (ol), a2, , AmiSSLBase)
#define EVP_DecryptInit_ex(c, ci, e, k, iv) \
	LP5(2922, LONG, EVP_DecryptInit_ex, void *, (c), a0, const void *, (ci), a1, void *, (e), a2, \
	    const u8 *, (k), a3, const u8 *, (iv), d0, , AmiSSLBase)
#define EVP_DecryptUpdate(c, o, ol, i, il) \
	LP5(2928, LONG, EVP_DecryptUpdate, void *, (c), a0, u8 *, (o), a1, LONG *, (ol), a2, \
	    const u8 *, (i), a3, LONG, (il), d0, , AmiSSLBase)
#define EVP_DecryptFinal_ex(c, o, ol) \
	LP3(2940, LONG, EVP_DecryptFinal_ex, void *, (c), a0, u8 *, (o), a1, LONG *, (ol), a2, , AmiSSLBase)
#define EVP_CIPHER_CTX_ctrl(c, t, a, p) \
	LP4(3072, LONG, EVP_CIPHER_CTX_ctrl, void *, (c), a0, LONG, (t), d0, LONG, (a), d1, void *, (p), a1, , AmiSSLBase)
#define OpenSSL_version(t) \
	LP1(16914, const char *, OpenSSL_version, LONG, (t), d0, , AmiSSLBase)

static void nonce(u8 n[12], u64 counter)
{
	n[0] = n[1] = n[2] = n[3] = 0;
	wg_put_le32(n + 4, (u32)counter);
	wg_put_le32(n + 8, (u32)(counter >> 32));
}

void wg_amissl_seal(wg_amissl *s, u8 *dst, const u8 *src, u32 len, u64 counter, const u8 key[32])
{
	struct Library *AmiSSLBase = s->base;
	u8 n[12];
	LONG ol;
	nonce(n, counter);
	EVP_EncryptInit_ex(s->ectx, NULL, NULL, key, n);
	EVP_EncryptUpdate(s->ectx, dst, &ol, src, (LONG)len);
	EVP_EncryptFinal_ex(s->ectx, dst + len, &ol);
	EVP_CIPHER_CTX_ctrl(s->ectx, EVP_CTRL_AEAD_GET_TAG, 16, dst + len);
}

int wg_amissl_open_pkt(wg_amissl *s, u8 *dst, const u8 *src, u32 len, u64 counter, const u8 key[32])
{
	struct Library *AmiSSLBase = s->base;
	u8 n[12], tag[16];
	LONG ol;
	nonce(n, counter);
	memcpy(tag, src + len, 16);         /* ctrl wants a writable pointer */
	if (EVP_DecryptInit_ex(s->dctx, NULL, NULL, key, n) != 1) return -1;
	if (EVP_CIPHER_CTX_ctrl(s->dctx, EVP_CTRL_AEAD_SET_TAG, 16, tag) != 1) return -1;
	if (EVP_DecryptUpdate(s->dctx, dst, &ol, src, (LONG)len) != 1) return -1;
	if (EVP_DecryptFinal_ex(s->dctx, dst + len, &ol) != 1) {
		wg_wipe(dst, len);
		return -1;
	}
	return 0;
}

void wg_amissl_close(wg_amissl *s)
{
	struct Library *AmiSSLBase = s->base;
	struct Library *MasterBase = s->master;
	if (AmiSSLBase) {
		if (s->ectx) EVP_CIPHER_CTX_free(s->ectx);
		if (s->dctx) EVP_CIPHER_CTX_free(s->dctx);
	}
	if (MasterBase) {
		if (AmiSSLBase) CloseAmiSSL();
		CloseLibrary(MasterBase);
	}
	memset(s, 0, sizeof(*s));
}

/* Compare against the built-in code before trusting it with traffic. */
static int check(wg_amissl *s)
{
	static u8 a[600 + 16], b[600 + 16], c[600];
	u8 key[32];
	u32 i, len;
	for (i = 0; i < 32; i++) key[i] = (u8)(i * 11 + 3);
	for (len = 0; len <= 600; len += 75) {
		for (i = 0; i < len; i++) c[i] = (u8)(i ^ len);
		wg_aead_encrypt(a, c, len, NULL, 0, 0x123456789aull + len, key);
		wg_amissl_seal(s, b, c, len, 0x123456789aull + len, key);
		if (memcmp(a, b, len + 16)) return -1;
		if (wg_amissl_open_pkt(s, b, a, len, 0x123456789aull + len, key) || memcmp(b, c, len)) return -1;
		a[len / 2] ^= 1;                 /* tampered packets must be refused */
		if (!wg_amissl_open_pkt(s, b, a, len, 0x123456789aull + len, key)) return -1;
	}
	return 0;
}

int wg_amissl_open(wg_amissl *s)
{
	struct Library *MasterBase, *AmiSSLBase = NULL;
	struct TagItem tags[4];
	u8 zero[32], n[12];
	const char *v;
	int rc;

	memset(s, 0, sizeof(*s));
	MasterBase = OpenLibrary((STRPTR)"amisslmaster.library", 5);
	if (!MasterBase) return WG_AMISSL_NO_MASTER;
	s->master = MasterBase;
	tags[0].ti_Tag = AmiSSL_UsesOpenSSLStructs; tags[0].ti_Data = FALSE;
	tags[1].ti_Tag = AmiSSL_GetAmiSSLBase;      tags[1].ti_Data = (ULONG)&AmiSSLBase;
	tags[2].ti_Tag = AmiSSL_InitAmiSSL;         tags[2].ti_Data = TRUE;
	tags[3].ti_Tag = TAG_DONE;
	if (OpenAmiSSLTagList(AMISSL_V303, tags) != 0 || !AmiSSLBase) {
		CloseLibrary(MasterBase);
		s->master = NULL;
		return WG_AMISSL_NO_OPEN;
	}
	s->base = AmiSSLBase;
	s->cipher = EVP_chacha20_poly1305();
	s->ectx = EVP_CIPHER_CTX_new();
	s->dctx = EVP_CIPHER_CTX_new();
	rc = WG_AMISSL_NO_CIPHER;
	if (!s->cipher || !s->ectx || !s->dctx) goto fail;
	memset(zero, 0, sizeof(zero));
	memset(n, 0, sizeof(n));
	if (EVP_EncryptInit_ex(s->ectx, s->cipher, NULL, zero, n) != 1) goto fail;
	if (EVP_DecryptInit_ex(s->dctx, s->cipher, NULL, zero, n) != 1) goto fail;
	rc = WG_AMISSL_MISMATCH;
	if (check(s)) goto fail;
	v = OpenSSL_version(OPENSSL_VERSION);
	wg_strlcpy(s->version, v ? v : "AmiSSL", sizeof(s->version));
	return 0;
fail:
	wg_amissl_close(s);
	return rc;
}

const char *wg_amissl_why(int code)
{
	switch (code) {
	case WG_AMISSL_NO_MASTER: return "amisslmaster.library (v5+) not found: AmiSSL 5.1 or newer is not installed";
	case WG_AMISSL_NO_OPEN:   return "AmiSSL would not open: older than 5.1, or not installed correctly";
	case WG_AMISSL_NO_CIPHER: return "this AmiSSL has no ChaCha20-Poly1305";
	case WG_AMISSL_MISMATCH:  return "AmiSSL gave different results than the built-in code: not used";
	}
	return "unknown";
}
