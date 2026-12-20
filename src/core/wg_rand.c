#include "wg_rand.h"
#include "wg_crypto.h"

void wg_rand_mix(wg_rand *r, const void *data, u32 len)
{
	wg_blake2s_state s;
	wg_blake2s_init(&s, 32, NULL, 0);
	wg_blake2s_update(&s, r->pool, 32);
	wg_blake2s_update(&s, (const u8 *)data, len);
	wg_blake2s_final(&s, r->pool);
}

void wg_rand_bytes(wg_rand *r, u8 *out, u32 len)
{
	static const u8 nonce[12] = { 'A', 'm', 'i', 'W', 'G', 'r', 'n', 'd', 0, 0, 0, 0 };
	u8 key[32], tag[4];
	wg_blake2s_state s;

	r->draws++;
	wg_put_le32(tag, r->draws);
	wg_blake2s_init(&s, 32, (const u8 *)"out", 3);
	wg_blake2s_update(&s, r->pool, 32);
	wg_blake2s_update(&s, tag, 4);
	wg_blake2s_final(&s, key);

	memset(out, 0, len);
	wg_chacha20(out, out, len, key, nonce, 0);
	wg_wipe(key, sizeof(key));
	wg_rand_mix(r, "next", 4);
}
