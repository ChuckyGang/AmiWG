#include "wg_selftest.h"
#include "wg.h"
#include "wg_util.h"
#include "wg_rand.h"

static int unhex(const char *s, u8 *out, u32 n)
{
	u32 i;
	for (i = 0; i < n; i++) {
		int v = 0, k;
		for (k = 0; k < 2; k++) {
			char c = *s++;
			v <<= 4;
			if (c >= '0' && c <= '9') v |= c - '0';
			else if (c >= 'a' && c <= 'f') v |= c - 'a' + 10;
			else return -1;
		}
		out[i] = (u8)v;
	}
	return 0;
}

static int check(const u8 *got, const char *want_hex, u32 n)
{
	u8 want[64];
	unhex(want_hex, want, n);
	return memcmp(got, want, n) != 0;
}

/* ------------------------------------------------- engine loopback test */

#define LB_SLOTS 8

typedef struct lb_side {
	wg_dev *dev;
	struct lb_side *other;
	wg_rand rng;
	u32 tai;
	/* datagrams in flight to 'other' */
	u8  pkt[LB_SLOTS][WG_BUF_SIZE];
	u32 len[LB_SLOTS];
	int n;
	/* last inner packet delivered here */
	u8  got[WG_MAX_INNER];
	u32 gotlen;
	int delivered;
	int ups;
} lb_side;

static void lb_send(void *ctx, const wg_endpoint *ep, const u8 *data, u32 len)
{
	lb_side *s = (lb_side *)ctx;
	(void)ep;
	if (s->n < LB_SLOTS && len <= WG_BUF_SIZE) {
		memcpy(s->pkt[s->n], data, len);
		s->len[s->n++] = len;
	}
}

static void lb_deliver(void *ctx, const u8 *ip, u32 len)
{
	lb_side *s = (lb_side *)ctx;
	memcpy(s->got, ip, len);
	s->gotlen = len;
	s->delivered++;
}

static void lb_random(void *ctx, u8 *buf, u32 len)
{
	wg_rand_bytes(&((lb_side *)ctx)->rng, buf, len);
}

static void lb_tai(void *ctx, u8 out[12])
{
	lb_side *s = (lb_side *)ctx;
	memset(out, 0, 12);
	out[0] = 0x40;
	wg_put_be32(out + 4, 1700000000u + ++s->tai);
}

static void lb_log(void *ctx, int level, const char *msg) { (void)ctx; (void)level; (void)msg; }
static void lb_event(void *ctx, int up) { if (up) ((lb_side *)ctx)->ups++; }

static const wg_ops lb_ops = { lb_send, lb_deliver, lb_random, lb_tai, lb_log, lb_event, NULL, NULL };

/* Move everything queued on both sides across, until quiet. */
static void lb_pump(lb_side *a, lb_side *b, u32 now)
{
	int rounds;
	for (rounds = 0; rounds < 8 && (a->n || b->n); rounds++) {
		lb_side *s[2];
		int k, i;
		s[0] = a; s[1] = b;
		for (k = 0; k < 2; k++) {
			int n = s[k]->n;
			static u8 tmp[LB_SLOTS][WG_BUF_SIZE];
			static u32 tl[LB_SLOTS];
			wg_endpoint ep;
			for (i = 0; i < n; i++) { memcpy(tmp[i], s[k]->pkt[i], s[k]->len[i]); tl[i] = s[k]->len[i]; }
			s[k]->n = 0;
			ep.addr = k ? 0x7f000001u : 0x7f000002u;
			ep.port = k ? 51820 : 51821;
			for (i = 0; i < n; i++) wg_input(s[k]->other->dev, tmp[i], tl[i], &ep, now);
		}
	}
}

static u32 make_ping(u8 *b, u32 src, u32 dst, u32 payload)
{
	u32 tot = 28 + payload, i;
	memset(b, 0, 28);
	b[0] = 0x45;
	b[2] = (u8)(tot >> 8); b[3] = (u8)tot;
	b[8] = 64; b[9] = 1;
	wg_put_be32(b + 12, src);
	wg_put_be32(b + 16, dst);
	b[20] = 8;
	for (i = 0; i < payload; i++) b[28 + i] = (u8)(i * 13);
	return tot;
}

static void make_conf(wg_config *c, const u8 *priv, const u8 *peer, u32 addr, u32 allowed_net,
                      u32 allowed_mask, const u8 *psk)
{
	memset(c, 0, sizeof(*c));
	memcpy(c->priv, priv, 32);
	memcpy(c->peer_pub, peer, 32);
	if (psk) { memcpy(c->psk, psk, 32); c->has_psk = 1; }
	c->address = addr;
	c->netmask = 0xffffff00u;
	c->mtu = 1420;
	c->allowed[0].net = allowed_net;
	c->allowed[0].mask = allowed_mask;
	c->nallowed = 1;
	c->endpoint_port = 51820;
}

static int loopback(char *err, u32 errsize, wg_dev *da, wg_dev *db, lb_side *a, lb_side *b)
{
	u8 apriv[32], bpriv[32], apub[32], bpub[32], psk[32];
	static u8 ping[WG_MAX_INNER];
	wg_config ca, cb;
	u32 now = 1000000, len;
	int round;

	memset(a, 0, sizeof(*a));
	memset(b, 0, sizeof(*b));
	wg_rand_mix(&a->rng, "side a", 6);
	wg_rand_mix(&b->rng, "side b", 6);
	wg_rand_bytes(&a->rng, apriv, 32);
	wg_rand_bytes(&b->rng, bpriv, 32);
	wg_rand_bytes(&a->rng, psk, 32);
	wg_clamp(apriv);
	wg_clamp(bpriv);
	wg_x25519_base(apub, apriv);
	wg_x25519_base(bpub, bpriv);

	/* a = Amiga 10.9.0.2, b = server 10.9.0.1 */
	make_conf(&ca, apriv, bpub, 0x0a090002u, 0x0a090000u, 0xffffff00u, psk);
	make_conf(&cb, bpriv, apub, 0x0a090001u, 0x0a090002u, 0xffffffffu, psk);
	a->dev = da; b->dev = db; a->other = b; b->other = a;
	if (wg_init(da, &ca, &lb_ops, a, now) || wg_init(db, &cb, &lb_ops, b, now)) {
		wg_strlcpy(err, "loopback: init", errsize);
		return -1;
	}
	wg_set_endpoint(da, 0x7f000001u, 51820);
	wg_set_endpoint(db, 0x7f000002u, 51821);

	/* a sends a ping with no session: staged, handshake, then delivered */
	len = make_ping(ping, 0x0a090002u, 0x0a090001u, 1000);
	wg_output(da, ping, len, now);
	lb_pump(a, b, now);
	if (!wg_is_up(da) || a->ups != 1) { wg_strlcpy(err, "loopback: handshake (a initiates)", errsize); return -1; }
	if (b->delivered != 1 || b->gotlen != len || memcmp(b->got, ping, len)) {
		wg_strlcpy(err, "loopback: staged packet a->b", errsize);
		return -1;
	}
	/* b answers on the responder keys */
	len = make_ping(ping, 0x0a090001u, 0x0a090002u, 37);
	wg_output(db, ping, len, now);
	lb_pump(a, b, now);
	if (a->delivered != 1 || a->gotlen != len || memcmp(a->got, ping, len)) {
		wg_strlcpy(err, "loopback: packet b->a", errsize);
		return -1;
	}
	/* a packet from outside b's AllowedIPs must be refused by a */
	len = make_ping(ping, 0x0b000001u, 0x0a090002u, 10);
	wg_output(db, ping, len, now);
	lb_pump(a, b, now);
	if (a->delivered != 1 || da->st.not_allowed != 1) { wg_strlcpy(err, "loopback: AllowedIPs filter", errsize); return -1; }

	/* replayed data packet must be dropped */
	len = make_ping(ping, 0x0a090002u, 0x0a090001u, 64);
	wg_output(da, ping, len, now);
	if (a->n != 1) { wg_strlcpy(err, "loopback: no data packet", errsize); return -1; }
	memcpy(a->pkt[1], a->pkt[0], a->len[0]);
	a->len[1] = a->len[0];
	a->n = 2;
	lb_pump(a, b, now);
	if (b->delivered != 2) { wg_strlcpy(err, "loopback: replay protection", errsize); return -1; }

	/* rekey: after REKEY_AFTER_TIME the initiator starts over; traffic
	 * keeps flowing across the switch */
	for (round = 0; round < 3; round++) {
		now += 125000;
		len = make_ping(ping, 0x0a090002u, 0x0a090001u, 200 + (u32)round);
		wg_output(da, ping, len, now);
		lb_pump(a, b, now);
		wg_tick(da, now); wg_tick(db, now);
		lb_pump(a, b, now);
	}
	if (da->st.handshakes < 3) { wg_strlcpy(err, "loopback: rekey", errsize); return -1; }
	len = make_ping(ping, 0x0a090001u, 0x0a090002u, 99);
	wg_output(db, ping, len, now);
	lb_pump(a, b, now);
	if (a->gotlen != len || memcmp(a->got, ping, len)) { wg_strlcpy(err, "loopback: after rekey", errsize); return -1; }

	/* b initiates this time (a as responder) */
	wg_shutdown(da);
	wg_shutdown(db);
	now += 10000;
	wg_connect(db, now);
	lb_pump(a, b, now);
	len = make_ping(ping, 0x0a090001u, 0x0a090002u, 500);
	wg_output(db, ping, len, now);
	lb_pump(a, b, now);
	if (a->gotlen != len || memcmp(a->got, ping, len)) { wg_strlcpy(err, "loopback: a as responder", errsize); return -1; }
	len = make_ping(ping, 0x0a090002u, 0x0a090001u, 20);
	wg_output(da, ping, len, now);
	lb_pump(a, b, now);
	if (b->gotlen != len || memcmp(b->got, ping, len)) { wg_strlcpy(err, "loopback: responder sends", errsize); return -1; }
	return 0;
}

int wg_selftest(char *err, u32 errsize)
{
	u8 out[1600], h[32], key[32];
	u32 i;
	static wg_dev da, db;
	static lb_side a, b;

	wg_blake2s(h, 32, NULL, 0, (const u8 *)"abc", 3);
	if (check(h, "508c5e8c327c14e2e1a72ba34eeb452f37458b209ed63a294d999b4c86675982", 32)) {
		wg_strlcpy(err, "BLAKE2s", errsize);
		return -1;
	}

	{
		u8 k[32], u[32];
		unhex("a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4", k, 32);
		unhex("e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c", u, 32);
		wg_x25519(h, k, u);
		if (check(h, "c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552", 32)) {
			wg_strlcpy(err, "X25519", errsize);
			return -1;
		}
	}

	for (i = 0; i < 32; i++) key[i] = (u8)i;
	for (i = 0; i < 1420; i++) out[i] = (u8)(i * 7);
	wg_aead_encrypt(out, out, 1420, (const u8 *)"AmiWG", 5, 0x0102030405060708ull, key);
	wg_blake2s(h, 32, NULL, 0, out, 1436);
	if (check(h, "27a907e343ec907734bc0b2a9a092d0ccc888abd4f8e1f6c5b33833f685bb3e0", 32)) {
		wg_strlcpy(err, "ChaCha20-Poly1305", errsize);
		return -1;
	}
	if (wg_aead_decrypt(out, out, 1420, (const u8 *)"AmiWG", 5, 0x0102030405060708ull, key)) {
		wg_strlcpy(err, "ChaCha20-Poly1305 decrypt", errsize);
		return -1;
	}
	for (i = 0; i < 1420; i++)
		if (out[i] != (u8)(i * 7)) { wg_strlcpy(err, "ChaCha20-Poly1305 round trip", errsize); return -1; }

	return loopback(err, errsize, &da, &db, &a, &b);
}
