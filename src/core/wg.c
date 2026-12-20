/* WireGuard protocol engine; see wg.h and the WireGuard paper (section 5
 * for the messages, 6 for the timers). */
#include "wg.h"
#include "wg_util.h"

#define MSG_INITIATION 1
#define MSG_RESPONSE   2
#define MSG_COOKIE     3
#define MSG_DATA       4

#define INIT_LEN     148
#define RESP_LEN     92
#define COOKIE_LEN   64
#define DATA_HDR     16
#define KEEPALIVE_LEN (DATA_HDR + WG_TAG_LEN)

#define REKEY_AFTER_TIME     120000u
#define REJECT_AFTER_TIME    180000u
#define REKEY_ATTEMPT_TIME    90000u
#define REKEY_TIMEOUT          5000u
#define KEEPALIVE_TIMEOUT     10000u
#define COOKIE_VALID         115000u
#define REKEY_AFTER_MESSAGES  (1ull << 60)
#define REJECT_AFTER_MESSAGES (0xffffffffffffffffull - (1ull << 13) - 1)

#define HS_NONE      0
#define HS_INIT_SENT 1

static const char CONSTRUCTION[] = "Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s";
static const char IDENTIFIER[]   = "WireGuard v1 zx2c4 Jason@zx2c4.com";
static const char LABEL_MAC1[]   = "mac1----";
static const char LABEL_COOKIE[] = "cookie--";

/* ------------------------------------------------------------- helpers */

static void wlog(wg_dev *d, int level, const char *fmt, ...)
{
	char msg[160];
	va_list ap;
	if (!d->ops->log) return;
	va_start(ap, fmt);
	wg_vsnprintf(msg, sizeof(msg), fmt, ap);
	va_end(ap);
	d->ops->log(d->ctx, level, msg);
}

static void hash2(u8 out[32], const u8 *a, u32 alen, const u8 *b, u32 blen)
{
	wg_blake2s_state s;
	wg_blake2s_init(&s, 32, NULL, 0);
	wg_blake2s_update(&s, a, alen);
	wg_blake2s_update(&s, b, blen);
	wg_blake2s_final(&s, out);
}

static void mix_hash(u8 h[32], const u8 *data, u32 len)
{
	hash2(h, h, 32, data, len);
}

/* KDF1/2/3 from the paper: HKDF with HMAC-BLAKE2s. Outputs may be NULL. */
static void kdf(u8 *t1, u8 *t2, u8 *t3, const u8 key[32], const u8 *in, u32 len)
{
	u8 prk[32], t[33];
	wg_hmac(prk, key, in, len);
	t[0] = 1;
	wg_hmac(t, prk, t, 1);
	if (t1) memcpy(t1, t, 32);
	if (t2 || t3) {
		t[32] = 2;
		wg_hmac(t, prk, t, 33);
		if (t2) memcpy(t2, t, 32);
		if (t3) {
			t[32] = 3;
			wg_hmac(t, prk, t, 33);
			memcpy(t3, t, 32);
		}
	}
	wg_wipe(prk, sizeof(prk));
	wg_wipe(t, sizeof(t));
}

static void mac16(u8 out[16], const u8 key[32], const u8 *msg, u32 len)
{
	wg_blake2s(out, 16, key, 32, msg, len);
}

/* Put mac1 (and mac2 if we hold a fresh cookie) on a handshake message. */
static void add_macs(wg_dev *d, u8 *msg, u32 len)
{
	u8 *mac1 = msg + len - 32, *mac2 = msg + len - 16;
	mac16(mac1, d->mac1_key_peer, msg, len - 32);
	memcpy(d->last_mac1, mac1, 16);
	if (d->have_cookie && d->now - d->cookie_time < COOKIE_VALID) {
		/* keyed BLAKE2s with the 16-byte cookie as the key */
		wg_blake2s(mac2, 16, d->cookie, 16, msg, len - 16);
	} else {
		memset(mac2, 0, 16);
	}
}

static int check_mac1(wg_dev *d, const u8 *msg, u32 len)
{
	u8 m[16];
	mac16(m, d->mac1_key_self, msg, len - 32);
	return wg_memneq(m, msg + len - 32, 16) ? -1 : 0;
}

static u32 new_index(wg_dev *d)
{
	u32 idx;
	u8 r[4];
	do {
		d->ops->random(d->ctx, r, 4);
		idx = wg_le32(r);
	} while (!idx || (d->cur.valid && idx == d->cur.local_index) ||
	         (d->prev.valid && idx == d->prev.local_index) ||
	         (d->next.valid && idx == d->next.local_index));
	return idx;
}

static void wipe_keypair(wg_keypair *k)
{
	wg_wipe(k, sizeof(*k));
}

static void clear_queue(wg_dev *d)
{
	if (d->qcount) d->st.dropped += (u32)d->qcount;
	d->qhead = d->qcount = 0;
}

static void event(wg_dev *d, int up)
{
	if (d->ops->event) d->ops->event(d->ctx, up);
}

/* ------------------------------------------------------------- setup */

int wg_init(wg_dev *d, const wg_config *cfg, const wg_ops *ops, void *ctx, u32 now)
{
	u8 h[32];
	memset(d, 0, sizeof(*d));
	d->cfg = *cfg;
	d->ops = ops;
	d->ctx = ctx;
	d->now = now;

	wg_clamp(d->cfg.priv);
	wg_x25519_base(d->pub, d->cfg.priv);
	if (wg_x25519(d->ss, d->cfg.priv, d->cfg.peer_pub)) {
		wlog(d, WG_LOG_ERR, "peer public key is invalid");
		return -1;
	}
	hash2(d->mac1_key_peer, (const u8 *)LABEL_MAC1, 8, d->cfg.peer_pub, 32);
	hash2(d->mac1_key_self, (const u8 *)LABEL_MAC1, 8, d->pub, 32);
	hash2(d->cookie_key, (const u8 *)LABEL_COOKIE, 8, d->cfg.peer_pub, 32);

	wg_blake2s(d->init_ck, 32, NULL, 0, (const u8 *)CONSTRUCTION, sizeof(CONSTRUCTION) - 1);
	hash2(h, d->init_ck, 32, (const u8 *)IDENTIFIER, sizeof(IDENTIFIER) - 1);
	hash2(d->init_hash_peer, h, 32, d->cfg.peer_pub, 32);
	hash2(d->init_hash_self, h, 32, d->pub, 32);
	return 0;
}

void wg_set_endpoint(wg_dev *d, u32 addr, u16 port)
{
	d->ep.addr = addr;
	d->ep.port = port;
	d->have_ep = 1;
}

void wg_shutdown(wg_dev *d)
{
	int was_up = wg_is_up(d);
	wipe_keypair(&d->cur);
	wipe_keypair(&d->prev);
	wipe_keypair(&d->next);
	wg_wipe(&d->hs, sizeof(d->hs));
	clear_queue(d);
	d->attempting = 0;
	d->keepalive_due = d->newhs_due = 0;
	d->session_alive = 0;
	if (was_up) event(d, 0);
}

static int sendable(wg_dev *d, wg_keypair *k)
{
	return k->valid && d->now - k->created < REJECT_AFTER_TIME &&
	       k->send_counter < REJECT_AFTER_MESSAGES;
}

int wg_is_up(const wg_dev *d)
{
	return d->cur.valid && d->now - d->cur.created < REJECT_AFTER_TIME;
}

/* -------------------------------------------------------- transmission */

static void sent_authenticated(wg_dev *d)
{
	d->last_sent = d->now;
	d->keepalive_due = 0;
}

static void send_udp(wg_dev *d, const u8 *data, u32 len)
{
	if (d->have_ep) d->ops->send(d->ctx, &d->ep, data, len);
}

static void send_initiation(wg_dev *d)
{
	u8 msg[INIT_LEN], eph_pub[32], dh[32], key[32], ts[12];
	u8 rnd[2];

	if (!d->have_ep) {
		wlog(d, WG_LOG_ERR, "no endpoint address for the peer");
		return;
	}
	d->hs.state = HS_NONE;
	d->hs.local_index = new_index(d);
	memcpy(d->hs.ck, d->init_ck, 32);
	memcpy(d->hs.hash, d->init_hash_peer, 32);

	d->ops->random(d->ctx, d->hs.eph_priv, 32);
	wg_clamp(d->hs.eph_priv);
	wg_x25519_base(eph_pub, d->hs.eph_priv);

	memset(msg, 0, sizeof(msg));
	msg[0] = MSG_INITIATION;
	wg_put_le32(msg + 4, d->hs.local_index);

	kdf(d->hs.ck, NULL, NULL, d->hs.ck, eph_pub, 32);
	memcpy(msg + 8, eph_pub, 32);
	mix_hash(d->hs.hash, eph_pub, 32);

	if (wg_x25519(dh, d->hs.eph_priv, d->cfg.peer_pub)) return;
	kdf(d->hs.ck, key, NULL, d->hs.ck, dh, 32);
	wg_aead_encrypt(msg + 40, d->pub, 32, d->hs.hash, 32, 0, key);
	mix_hash(d->hs.hash, msg + 40, 48);

	kdf(d->hs.ck, key, NULL, d->hs.ck, d->ss, 32);
	d->ops->tai64n(d->ctx, ts);
	wg_aead_encrypt(msg + 88, ts, 12, d->hs.hash, 32, 0, key);
	mix_hash(d->hs.hash, msg + 88, 28);

	add_macs(d, msg, INIT_LEN);
	d->hs.state = HS_INIT_SENT;

	d->last_init_sent = d->now;
	d->init_ever_sent = 1;
	d->ops->random(d->ctx, rnd, 2);
	d->retry_delay = REKEY_TIMEOUT + (((u32)rnd[0] << 8 | rnd[1]) % 334);
	d->st.handshake_attempts++;
	send_udp(d, msg, INIT_LEN);
	sent_authenticated(d);
	wlog(d, WG_LOG_DEBUG, "handshake initiation sent");

	wg_wipe(dh, sizeof(dh));
	wg_wipe(key, sizeof(key));
}

static void begin_attempts(wg_dev *d)
{
	if (d->attempting) return;
	/* No more than one initiation per REKEY_TIMEOUT. */
	if (d->init_ever_sent && d->now - d->last_init_sent < REKEY_TIMEOUT) return;
	d->attempting = 1;
	d->attempt_start = d->now;
	send_initiation(d);
}

/* Encrypt one inner packet (len 0 = keepalive) with the current keys. */
static void send_data(wg_dev *d, const u8 *ip, u32 len)
{
	wg_keypair *k = &d->cur;
	u32 padded = len;
	u8 *b = d->buf;

	if (len) {
		padded = (len + 15) & ~15u;
		if (padded > d->cfg.mtu) padded = len > d->cfg.mtu ? len : d->cfg.mtu;
	}
	b[0] = MSG_DATA; b[1] = b[2] = b[3] = 0;
	wg_put_le32(b + 4, k->remote_index);
	wg_put_le64(b + 8, k->send_counter);
	if (len) memcpy(b + DATA_HDR, ip, len);
	if (padded > len) memset(b + DATA_HDR + len, 0, padded - len);
	if (d->ops->seal) d->ops->seal(d->ctx, b + DATA_HDR, b + DATA_HDR, padded, k->send_counter, k->send_key);
	else wg_aead_encrypt(b + DATA_HDR, b + DATA_HDR, padded, NULL, 0, k->send_counter, k->send_key);
	k->send_counter++;
	send_udp(d, b, DATA_HDR + padded + WG_TAG_LEN);
	sent_authenticated(d);

	if (len) {
		d->st.tx_packets++;
		d->st.tx_bytes += len;
		if (!d->newhs_due) {
			d->newhs_due = 1;
			d->newhs_from = d->now;
		}
	}
	/* Keep the session fresh: the initiator rekeys after REKEY_AFTER_TIME. */
	if ((k->initiator && d->now - k->created >= REKEY_AFTER_TIME) ||
	    k->send_counter >= REKEY_AFTER_MESSAGES)
		begin_attempts(d);
}

static void send_keepalive(wg_dev *d)
{
	if (sendable(d, &d->cur)) send_data(d, NULL, 0);
	else begin_attempts(d);
}

static void flush_queue(wg_dev *d)
{
	int sent = 0;
	while (d->qcount && sendable(d, &d->cur)) {
		int i = d->qhead;
		send_data(d, d->q[i], d->qlen[i]);
		d->qhead = (d->qhead + 1) % WG_QUEUE_LEN;
		d->qcount--;
		sent++;
	}
	if (!sent && d->cur.initiator && sendable(d, &d->cur)) send_data(d, NULL, 0);
}

void wg_output(wg_dev *d, const u8 *ip, u32 len, u32 now)
{
	d->now = now;
	if (!len || len > d->cfg.mtu || len > WG_MAX_INNER) {
		d->st.dropped++;
		return;
	}
	if (sendable(d, &d->cur)) {
		send_data(d, ip, len);
		return;
	}
	/* No session: stage it (dropping the oldest when full) and connect. */
	if (d->qcount == WG_QUEUE_LEN) {
		d->qhead = (d->qhead + 1) % WG_QUEUE_LEN;
		d->qcount--;
		d->st.dropped++;
	}
	{
		int i = (d->qhead + d->qcount) % WG_QUEUE_LEN;
		memcpy(d->q[i], ip, len);
		d->qlen[i] = (u16)len;
		d->qcount++;
	}
	begin_attempts(d);
}

void wg_connect(wg_dev *d, u32 now)
{
	d->now = now;
	begin_attempts(d);
}

/* ------------------------------------------------------------ reception */

static void got_authenticated(wg_dev *d, const wg_endpoint *from)
{
	d->last_recv = d->now;
	d->newhs_due = 0;
	if (from && (from->addr != d->ep.addr || from->port != d->ep.port)) {
		char a[16];
		wg_fmt_ip4(a, sizeof(a), from->addr);
		wlog(d, WG_LOG_INFO, "peer moved to %s:%u", a, (u32)from->port);
		d->ep = *from;
		d->have_ep = 1;
	}
}

static void session_started(wg_dev *d)
{
	int was_up = d->session_alive;
	d->st.handshakes++;
	d->st.last_handshake_ms = d->now;
	d->st.have_handshake = 1;
	d->session_born = d->now;
	d->session_alive = 1;
	if (!was_up) event(d, 1);
}

static void install_keypair(wg_dev *d, wg_keypair *slot, const u8 send[32], const u8 recv[32],
                            u32 local, u32 remote, int initiator)
{
	wipe_keypair(slot);
	slot->valid = 1;
	slot->initiator = initiator;
	memcpy(slot->send_key, send, 32);
	memcpy(slot->recv_key, recv, 32);
	slot->local_index = local;
	slot->remote_index = remote;
	slot->created = d->now;
}

static void handle_response(wg_dev *d, const u8 *m, const wg_endpoint *from)
{
	u8 ck[32], hash[32], dh[32], tau[32], key[32], t1[32], t2[32];
	const u8 *e_r = m + 12;

	if (d->hs.state != HS_INIT_SENT || wg_le32(m + 8) != d->hs.local_index) return;
	if (check_mac1(d, m, RESP_LEN)) { d->st.dropped++; return; }

	memcpy(ck, d->hs.ck, 32);
	memcpy(hash, d->hs.hash, 32);
	kdf(ck, NULL, NULL, ck, e_r, 32);
	mix_hash(hash, e_r, 32);
	if (wg_x25519(dh, d->hs.eph_priv, e_r)) goto bad;
	kdf(ck, NULL, NULL, ck, dh, 32);
	if (wg_x25519(dh, d->cfg.priv, e_r)) goto bad;
	kdf(ck, NULL, NULL, ck, dh, 32);
	kdf(ck, tau, key, ck, d->cfg.psk, 32);
	mix_hash(hash, tau, 32);
	if (wg_aead_decrypt(NULL, m + 44, 0, hash, 32, 0, key)) goto bad;
	mix_hash(hash, m + 44, 16);
	kdf(t1, t2, NULL, ck, NULL, 0);           /* initiator: send, receive */

	/* Session up: the new keys become current at once. */
	wipe_keypair(&d->prev);
	d->prev = d->cur;
	install_keypair(d, &d->cur, t1, t2, d->hs.local_index, wg_le32(m + 4), 1);
	wg_wipe(&d->hs, sizeof(d->hs));
	d->attempting = 0;
	got_authenticated(d, from);
	session_started(d);
	wlog(d, WG_LOG_INFO, "handshake complete");
	flush_queue(d);
	goto out;
bad:
	d->st.dropped++;
	wlog(d, WG_LOG_DEBUG, "bad handshake response");
out:
	wg_wipe(ck, sizeof(ck)); wg_wipe(hash, sizeof(hash)); wg_wipe(dh, sizeof(dh));
	wg_wipe(tau, sizeof(tau)); wg_wipe(key, sizeof(key));
	wg_wipe(t1, sizeof(t1)); wg_wipe(t2, sizeof(t2));
}

/* The peer started a handshake: answer as responder. */
static void handle_initiation(wg_dev *d, const u8 *m, const wg_endpoint *from)
{
	u8 ck[32], hash[32], dh[32], key[32], spub[32], ts[12];
	u8 eph_priv[32], eph_pub[32], tau[32], t1[32], t2[32];
	u8 resp[RESP_LEN];
	const u8 *e_i = m + 8;
	u32 local;

	if (check_mac1(d, m, INIT_LEN)) { d->st.dropped++; return; }

	memcpy(ck, d->init_ck, 32);
	memcpy(hash, d->init_hash_self, 32);
	kdf(ck, NULL, NULL, ck, e_i, 32);
	mix_hash(hash, e_i, 32);
	if (wg_x25519(dh, d->cfg.priv, e_i)) goto bad;
	kdf(ck, key, NULL, ck, dh, 32);
	if (wg_aead_decrypt(spub, m + 40, 32, hash, 32, 0, key)) goto bad;
	mix_hash(hash, m + 40, 48);
	if (wg_memneq(spub, d->cfg.peer_pub, 32)) goto bad;     /* not our peer */
	kdf(ck, key, NULL, ck, d->ss, 32);
	if (wg_aead_decrypt(ts, m + 88, 12, hash, 32, 0, key)) goto bad;
	mix_hash(hash, m + 88, 28);
	if (memcmp(ts, d->last_ts, 12) <= 0) {                 /* replayed initiation */
		wlog(d, WG_LOG_DEBUG, "old handshake initiation ignored");
		goto bad;
	}
	memcpy(d->last_ts, ts, 12);

	/* Build the response. */
	local = new_index(d);
	memset(resp, 0, sizeof(resp));
	resp[0] = MSG_RESPONSE;
	wg_put_le32(resp + 4, local);
	memcpy(resp + 8, m + 4, 4);
	d->ops->random(d->ctx, eph_priv, 32);
	wg_clamp(eph_priv);
	wg_x25519_base(eph_pub, eph_priv);
	kdf(ck, NULL, NULL, ck, eph_pub, 32);
	memcpy(resp + 12, eph_pub, 32);
	mix_hash(hash, eph_pub, 32);
	if (wg_x25519(dh, eph_priv, e_i)) goto bad;
	kdf(ck, NULL, NULL, ck, dh, 32);
	if (wg_x25519(dh, eph_priv, d->cfg.peer_pub)) goto bad;
	kdf(ck, NULL, NULL, ck, dh, 32);
	kdf(ck, tau, key, ck, d->cfg.psk, 32);
	mix_hash(hash, tau, 32);
	wg_aead_encrypt(resp + 44, NULL, 0, hash, 32, 0, key);
	mix_hash(hash, resp + 44, 16);
	kdf(t1, t2, NULL, ck, NULL, 0);           /* responder: receive, send */

	/* Receive-only until the initiator's first data packet confirms it. */
	install_keypair(d, &d->next, t2, t1, local, wg_le32(m + 4), 0);
	got_authenticated(d, from);
	add_macs(d, resp, RESP_LEN);
	send_udp(d, resp, RESP_LEN);
	sent_authenticated(d);
	wlog(d, WG_LOG_DEBUG, "answered handshake initiation from peer");
	goto out;
bad:
	d->st.dropped++;
out:
	wg_wipe(ck, sizeof(ck)); wg_wipe(hash, sizeof(hash)); wg_wipe(dh, sizeof(dh));
	wg_wipe(key, sizeof(key)); wg_wipe(eph_priv, sizeof(eph_priv));
	wg_wipe(tau, sizeof(tau)); wg_wipe(t1, sizeof(t1)); wg_wipe(t2, sizeof(t2));
}

static void handle_cookie(wg_dev *d, const u8 *m)
{
	u8 cookie[16];
	if (d->hs.state != HS_INIT_SENT || wg_le32(m + 4) != d->hs.local_index) return;
	if (wg_xaead_decrypt(cookie, m + 32, 16, d->last_mac1, 16, m + 8, d->cookie_key)) {
		d->st.dropped++;
		return;
	}
	memcpy(d->cookie, cookie, 16);
	d->cookie_time = d->now;
	d->have_cookie = 1;
	wlog(d, WG_LOG_INFO, "peer is under load, retrying with a cookie");
}

/* Sliding window: 1 if counter n is new (and records it). */
static int replay_ok(wg_keypair *k, u64 n)
{
	if (n >= REJECT_AFTER_MESSAGES) return 0;
	if (n + 1 > k->recv_max) {
		u64 diff = n + 1 - k->recv_max;
		if (diff >= WG_REPLAY_BITS) {
			memset(k->window, 0, sizeof(k->window));
		} else {
			u64 i;
			for (i = k->recv_max; i <= n; i++) {
				u32 bit = (u32)i & (WG_REPLAY_BITS - 1);
				k->window[bit >> 5] &= ~(1u << (bit & 31));
			}
		}
		k->recv_max = n + 1;
	} else if (k->recv_max - n > WG_REPLAY_BITS) {
		return 0;
	}
	{
		u32 bit = (u32)n & (WG_REPLAY_BITS - 1);
		u32 mask = 1u << (bit & 31);
		if (k->window[bit >> 5] & mask) return 0;
		k->window[bit >> 5] |= mask;
	}
	return 1;
}

static void handle_data(wg_dev *d, const u8 *m, u32 len, const wg_endpoint *from)
{
	u32 idx = wg_le32(m + 4);
	u64 ctr = wg_le64(m + 8);
	u32 plen = len - DATA_HDR - WG_TAG_LEN;
	wg_keypair *k;
	u8 *p = d->buf;

	if (d->cur.valid && d->cur.local_index == idx) k = &d->cur;
	else if (d->next.valid && d->next.local_index == idx) k = &d->next;
	else if (d->prev.valid && d->prev.local_index == idx) k = &d->prev;
	else { d->st.dropped++; return; }

	if (d->now - k->created >= REJECT_AFTER_TIME) { d->st.dropped++; return; }
	if (plen > WG_BUF_SIZE) { d->st.dropped++; return; }
	if (d->ops->open ? d->ops->open(d->ctx, p, m + DATA_HDR, plen, ctr, k->recv_key)
	                 : wg_aead_decrypt(p, m + DATA_HDR, plen, NULL, 0, ctr, k->recv_key)) { d->st.dropped++; return; }
	if (!replay_ok(k, ctr)) { d->st.dropped++; return; }

	if (k == &d->next) {
		/* First data on the responder keys: they become current. */
		wipe_keypair(&d->prev);
		d->prev = d->cur;
		d->cur = d->next;
		memset(&d->next, 0, sizeof(d->next));
		k = &d->cur;
		k->confirmed = 1;
		session_started(d);
		wlog(d, WG_LOG_INFO, "handshake complete (peer initiated)");
		got_authenticated(d, from);
		flush_queue(d);
	} else {
		got_authenticated(d, from);
	}

	/* Initiator: renew before the keys expire on the receiving side too. */
	if (k == &d->cur && k->initiator &&
	    d->now - k->created >= REJECT_AFTER_TIME - KEEPALIVE_TIMEOUT - REKEY_TIMEOUT)
		begin_attempts(d);

	if (!plen) return;                        /* keepalive */

	if (!d->keepalive_due) {
		d->keepalive_due = 1;
		d->keepalive_from = d->now;
	}

	/* Trim the padding using the IP header; IPv4 only. */
	if (plen >= 20 && (p[0] >> 4) == 4) {
		u32 tot = ((u32)p[2] << 8) | p[3];
		u32 src = wg_be32(p + 12);
		if (tot < 20 || tot > plen) { d->st.dropped++; return; }
		if (!wg_conf_allowed(&d->cfg, src)) { d->st.not_allowed++; return; }
		d->st.rx_packets++;
		d->st.rx_bytes += tot;
		d->ops->deliver(d->ctx, p, tot);
	} else {
		d->st.dropped++;                      /* IPv6 or junk */
	}
}

void wg_input(wg_dev *d, const u8 *pkt, u32 len, const wg_endpoint *from, u32 now)
{
	d->now = now;
	if (len < 4 || pkt[1] || pkt[2] || pkt[3]) { d->st.dropped++; return; }
	switch (pkt[0]) {
	case MSG_INITIATION:
		if (len == INIT_LEN) handle_initiation(d, pkt, from);
		else d->st.dropped++;
		break;
	case MSG_RESPONSE:
		if (len == RESP_LEN) handle_response(d, pkt, from);
		else d->st.dropped++;
		break;
	case MSG_COOKIE:
		if (len == COOKIE_LEN) handle_cookie(d, pkt);
		else d->st.dropped++;
		break;
	case MSG_DATA:
		if (len >= KEEPALIVE_LEN) handle_data(d, pkt, len, from);
		else d->st.dropped++;
		break;
	default:
		d->st.dropped++;
		break;
	}
}

/* --------------------------------------------------------------- timers */

void wg_tick(wg_dev *d, u32 now)
{
	d->now = now;

	if (d->attempting && d->hs.state == HS_INIT_SENT && now - d->last_init_sent >= d->retry_delay) {
		if (now - d->attempt_start >= REKEY_ATTEMPT_TIME) {
			wlog(d, WG_LOG_ERR, "no handshake reply for %u seconds, giving up", REKEY_ATTEMPT_TIME / 1000);
			d->attempting = 0;
			wg_wipe(&d->hs, sizeof(d->hs));
			clear_queue(d);
		} else {
			wlog(d, WG_LOG_DEBUG, "no handshake reply, retrying");
			send_initiation(d);
		}
	}

	if (d->keepalive_due && now - d->keepalive_from >= KEEPALIVE_TIMEOUT)
		send_keepalive(d);

	if (d->newhs_due && now - d->newhs_from >= KEEPALIVE_TIMEOUT + REKEY_TIMEOUT) {
		d->newhs_due = 0;
		wlog(d, WG_LOG_DEBUG, "no reply to data, new handshake");
		begin_attempts(d);
	}

	if (d->cfg.keepalive && now - d->last_sent >= (u32)d->cfg.keepalive * 1000u)
		send_keepalive(d);

	if (d->session_alive && now - d->session_born >= REJECT_AFTER_TIME * 3) {
		wlog(d, WG_LOG_INFO, "session expired");
		d->session_alive = 0;
		wipe_keypair(&d->cur);
		wipe_keypair(&d->prev);
		wipe_keypair(&d->next);
		event(d, 0);
	}
}
