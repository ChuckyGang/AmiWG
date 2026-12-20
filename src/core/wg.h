/* WireGuard protocol engine for one peer: Noise_IKpsk2 handshake (both
 * roles), cookie replies, transport data with replay protection and the
 * protocol's timers. No I/O of its own: the platform feeds it UDP
 * datagrams, IP packets and the clock, and gets packets back through
 * wg_ops. Everything runs in one task, so there is no locking. */
#ifndef WG_H
#define WG_H

#include "wg_types.h"
#include "wg_crypto.h"
#include "wg_conf.h"

#define WG_MAX_INNER   1500             /* largest inner packet (MTU cap) */
#define WG_BUF_SIZE    (WG_MAX_INNER + 64)
#define WG_QUEUE_LEN   16               /* packets held while a handshake runs */
#define WG_REPLAY_BITS 2048

enum { WG_LOG_ERR, WG_LOG_INFO, WG_LOG_DEBUG };

typedef struct { u32 addr; u16 port; } wg_endpoint;   /* host order */

typedef struct wg_ops {
	/* Send one UDP datagram to ep. */
	void (*send)(void *ctx, const wg_endpoint *ep, const u8 *data, u32 len);
	/* Hand a decrypted IPv4 packet to the stack. */
	void (*deliver)(void *ctx, const u8 *ip, u32 len);
	/* Cryptographically random bytes. */
	void (*random)(void *ctx, u8 *buf, u32 len);
	/* TAI64N of now, 12 bytes. Must grow on every call (see the Amiga
	 * version for clocks that can go back). */
	void (*tai64n)(void *ctx, u8 out[12]);
	void (*log)(void *ctx, int level, const char *msg);
	/* Optional: state changed (handshake done, session lost). */
	void (*event)(void *ctx, int up);
	/* Optional: ChaCha20-Poly1305 for data packets (e.g. AmiSSL). Same
	 * contract as wg_aead_encrypt/decrypt with no associated data; NULL =
	 * the built-in code. */
	void (*seal)(void *ctx, u8 *dst, const u8 *src, u32 len, u64 counter, const u8 key[32]);
	int  (*open)(void *ctx, u8 *dst, const u8 *src, u32 len, u64 counter, const u8 key[32]);
} wg_ops;

typedef struct {
	int  valid;
	int  initiator;                 /* we sent the initiation for this one */
	int  confirmed;                 /* responder side: got data on it */
	u8   send_key[32], recv_key[32];
	u32  local_index, remote_index;
	u64  send_counter;
	u32  created;                   /* ms */
	u64  recv_max;                  /* highest counter seen + 1 (0 = none) */
	u32  window[WG_REPLAY_BITS / 32];
} wg_keypair;

typedef struct {
	int  state;                     /* HS_NONE, HS_INIT_SENT */
	u32  local_index;
	u8   hash[32], ck[32];
	u8   eph_priv[32];
} wg_handshake;

typedef struct wg_stats {
	u32 tx_packets, rx_packets;
	u64 tx_bytes, rx_bytes;         /* inner bytes */
	u32 handshakes;                 /* completed */
	u32 handshake_attempts;
	u32 last_handshake_ms;          /* clock value at the last completed handshake */
	int have_handshake;
	u32 dropped;                    /* bad packets, replays, queue overflow */
	u32 not_allowed;                /* inner source outside AllowedIPs */
} wg_stats;

typedef struct wg_dev {
	wg_config cfg;
	const wg_ops *ops;
	void *ctx;

	u8   pub[32];                   /* ours, from cfg.priv */
	u8   ss[32];                    /* DH(our static, peer static) */
	u8   mac1_key_peer[32];         /* HASH("mac1----" || peer pub): for messages we send */
	u8   mac1_key_self[32];         /* HASH("mac1----" || our pub): to check what we get */
	u8   cookie_key[32];            /* HASH("cookie--" || peer pub): to open cookie replies */
	u8   init_hash_peer[32];        /* H after mixing the responder's static key, as initiator */
	u8   init_hash_self[32];        /* same, when we are the responder */
	u8   init_ck[32];

	wg_endpoint ep;
	int  have_ep;

	wg_handshake hs;
	wg_keypair cur, prev, next;
	u8   last_ts[12];               /* largest TAI64N seen in an initiation */

	u8   last_mac1[16];             /* of our last handshake message (cookie AD) */
	u8   cookie[16];
	u32  cookie_time;
	int  have_cookie;

	/* timers, all in ms of the platform clock */
	u32  now;
	int  attempting;                /* handshake retry loop running */
	u32  attempt_start;
	u32  last_init_sent;
	int  init_ever_sent;
	u32  retry_delay;               /* REKEY_TIMEOUT + jitter for the current try */
	u32  last_sent;                 /* any authenticated packet sent */
	u32  last_recv;                 /* any authenticated packet received */
	int  keepalive_due;             /* got data, have not sent anything back yet */
	u32  keepalive_from;
	int  newhs_due;                 /* sent data, nothing came back yet */
	u32  newhs_from;
	u32  session_born;              /* last completed handshake (key zeroing) */
	int  session_alive;

	/* staged packets while there is no session */
	u16  qlen[WG_QUEUE_LEN];
	u8   q[WG_QUEUE_LEN][WG_MAX_INNER];
	int  qhead, qcount;

	u8   buf[WG_BUF_SIZE];          /* work buffer for one packet */
	wg_stats st;
} wg_dev;

/* Set up from a parsed config. Returns 0, or -1 if the keys are unusable. */
int  wg_init(wg_dev *d, const wg_config *cfg, const wg_ops *ops, void *ctx, u32 now);
void wg_set_endpoint(wg_dev *d, u32 addr, u16 port);

/* A UDP datagram arrived from 'from'. */
void wg_input(wg_dev *d, const u8 *pkt, u32 len, const wg_endpoint *from, u32 now);
/* The stack wants an IPv4 packet sent through the tunnel. */
void wg_output(wg_dev *d, const u8 *ip, u32 len, u32 now);
/* Run the timers; call every 100-250 ms. */
void wg_tick(wg_dev *d, u32 now);
/* Start a handshake now (connect). */
void wg_connect(wg_dev *d, u32 now);
/* 1 while there is a usable session. */
int  wg_is_up(const wg_dev *d);
/* Forget all keys and queued packets. */
void wg_shutdown(wg_dev *d);

#endif
