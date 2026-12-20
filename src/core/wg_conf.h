/* wg-quick style configuration ([Interface] + one [Peer]). The same file
 * a server hands out for a phone or laptop works unchanged. */
#ifndef WG_CONF_H
#define WG_CONF_H

#include "wg_types.h"

#define WG_MAX_ALLOWED 16
#define WG_MAX_DNS     2

typedef struct { u32 net, mask; } wg_cidr;     /* IPv4, host order */

typedef struct wg_config {
	u8   priv[32];
	u8   peer_pub[32];
	u8   psk[32];                    /* zeros when not set, as the protocol wants */
	int  has_psk;
	char endpoint_host[128];
	u16  endpoint_port;
	u32  address, netmask;           /* interface address; netmask 0xffffffff for /32 */
	u32  dns[WG_MAX_DNS];
	int  ndns;
	u16  listen_port;                /* 0 = any */
	u16  mtu;                        /* inner MTU, default 1420 */
	u16  keepalive;                  /* PersistentKeepalive seconds, 0 = off */
	wg_cidr allowed[WG_MAX_ALLOWED];
	int  nallowed;
	int  ignored_v6;                 /* IPv6 entries skipped (no IPv6 on the Amiga stacks) */
} wg_config;

/* Parse the text of a .conf file. Returns 0 or -1 with a message in err. */
int  wg_conf_parse(wg_config *c, const char *text, u32 len, char *err, u32 errsize);

/* 1 if addr (host order) is covered by AllowedIPs. */
int  wg_conf_allowed(const wg_config *c, u32 addr);

/* 1 if AllowedIPs contains 0.0.0.0/0 (route everything). */
int  wg_conf_full_tunnel(const wg_config *c);

#endif
