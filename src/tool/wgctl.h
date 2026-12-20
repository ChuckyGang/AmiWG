/*
 * wgctl.h - tunnel control shared by the Shell command and the GUI:
 * load wg.device, bring a tunnel up or down (Roadshow interface, routes,
 * DNS), read its status, make keys.
 *
 * Messages go through WgOut (one call per message, may hold several
 * lines): the Shell prints them, the GUI puts them in its log.
 */
#ifndef WGCTL_H
#define WGCTL_H

#include <exec/types.h>
#include "wg_types.h"
#include "wg_dev.h"

extern void (*WgOut)(const char *text);
void wgctl_msg(const char *fmt, ...);

void wgctl_open(void);          /* timer.device for entropy and timing */
void wgctl_close(void);
extern struct Device *TimerBase;

#define WGUP_NOROUTES 1
#define WGUP_NODNS    2
#define WGUP_DEBUG    4
#define WGUP_NOAMISSL 8

/* RETURN_OK, RETURN_WARN (up, no handshake within 'wait' seconds) or
 * RETURN_FAIL (nothing left changed). */
LONG wgctl_up(const char *conf, const char *iface, ULONG unit, ULONG flags, ULONG wait);
LONG wgctl_down(const char *iface);

/* 0 = filled in. Quiet: no message when the device is not there. */
int  wgctl_status(ULONG unit, struct WgStatus *ws);

/* Tunnels brought up by AmiWG (from ENV:AmiWG/<iface>.state). */
typedef struct {
	char  iface[16];
	ULONG unit;
	char  conf[256];            /* full path of the .conf, "" if unknown */
} wgctl_tunnel;
int  wgctl_list(wgctl_tunnel *t, int max);
/* First free "wgN"/unit N. 0 = found. */
int  wgctl_free_slot(char iface[16], ULONG *unit);

void wgctl_newkey(char priv[45], char pub[45]);
int  wgctl_pubkey(const char *priv_b64, char pub[45]);
/* Public key for the PrivateKey line of a .conf (no full parse, so it
 * also works for a half-filled template). 0 = ok. */
int  wgctl_conf_pubkey(const char *path, char pub[45]);

int  wgctl_read_file(const char *name, char **buf, u32 *len);   /* FreeVec(*buf) */
void wgctl_fmt_bytes(char *b, u32 size, u32 hi, u32 lo);
void wgctl_ip(char *b, u32 a);

#endif
