/*
 * cli.c - the AmiWG Shell command.
 *
 *   AmiWG UP <conf>      bring the tunnel up (default when only a file is given)
 *   AmiWG DOWN           take it down again and undo routes and DNS
 *   AmiWG STATUS         handshake, endpoint and traffic counters
 *   AmiWG GENKEY         new key pair for a config
 *   AmiWG PUBKEY=<key>   public key of a private key
 *   AmiWG SELFTEST|BENCH
 */
#include <exec/types.h>
#include <dos/dos.h>
#include <dos/rdargs.h>
#include <devices/timer.h>
#include <proto/exec.h>
#include <proto/dos.h>
#include <inline/timer.h>

#include "wg.h"
#include "wg_util.h"
#include "wg_selftest.h"
#include "wg_amissl.h"
#include "wgctl.h"
#include "locale_support.h"
#include "version.h"

#define TEMPLATE "CONFIG,UP/S,DOWN/S,STATUS/S,GENKEY/S,PUBKEY/K,INTERFACE/K,UNIT/K/N,NOROUTES/S,NODNS/S,WAIT/K/N,DEBUG/S,NOAMISSL/S,SELFTEST/S,BENCH/S"
enum { A_CONFIG, A_UP, A_DOWN, A_STATUS, A_GENKEY, A_PUBKEY, A_IFACE, A_UNIT, A_NOROUTES, A_NODNS,
       A_WAIT, A_DEBUG, A_NOAMISSL, A_SELFTEST, A_BENCH, A_COUNT };

#define out wgctl_msg

static LONG cmd_status(const char *iface, ULONG unit)
{
	struct WgStatus ws;
	char a[16], tx[24], rx[24];
	if (wgctl_status(unit, &ws) || !ws.ws_Configured) {
		out(GS(MSG_NOT_RUNNING), iface);
		return RETURN_WARN;
	}
	wgctl_ip(a, ws.ws_Address);
	out(GS(MSG_ST_HEAD), iface, unit,
	    ws.ws_Online ? (ws.ws_Up ? GS(MSG_ST_UP) : GS(MSG_ST_NOSESSION)) : GS(MSG_ST_OFFLINE), a);
	wgctl_ip(a, ws.ws_EndpointAddr);
	out(GS(MSG_ST_ENDPOINT), a, (u32)ws.ws_EndpointPort);
	if (ws.ws_ListenPort) out(GS(MSG_ST_LOCALPORT), (u32)ws.ws_ListenPort);
	out("\n");
	if (ws.ws_HandshakeAge != 0xffffffffu)
		out(GS(MSG_ST_HANDSHAKE), ws.ws_HandshakeAge, ws.ws_Handshakes);
	else
		out(GS(MSG_ST_NO_HANDSHAKE), ws.ws_Attempts);
	wgctl_fmt_bytes(tx, sizeof(tx), ws.ws_TxBytesHi, ws.ws_TxBytesLo);
	wgctl_fmt_bytes(rx, sizeof(rx), ws.ws_RxBytesHi, ws.ws_RxBytesLo);
	out(GS(MSG_ST_SENT), ws.ws_TxPackets, tx);
	out(GS(MSG_ST_RECEIVED), ws.ws_RxPackets, rx);
	if (ws.ws_Dropped || ws.ws_NotAllowed || ws.ws_NoReadRequest)
		out(GS(MSG_ST_DROPPED), ws.ws_Dropped, ws.ws_NotAllowed, ws.ws_NoReadRequest);
	out(GS(MSG_ST_CRYPTO), ws.ws_Crypto);
	if (ws.ws_LastMessage[0]) out(GS(MSG_ST_LAST), ws.ws_LastMessage);
	return RETURN_OK;
}

static LONG cmd_genkey(void)
{
	char priv[45], pub[45];
	wgctl_newkey(priv, pub);
	out("PrivateKey = %s\n", priv);
	out("PublicKey  = %s\n", pub);
	wg_wipe(priv, sizeof(priv));
	return RETURN_OK;
}

static LONG cmd_pubkey(const char *key)
{
	char pub[45];
	if (wgctl_pubkey(key, pub)) { out(GS(MSG_ERR_BAD_KEY)); return RETURN_FAIL; }
	out("%s\n", pub);
	return RETURN_OK;
}

static LONG cmd_selftest(void)
{
	char err[128];
	out(GS(MSG_SELFTEST_RUN));
	if (wg_selftest(err, sizeof(err))) {
		out(GS(MSG_SELFTEST_FAIL), err);
		return RETURN_FAIL;
	}
	out(GS(MSG_SELFTEST_OK));
	return RETURN_OK;
}

static ULONG EFreq;

static ULONG elapsed_ms(const struct EClockVal *a, const struct EClockVal *b)
{
	ULONG d = b->ev_lo - a->ev_lo;
	ULONG per_ms = EFreq / 1000;
	return per_ms ? d / per_ms : 0;
}

static LONG cmd_bench(void)
{
	struct EClockVal t0, t1;
	static u8 buf[1436];
	u8 key[32], k[32], p[32], r[32];
	ULONG ms, n, kbs;
	int i, pass;
	wg_amissl ssl;

	if (!TimerBase) { out(GS(MSG_ERR_NO_TIMER)); return RETURN_FAIL; }
	EFreq = ReadEClock(&t0);
	for (i = 0; i < 32; i++) { key[i] = (u8)i; k[i] = (u8)(i * 3); p[i] = (u8)(i + 9); }
	p[31] &= 127;

	Forbid();
	ReadEClock(&t0);
	for (i = 0; i < 4; i++) wg_x25519(r, k, p);
	ReadEClock(&t1);
	Permit();
	ms = elapsed_ms(&t0, &t1);
	out(GS(MSG_BENCH_X25519), ms / 4, ms);

	out(GS(MSG_BENCH_AEAD));
	memset(buf, 0x5a, sizeof(buf));
	for (pass = 0; pass < 2; pass++) {
		if (pass == 1) {
			int why = wg_amissl_open(&ssl);
			if (why) { out(GS(MSG_BENCH_AMISSL_NOT), wg_amissl_why(why)); break; }
		}
		n = 0;
		ReadEClock(&t0);
		do {
			for (i = 0; i < 8; i++) {
				if (pass) wg_amissl_seal(&ssl, buf, buf, 1420, n + (ULONG)i, key);
				else wg_aead_encrypt(buf, buf, 1420, NULL, 0, n + (ULONG)i, key);
			}
			n += 8;
			ReadEClock(&t1);
			ms = elapsed_ms(&t0, &t1);
		} while (ms < 2000);
		kbs = ms ? (n * 1420u / ms) * 1000u / 1024u : 0;
		if (pass) out(GS(MSG_BENCH_AMISSL), kbs, n, ms, ssl.version);
		else out(GS(MSG_BENCH_BUILTIN), kbs, n, ms);
		if (pass) wg_amissl_close(&ssl);
	}

	n = 0;
	ReadEClock(&t0);
	do {
		for (i = 0; i < 8; i++) wg_blake2s(r, 32, NULL, 0, buf, 1420);
		n += 8;
		ReadEClock(&t1);
		ms = elapsed_ms(&t0, &t1);
	} while (ms < 1000);
	out(GS(MSG_BENCH_BLAKE2S), ms ? (n * 1420u / ms) * 1000u / 1024u : 0);
	return RETURN_OK;
}

LONG cli_main(void)
{
	LONG args[A_COUNT];
	struct RDArgs *rd;
	const char *iface;
	ULONG unit, wait, flags;
	LONG rc = RETURN_FAIL;
	int i;

	for (i = 0; i < A_COUNT; i++) args[i] = 0;
	rd = ReadArgs((STRPTR)TEMPLATE, args, NULL);
	if (!rd) {
		PrintFault(IoErr(), (STRPTR)"AmiWG");
		out(GS(MSG_USAGE_SHORT));
		return RETURN_FAIL;
	}
	iface = args[A_IFACE] ? (const char *)args[A_IFACE] : "wg0";
	unit = args[A_UNIT] ? *(ULONG *)args[A_UNIT] : 0;
	wait = args[A_WAIT] ? *(ULONG *)args[A_WAIT] : 10;
	if (wg_strlen(iface) > 15) {
		out(GS(MSG_ERR_IFACE_LONG));
		FreeArgs(rd);
		return RETURN_FAIL;
	}
	flags = (args[A_NOROUTES] ? WGUP_NOROUTES : 0) | (args[A_NODNS] ? WGUP_NODNS : 0) |
	        (args[A_DEBUG] ? WGUP_DEBUG : 0) | (args[A_NOAMISSL] ? WGUP_NOAMISSL : 0);
	wgctl_open();

	if (args[A_SELFTEST]) rc = cmd_selftest();
	else if (args[A_BENCH]) rc = cmd_bench();
	else if (args[A_GENKEY]) rc = cmd_genkey();
	else if (args[A_PUBKEY]) rc = cmd_pubkey((const char *)args[A_PUBKEY]);
	else if (args[A_DOWN]) rc = wgctl_down(iface);
	else if (args[A_STATUS]) rc = cmd_status(iface, unit);
	else if (args[A_UP] || args[A_CONFIG])
		rc = wgctl_up((const char *)args[A_CONFIG], iface, unit, flags, wait);
	else {
		out("%s\n", AMIWG_VERSTRING + 6);
		out(GS(MSG_USAGE));
		rc = RETURN_OK;
	}
	wgctl_close();
	FreeArgs(rd);
	return rc;
}
