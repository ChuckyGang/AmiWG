/*
 * amiwg.c - the AmiWG command.
 *
 *   AmiWG UP <conf>      bring the tunnel up (default when only a file is given)
 *   AmiWG DOWN           take it down again and undo routes and DNS
 *   AmiWG STATUS         handshake, endpoint and traffic counters
 *   AmiWG GENKEY         new key pair for a config
 *   AmiWG PUBKEY=<key>   public key of a private key
 *
 * UP loads the built-in wg.device (no DEVS: install), hands it the parsed
 * configuration, then uses the Roadshow interface/route/DNS API to add
 * the interface, its routes and name servers. Everything it changed is
 * written to ENV:AmiWG/<interface>.state, which DOWN replays backwards.
 */
#include <exec/types.h>
#include <exec/execbase.h>
#include <exec/memory.h>
#include <exec/resident.h>
#include <exec/io.h>
#include <dos/dos.h>
#include <dos/rdargs.h>
#include <devices/timer.h>
#include <proto/exec.h>
#include <proto/dos.h>
#include <inline/timer.h>

#include "wg.h"
#include "wg_util.h"
#include "wg_rand.h"
#include "wg_conf.h"
#include "wg_sana2.h"
#include "wg_bsdsocket.h"
#include "wg_dev.h"
#include "wg_selftest.h"
#include "wg_amissl.h"
#include "version.h"

extern struct ExecBase *SysBase;
extern struct DosLibrary *DOSBase;
struct Library *SocketBase;
struct Device *TimerBase;

extern const unsigned char wg_device_bin[];
extern const unsigned long wg_device_bin_size;

#define TEMPLATE "CONFIG,UP/S,DOWN/S,STATUS/S,GENKEY/S,PUBKEY/K,INTERFACE/K,UNIT/K/N,NOROUTES/S,NODNS/S,WAIT/K/N,DEBUG/S,NOAMISSL/S,SELFTEST/S,BENCH/S"
enum { A_CONFIG, A_UP, A_DOWN, A_STATUS, A_GENKEY, A_PUBKEY, A_IFACE, A_UNIT, A_NOROUTES, A_NODNS,
       A_WAIT, A_DEBUG, A_NOAMISSL, A_SELFTEST, A_BENCH, A_COUNT };

#define SEED_FILE "ENVARC:AmiWG/random.seed"
#define MAX_STATE 4096

static wg_rand Rng;
static struct timerequest *TReq;
static struct MsgPort *TPort;

/* ------------------------------------------------------------- output */

static void out(const char *fmt, ...)
{
	char buf[256];
	va_list ap;
	va_start(ap, fmt);
	wg_vsnprintf(buf, sizeof(buf), fmt, ap);
	va_end(ap);
	PutStr((CONST_STRPTR)buf);
}

static void ip_str(char *b, u32 a) { wg_fmt_ip4(b, 16, a); }

static LONG sock_errno(void) { return SocketBase ? Errno() : 0; }

/* ------------------------------------------------------------ entropy */

static void open_timer(void)
{
	TPort = CreateMsgPort();
	if (!TPort) return;
	TReq = (struct timerequest *)CreateIORequest(TPort, sizeof(struct timerequest));
	if (TReq && !OpenDevice((STRPTR)"timer.device", UNIT_ECLOCK, &TReq->tr_node, 0)) {
		TimerBase = TReq->tr_node.io_Device;
		return;
	}
	if (TReq) DeleteIORequest(&TReq->tr_node);
	TReq = NULL;
}

static void close_timer(void)
{
	if (TimerBase) CloseDevice(&TReq->tr_node);
	if (TReq) DeleteIORequest(&TReq->tr_node);
	if (TPort) DeleteMsgPort(TPort);
	TimerBase = NULL; TReq = NULL; TPort = NULL;
}

/* Mix what the machine offers (EClock jitter, beam position, clock,
 * free memory, the seed left by the last run) and leave a new seed. */
static void gather_entropy(void)
{
	struct {
		struct DateStamp ds;
		struct EClockVal e[16];
		UWORD beam[16];
		ULONG avail;
		APTR me;
	} x;
	u8 seed[32];
	BPTR fh;
	int i;

	memset(&x, 0, sizeof(x));
	DateStamp(&x.ds);
	for (i = 0; i < 16; i++) {
		volatile int spin;
		if (TimerBase) ReadEClock(&x.e[i]);
		x.beam[i] = *(volatile UWORD *)0xDFF006;
		for (spin = 0; spin < 50 + (x.beam[i] & 63); spin++) ;
	}
	x.avail = AvailMem(MEMF_ANY);
	x.me = FindTask(NULL);
	wg_rand_mix(&Rng, &x, sizeof(x));

	fh = Open((STRPTR)SEED_FILE, MODE_OLDFILE);
	if (fh) {
		LONG n = Read(fh, seed, sizeof(seed));
		Close(fh);
		if (n > 0) wg_rand_mix(&Rng, seed, (u32)n);
	}
	wg_rand_bytes(&Rng, seed, sizeof(seed));
	UnLock(CreateDir((STRPTR)"ENVARC:AmiWG"));
	fh = Open((STRPTR)SEED_FILE, MODE_NEWFILE);
	if (fh) {
		Write(fh, seed, sizeof(seed));
		Close(fh);
	}
	wg_wipe(seed, sizeof(seed));
}

/* ------------------------------------------------------- wg.device */

static struct Resident *find_romtag(BPTR seg)
{
	while (seg) {
		ULONG *p = (ULONG *)BADDR(seg);
		u32 bytes = p[-1] - 8, i;
		UWORD *w = (UWORD *)(p + 1);
		for (i = 0; i + sizeof(struct Resident) <= bytes; i += 2, w++)
			if (*w == RTC_MATCHWORD && ((struct Resident *)w)->rt_MatchTag == (struct Resident *)w)
				return (struct Resident *)w;
		seg = (BPTR)p[0];
	}
	return NULL;
}

/* LoadSeg needs a file: write the embedded device to T: (or RAM:). */
static BPTR loadseg_mem(const u8 *data, u32 size)
{
	static const char *const paths[] = { "T:wg.device.tmp", "RAM:wg.device.tmp" };
	int i;
	for (i = 0; i < 2; i++) {
		BPTR fh = Open((CONST_STRPTR)paths[i], MODE_NEWFILE), seg;
		LONG wr;
		if (!fh) continue;
		wr = Write(fh, (APTR)data, (LONG)size);
		Close(fh);
		seg = wr == (LONG)size ? LoadSeg((CONST_STRPTR)paths[i]) : 0;
		DeleteFile((CONST_STRPTR)paths[i]);
		if (seg) return seg;
	}
	return 0;
}

/* 1 = our wg.device is in memory, 0 = none, -1 = another build is
 * in use (cannot be replaced while tunnels are up). An unused older
 * build is removed so the embedded one can be loaded. */
static int device_loaded(void)
{
	struct Library *d;
	int r;
	Forbid();
	d = (struct Library *)FindName(&SysBase->DeviceList, (CONST_STRPTR)WG_DEVNAME);
	if (!d) r = 0;
	else if (d->lib_Revision == WG_ABI) r = 1;
	else if (d->lib_OpenCnt == 0) {
		RemDevice((struct Device *)d);
		r = FindName(&SysBase->DeviceList, (CONST_STRPTR)WG_DEVNAME) ? -1 : 0;
	} else r = -1;
	Permit();
	return r;
}

static int device_ok(void)
{
	int r = device_loaded();
	if (r < 0)
		out("AmiWG: an older wg.device is in memory and in use. Run AmiWG DOWN for\n"
		    "       every tunnel (or reboot), then try again.\n");
	return r;
}

static int ensure_device(void)
{
	struct Resident *rt;
	BPTR seg;
	int r = device_ok();
	if (r < 0) return -1;
	if (r > 0) return 0;
	seg = loadseg_mem(wg_device_bin, (u32)wg_device_bin_size);
	if (!seg) { out("AmiWG: cannot load wg.device (no room in T: or RAM:?)\n"); return -1; }
	rt = find_romtag(seg);
	if (!rt) { UnLoadSeg(seg); out("AmiWG: the built-in wg.device is damaged\n"); return -1; }
	if (!InitResident(rt, seg)) UnLoadSeg(seg);
	if (device_loaded() != 1) { out("AmiWG: wg.device did not start (out of memory?)\n"); return -1; }
	return 0;
}

typedef struct { struct MsgPort *port; struct IOSana2Req *io; } devh;

static int dev_open(devh *h, ULONG unit)
{
	h->port = CreateMsgPort();
	h->io = h->port ? (struct IOSana2Req *)CreateIORequest(h->port, sizeof(struct IOSana2Req)) : NULL;
	if (!h->io) goto fail;
	h->io->ios2_BufferManagement = NULL;
	if (OpenDevice((STRPTR)WG_DEVNAME, unit, (struct IORequest *)h->io, 0)) {
		DeleteIORequest((struct IORequest *)h->io);
		h->io = NULL;
		goto fail;
	}
	return 0;
fail:
	if (h->port) DeleteMsgPort(h->port);
	h->port = NULL;
	return -1;
}

static void dev_close(devh *h)
{
	if (h->io) {
		CloseDevice((struct IORequest *)h->io);
		DeleteIORequest((struct IORequest *)h->io);
	}
	if (h->port) DeleteMsgPort(h->port);
	h->io = NULL;
	h->port = NULL;
}

static LONG dev_cmd(devh *h, UWORD cmd, APTR data, ULONG len)
{
	h->io->ios2_Req.io_Command = cmd;
	h->io->ios2_Data = data;
	h->io->ios2_DataLength = len;
	return DoIO((struct IORequest *)h->io);
}

static int get_status(ULONG unit, struct WgStatus *st)
{
	devh h;
	LONG r;
	if (device_ok() != 1 || dev_open(&h, unit)) return -1;
	r = dev_cmd(&h, WGCMD_STATUS, st, sizeof(*st));
	dev_close(&h);
	return r ? -1 : 0;
}

/* ------------------------------------------------------------ routes */

static int RtHdrLen = RTM_HDRLEN;

static void put_sin(u8 *p, u32 addr)
{
	memset(p, 0, 16);
	p[0] = 16;
	p[1] = AF_INET;
	wg_put_be32(p + 4, addr);
}

/* The routing socket speaks struct rt_msghdr; build it byte by byte so
 * the layout does not depend on this compiler's struct packing. */
static int route_cmd(int type, u32 dst, u32 mask, u32 gw)
{
	u8 msg[RTM_HDRLEN + 8 + 48];
	int host = mask == 0xffffffffu;
	int len = RtHdrLen, s, r;
	u32 flags = RTF_UP | RTF_GATEWAY | RTF_STATIC | (host ? RTF_HOST : 0);
	u32 addrs = RTA_DST | RTA_GATEWAY | (host ? 0 : RTA_NETMASK);
	static u32 seq;

	memset(msg, 0, sizeof(msg));
	msg[2] = RTM_VERSION;
	msg[3] = (u8)type;
	wg_put_be32(msg + 6, flags);
	wg_put_be32(msg + 10, addrs);
	wg_put_be32(msg + 18, ++seq);
	put_sin(msg + len, dst); len += 16;
	put_sin(msg + len, gw);  len += 16;
	if (!host) { put_sin(msg + len, mask); len += 16; }
	msg[0] = (u8)(len >> 8);
	msg[1] = (u8)len;

	s = socket(AF_ROUTE, SOCK_RAW, 0);
	if (s < 0) return -1;
	r = send(s, msg, len, 0);
	if (r < 0 && type == RTM_ADD && Errno() == B_EEXIST) r = 0;
	if (r < 0 && type == RTM_DELETE && Errno() == B_ESRCH) r = 0;
	CloseSocket(s);
	return r < 0 ? -1 : 0;
}

/* The current default gateway, from a copy of the routing table. Also
 * learns where the stack puts the first address after the header. */
/* The default gateway, and whether 'addr' is on a directly connected
 * network (a route without a gateway that covers it). */
static u32 default_gateway(u32 addr, int *local)
{
	u8 *t, *p;
	u32 gw = 0;
	*local = 0;
	t = (u8 *)GetRouteInfo(AF_INET, 0);
	if (!t) return 0;
	for (p = t; ; ) {
		u32 len = ((u32)p[0] << 8) | p[1];
		u32 flags, addrs, bit;
		u32 dst = 1, mask = 0, g = 0;
		int have_mask = 0;
		u8 *sa;
		if (!len) break;
		flags = wg_be32(p + 6);
		addrs = wg_be32(p + 10);
		sa = p + RTM_HDRLEN;
		if (sa[1] != AF_INET && p[RTM_HDRLEN + 2 + 1] == AF_INET) {
			RtHdrLen = RTM_HDRLEN + 2;    /* 4-byte aligned header */
			sa = p + RtHdrLen;
		}
		for (bit = 1; bit < 256; bit <<= 1) {
			u32 salen;
			if (!(addrs & bit)) continue;
			salen = sa[0];
			if (bit == RTA_DST && sa[1] == AF_INET) dst = wg_be32(sa + 4);
			else if (bit == RTA_GATEWAY && sa[1] == AF_INET) g = wg_be32(sa + 4);
			else if (bit == RTA_NETMASK) {
				have_mask = 1;
				mask = salen >= 8 ? wg_be32(sa + 4) : 0;
			}
			sa += salen ? (salen + 3) & ~3u : 4;
		}
		if (dst == 0 && (!have_mask || mask == 0) && (flags & RTF_GATEWAY) && g) gw = g;
		else if (!(flags & RTF_GATEWAY) && (flags & RTF_UP)) {
			if (flags & RTF_HOST) { if (dst == addr) *local = 1; }
			else if (have_mask && mask && (addr & mask) == dst) *local = 1;
		}
		p += len;
	}
	FreeRouteInfo(t);
	return gw;
}

/* ------------------------------------------------------------- state */

typedef struct {
	char text[MAX_STATE];
	u32 len;
} state_t;

static void st_add(state_t *s, const char *fmt, ...)
{
	va_list ap;
	va_start(ap, fmt);
	s->len += (u32)wg_vsnprintf(s->text + s->len, MAX_STATE - s->len, fmt, ap);
	va_end(ap);
	if (s->len >= MAX_STATE) s->len = MAX_STATE - 1;
}

static void state_path(char *buf, u32 size, const char *iface)
{
	wg_snprintf(buf, size, "ENV:AmiWG/%s.state", iface);
}

static int state_save(const char *iface, state_t *s)
{
	char path[64];
	BPTR fh;
	UnLock(CreateDir((STRPTR)"ENV:AmiWG"));
	state_path(path, sizeof(path), iface);
	fh = Open((STRPTR)path, MODE_NEWFILE);
	if (!fh) return -1;
	Write(fh, s->text, (LONG)s->len);
	Close(fh);
	return 0;
}

static int state_load(const char *iface, state_t *s)
{
	char path[64];
	BPTR fh;
	LONG n;
	state_path(path, sizeof(path), iface);
	fh = Open((STRPTR)path, MODE_OLDFILE);
	if (!fh) return -1;
	n = Read(fh, s->text, MAX_STATE - 1);
	Close(fh);
	s->len = n > 0 ? (u32)n : 0;
	s->text[s->len] = 0;
	return 0;
}

static void state_delete(const char *iface)
{
	char path[64];
	state_path(path, sizeof(path), iface);
	DeleteFile((STRPTR)path);
}

/* ------------------------------------------------------------- helpers */

static int read_file(const char *name, char **buf, u32 *len)
{
	BPTR fh = Open((STRPTR)name, MODE_OLDFILE);
	LONG n;
	if (!fh) return -1;
	*buf = (char *)AllocVec(65536, MEMF_PUBLIC);
	if (!*buf) { Close(fh); return -1; }
	n = Read(fh, *buf, 65535);
	Close(fh);
	if (n < 0) { FreeVec(*buf); return -1; }
	(*buf)[n] = 0;
	*len = (u32)n;
	return 0;
}

static ULONG have_api(ULONG code)
{
	struct TagItem q[2];
	q[0].ti_Tag = SBTM_GETVAL(code); q[0].ti_Data = 0;
	q[1].ti_Tag = TAG_DONE;
	/* Unknown tags make SocketBaseTagList() fail: ask one at a time. */
	if (SocketBaseTagList(q) != 0) return 0;
	return q[0].ti_Data;
}

static int HaveDNS;

static int open_stack(void)
{
	ULONG ifapi, rtapi;
	SocketBase = OpenLibrary((STRPTR)"bsdsocket.library", 4);
	if (!SocketBase) {
		out("AmiWG: no bsdsocket.library: start the TCP/IP stack first\n");
		return -1;
	}
	ifapi = have_api(SBTC_HAVE_INTERFACE_API);
	rtapi = have_api(SBTC_HAVE_ROUTING_API);
	HaveDNS = have_api(SBTC_HAVE_DNS_API) != 0;
	if (!ifapi || !rtapi) {
		const char *id = SocketBase->lib_IdString ? (const char *)SocketBase->lib_IdString : "?";
		out("AmiWG: the TCP/IP stack has no %s API (Roadshow has).\n"
		    "       bsdsocket.library %u.%u: %s\n"
		    "       If that is UAE's emulated bsdsocket, turn it off in the emulator\n"
		    "       and start Roadshow instead.\n",
		    !ifapi ? (!rtapi ? "interface or route" : "interface") : "route",
		    (u32)SocketBase->lib_Version, (u32)SocketBase->lib_Revision, id);
		CloseLibrary(SocketBase);
		SocketBase = NULL;
		return -1;
	}
	return 0;
}

static void close_stack(void)
{
	if (SocketBase) CloseLibrary(SocketBase);
	SocketBase = NULL;
}

/* The point-to-point partner the stack routes through. WireGuard has no
 * such address; use .1 of the tunnel network (often the server). */
static u32 peer_address(const wg_config *c)
{
	u32 p = (c->address & 0xffffff00u) | 1;
	if (p == c->address) p = (c->address & 0xffffff00u) | 2;
	return p;
}

static void fmt_bytes(char *b, u32 size, u32 hi, u32 lo)
{
	if (hi || lo >= 100u * 1024u * 1024u)
		wg_snprintf(b, size, "%u MB", (hi << 12) | (lo >> 20));
	else if (lo >= 100u * 1024u)
		wg_snprintf(b, size, "%u KB", lo >> 10);
	else
		wg_snprintf(b, size, "%u bytes", lo);
}

/* ---------------------------------------------------------------- UP */

static LONG cmd_up(const char *conf, const char *iface, ULONG unit, int noroutes, int nodns,
                   ULONG wait, int debug, int noamissl)
{
	struct WgConfigure *wc = NULL;
	wg_config *c;
	state_t *st = NULL;
	char *text = NULL, err[160], a[16], b[16], m[16], devname[] = WG_DEVNAME;
	u32 len, peer, epaddr = 0, gw = 0;
	struct TagItem tags[8];
	devh h = { NULL, NULL };
	LONG rc = RETURN_FAIL;
	int i, have_dev = 0, iface_added = 0;

	if (!conf) { out("AmiWG: UP needs a configuration file\n"); return RETURN_FAIL; }
	if (read_file(conf, &text, &len)) { out("AmiWG: cannot read %s\n", conf); return RETURN_FAIL; }
	wc = (struct WgConfigure *)AllocVec(sizeof(*wc), MEMF_PUBLIC | MEMF_CLEAR);
	st = (state_t *)AllocVec(sizeof(*st), MEMF_PUBLIC | MEMF_CLEAR);
	if (!wc || !st) { out("AmiWG: out of memory\n"); goto done; }
	c = &wc->wc_Config;
	if (wg_conf_parse(c, text, len, err, sizeof(err))) {
		out("AmiWG: %s: %s\n", conf, err);
		goto done;
	}
	wg_wipe(text, len);

	if (state_load(iface, st) == 0) {
		out("AmiWG: %s is already up (AmiWG DOWN first)\n", iface);
		goto done;
	}
	st->len = 0;
	if (open_stack()) goto done;

	/* Endpoint: a name is resolved now, once. */
	if (wg_parse_ip4(c->endpoint_host, &epaddr)) {
		struct hostent *he = gethostbyname((STRPTR)c->endpoint_host);
		if (!he || !he->h_addr_list[0]) {
			out("AmiWG: cannot resolve %s\n", c->endpoint_host);
			goto done;
		}
		epaddr = wg_be32((u8 *)he->h_addr_list[0]);
	}
	peer = peer_address(c);

	gather_entropy();
	if (ensure_device()) goto done;
	if (dev_open(&h, unit)) { out("AmiWG: cannot open wg.device unit %u\n", unit); goto done; }
	have_dev = 1;

	wc->wc_Size = sizeof(*wc);
	wc->wc_Flags = (debug ? WGF_DEBUG : 0) | (noamissl ? WGF_NOAMISSL : 0);
	wc->wc_EndpointAddr = epaddr;
	wc->wc_PeerAddr = peer;
	wg_rand_bytes(&Rng, wc->wc_Entropy, sizeof(wc->wc_Entropy));
	if (dev_cmd(&h, WGCMD_CONFIGURE, wc, sizeof(*wc))) {
		out("AmiWG: %s\n", wc->wc_Error[0] ? wc->wc_Error : "wg.device refused the configuration");
		goto done;
	}
	wg_wipe(c->priv, 32);
	wg_wipe(c->psk, 32);
	st_add(st, "unit %u\n", unit);

	/* The interface. */
	tags[0].ti_Tag = IFA_PointToPoint;      tags[0].ti_Data = TRUE;
	tags[1].ti_Tag = IFA_RequiresInitDelay; tags[1].ti_Data = FALSE;
	tags[2].ti_Tag = TAG_DONE;
	if (AddInterfaceTagList((STRPTR)iface, (STRPTR)devname, (LONG)unit, tags) != 0 && sock_errno() != B_EEXIST) {
		out("AmiWG: Roadshow did not add interface %s (error %d)\n", iface, (s32)sock_errno());
		goto done;
	}
	iface_added = 1;
	ip_str(a, c->address);
	ip_str(m, c->netmask);
	ip_str(b, peer);
	tags[0].ti_Tag = IFC_Address;            tags[0].ti_Data = (ULONG)a;
	tags[1].ti_Tag = IFC_NetMask;            tags[1].ti_Data = (ULONG)m;
	tags[2].ti_Tag = IFC_DestinationAddress; tags[2].ti_Data = (ULONG)b;
	tags[3].ti_Tag = IFC_State;              tags[3].ti_Data = SM_Online;
	tags[4].ti_Tag = TAG_DONE;
	if (ConfigureInterfaceTagList((STRPTR)iface, tags) != 0) {
		out("AmiWG: Roadshow did not configure %s (error %d)\n", iface, (s32)sock_errno());
		goto done;
	}
	out("%s: %s -> %s, peer %s:%u\n", iface, a, b, c->endpoint_host, (u32)c->endpoint_port);

	/* Routes for AllowedIPs. A route covering the endpoint itself would
	 * pull the tunnel's own packets into the tunnel: the endpoint keeps
	 * a host route through the old default gateway. */
	if (!noroutes) {
		int covers_ep = 0;
		for (i = 0; i < c->nallowed; i++)
			if ((epaddr & c->allowed[i].mask) == c->allowed[i].net) covers_ep = 1;
		if (covers_ep) {
			int local;
			gw = default_gateway(epaddr, &local);
			if (local) {
				/* same network: the network route beats the /1 halves */
			} else if (gw) {
				ip_str(a, epaddr);
				ip_str(b, gw);
				if (route_cmd(RTM_ADD, epaddr, 0xffffffffu, gw) == 0) st_add(st, "route %s 255.255.255.255 %s\n", a, b);
				else out("AmiWG: warning: no host route to %s via %s (error %d)\n", a, b, (s32)sock_errno());
			} else {
				out("AmiWG: warning: no default gateway found; the endpoint must be on the local network\n");
			}
		}
		for (i = 0; i < c->nallowed; i++) {
			u32 net = c->allowed[i].net, mask = c->allowed[i].mask;
			if (mask == 0) {
				/* Everything: two halves beat the default route without replacing it. */
				if (route_cmd(RTM_ADD, 0x00000000u, 0x80000000u, peer) == 0) st_add(st, "route 0.0.0.0 128.0.0.0 %s\n", (ip_str(b, peer), b));
				else out("AmiWG: warning: route 0.0.0.0/1 failed (error %d)\n", (s32)sock_errno());
				if (route_cmd(RTM_ADD, 0x80000000u, 0x80000000u, peer) == 0) st_add(st, "route 128.0.0.0 128.0.0.0 %s\n", b);
				else out("AmiWG: warning: route 128.0.0.0/1 failed (error %d)\n", (s32)sock_errno());
				continue;
			}
			if (net == peer && mask == 0xffffffffu) continue;    /* the interface route */
			ip_str(a, net);
			ip_str(m, mask);
			ip_str(b, peer);
			if (route_cmd(RTM_ADD, net, mask, peer) == 0) st_add(st, "route %s %s %s\n", a, m, b);
			else out("AmiWG: warning: route %s/%s failed (error %d)\n", a, m, (s32)sock_errno());
		}
	}
	if (!nodns && HaveDNS) {
		for (i = 0; i < c->ndns; i++) {
			ip_str(a, c->dns[i]);
			if (AddDomainNameServer((STRPTR)a) == 0) st_add(st, "dns %s\n", a);
		}
	}
	if (c->ignored_v6) out("(IPv6 entries in the configuration are ignored)\n");
	state_save(iface, st);
	dev_close(&h);
	have_dev = 0;
	rc = RETURN_OK;

	/* Report the first handshake. */
	if (wait) {
		struct WgStatus ws;
		ULONG ticks = wait * 5;
		while (ticks--) {
			if (SetSignal(0, SIGBREAKF_CTRL_C) & SIGBREAKF_CTRL_C) break;
			if (get_status(unit, &ws) == 0 && ws.ws_Handshakes) {
				out("Connected: handshake with the peer completed.\n");
				out("Data packets encrypted by: %s\n", ws.ws_Crypto);
				goto done;
			}
			Delay(10);
		}
		if (get_status(unit, &ws) == 0)
			out("No handshake yet%s%s; wg.device keeps trying in the background.\n",
			    ws.ws_LastMessage[0] ? ": " : "", ws.ws_LastMessage);
		rc = RETURN_WARN;
	}

done:
	if (rc == RETURN_FAIL) {
		if (iface_added) {
			tags[0].ti_Tag = IFC_State; tags[0].ti_Data = SM_Offline; tags[1].ti_Tag = TAG_DONE;
			ConfigureInterfaceTagList((STRPTR)iface, tags);
		}
		if (have_dev) {
			dev_cmd(&h, WGCMD_RELEASE, NULL, 0);
		}
		if (iface_added) RemoveInterface((STRPTR)iface, TRUE);
	}
	if (have_dev) dev_close(&h);
	close_stack();
	if (wc) { wg_wipe(wc, sizeof(*wc)); FreeVec(wc); }
	if (st) FreeVec(st);
	if (text) FreeVec(text);
	return rc;
}

/* --------------------------------------------------------------- DOWN */

static LONG cmd_down(const char *iface)
{
	state_t *st = (state_t *)AllocVec(sizeof(state_t), MEMF_PUBLIC | MEMF_CLEAR);
	struct TagItem tags[2];
	char *line, *next;
	ULONG unit = 0;
	devh h;

	if (!st) return RETURN_FAIL;
	if (state_load(iface, st)) {
		out("AmiWG: %s is not up\n", iface);
		FreeVec(st);
		return RETURN_WARN;
	}
	if (open_stack()) { FreeVec(st); return RETURN_FAIL; }

	/* Undo in reverse order: walk the lines from the end. */
	for (;;) {
		char *w[4];
		int n = 0;
		u32 v[3];
		line = NULL;
		/* find the last line */
		while (st->len && (st->text[st->len - 1] == '\n' || st->text[st->len - 1] == 0)) st->text[--st->len] = 0;
		if (!st->len) break;
		next = st->text + st->len;
		while (next > st->text && next[-1] != '\n') next--;
		line = next;
		st->len = (u32)(line - st->text);
		/* split */
		while (*line && n < 4) {
			while (*line == ' ') line++;
			if (!*line) break;
			w[n++] = line;
			while (*line && *line != ' ') line++;
			if (*line) *line++ = 0;
		}
		if (n == 4 && !wg_strcasecmp(w[0], "route") && !wg_parse_ip4(w[1], &v[0]) &&
		    !wg_parse_ip4(w[2], &v[1]) && !wg_parse_ip4(w[3], &v[2])) {
			route_cmd(RTM_DELETE, v[0], v[1], v[2]);
		} else if (n == 2 && !wg_strcasecmp(w[0], "dns")) {
			if (HaveDNS) RemoveDomainNameServer((STRPTR)w[1]);
		} else if (n == 2 && !wg_strcasecmp(w[0], "unit")) {
			unit = 0;
			for (line = w[1]; *line >= '0' && *line <= '9'; line++) unit = unit * 10 + (ULONG)(*line - '0');
		}
	}

	tags[0].ti_Tag = IFC_State; tags[0].ti_Data = SM_Offline;
	tags[1].ti_Tag = TAG_DONE;
	ConfigureInterfaceTagList((STRPTR)iface, tags);
	/* Close the tunnel's socket now, from here, not while Roadshow is
	 * closing the device. */
	if (device_loaded() && dev_open(&h, unit) == 0) {
		dev_cmd(&h, WGCMD_RELEASE, NULL, 0);
		dev_close(&h);
	}
	if (!RemoveInterface((STRPTR)iface, TRUE))
		out("AmiWG: %s is offline; Roadshow kept the interface (error %d)\n", iface, (s32)sock_errno());
	state_delete(iface);
	close_stack();
	FreeVec(st);
	out("%s is down.\n", iface);
	return RETURN_OK;
}

/* ------------------------------------------------------------- STATUS */

static LONG cmd_status(const char *iface, ULONG unit)
{
	struct WgStatus ws;
	char a[16], tx[24], rx[24];
	if (get_status(unit, &ws) || !ws.ws_Configured) {
		out("%s: not running\n", iface);
		return RETURN_WARN;
	}
	ip_str(a, ws.ws_Address);
	out("%s (wg.device unit %u): %s, address %s\n", iface, unit,
	    ws.ws_Online ? (ws.ws_Up ? "up" : "online, no session") : "offline", a);
	ip_str(a, ws.ws_EndpointAddr);
	out("  endpoint   %s:%u", a, (u32)ws.ws_EndpointPort);
	if (ws.ws_ListenPort) out(", local port %u", (u32)ws.ws_ListenPort);
	out("\n");
	if (ws.ws_HandshakeAge != 0xffffffffu)
		out("  handshake  %u seconds ago (%u so far)\n", ws.ws_HandshakeAge, ws.ws_Handshakes);
	else
		out("  handshake  none yet (%u attempts)\n", ws.ws_Attempts);
	fmt_bytes(tx, sizeof(tx), ws.ws_TxBytesHi, ws.ws_TxBytesLo);
	fmt_bytes(rx, sizeof(rx), ws.ws_RxBytesHi, ws.ws_RxBytesLo);
	out("  sent       %u packets, %s\n", ws.ws_TxPackets, tx);
	out("  received   %u packets, %s\n", ws.ws_RxPackets, rx);
	if (ws.ws_Dropped || ws.ws_NotAllowed || ws.ws_NoReadRequest)
		out("  dropped    %u bad, %u outside AllowedIPs, %u with no read queued\n",
		    ws.ws_Dropped, ws.ws_NotAllowed, ws.ws_NoReadRequest);
	out("  crypto     %s\n", ws.ws_Crypto);
	if (ws.ws_LastMessage[0]) out("  last       %s\n", ws.ws_LastMessage);
	return RETURN_OK;
}

/* ---------------------------------------------------------------- keys */

static LONG cmd_genkey(void)
{
	u8 priv[32], pub[32];
	char b64[45];
	gather_entropy();
	wg_rand_bytes(&Rng, priv, 32);
	wg_clamp(priv);
	wg_x25519_base(pub, priv);
	wg_b64_encode_key(priv, b64);
	out("PrivateKey = %s\n", b64);
	wg_b64_encode_key(pub, b64);
	out("PublicKey  = %s\n", b64);
	wg_wipe(priv, sizeof(priv));
	return RETURN_OK;
}

static LONG cmd_pubkey(const char *key)
{
	u8 priv[32], pub[32];
	char b64[45];
	if (wg_b64_decode_key(key, priv)) { out("AmiWG: not a valid key\n"); return RETURN_FAIL; }
	wg_x25519_base(pub, priv);
	wg_b64_encode_key(pub, b64);
	out("%s\n", b64);
	wg_wipe(priv, sizeof(priv));
	return RETURN_OK;
}

/* --------------------------------------------------- selftest / bench */

static LONG cmd_selftest(void)
{
	char err[128];
	out("Running the crypto and protocol self-test...\n");
	if (wg_selftest(err, sizeof(err))) {
		out("FAILED: %s\n", err);
		return RETURN_FAIL;
	}
	out("All passed.\n");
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

	if (!TimerBase) { out("AmiWG: no timer.device\n"); return RETURN_FAIL; }
	EFreq = ReadEClock(&t0);
	for (i = 0; i < 32; i++) { key[i] = (u8)i; k[i] = (u8)(i * 3); p[i] = (u8)(i + 9); }
	p[31] &= 127;

	out("X25519 (4 per handshake): ");
	Forbid();
	ReadEClock(&t0);
	for (i = 0; i < 4; i++) wg_x25519(r, k, p);
	ReadEClock(&t1);
	Permit();
	ms = elapsed_ms(&t0, &t1);
	out("%u ms each, about %u ms per handshake\n", ms / 4, ms);

	out("ChaCha20-Poly1305, 1420-byte packets\n");
	memset(buf, 0x5a, sizeof(buf));
	for (pass = 0; pass < 2; pass++) {
		if (pass == 1) {
			int why = wg_amissl_open(&ssl);
			if (why) { out("  AmiSSL:   not used: %s\n", wg_amissl_why(why)); break; }
			out("  AmiSSL:   ");
		} else {
			out("  built-in: ");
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
		out("%u KB/s (%u packets in %u ms)%s%s\n", kbs, n, ms, pass ? ", " : "", pass ? ssl.version : "");
		if (pass) wg_amissl_close(&ssl);
	}

	out("BLAKE2s: ");
	n = 0;
	ReadEClock(&t0);
	do {
		for (i = 0; i < 8; i++) wg_blake2s(r, 32, NULL, 0, buf, 1420);
		n += 8;
		ReadEClock(&t1);
		ms = elapsed_ms(&t0, &t1);
	} while (ms < 1000);
	out("%u KB/s\n", ms ? (n * 1420u / ms) * 1000u / 1024u : 0);
	return RETURN_OK;
}

/* ---------------------------------------------------------------- main */

LONG amiwg_main(void)
{
	LONG args[A_COUNT];
	struct RDArgs *rd;
	const char *iface;
	ULONG unit, wait;
	LONG rc = RETURN_FAIL;
	int i;

	for (i = 0; i < A_COUNT; i++) args[i] = 0;
	rd = ReadArgs((STRPTR)TEMPLATE, args, NULL);
	if (!rd) {
		PrintFault(IoErr(), (STRPTR)"AmiWG");
		out("Usage: AmiWG UP <file.conf> | DOWN | STATUS | GENKEY | PUBKEY=<key>\n");
		return RETURN_FAIL;
	}
	iface = args[A_IFACE] ? (const char *)args[A_IFACE] : "wg0";
	unit = args[A_UNIT] ? *(ULONG *)args[A_UNIT] : 0;
	wait = args[A_WAIT] ? *(ULONG *)args[A_WAIT] : 10;
	if (wg_strlen(iface) > 15) {
		out("AmiWG: interface names are at most 15 characters\n");
		FreeArgs(rd);
		return RETURN_FAIL;
	}
	open_timer();

	if (args[A_SELFTEST]) rc = cmd_selftest();
	else if (args[A_BENCH]) rc = cmd_bench();
	else if (args[A_GENKEY]) rc = cmd_genkey();
	else if (args[A_PUBKEY]) rc = cmd_pubkey((const char *)args[A_PUBKEY]);
	else if (args[A_DOWN]) rc = cmd_down(iface);
	else if (args[A_STATUS]) rc = cmd_status(iface, unit);
	else if (args[A_UP] || args[A_CONFIG])
		rc = cmd_up((const char *)args[A_CONFIG], iface, unit, args[A_NOROUTES] != 0,
		            args[A_NODNS] != 0, wait, args[A_DEBUG] != 0, args[A_NOAMISSL] != 0);
	else {
		out("%s\n", AMIWG_VERSTRING + 6);
		out("Usage: AmiWG UP <file.conf> [INTERFACE=wg0] [UNIT=0] [NOROUTES] [NODNS] [WAIT=10] [DEBUG]\n"
		    "                [NOAMISSL]\n"
		    "       AmiWG DOWN [INTERFACE=wg0]\n"
		    "       AmiWG STATUS [INTERFACE=wg0] [UNIT=0]\n"
		    "       AmiWG GENKEY\n"
		    "       AmiWG PUBKEY=<private key>\n"
		    "       AmiWG SELFTEST | BENCH\n");
		rc = RETURN_OK;
	}
	close_timer();
	FreeArgs(rd);
	return rc;
}
