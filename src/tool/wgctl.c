/*
 * wgctl.c - tunnel control shared by the Shell command and the GUI.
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
#include <dos/exall.h>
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
#include "wgctl.h"
#include "locale_support.h"

extern struct ExecBase *SysBase;
extern struct DosLibrary *DOSBase;
struct Library *SocketBase;
struct Device *TimerBase;

extern const unsigned char wg_device_bin[];
extern const unsigned long wg_device_bin_size;

#define SEED_FILE "ENVARC:AmiWG/random.seed"
#define MAX_STATE 4096

static wg_rand Rng;
static struct timerequest *TReq;
static struct MsgPort *TPort;

/* ------------------------------------------------------------- output */

static void out_shell(const char *text) { PutStr((CONST_STRPTR)text); }
void (*WgOut)(const char *text) = out_shell;

void wgctl_msg(const char *fmt, ...)
{
	char buf[1024];
	va_list ap;
	va_start(ap, fmt);
	wg_vsnprintf(buf, sizeof(buf), fmt, ap);
	va_end(ap);
	WgOut(buf);
}
#define out wgctl_msg

void wgctl_ip(char *b, u32 a) { wg_fmt_ip4(b, 16, a); }
#define ip_str wgctl_ip

static LONG sock_errno(void) { return SocketBase ? Errno() : 0; }

/* ------------------------------------------------------------ entropy */

void wgctl_open(void)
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

void wgctl_close(void)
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
	if (r < 0) out(GS(MSG_ERR_OLD_DEVICE));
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
	if (!seg) { out(GS(MSG_ERR_LOAD_DEVICE)); return -1; }
	rt = find_romtag(seg);
	if (!rt) { UnLoadSeg(seg); out(GS(MSG_ERR_DEVICE_DAMAGED)); return -1; }
	if (!InitResident(rt, seg)) UnLoadSeg(seg);
	if (device_loaded() != 1) { out(GS(MSG_ERR_DEVICE_START)); return -1; }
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

int wgctl_status(ULONG unit, struct WgStatus *st)
{
	devh h;
	LONG r;
	if (device_loaded() != 1 || dev_open(&h, unit)) return -1;
	r = dev_cmd(&h, WGCMD_STATUS, st, sizeof(*st));
	dev_close(&h);
	if (r || st->ws_Size < sizeof(*st)) return -1;
	return 0;
}

/* ------------------------------------------------------------ routes */

static int RtHdrLen = RTM_HDRLEN;

/* route_cmd(): 0 = done, -1 = failed (Errno()), or */
#define RT_EXISTS  1            /* there already, not ours */
#define RT_NOMASK  2            /* the stack cannot do this netmask */

static void put_sin(u8 *p, u32 addr)
{
	memset(p, 0, 16);
	p[0] = 16;
	p[1] = AF_INET;
	wg_put_be32(p + 4, addr);
}

/* One entry of GetRouteInfo()'s table. */
typedef struct {
	u32 flags, dst, mask, gw;
	int have_mask, hdr;
} rt_entry;

static u8 *rt_next(u8 *p, rt_entry *e)
{
	u32 len = ((u32)p[0] << 8) | p[1], addrs, bit;
	u8 *sa;
	if (!len) return NULL;
	e->flags = wg_be32(p + 6);
	e->dst = 1; e->mask = e->gw = 0; e->have_mask = 0;
	e->hdr = RTM_HDRLEN;
	addrs = wg_be32(p + 10);
	sa = p + RTM_HDRLEN;
	if (sa[1] != AF_INET && p[RTM_HDRLEN + 2 + 1] == AF_INET) {
		e->hdr = RTM_HDRLEN + 2;              /* 4-byte aligned header */
		sa = p + e->hdr;
	}
	for (bit = 1; bit < 256; bit <<= 1) {
		u32 salen;
		if (!(addrs & bit)) continue;
		salen = sa[0];
		if (bit == RTA_DST && sa[1] == AF_INET) e->dst = wg_be32(sa + 4);
		else if (bit == RTA_GATEWAY && sa[1] == AF_INET) e->gw = wg_be32(sa + 4);
		else if (bit == RTA_NETMASK) {
			e->have_mask = 1;
			e->mask = salen >= 8 ? wg_be32(sa + 4) : 0;
		}
		sa += salen ? (salen + 3) & ~3u : 4;
	}
	return p + len;
}

/* The default gateway, and whether 'addr' is on a directly connected
 * network (a route without a gateway that covers it). Also learns where
 * the stack puts the first address after the header. */
static u32 default_gateway(u32 addr, int *local)
{
	u8 *t, *p;
	rt_entry e;
	u32 gw = 0;
	*local = 0;
	t = (u8 *)GetRouteInfo(AF_INET, 0);
	if (!t) return 0;
	for (p = t; (p = rt_next(p, &e)) != NULL; ) {
		if (e.hdr != RTM_HDRLEN) RtHdrLen = e.hdr;
		if (e.dst == 0 && (!e.have_mask || e.mask == 0) && (e.flags & RTF_GATEWAY) && e.gw) gw = e.gw;
		else if (!(e.flags & RTF_GATEWAY) && (e.flags & RTF_UP)) {
			if (e.flags & RTF_HOST) { if (e.dst == addr) *local = 1; }
			else if (e.have_mask && e.mask && (addr & e.mask) == e.dst) *local = 1;
		}
	}
	FreeRouteInfo(t);
	return gw;
}

/* Is there a route to exactly this network? 1 = an interface is on it,
 * 2 = through a gateway. */
static int route_known(u32 dst, u32 mask)
{
	u8 *t = (u8 *)GetRouteInfo(AF_INET, 0), *p;
	rt_entry e;
	int r = 0;
	if (!t) return 0;
	for (p = t; !r && (p = rt_next(p, &e)) != NULL; ) {
		u32 m = (e.flags & RTF_HOST) ? 0xffffffffu : e.mask;
		if (e.dst == dst && m == mask && (e.flags & RTF_UP)) r = (e.flags & RTF_GATEWAY) ? 2 : 1;
	}
	FreeRouteInfo(t);
	return r;
}

/* Stacks without a routing socket (AmiNetXDuo) have Roadshow's
 * AddRouteTagList(). It has no netmask, the class of the address decides;
 * for other masks AmiNetXDuo has a call of its own. */
static int is_netxduo(void)
{
	const char *p = (const char *)SocketBase->lib_IdString;
	if (!p || SocketBase->lib_Version != 4 || SocketBase->lib_Revision < NX_REVISION ||
	    SocketBase->lib_NegSize < NX_CONTROL_LVO) return 0;
	for (; *p; p++) if (!wg_strncasecmp(p, "AmiNetXDuo", 10)) return 1;
	return 0;
}

static u32 class_mask(u32 a)
{
	return !(a & 0x80000000u) ? 0xff000000u : (a & 0xc0000000u) == 0x80000000u ? 0xffff0000u : 0xffffff00u;
}

static int route_tags(int type, u32 dst, u32 mask, u32 gw)
{
	int host = mask == 0xffffffffu;
	LONG r;
	if (host || mask == class_mask(dst)) {
		struct TagItem t[3];
		char d[16], g[16];
		wg_fmt_ip4(d, sizeof(d), dst);
		wg_fmt_ip4(g, sizeof(g), gw);
		t[0].ti_Tag = host ? RTA_DestinationHost : RTA_DestinationNet; t[0].ti_Data = (ULONG)d;
		t[1].ti_Tag = RTA_Gateway; t[1].ti_Data = (ULONG)g;
		t[2].ti_Tag = TAG_DONE;    t[2].ti_Data = 0;
		r = type == RTM_ADD ? AddRouteTagList(t) : DeleteRouteTagList(t);
	} else {
		struct NxControl c;
		if (!is_netxduo()) return RT_NOMASK;
		memset(&c, 0, sizeof(c));
		c.nc_Magic = NX_MAGIC;
		c.nc_Version = NX_VERSION;
		c.nc_Destination = dst;
		c.nc_NetMask = mask;
		c.nc_Gateway = gw;
		r = NetStackControl(NX_MAGIC, type == RTM_ADD ? NX_ROUTE_ADD : NX_ROUTE_DELETE, &c, sizeof(c));
	}
	if (!r) return 0;
	if (type == RTM_ADD && Errno() == B_EEXIST) return RT_EXISTS;
	return -1;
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
	if (s < 0) {
		/* These stacks let a second route to the same network silently
		 * replace the first. */
		if (type == RTM_ADD && route_known(dst, mask)) return RT_EXISTS;
		return route_tags(type, dst, mask, gw);
	}
	r = send(s, msg, len, 0);
	if (r < 0 && type == RTM_ADD && Errno() == B_EEXIST) r = RT_EXISTS;
	else if (r < 0 && type == RTM_DELETE && Errno() == B_ESRCH) r = 0;
	else if (r > 0) r = 0;
	CloseSocket(s);
	return r;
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

static int state_exists(const char *iface)
{
	char path[64];
	BPTR l;
	state_path(path, sizeof(path), iface);
	l = Lock((STRPTR)path, ACCESS_READ);
	if (l) UnLock(l);
	return l != 0;
}

int wgctl_list(wgctl_tunnel *t, int max)
{
	BPTR dir = Lock((STRPTR)"ENV:AmiWG", ACCESS_READ);
	struct FileInfoBlock *fib;
	state_t *st;
	int n = 0;
	if (!dir) return 0;
	fib = (struct FileInfoBlock *)AllocDosObject(DOS_FIB, NULL);
	st = (state_t *)AllocVec(sizeof(*st), MEMF_PUBLIC);
	if (fib && st && Examine(dir, fib)) {
		while (n < max && ExNext(dir, fib)) {
			char *name = (char *)fib->fib_FileName, *p, *line;
			u32 l = wg_strlen(name);
			if (fib->fib_DirEntryType > 0 || l < 7 || l - 6 > 15) continue;
			if (wg_strcasecmp(name + l - 6, ".state")) continue;
			memset(&t[n], 0, sizeof(t[n]));
			memcpy(t[n].iface, name, l - 6);
			if (state_load(t[n].iface, st)) continue;
			for (line = st->text; *line; line = p) {
				for (p = line; *p && *p != '\n'; p++) ;
				if (*p) *p++ = 0;
				if (!wg_strncasecmp(line, "unit ", 5)) {
					char *q;
					for (q = line + 5; *q >= '0' && *q <= '9'; q++) t[n].unit = t[n].unit * 10 + (ULONG)(*q - '0');
				} else if (!wg_strncasecmp(line, "conf ", 5)) {
					wg_strlcpy(t[n].conf, line + 5, sizeof(t[n].conf));
				}
			}
			n++;
		}
	}
	if (st) FreeVec(st);
	if (fib) FreeDosObject(DOS_FIB, fib);
	UnLock(dir);
	return n;
}

int wgctl_free_slot(char iface[16], ULONG *unit)
{
	ULONG u;
	for (u = 0; u < 16; u++) {
		wg_snprintf(iface, 16, "wg%u", u);
		if (!state_exists(iface)) { *unit = u; return 0; }
	}
	return -1;
}

/* ------------------------------------------------------------- helpers */

int wgctl_read_file(const char *name, char **buf, u32 *len)
{
	BPTR fh = Open((STRPTR)name, MODE_OLDFILE);
	LONG n;
	if (!fh) return -1;
	*buf = (char *)AllocVec(65536, MEMF_PUBLIC);
	if (!*buf) { Close(fh); return -1; }
	n = Read(fh, *buf, 65535);
	Close(fh);
	if (n < 0) { FreeVec(*buf); *buf = NULL; return -1; }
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
		out(GS(MSG_ERR_NO_STACK));
		return -1;
	}
	ifapi = have_api(SBTC_HAVE_INTERFACE_API);
	rtapi = have_api(SBTC_HAVE_ROUTING_API);
	HaveDNS = have_api(SBTC_HAVE_DNS_API) != 0;
	if (!ifapi || !rtapi) {
		const char *id = SocketBase->lib_IdString ? (const char *)SocketBase->lib_IdString : "?";
		out(GS(MSG_ERR_NOT_ROADSHOW), (u32)SocketBase->lib_Version, (u32)SocketBase->lib_Revision, id);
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

void wgctl_fmt_bytes(char *b, u32 size, u32 hi, u32 lo)
{
	if (hi || lo >= 100u * 1024u * 1024u)
		wg_snprintf(b, size, "%u MB", (hi << 12) | (lo >> 20));
	else if (lo >= 100u * 1024u)
		wg_snprintf(b, size, "%u KB", lo >> 10);
	else
		wg_snprintf(b, size, GS(MSG_BYTES_FMT), lo);
}

/* Full path of a file, for the state file (the GUI matches on it). */
static void full_path(const char *name, char *buf, u32 size)
{
	BPTR l = Lock((STRPTR)name, ACCESS_READ);
	wg_strlcpy(buf, name, size);
	if (l) {
		if (!NameFromLock(l, (STRPTR)buf, (LONG)size)) wg_strlcpy(buf, name, size);
		UnLock(l);
	}
}

/* ---------------------------------------------------------------- UP */

/* Add a route and write it down for DOWN; a route that was there before is
 * not ours to delete. */
static void add_route(state_t *st, u32 dst, u32 mask, u32 gw)
{
	char a[16], m[16], g[16];
	int r = route_cmd(RTM_ADD, dst, mask, gw);
	ip_str(a, dst);
	ip_str(m, mask);
	ip_str(g, gw);
	if (!r) st_add(st, "route %s %s %s\n", a, m, g);
	else if (r == RT_EXISTS) out(GS(MSG_ROUTE_EXISTS), a, m);
	else if (r == RT_NOMASK) out(GS(MSG_WARN_ROUTE_MASK), a, m);
	else if (sock_errno() == B_ENOBUFS) out(GS(MSG_WARN_ROUTE_FULL), a, m);
	else if (mask == 0xffffffffu) out(GS(MSG_WARN_HOST_ROUTE), a, g, (s32)sock_errno());
	else out(GS(MSG_WARN_ROUTE), a, m, (s32)sock_errno());
}

LONG wgctl_up(const char *conf, const char *iface, ULONG unit, ULONG flags, ULONG wait)
{
	struct WgConfigure *wc = NULL;
	wg_config *c;
	state_t *st = NULL;
	char *text = NULL, err[160], a[16], b[16], m[16], devname[] = WG_DEVNAME, path[256];
	u32 len, peer, epaddr = 0, gw = 0;
	struct TagItem tags[8];
	devh h = { NULL, NULL };
	LONG rc = RETURN_FAIL;
	int i, have_dev = 0, iface_added = 0;

	if (!conf) { out(GS(MSG_ERR_UP_NEEDS_FILE)); return RETURN_FAIL; }
	if (wgctl_read_file(conf, &text, &len)) { out(GS(MSG_ERR_CANNOT_READ), conf); return RETURN_FAIL; }
	wc = (struct WgConfigure *)AllocVec(sizeof(*wc), MEMF_PUBLIC | MEMF_CLEAR);
	st = (state_t *)AllocVec(sizeof(*st), MEMF_PUBLIC | MEMF_CLEAR);
	if (!wc || !st) { out(GS(MSG_ERR_NO_MEMORY)); goto done; }
	c = &wc->wc_Config;
	if (wg_conf_parse(c, text, len, err, sizeof(err))) {
		out(GS(MSG_ERR_CONF_FMT), conf, err);
		goto done;
	}
	wg_wipe(text, len);

	if (state_load(iface, st) == 0) {
		out(GS(MSG_ERR_ALREADY_UP), iface);
		goto done;
	}
	st->len = 0;
	if (open_stack()) goto done;

	/* Endpoint: a name is resolved now, once. */
	if (wg_parse_ip4(c->endpoint_host, &epaddr)) {
		struct hostent *he = gethostbyname((STRPTR)c->endpoint_host);
		if (!he || !he->h_addr_list[0]) {
			out(GS(MSG_ERR_RESOLVE), c->endpoint_host);
			goto done;
		}
		epaddr = wg_be32((u8 *)he->h_addr_list[0]);
	}
	peer = peer_address(c);

	gather_entropy();
	if (ensure_device()) goto done;
	if (dev_open(&h, unit)) { out(GS(MSG_ERR_OPEN_UNIT), unit); goto done; }
	have_dev = 1;

	wc->wc_Size = sizeof(*wc);
	wc->wc_Flags = ((flags & WGUP_DEBUG) ? WGF_DEBUG : 0) | ((flags & WGUP_NOAMISSL) ? WGF_NOAMISSL : 0);
	wc->wc_EndpointAddr = epaddr;
	wc->wc_PeerAddr = peer;
	wg_rand_bytes(&Rng, wc->wc_Entropy, sizeof(wc->wc_Entropy));
	if (dev_cmd(&h, WGCMD_CONFIGURE, wc, sizeof(*wc))) {
		out(GS(MSG_ERR_DEVICE_FMT), wc->wc_Error[0] ? wc->wc_Error : GS(MSG_ERR_DEVICE_REFUSED));
		goto done;
	}
	wg_wipe(c->priv, 32);
	wg_wipe(c->psk, 32);
	st_add(st, "unit %u\n", unit);
	full_path(conf, path, sizeof(path));
	st_add(st, "conf %s\n", path);

	/* The interface. */
	tags[0].ti_Tag = IFA_PointToPoint;      tags[0].ti_Data = TRUE;
	tags[1].ti_Tag = IFA_RequiresInitDelay; tags[1].ti_Data = FALSE;
	tags[2].ti_Tag = TAG_DONE;
	if (AddInterfaceTagList((STRPTR)iface, (STRPTR)devname, (LONG)unit, tags) != 0 && sock_errno() != B_EEXIST) {
		out(GS(MSG_ERR_ADD_IFACE), iface, (s32)sock_errno());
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
		out(GS(MSG_ERR_CONFIG_IFACE), iface, (s32)sock_errno());
		goto done;
	}
	out(GS(MSG_UP_INFO), iface, a, b, c->endpoint_host, (u32)c->endpoint_port);

	/* Routes for AllowedIPs. A route covering the endpoint itself would
	 * pull the tunnel's own packets into the tunnel: unless the endpoint
	 * is on a directly connected network, it keeps a host route through
	 * the old default gateway. */
	if (!(flags & WGUP_NOROUTES)) {
		int covers_ep = 0;
		for (i = 0; i < c->nallowed; i++)
			if ((epaddr & c->allowed[i].mask) == c->allowed[i].net) covers_ep = 1;
		if (covers_ep) {
			int local;
			gw = default_gateway(epaddr, &local);
			if (local) {
				/* same network: the network route beats the /1 halves */
			} else if (gw) {
				add_route(st, epaddr, 0xffffffffu, gw);
			} else {
				out(GS(MSG_WARN_NO_GATEWAY));
			}
		}
		for (i = 0; i < c->nallowed; i++) {
			u32 net = c->allowed[i].net, mask = c->allowed[i].mask;
			if (mask == 0) {
				/* Everything: two halves beat the default route without replacing it. */
				add_route(st, 0x00000000u, 0x80000000u, peer);
				add_route(st, 0x80000000u, 0x80000000u, peer);
				continue;
			}
			if (net == peer && mask == 0xffffffffu) continue;    /* the interface route */
			/* Some stacks (AmiNetXDuo) do give the interface its network. */
			if (mask == c->netmask && net == (c->address & mask) && route_known(net, mask) == 1) continue;
			add_route(st, net, mask, peer);
		}
	}
	if (!(flags & WGUP_NODNS) && HaveDNS) {
		for (i = 0; i < c->ndns; i++) {
			ip_str(a, c->dns[i]);
			if (AddDomainNameServer((STRPTR)a) == 0) st_add(st, "dns %s\n", a);
		}
	}
	if (c->ignored_v6) out(GS(MSG_IPV6_IGNORED));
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
			if (wgctl_status(unit, &ws) == 0 && ws.ws_Handshakes) {
				out(GS(MSG_CONNECTED));
				out(GS(MSG_CRYPTO_USED), ws.ws_Crypto);
				goto done;
			}
			Delay(10);
		}
		if (wgctl_status(unit, &ws) == 0)
			out(GS(MSG_NO_HANDSHAKE_YET), ws.ws_LastMessage[0] ? ": " : "", ws.ws_LastMessage);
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
	if (text) { wg_wipe(text, len); FreeVec(text); }
	return rc;
}

/* --------------------------------------------------------------- DOWN */

LONG wgctl_down(const char *iface)
{
	state_t *st = (state_t *)AllocVec(sizeof(state_t), MEMF_PUBLIC | MEMF_CLEAR);
	struct TagItem tags[2];
	char *line, *next;
	ULONG unit = 0;
	devh h;

	if (!st) return RETURN_FAIL;
	if (state_load(iface, st)) {
		out(GS(MSG_ERR_NOT_UP), iface);
		FreeVec(st);
		return RETURN_WARN;
	}
	if (open_stack()) { FreeVec(st); return RETURN_FAIL; }

	/* Undo in reverse order: walk the lines from the end. */
	for (;;) {
		char *w[4];
		int n = 0;
		u32 v[3];
		while (st->len && (st->text[st->len - 1] == '\n' || st->text[st->len - 1] == 0)) st->text[--st->len] = 0;
		if (!st->len) break;
		next = st->text + st->len;
		while (next > st->text && next[-1] != '\n') next--;
		line = next;
		st->len = (u32)(line - st->text);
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
		out(GS(MSG_WARN_IFACE_KEPT), iface, (s32)sock_errno());
	state_delete(iface);
	close_stack();
	FreeVec(st);
	out(GS(MSG_IS_DOWN), iface);
	return RETURN_OK;
}

/* ---------------------------------------------------------------- keys */

void wgctl_newkey(char priv_b64[45], char pub_b64[45])
{
	u8 priv[32], pub[32];
	gather_entropy();
	wg_rand_bytes(&Rng, priv, 32);
	wg_clamp(priv);
	wg_x25519_base(pub, priv);
	wg_b64_encode_key(priv, priv_b64);
	wg_b64_encode_key(pub, pub_b64);
	wg_wipe(priv, sizeof(priv));
}

int wgctl_pubkey(const char *key, char pub_b64[45])
{
	u8 priv[32], pub[32];
	if (wg_b64_decode_key(key, priv)) return -1;
	wg_x25519_base(pub, priv);
	wg_b64_encode_key(pub, pub_b64);
	wg_wipe(priv, sizeof(priv));
	return 0;
}

int wgctl_conf_pubkey(const char *path, char pub[45])
{
	char *text, *p, *line;
	u32 len;
	int rc = -1;
	if (wgctl_read_file(path, &text, &len)) return -1;
	for (line = text; *line && rc; line = p) {
		char *q;
		for (p = line; *p && *p != '\n'; p++) ;
		if (*p) *p++ = 0;
		while (*line == ' ' || *line == '\t') line++;
		if (wg_strncasecmp(line, "PrivateKey", 10)) continue;
		for (q = line + 10; *q == ' ' || *q == '\t'; q++) ;
		if (*q != '=') continue;
		for (q++; *q == ' ' || *q == '\t'; q++) ;
		rc = wgctl_pubkey(q, pub);
	}
	wg_wipe(text, len);
	FreeVec(text);
	return rc;
}
