/* wg.device - a SANA-II point-to-point driver whose "wire" is a
 * WireGuard tunnel.
 *
 * Each unit has a DOS process that owns the WireGuard engine (src/core),
 * its UDP socket and the protocol timers. The TCP/IP stack sees an
 * interface of type PPP with 32-bit (IPv4) addresses; IP packets it
 * writes are encrypted and sent to the peer, decrypted packets from the
 * peer are handed back through its queued CMD_READ requests.
 *
 * Locking rule: the stack calls us synchronously (DoIO) for ONLINE,
 * OFFLINE, queries and CloseDevice, possibly while holding its own locks,
 * and our unit process calls into the stack (sendto, recvfrom). So
 * nothing the stack waits for may wait for the unit process: those
 * commands are answered directly in BeginIO and the unit is told by a
 * signal; a closing unit shuts down on its own without being waited for.
 * Only the AmiWG tool's private commands go through the unit and wait.
 */
#include <exec/types.h>
#include <exec/execbase.h>
#include <exec/devices.h>
#include <exec/errors.h>
#include <exec/io.h>
#include <exec/memory.h>
#include <exec/semaphores.h>
#include <dos/dos.h>
#include <dos/dosextens.h>
#include <dos/dostags.h>
#include <devices/timer.h>
#include <proto/exec.h>
#include <proto/dos.h>
#include <inline/timer.h>

#include "wg.h"
#include "wg_util.h"
#include "wg_rand.h"
#include "wg_sana2.h"
#include "wg_bsdsocket.h"
#include "wg_dev.h"
#include "wg_amissl.h"
#include "amiga_libc.h"

struct ExecBase *SysBase;
struct DosLibrary *DOSBase;
struct Device *TimerBase;

extern char DevName[];
extern char DevIdString[];
extern void UnitProcEntry(void);
extern LONG CallCopy(APTR func, APTR to, APTR from, ULONG n);
extern ULONG CallHookAsm(struct Hook *h, APTR object, APTR message);

#define IP_TYPE        2048
#define TICK_MS        100
#define TAI_MARK_FILE  "ENVARC:AmiWG/tai64n.mark"

/* Per opener: the stack's buffer copy functions. */
struct WgBuf {
	APTR copy_to;      /* CopyToBuff(to: abstract, from: memory, n) */
	APTR copy_from;    /* CopyFromBuff(to: memory, from: abstract, n) */
	struct Hook *filter;
};

struct StartMsg {
	struct Message msg;
	struct WgUnit *unit;
	LONG rc;
};

struct WgUnit {
	struct Unit u;                  /* first: io_Unit points here */
	struct WgUnit *next;
	ULONG num;
	struct Process *proc;
	struct Message stopmsg;         /* sent by the last CloseDevice */
	struct IOSana2Req *current;     /* being worked on: cannot be aborted */

	struct MinList reads;           /* pending CMD_READ */
	struct MinList orphans;         /* S2_READORPHAN (never satisfied: no foreign types) */
	struct MinList events;          /* S2_ONEVENT */

	volatile LONG configured;
	volatile LONG online;
	volatile LONG want_connect;     /* set by S2_ONLINE, done by the unit */
	volatile LONG want_shutdown;    /* set by S2_OFFLINE */
	volatile LONG stopping;

	struct Library *SocketBase;     /* opened by the unit process */
	LONG sock;
	struct timerequest *treq;
	struct MsgPort *tport;
	ULONG eclock_per_ms;
	struct EClockVal last_e;
	ULONG clock_ms, clock_rem;

	wg_dev *wg;
	wg_rand rng;
	ULONG peer_addr;
	ULONG flags;
	wg_amissl ssl;                  /* open in the unit process when available */
	ULONG tai_floor;                /* seconds: from ENVARC at configure, never go below */
	ULONG tai_mark;                 /* last value written to ENVARC */
	u8 last_tai[12];

	struct Sana2DeviceStats stats;
	ULONG no_read;
	char lastmsg[120];

	u8 rx[2048];
	u8 tx[WG_MAX_INNER + 16];
};

static struct Device *DevBase;
static BPTR DevSegList;
static struct SignalSemaphore UnitLock;
static struct WgUnit *Units;

static void new_list(struct MinList *l)
{
	l->mlh_Head = (struct MinNode *)&l->mlh_Tail;
	l->mlh_Tail = NULL;
	l->mlh_TailPred = (struct MinNode *)&l->mlh_Head;
}

static int list_empty(struct MinList *l)
{
	return l->mlh_TailPred == (struct MinNode *)l;
}

/* ------------------------------------------------------------ logging */

static void raw_putc(char c)
{
	register struct ExecBase *a6 __asm("a6") = SysBase;
	register LONG d0 __asm("d0") = (UBYTE)c;
	__asm volatile ("jsr -516(%%a6)" : "+r"(d0) : "r"(a6) : "d1", "a0", "a1", "cc", "memory");
}

static void unit_log(struct WgUnit *u, int level, const char *msg)
{
	char line[160];
	const char *p;
	if (level <= WG_LOG_INFO) wg_strlcpy(u->lastmsg, msg, sizeof(u->lastmsg));
	if (!(u->flags & WGF_DEBUG)) return;
	wg_snprintf(line, sizeof(line), "wg.device/%u: %s\n", (u32)u->num, msg);
	for (p = line; *p; p++) raw_putc(*p);
}

/* ------------------------------------------------------------- clock */

static void clock_update(struct WgUnit *u)
{
	struct EClockVal e;
	ULONG delta;
	if (!TimerBase || !u->eclock_per_ms) return;
	ReadEClock(&e);
	delta = e.ev_lo - u->last_e.ev_lo;     /* wraps fine; ticks are seconds apart at most */
	u->last_e = e;
	u->clock_rem += delta;
	u->clock_ms += u->clock_rem / u->eclock_per_ms;
	u->clock_rem %= u->eclock_per_ms;
}

static u32 now_ms(struct WgUnit *u)
{
	clock_update(u);
	return u->clock_ms;
}

static void stir(struct WgUnit *u)
{
	struct {
		struct EClockVal e;
		UWORD beam;
		ULONG ms;
	} x;
	if (TimerBase) ReadEClock(&x.e);
	x.beam = *(volatile UWORD *)0xDFF006;      /* VHPOSR */
	x.ms = u->clock_ms;
	wg_rand_mix(&u->rng, &x, sizeof(x));
}

/* --------------------------------------------------------- wg_ops glue */

static void op_send(void *ctx, const wg_endpoint *ep, const u8 *data, u32 len)
{
	struct WgUnit *u = (struct WgUnit *)ctx;
	struct Library *SocketBase = u->SocketBase;
	struct sockaddr_in sa;
	if (!SocketBase || u->sock < 0) return;
	memset(&sa, 0, sizeof(sa));
	sa.sin_len = sizeof(sa);
	sa.sin_family = AF_INET;
	sa.sin_port = ep->port;
	sa.sin_addr.s_addr = ep->addr;
	sendto(u->sock, data, (LONG)len, 0, (struct sockaddr *)&sa, sizeof(sa));
}

static struct WgBuf *bufmgmt(struct IOSana2Req *io)
{
	return (struct WgBuf *)io->ios2_BufferManagement;
}

/* Hand a decrypted IP packet to the first queued IP read request. All
 * of it under Forbid: the request must not be aborted half way. */
static void op_deliver(void *ctx, const u8 *ip, u32 len)
{
	struct WgUnit *u = (struct WgUnit *)ctx;
	struct IOSana2Req *io = NULL;
	struct MinNode *n;
	struct WgBuf *b;

	Forbid();
	for (n = u->reads.mlh_Head; n->mln_Succ; n = n->mln_Succ) {
		struct IOSana2Req *r = (struct IOSana2Req *)n;
		if (r->ios2_PacketType != IP_TYPE) continue;
		b = bufmgmt(r);
		if (b->filter && !CallHookAsm(b->filter, r, (APTR)ip)) continue;
		io = r;
		break;
	}
	if (!io) {
		Permit();
		u->no_read++;
		u->stats.Overruns++;
		return;
	}
	Remove((struct Node *)io);
	io->ios2_DataLength = len;
	memset(io->ios2_SrcAddr, 0, SANA2_MAX_ADDR_BYTES);
	memset(io->ios2_DstAddr, 0, SANA2_MAX_ADDR_BYTES);
	memcpy(io->ios2_SrcAddr, &u->peer_addr, 4);
	memcpy(io->ios2_DstAddr, &u->wg->cfg.address, 4);
	io->ios2_Req.io_Flags &= ~(SANA2IOF_BCAST | SANA2IOF_MCAST);
	if (!CallCopy(b->copy_to, io->ios2_Data, (APTR)ip, len)) {
		io->ios2_Req.io_Error = S2ERR_NO_RESOURCES;
		io->ios2_WireError = S2WERR_BUFF_ERROR;
	} else {
		io->ios2_Req.io_Error = 0;
		io->ios2_WireError = 0;
		u->stats.PacketsReceived++;
	}
	ReplyMsg(&io->ios2_Req.io_Message);
	Permit();
}

static void op_random(void *ctx, u8 *buf, u32 len)
{
	struct WgUnit *u = (struct WgUnit *)ctx;
	stir(u);
	wg_rand_bytes(&u->rng, buf, len);
}

static void save_tai_mark(struct WgUnit *u, ULONG mark)
{
	BPTR fh;
	char txt[16];
	UnLock(CreateDir((STRPTR)"ENVARC:AmiWG"));
	fh = Open((STRPTR)TAI_MARK_FILE, MODE_NEWFILE);
	if (!fh) return;
	wg_snprintf(txt, sizeof(txt), "%u\n", mark);
	Write(fh, txt, wg_strlen(txt));
	Close(fh);
	u->tai_mark = mark;
}

static void load_tai_mark(struct WgUnit *u)
{
	BPTR fh = Open((STRPTR)TAI_MARK_FILE, MODE_OLDFILE);
	char txt[16];
	LONG n, i;
	ULONG v = 0;
	u->tai_mark = 0;
	u->tai_floor = 0;
	if (!fh) return;
	n = Read(fh, txt, sizeof(txt) - 1);
	Close(fh);
	for (i = 0; i < n && txt[i] >= '0' && txt[i] <= '9'; i++) v = v * 10 + (ULONG)(txt[i] - '0');
	u->tai_mark = v;
	u->tai_floor = v;
}

/* TAI64N from the system clock. The peer only accepts an initiation whose
 * timestamp is larger than the last one it saw, and Amiga clocks get set
 * back (no battery, wrong time zone). So ENVARC: keeps a mark an hour
 * ahead of the newest timestamp used (rewritten about once an hour), and
 * after a restart timestamps start above it. */
static void op_tai64n(void *ctx, u8 out[12])
{
	struct WgUnit *u = (struct WgUnit *)ctx;
	struct DateStamp ds;
	ULONG secs, nsec;

	DateStamp(&ds);
	secs = (ULONG)ds.ds_Days * 86400u + (ULONG)ds.ds_Minute * 60u + (ULONG)ds.ds_Tick / 50u + 252460800u;
	nsec = ((ULONG)ds.ds_Tick % 50u) * 20000000u;
	if (secs <= u->tai_floor) {
		secs = u->tai_floor + 1;
		nsec = 0;
	}
	wg_put_be32(out, 0x40000000u);
	wg_put_be32(out + 4, secs + 10u);
	wg_put_be32(out + 8, nsec);
	if (memcmp(out, u->last_tai, 12) <= 0) {
		memcpy(out, u->last_tai, 12);
		wg_put_be32(out + 8, wg_be32(out + 8) + 1);
	}
	memcpy(u->last_tai, out, 12);
	if (secs + 60 >= u->tai_mark) save_tai_mark(u, secs + 3600);
}

static void op_log(void *ctx, int level, const char *msg)
{
	unit_log((struct WgUnit *)ctx, level, msg);
}

static void op_event(void *ctx, int up)
{
	(void)ctx; (void)up;
}

static void op_seal(void *ctx, u8 *dst, const u8 *src, u32 len, u64 counter, const u8 key[32])
{
	struct WgUnit *u = (struct WgUnit *)ctx;
	if (u->ssl.base) wg_amissl_seal(&u->ssl, dst, src, len, counter, key);
	else wg_aead_encrypt(dst, src, len, NULL, 0, counter, key);
}

static int op_open(void *ctx, u8 *dst, const u8 *src, u32 len, u64 counter, const u8 key[32])
{
	struct WgUnit *u = (struct WgUnit *)ctx;
	if (u->ssl.base) return wg_amissl_open_pkt(&u->ssl, dst, src, len, counter, key);
	return wg_aead_decrypt(dst, src, len, NULL, 0, counter, key);
}

static const wg_ops amiga_ops = { op_send, op_deliver, op_random, op_tai64n, op_log, op_event, op_seal, op_open };

/* -------------------------------------------------------- unit helpers */

static void reply_list(struct MinList *l, BYTE err, ULONG wire)
{
	struct IOSana2Req *io;
	Forbid();
	while ((io = (struct IOSana2Req *)RemHead((struct List *)l)) != NULL) {
		io->ios2_Req.io_Error = err;
		io->ios2_WireError = wire;
		ReplyMsg(&io->ios2_Req.io_Message);
	}
	Permit();
}

/* Complete S2_ONEVENT requests waiting for any of 'events'. Forbid held. */
static void fire_events(struct WgUnit *u, ULONG events)
{
	struct MinNode *n, *next;
	for (n = u->events.mlh_Head; (next = n->mln_Succ) != NULL; n = next) {
		struct IOSana2Req *io = (struct IOSana2Req *)n;
		if (io->ios2_WireError & events) {
			Remove((struct Node *)n);
			io->ios2_WireError &= events;
			io->ios2_Req.io_Error = 0;
			ReplyMsg(&io->ios2_Req.io_Message);
		}
	}
}

static void close_socket(struct WgUnit *u)
{
	struct Library *SocketBase = u->SocketBase;
	if (SocketBase) {
		if (u->sock >= 0) CloseSocket(u->sock);
		CloseLibrary(SocketBase);
	}
	u->sock = -1;
	u->SocketBase = NULL;
}

static void do_configure(struct WgUnit *u, struct IOSana2Req *io)
{
	struct WgConfigure *c = (struct WgConfigure *)io->ios2_Data;
	struct Library *SocketBase;
	struct sockaddr_in sa;
	LONG one = 1;

	if (!c || io->ios2_DataLength < sizeof(*c) || c->wc_Size != sizeof(*c)) {
		io->ios2_Req.io_Error = S2ERR_BAD_ARGUMENT;
		return;
	}
	c->wc_Error[0] = 0;
	if (u->online) {
		wg_strlcpy(c->wc_Error, "the interface is online; take it down first", sizeof(c->wc_Error));
		io->ios2_Req.io_Error = S2ERR_BAD_STATE;
		io->ios2_WireError = S2WERR_UNIT_ONLINE;
		return;
	}
	u->configured = 0;
	u->flags = c->wc_Flags;
	wg_rand_mix(&u->rng, c->wc_Entropy, sizeof(c->wc_Entropy));
	stir(u);

	if (!u->SocketBase) {
		u->SocketBase = OpenLibrary((STRPTR)"bsdsocket.library", 4);
		if (!u->SocketBase) {
			wg_strlcpy(c->wc_Error, "cannot open bsdsocket.library: start the TCP/IP stack first", sizeof(c->wc_Error));
			goto fail;
		}
	}
	SocketBase = u->SocketBase;
	if (u->sock >= 0) { CloseSocket(u->sock); u->sock = -1; }
	u->sock = socket(AF_INET, SOCK_DGRAM, 0);
	if (u->sock < 0) {
		wg_strlcpy(c->wc_Error, "cannot create a UDP socket", sizeof(c->wc_Error));
		goto fail;
	}
	memset(&sa, 0, sizeof(sa));
	sa.sin_len = sizeof(sa);
	sa.sin_family = AF_INET;
	sa.sin_port = c->wc_Config.listen_port;
	if (bind(u->sock, (struct sockaddr *)&sa, sizeof(sa)) < 0) {
		wg_snprintf(c->wc_Error, sizeof(c->wc_Error), "cannot use UDP port %u (in use?)",
		            (u32)c->wc_Config.listen_port);
		goto fail;
	}
	IoctlSocket(u->sock, FIONBIO, (char *)&one);
	{
		LONG sz = 65536;
		setsockopt(u->sock, SOL_SOCKET, SO_RCVBUF, &sz, sizeof(sz));
	}

	if (wg_init(u->wg, &c->wc_Config, &amiga_ops, u, now_ms(u))) {
		wg_strlcpy(c->wc_Error, u->lastmsg[0] ? u->lastmsg : "bad keys", sizeof(c->wc_Error));
		goto fail;
	}
	wg_set_endpoint(u->wg, c->wc_EndpointAddr, c->wc_Config.endpoint_port);
	u->peer_addr = c->wc_PeerAddr;
	load_tai_mark(u);
	if (u->flags & WGF_NOAMISSL) {
		if (u->ssl.base) wg_amissl_close(&u->ssl);
	} else if (!u->ssl.base) {
		int why = wg_amissl_open(&u->ssl);
		unit_log(u, WG_LOG_INFO, why ? wg_amissl_why(why) : "data packets: AmiSSL");
	}
	u->configured = 1;
	u->stats.Reconfigurations++;
	io->ios2_Req.io_Error = 0;
	unit_log(u, WG_LOG_INFO, "configured");
	return;
fail:
	close_socket(u);
	unit_log(u, WG_LOG_ERR, c->wc_Error);
	io->ios2_Req.io_Error = S2ERR_SOFTWARE;
	io->ios2_WireError = S2WERR_GENERIC_ERROR;
}

static void do_write(struct WgUnit *u, struct IOSana2Req *io)
{
	struct WgBuf *b = bufmgmt(io);
	ULONG len = io->ios2_DataLength;

	if (!u->online || !u->configured) {
		io->ios2_Req.io_Error = S2ERR_OUTOFSERVICE;
		io->ios2_WireError = S2WERR_UNIT_OFFLINE;
		return;
	}
	if (len > u->wg->cfg.mtu || len > WG_MAX_INNER) {
		io->ios2_Req.io_Error = S2ERR_MTU_EXCEEDED;
		return;
	}
	if (!b || !b->copy_from || !CallCopy(b->copy_from, u->tx, io->ios2_Data, len)) {
		io->ios2_Req.io_Error = S2ERR_NO_RESOURCES;
		io->ios2_WireError = S2WERR_BUFF_ERROR;
		return;
	}
	if (io->ios2_PacketType != IP_TYPE || len < 20 || (u->tx[0] >> 4) != 4) {
		io->ios2_Req.io_Error = S2ERR_NOT_SUPPORTED;
		return;
	}
	/* A route that sends the tunnel's own UDP traffic into the tunnel
	 * would loop forever: refuse those packets. */
	if (wg_be32(u->tx + 16) == u->wg->ep.addr && u->tx[9] == 17) {
		if (!(u->stats.BadData++ & 63))
			unit_log(u, WG_LOG_ERR, "routing loop: the endpoint is routed into the tunnel");
		io->ios2_Req.io_Error = S2ERR_TX_FAILURE;
		return;
	}
	wg_output(u->wg, u->tx, len, now_ms(u));
	u->stats.PacketsSent++;
	io->ios2_Req.io_Error = 0;
}

static void drain_socket(struct WgUnit *u)
{
	struct Library *SocketBase = u->SocketBase;
	for (;;) {
		struct sockaddr_in from;
		LONG fl = sizeof(from);
		LONG n = recvfrom(u->sock, u->rx, sizeof(u->rx), 0, (struct sockaddr *)&from, &fl);
		wg_endpoint ep;
		if (n < 0) break;
		stir(u);
		if (!u->configured) continue;
		ep.addr = from.sin_addr.s_addr;
		ep.port = from.sin_port;
		wg_input(u->wg, u->rx, (u32)n, &ep, now_ms(u));
	}
}

static void handle_msg(struct WgUnit *u, struct IOSana2Req *io)
{
	switch (io->ios2_Req.io_Command) {
	case CMD_WRITE:
		do_write(u, io);
		break;
	case WGCMD_CONFIGURE:
		do_configure(u, io);
		break;
	case WGCMD_RELEASE:
		if (u->online) {
			io->ios2_Req.io_Error = S2ERR_BAD_STATE;
			break;
		}
		if (u->configured) wg_shutdown(u->wg);
		u->configured = 0;
		close_socket(u);
		io->ios2_Req.io_Error = 0;
		break;
	default:
		io->ios2_Req.io_Error = IOERR_NOCMD;
		break;
	}
	Forbid();
	u->current = NULL;
	ReplyMsg(&io->ios2_Req.io_Message);
	Permit();
}

/* ------------------------------------------------------- unit process */

static LONG unit_setup(struct WgUnit *u)
{
	struct MsgPort *p = &u->u.unit_MsgPort;
	BYTE sig = AllocSignal(-1);
	if (sig < 0) return -1;
	p->mp_Node.ln_Type = NT_MSGPORT;
	p->mp_Flags = PA_SIGNAL;
	p->mp_SigBit = (UBYTE)sig;
	p->mp_SigTask = FindTask(NULL);
	new_list((struct MinList *)&p->mp_MsgList);

	u->tport = CreateMsgPort();
	if (!u->tport) return -1;
	u->treq = (struct timerequest *)CreateIORequest(u->tport, sizeof(struct timerequest));
	if (!u->treq) return -1;
	if (OpenDevice((STRPTR)"timer.device", UNIT_ECLOCK, &u->treq->tr_node, 0)) {
		DeleteIORequest(&u->treq->tr_node);
		u->treq = NULL;
		return -1;
	}
	TimerBase = u->treq->tr_node.io_Device;
	{
		ULONG f = ReadEClock(&u->last_e);
		u->eclock_per_ms = f / 1000;
		if (!u->eclock_per_ms) u->eclock_per_ms = 1;
	}
	u->clock_ms = 1000000;

	u->wg = (wg_dev *)AllocVec(sizeof(wg_dev), MEMF_PUBLIC | MEMF_CLEAR);
	if (!u->wg) return -1;
	stir(u);
	return 0;
}

static void unit_cleanup(struct WgUnit *u)
{
	if (u->wg) {
		if (u->configured) wg_shutdown(u->wg);
		wg_wipe(u->wg, sizeof(*u->wg));
		FreeVec(u->wg);
		u->wg = NULL;
	}
	if (u->ssl.base) wg_amissl_close(&u->ssl);
	close_socket(u);
	if (u->treq) {
		CloseDevice(&u->treq->tr_node);
		DeleteIORequest(&u->treq->tr_node);
		u->treq = NULL;
	}
	if (u->tport) { DeleteMsgPort(u->tport); u->tport = NULL; }
	if (u->u.unit_MsgPort.mp_SigTask) {
		FreeSignal(u->u.unit_MsgPort.mp_SigBit);
		u->u.unit_MsgPort.mp_SigTask = NULL;
	}
}

static void unit_loop(struct WgUnit *u)
{
	struct MsgPort *port = &u->u.unit_MsgPort;
	ULONG portsig = 1UL << port->mp_SigBit;
	ULONG waitsigs = portsig | SIGBREAKF_CTRL_C | SIGBREAKF_CTRL_F;

	for (;;) {
		struct Message *m;
		ULONG got;

		for (;;) {
			Forbid();
			m = GetMsg(port);
			if (m && m != &u->stopmsg) u->current = (struct IOSana2Req *)m;
			Permit();
			if (!m) break;
			if (m == &u->stopmsg) return;
			handle_msg(u, (struct IOSana2Req *)m);
		}
		if (u->stopping) return;

		if (u->want_shutdown) {
			u->want_shutdown = 0;
			if (u->configured) wg_shutdown(u->wg);
			unit_log(u, WG_LOG_INFO, "offline");
		}
		if (u->want_connect) {
			u->want_connect = 0;
			if (u->configured && u->online) {
				unit_log(u, WG_LOG_INFO, "online, connecting");
				wg_connect(u->wg, now_ms(u));
			}
		}

		if (u->SocketBase && u->sock >= 0) {
			struct Library *SocketBase = u->SocketBase;
			bsd_fd_set fds;
			struct bsd_timeval tv;
			LONG r;
			BSD_FD_ZERO(&fds);
			BSD_FD_SET(u->sock, &fds);
			tv.tv_sec = 0;
			tv.tv_usec = TICK_MS * 1000;
			got = waitsigs;
			r = WaitSelect(u->sock + 1, &fds, NULL, NULL, &tv, &got);
			if (r > 0) drain_socket(u);
		} else {
			got = Wait(waitsigs);
		}
		if (u->configured && u->online) wg_tick(u->wg, now_ms(u));
	}
}

void UnitProcImpl(void)
{
	struct Process *me = (struct Process *)FindTask(NULL);
	struct StartMsg *sm;
	struct WgUnit *u;

	WaitPort(&me->pr_MsgPort);
	sm = (struct StartMsg *)GetMsg(&me->pr_MsgPort);
	u = sm->unit;

	sm->rc = unit_setup(u);
	if (sm->rc) {
		unit_cleanup(u);
		Forbid();                    /* opener frees u and may unload us */
		ReplyMsg(&sm->msg);
		return;
	}
	ReplyMsg(&sm->msg);

	unit_loop(u);

	/* Last close: nobody waits for us. Fail what is left, close the
	 * socket, then drop the device's open count we were holding. */
	{
		struct Message *m;
		while ((m = GetMsg(&u->u.unit_MsgPort)) != NULL) {
			if (m == &u->stopmsg) continue;
			((struct IORequest *)m)->io_Error = IOERR_ABORTED;
			ReplyMsg(m);
		}
	}
	reply_list(&u->reads, IOERR_ABORTED, 0);
	reply_list(&u->orphans, IOERR_ABORTED, 0);
	reply_list(&u->events, IOERR_ABORTED, 0);
	unit_cleanup(u);
	Forbid();
	FreeVec(u);
	DevBase->dd_Library.lib_OpenCnt--;
}

/* ------------------------------------------------------- exec vectors */

struct Device *DevInitImpl(struct Device *dev, BPTR seglist, struct ExecBase *sysbase)
{
	SysBase = sysbase;
	DOSBase = (struct DosLibrary *)OpenLibrary((STRPTR)"dos.library", 37);
	if (!DOSBase) return NULL;
	DevBase = dev;
	DevSegList = seglist;
	dev->dd_Library.lib_Node.ln_Type = NT_DEVICE;
	dev->dd_Library.lib_Node.ln_Name = DevName;
	dev->dd_Library.lib_Flags = LIBF_SUMUSED | LIBF_CHANGED;
	dev->dd_Library.lib_Version = 0;
	dev->dd_Library.lib_Revision = WG_ABI;
	dev->dd_Library.lib_IdString = DevIdString;
	InitSemaphore(&UnitLock);
	return dev;
}

static struct WgUnit *start_unit(ULONG num)
{
	struct WgUnit *u;
	struct MsgPort *reply;
	struct StartMsg sm;
	struct TagItem tags[5];
	char *name;

	u = (struct WgUnit *)AllocVec(sizeof(*u) + 32, MEMF_PUBLIC | MEMF_CLEAR);
	if (!u) return NULL;
	u->num = num;
	u->sock = -1;
	new_list(&u->reads);
	new_list(&u->orphans);
	new_list(&u->events);
	name = (char *)(u + 1);
	wg_snprintf(name, 32, "wg.device unit %u", (u32)num);

	reply = CreateMsgPort();
	if (!reply) { FreeVec(u); return NULL; }

	tags[0].ti_Tag = NP_Entry;      tags[0].ti_Data = (ULONG)UnitProcEntry;
	tags[1].ti_Tag = NP_Name;       tags[1].ti_Data = (ULONG)name;
	tags[2].ti_Tag = NP_StackSize;  tags[2].ti_Data = 32768;   /* AmiSSL wants room */
	tags[3].ti_Tag = NP_Priority;   tags[3].ti_Data = 5;
	tags[4].ti_Tag = TAG_DONE;
	u->proc = CreateNewProc(tags);
	if (!u->proc) { DeleteMsgPort(reply); FreeVec(u); return NULL; }

	memset(&sm, 0, sizeof(sm));
	sm.msg.mn_Node.ln_Type = NT_MESSAGE;
	sm.msg.mn_ReplyPort = reply;
	sm.msg.mn_Length = sizeof(sm);
	sm.unit = u;
	PutMsg(&u->proc->pr_MsgPort, &sm.msg);
	WaitPort(reply);
	GetMsg(reply);
	DeleteMsgPort(reply);

	if (sm.rc) {
		FreeVec(u);
		return NULL;
	}
	DevBase->dd_Library.lib_OpenCnt++;         /* held by the unit process */
	u->next = Units;
	Units = u;
	return u;
}

static void stop_unit(struct WgUnit *u)
{
	struct WgUnit **pp;
	for (pp = &Units; *pp; pp = &(*pp)->next)
		if (*pp == u) { *pp = u->next; break; }
	Forbid();
	u->online = 0;
	u->stopping = 1;
	u->stopmsg.mn_Node.ln_Type = NT_MESSAGE;
	u->stopmsg.mn_ReplyPort = NULL;
	u->stopmsg.mn_Length = sizeof(u->stopmsg);
	PutMsg(&u->u.unit_MsgPort, &u->stopmsg);
	Signal(&u->proc->pr_Task, SIGBREAKF_CTRL_C);
	Permit();
}

static APTR find_tag(struct TagItem *t, ULONG tag)
{
	while (t && t->ti_Tag != TAG_DONE) {
		if (t->ti_Tag == TAG_IGNORE) { t++; continue; }
		if (t->ti_Tag == TAG_MORE) { t = (struct TagItem *)t->ti_Data; continue; }
		if (t->ti_Tag == TAG_SKIP) { t += t->ti_Data + 1; continue; }
		if (t->ti_Tag == tag) return (APTR)t->ti_Data;
		t++;
	}
	return NULL;
}

void DevOpenImpl(struct Device *dev, ULONG unitnum, struct IOSana2Req *io, ULONG flags)
{
	struct WgUnit *u;
	struct WgBuf *b;
	(void)flags;

	io->ios2_Req.io_Error = IOERR_OPENFAIL;
	if (io->ios2_Req.io_Message.mn_Length < sizeof(struct IOSana2Req) || unitnum > 15) return;
	dev->dd_Library.lib_OpenCnt++;          /* no expunge while we wait */

	b = (struct WgBuf *)AllocVec(sizeof(*b), MEMF_PUBLIC | MEMF_CLEAR);
	if (b) {
		struct TagItem *tags = (struct TagItem *)io->ios2_BufferManagement;
		b->copy_to = find_tag(tags, S2_CopyToBuff);
		b->copy_from = find_tag(tags, S2_CopyFromBuff);
		b->filter = (struct Hook *)find_tag(tags, S2_PacketFilter);

		ObtainSemaphore(&UnitLock);
		for (u = Units; u; u = u->next)
			if (u->num == unitnum) break;
		if (!u) u = start_unit(unitnum);
		if (u) {
			u->u.unit_OpenCnt++;
			io->ios2_Req.io_Unit = &u->u;
			io->ios2_Req.io_Device = dev;
			io->ios2_Req.io_Error = 0;
			io->ios2_Req.io_Message.mn_Node.ln_Type = NT_REPLYMSG;
			io->ios2_BufferManagement = b;
			dev->dd_Library.lib_Flags &= ~LIBF_DELEXP;
			dev->dd_Library.lib_OpenCnt++;
			b = NULL;
		}
		ReleaseSemaphore(&UnitLock);
		if (b) FreeVec(b);
	}
	dev->dd_Library.lib_OpenCnt--;
}

BPTR DevExpungeImpl(struct Device *dev)
{
	BPTR seg;
	if (dev->dd_Library.lib_OpenCnt) {
		dev->dd_Library.lib_Flags |= LIBF_DELEXP;
		return 0;
	}
	seg = DevSegList;
	Remove(&dev->dd_Library.lib_Node);
	CloseLibrary((struct Library *)DOSBase);
	FreeMem((UBYTE *)dev - dev->dd_Library.lib_NegSize,
	        dev->dd_Library.lib_NegSize + dev->dd_Library.lib_PosSize);
	return seg;
}

BPTR DevCloseImpl(struct Device *dev, struct IOSana2Req *io)
{
	struct WgUnit *u = (struct WgUnit *)io->ios2_Req.io_Unit;

	ObtainSemaphore(&UnitLock);
	if (u && u->u.unit_OpenCnt && --u->u.unit_OpenCnt == 0)
		stop_unit(u);
	ReleaseSemaphore(&UnitLock);
	if (io->ios2_BufferManagement) FreeVec(io->ios2_BufferManagement);
	io->ios2_BufferManagement = NULL;

	io->ios2_Req.io_Unit = (struct Unit *)-1;
	io->ios2_Req.io_Device = (struct Device *)-1;
	if (dev->dd_Library.lib_OpenCnt) dev->dd_Library.lib_OpenCnt--;
	if (!dev->dd_Library.lib_OpenCnt && (dev->dd_Library.lib_Flags & LIBF_DELEXP))
		return DevExpungeImpl(dev);
	return 0;
}

static void put_addr(UBYTE *dst, ULONG addr)
{
	memset(dst, 0, SANA2_MAX_ADDR_BYTES);
	memcpy(dst, &addr, 4);
}

static void fill_status(struct WgUnit *u, struct WgStatus *s)
{
	wg_dev *d = u->wg;
	u32 now;
	memset(s, 0, sizeof(*s));
	s->ws_Size = sizeof(*s);
	s->ws_Configured = u->configured;
	s->ws_Online = u->online;
	wg_strlcpy(s->ws_LastMessage, u->lastmsg, sizeof(s->ws_LastMessage));
	wg_strlcpy(s->ws_Crypto, u->ssl.base ? u->ssl.version : "built-in (68k C)", sizeof(s->ws_Crypto));
	s->ws_NoReadRequest = u->no_read;
	if (!u->configured || !d) return;
	now = u->clock_ms;            /* last tick's value: no timer calls from here */
	s->ws_Up = d->cur.valid && now - d->cur.created < 180000u;
	s->ws_HandshakeAge = d->st.have_handshake ? (now - d->st.last_handshake_ms) / 1000 : 0xffffffffu;
	s->ws_Handshakes = d->st.handshakes;
	s->ws_Attempts = d->st.handshake_attempts;
	s->ws_TxPackets = d->st.tx_packets;
	s->ws_RxPackets = d->st.rx_packets;
	s->ws_TxBytesHi = (ULONG)(d->st.tx_bytes >> 32);
	s->ws_TxBytesLo = (ULONG)d->st.tx_bytes;
	s->ws_RxBytesHi = (ULONG)(d->st.rx_bytes >> 32);
	s->ws_RxBytesLo = (ULONG)d->st.rx_bytes;
	s->ws_Dropped = d->st.dropped;
	s->ws_NotAllowed = d->st.not_allowed;
	s->ws_EndpointAddr = d->ep.addr;
	s->ws_EndpointPort = d->ep.port;
	s->ws_ListenPort = d->cfg.listen_port;
	s->ws_Address = d->cfg.address;
}

void DevBeginIOImpl(struct Device *dev, struct IOSana2Req *io)
{
	struct WgUnit *u = (struct WgUnit *)io->ios2_Req.io_Unit;
	struct WgBuf *b = bufmgmt(io);
	ULONG wire_in = io->ios2_WireError;
	(void)dev;

	io->ios2_Req.io_Message.mn_Node.ln_Type = NT_MESSAGE;
	io->ios2_Req.io_Error = 0;
	io->ios2_WireError = 0;

	switch (io->ios2_Req.io_Command) {
	case CMD_READ:
		/* Queued even while offline: the stack posts its reads when it
		 * adds the interface, before it is switched online. */
		if (!b || !b->copy_to) { io->ios2_Req.io_Error = S2ERR_BAD_ARGUMENT; io->ios2_WireError = S2WERR_NULL_POINTER; break; }
		io->ios2_Req.io_Flags &= ~IOF_QUICK;
		Forbid();
		AddTail((struct List *)&u->reads, (struct Node *)io);
		Permit();
		return;

	case S2_READORPHAN:
		io->ios2_Req.io_Flags &= ~IOF_QUICK;
		Forbid();
		AddTail((struct List *)&u->orphans, (struct Node *)io);
		Permit();
		return;

	case CMD_WRITE:
		if (!u->online) { io->ios2_Req.io_Error = S2ERR_OUTOFSERVICE; io->ios2_WireError = S2WERR_UNIT_OFFLINE; break; }
		/* fall through */
	case WGCMD_CONFIGURE:
	case WGCMD_RELEASE:
		io->ios2_Req.io_Flags &= ~IOF_QUICK;
		PutMsg(&u->u.unit_MsgPort, &io->ios2_Req.io_Message);
		return;

	case S2_ONEVENT: {
		ULONG ok = S2EVENT_ONLINE | S2EVENT_OFFLINE | S2EVENT_ERROR | S2EVENT_TX | S2EVENT_RX |
		           S2EVENT_BUFF | S2EVENT_SOFTWARE | S2EVENT_HARDWARE | S2EVENT_CONFIGCHANGED;
		if (!(wire_in & ok)) { io->ios2_Req.io_Error = S2ERR_NOT_SUPPORTED; io->ios2_WireError = S2WERR_BAD_EVENT; break; }
		Forbid();
		if ((wire_in & S2EVENT_ONLINE) && u->online) {
			io->ios2_WireError = S2EVENT_ONLINE;
		} else if ((wire_in & S2EVENT_OFFLINE) && !u->online) {
			io->ios2_WireError = S2EVENT_OFFLINE;
		} else {
			io->ios2_WireError = wire_in & ok;
			io->ios2_Req.io_Flags &= ~IOF_QUICK;
			AddTail((struct List *)&u->events, (struct Node *)io);
			Permit();
			return;
		}
		Permit();
		break;
	}

	case S2_ONLINE:
		if (!u->configured) { io->ios2_Req.io_Error = S2ERR_BAD_STATE; io->ios2_WireError = S2WERR_NOT_CONFIGURED; break; }
		Forbid();
		if (!u->online) {
			u->online = 1;
			u->want_connect = 1;
			{
				struct DateStamp ds;
				DateStamp(&ds);
				u->stats.LastStart.tv_secs = (ULONG)ds.ds_Days * 86400u + (ULONG)ds.ds_Minute * 60u +
				                             (ULONG)ds.ds_Tick / 50u;
				u->stats.LastStart.tv_micro = ((ULONG)ds.ds_Tick % 50u) * 20000u;
			}
			fire_events(u, S2EVENT_ONLINE);
			Signal(&u->proc->pr_Task, SIGBREAKF_CTRL_F);
		}
		Permit();
		break;

	case S2_OFFLINE:
		Forbid();
		if (u->online) {
			u->online = 0;
			u->want_shutdown = 1;
			fire_events(u, S2EVENT_OFFLINE);
			Signal(&u->proc->pr_Task, SIGBREAKF_CTRL_F);
		}
		Permit();
		break;

	case S2_DEVICEQUERY: {
		struct Sana2DeviceQuery *q = (struct Sana2DeviceQuery *)io->ios2_StatData;
		struct Sana2DeviceQuery a;
		ULONG n;
		if (!q) { io->ios2_Req.io_Error = S2ERR_BAD_ARGUMENT; io->ios2_WireError = S2WERR_NULL_POINTER; break; }
		memset(&a, 0, sizeof(a));
		a.SizeAvailable = q->SizeAvailable;
		n = q->SizeAvailable < sizeof(a) ? q->SizeAvailable : sizeof(a);
		a.SizeSupplied = n;
		a.DevQueryFormat = 0;
		a.DeviceLevel = 0;
		a.AddrFieldSize = 32;
		a.MTU = u->configured ? u->wg->cfg.mtu : 1420;
		a.BPS = 10000000;
		a.HardwareType = S2WireType_PPP;
		a.RawMTU = a.MTU;
		if (n > 8) memcpy((UBYTE *)q + 8, (UBYTE *)&a + 8, n - 8);
		q->SizeSupplied = n;
		break;
	}

	case S2_GETSTATIONADDRESS:
		put_addr(io->ios2_SrcAddr, u->configured ? u->wg->cfg.address : 0);
		put_addr(io->ios2_DstAddr, u->configured ? u->wg->cfg.address : 0);
		break;

	case S2_CONFIGINTERFACE:
		/* Our address comes from the tunnel configuration. */
		break;

	case S2_GETPEERADDRESS:
		put_addr(io->ios2_SrcAddr, u->configured ? u->wg->cfg.address : 0);
		put_addr(io->ios2_DstAddr, u->configured ? u->peer_addr : 0);
		break;

	case S2_GETDNSADDRESS:
		put_addr(io->ios2_SrcAddr, u->configured && u->wg->cfg.ndns > 0 ? u->wg->cfg.dns[0] : 0);
		put_addr(io->ios2_DstAddr, u->configured && u->wg->cfg.ndns > 1 ? u->wg->cfg.dns[1] : 0);
		break;

	case S2_GETGLOBALSTATS:
		if (!io->ios2_StatData) { io->ios2_Req.io_Error = S2ERR_BAD_ARGUMENT; break; }
		memcpy(io->ios2_StatData, &u->stats, sizeof(u->stats));
		break;

	case S2_GETSPECIALSTATS:
		if (!io->ios2_StatData) { io->ios2_Req.io_Error = S2ERR_BAD_ARGUMENT; break; }
		((struct Sana2SpecialStatHeader *)io->ios2_StatData)->RecordCountSupplied = 0;
		break;

	case S2_GETTYPESTATS:
		io->ios2_Req.io_Error = S2ERR_BAD_STATE;
		io->ios2_WireError = 5;                    /* S2WERR_NOT_TRACKED */
		break;

	case S2_TRACKTYPE:
	case S2_UNTRACKTYPE:
		break;

	case CMD_FLUSH:
		reply_list(&u->reads, IOERR_ABORTED, 0);
		reply_list(&u->orphans, IOERR_ABORTED, 0);
		reply_list(&u->events, IOERR_ABORTED, 0);
		break;

	case WGCMD_STATUS:
		if (!io->ios2_Data || io->ios2_DataLength < sizeof(struct WgStatus)) { io->ios2_Req.io_Error = S2ERR_BAD_ARGUMENT; break; }
		Forbid();
		fill_status(u, (struct WgStatus *)io->ios2_Data);
		Permit();
		break;

	case S2_BROADCAST:
	case S2_MULTICAST:
	case S2_ADDMULTICASTADDRESS:
	case S2_DELMULTICASTADDRESS:
	case S2_ADDMULTICASTADDRESSES:
	case S2_DELMULTICASTADDRESSES:
		io->ios2_Req.io_Error = S2ERR_NOT_SUPPORTED;
		break;

	default:
		io->ios2_Req.io_Error = IOERR_NOCMD;
		break;
	}

	if (!(io->ios2_Req.io_Flags & IOF_QUICK))
		ReplyMsg(&io->ios2_Req.io_Message);
}

LONG DevAbortIOImpl(struct Device *dev, struct IOSana2Req *io)
{
	struct WgUnit *u = (struct WgUnit *)io->ios2_Req.io_Unit;
	LONG r = 0;
	(void)dev;
	Forbid();
	if (io == u->current) {
		r = -1;                      /* finishing anyway */
	} else if (io->ios2_Req.io_Message.mn_Node.ln_Type == NT_MESSAGE) {
		/* queued in one of our lists or the unit port: take it out */
		Remove((struct Node *)io);
		io->ios2_Req.io_Error = IOERR_ABORTED;
		ReplyMsg(&io->ios2_Req.io_Message);
	} else {
		r = -1;
	}
	Permit();
	return r;
}
