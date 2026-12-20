/*
 * gui.c - the AmiWG window (GadTools), used when AmiWG is started from
 * Workbench.
 *
 * Tunnels are the .conf files in one drawer (ENVARC:AmiWG/Tunnels, or the
 * TUNNELS tooltype). Connect/Disconnect call the same code as the Shell
 * command (wgctl.c); the tunnel itself lives in wg.device and Roadshow,
 * so it stays up when the window is closed.
 *
 * Tooltypes of the AmiWG icon:
 *   TUNNELS=<drawer>  where the .conf files are
 *   CONFIG=<file>     connect this tunnel at start
 *   NOWINDOW          with CONFIG: connect and quit (for WBStartup,
 *                     together with DONOTWAIT)
 *   DEBUG, NOAMISSL, NOROUTES, NODNS   as the Shell switches
 * A .conf icon whose default tool is AmiWG connects that tunnel too.
 */
#include <exec/types.h>
#include <exec/memory.h>
#include <dos/dos.h>
#include <dos/dostags.h>
#include <intuition/intuition.h>
#include <intuition/gadgetclass.h>
#include <libraries/gadtools.h>
#include <libraries/asl.h>
#include <workbench/startup.h>
#include <workbench/workbench.h>
#include <devices/clipboard.h>
#include <devices/timer.h>
#include <graphics/text.h>
#include <proto/exec.h>
#include <proto/dos.h>
#include <proto/intuition.h>
#include <proto/gadtools.h>
#include <proto/graphics.h>
#include <proto/icon.h>
#include <proto/asl.h>

#include "wg_util.h"
#include "wgctl.h"
#include "locale_support.h"
#include "version.h"

/* The SDK macro makes "struct Gadget **" volatile, which GCC 15 rejects. */
#define CreateContextP(gl) LP1(0x72, struct Gadget *, CreateContext, APTR, (gl), a0, , GadToolsBase)

extern struct ExecBase *SysBase;
extern struct DosLibrary *DOSBase;
extern struct WBStartup *WBStartupMsg;

struct IntuitionBase *IntuitionBase;
struct GfxBase *GfxBase;
struct Library *GadToolsBase;
struct Library *IconBase;
struct Library *AslBase;

#define DEFAULT_TUNNELS "ENVARC:AmiWG/Tunnels"
#define MAX_TUN 32
#define MAX_LOG 100

/* ------------------------------------------------------------- state */

typedef struct {
	struct Node node;           /* ln_Name = label */
	char name[64];              /* file name without .conf */
	char path[256];             /* full path */
	char label[96];
	int  active;
	char iface[16];
	ULONG unit;
} Tun;

static struct List TunList;
static Tun Tuns[MAX_TUN];
static int NTun;
static int Sel = -1;

static struct List LogList;
static struct Node *LogNodes[MAX_LOG];
static int NLog;

static char TunnelDir[256] = DEFAULT_TUNNELS;
static ULONG UpFlags;
static char LastError[320];

static struct Screen *Scr;
static APTR VI;
static struct Window *Win;
static struct Gadget *GList;
static struct Menu *Menus;

enum { G_LIST, G_CONNECT, G_DISCONNECT, G_NEW, G_IMPORT, G_EDIT, G_COPYKEY, G_LOG,
       G_ST_STATE, G_ST_IFACE, G_ST_ADDR, G_ST_ENDPOINT, G_ST_HANDSHAKE, G_ST_SENT, G_ST_RECV, G_ST_CRYPTO,
       G_COUNT };
#define N_STATUS 8
static struct Gadget *Gad[G_COUNT];
static char StText[N_STATUS][80];

/* GT_SetGadgetAttrs without the varargs inline: tag/data pairs, TAG_DONE. */
static void gt_set(struct Gadget *g, struct Window *w, struct Requester *r, ...)
{
	struct TagItem t[8];
	va_list ap;
	int i = 0;
	if (!g || !w) return;
	va_start(ap, r);
	while (i < 7) {
		t[i].ti_Tag = va_arg(ap, ULONG);
		if (t[i].ti_Tag == TAG_DONE) break;
		t[i].ti_Data = va_arg(ap, ULONG);
		i++;
	}
	va_end(ap);
	t[i].ti_Tag = TAG_DONE;
	GT_SetGadgetAttrsA(g, w, r, t);
}

static void NewList(struct List *l)
{
	l->lh_Head = (struct Node *)&l->lh_Tail;
	l->lh_Tail = NULL;
	l->lh_TailPred = (struct Node *)&l->lh_Head;
}

/* --------------------------------------------------------------- log */

static void log_line(const char *s, u32 n)
{
	struct Node *nd;
	char *t;
	while (n && (s[n - 1] == '\r' || s[n - 1] == ' ')) n--;
	if (!n) return;
	nd = (struct Node *)AllocVec(sizeof(*nd) + n + 1, MEMF_PUBLIC | MEMF_CLEAR);
	if (!nd) return;
	t = (char *)(nd + 1);
	memcpy(t, s, n);
	t[n] = 0;
	nd->ln_Name = t;
	if (Win) gt_set(Gad[G_LOG], Win, NULL, GTLV_Labels, ~0UL, TAG_DONE);
	if (NLog == MAX_LOG) {
		Remove(LogNodes[0]);
		FreeVec(LogNodes[0]);
		memmove(LogNodes, LogNodes + 1, sizeof(LogNodes[0]) * (MAX_LOG - 1));
		NLog--;
	}
	AddTail(&LogList, nd);
	LogNodes[NLog++] = nd;
	if (Win) gt_set(Gad[G_LOG], Win, NULL, GTLV_Labels, (ULONG)&LogList,
	                           GTLV_Top, (ULONG)(NLog > 0 ? NLog - 1 : 0), TAG_DONE);
}

static WORD LogPixW;            /* text width of the log, 0 = no wrapping */

/* One line of text, word-wrapped to the log's width; continuation lines
 * are indented. */
static void log_wrapped(const char *p, u32 n)
{
	struct TextExtent te;
	char buf[260];
	int first = 1;
	if (!LogPixW || !Win) { log_line(p, n); return; }
	while (n) {
		const char *src = p;
		u32 avail = n, fit, ind = first ? 0 : 2;
		WORD room = LogPixW - (ind ? TextLength(Win->RPort, (STRPTR)"  ", 2) : 0);
		fit = TextFit(Win->RPort, (STRPTR)src, avail > 250 ? 250 : avail, &te, NULL, 1, room, 32767);
		if (fit == 0) fit = 1;
		if (fit < avail) {
			u32 k = fit;
			while (k > fit / 2 && src[k] != ' ') k--;
			if (k > fit / 2) fit = k;
		}
		memcpy(buf, "  ", ind);
		memcpy(buf + ind, src, fit);
		log_line(buf, ind + fit);
		p += fit;
		n -= fit;
		while (n && *p == ' ') { p++; n--; }
		first = 0;
	}
}

/* WgOut for the GUI: every message goes to the log, line by line; the
 * last one is kept for an error requester. */
static void gui_out(const char *text)
{
	const char *p = text, *e;
	wg_strlcpy(LastError, text, sizeof(LastError));
	while (*p) {
		for (e = p; *e && *e != '\n'; e++) ;
		log_wrapped(p, (u32)(e - p));
		p = *e ? e + 1 : e;
	}
}

static void free_log(void)
{
	int i;
	for (i = 0; i < NLog; i++) FreeVec(LogNodes[i]);
	NLog = 0;
	NewList(&LogList);
}

/* -------------------------------------------------------- requesters */

static LONG req(const char *title, const char *body, const char *gadgets, APTR arg)
{
	struct EasyStruct es;
	APTR args[1];
	es.es_StructSize = sizeof(es);
	es.es_Flags = 0;
	es.es_Title = (UBYTE *)title;
	es.es_TextFormat = (UBYTE *)body;
	es.es_GadgetFormat = (UBYTE *)gadgets;
	args[0] = arg;
	return EasyRequestArgs(Win, &es, NULL, args);
}

static void error_req(void)
{
	req("AmiWG", "%s", GS(MSG_GUI_OK), LastError[0] ? LastError : GS(MSG_GUI_FAILED));
}

static void busy(int on)
{
	struct TagItem t[2];
	if (!Win) return;
	t[0].ti_Tag = WA_BusyPointer; t[0].ti_Data = on ? TRUE : FALSE;
	t[1].ti_Tag = TAG_DONE;
	SetWindowPointerA(Win, t);
}

/* A small window asking for a line of text. 1 = OK. */
static int ask_string(const char *title, const char *prompt, char *buf, u32 size)
{
	struct NewGadget ng;
	struct Gadget *gl = NULL, *g, *str;
	struct Window *w;
	struct TagItem t[12];
	struct RastPort *rp = &Scr->RastPort;
	UWORD fh = Scr->Font->ta_YSize;
	WORD bw, ww, top = Scr->WBorTop + fh + 1;
	int done = 0, ok = 0;

	bw = TextLength(rp, (STRPTR)GS(MSG_GUI_CANCEL), wg_strlen(GS(MSG_GUI_CANCEL))) + 24;
	ww = TextLength(rp, (STRPTR)prompt, wg_strlen(prompt)) + 24;
	if (ww < 32 * TextLength(rp, (STRPTR)"n", 1)) ww = 32 * TextLength(rp, (STRPTR)"n", 1);

	g = CreateContextP(&gl);
	memset(&ng, 0, sizeof(ng));
	ng.ng_VisualInfo = VI;
	ng.ng_TextAttr = Scr->Font;
	ng.ng_LeftEdge = Scr->WBorLeft + 8;
	ng.ng_TopEdge = top + fh + 10;
	ng.ng_Width = ww - 16;
	ng.ng_Height = fh + 6;
	ng.ng_GadgetText = (UBYTE *)prompt;
	ng.ng_Flags = PLACETEXT_ABOVE | NG_HIGHLABEL;
	ng.ng_GadgetID = 1;
	t[0].ti_Tag = GTST_String;   t[0].ti_Data = (ULONG)buf;
	t[1].ti_Tag = GTST_MaxChars; t[1].ti_Data = size - 1;
	t[2].ti_Tag = TAG_DONE;
	str = g = CreateGadgetA(STRING_KIND, g, &ng, t);
	ng.ng_TopEdge += fh + 12;
	ng.ng_Width = bw;
	ng.ng_GadgetText = (UBYTE *)GS(MSG_GUI_OK);
	ng.ng_Flags = PLACETEXT_IN;
	ng.ng_GadgetID = 2;
	g = CreateGadgetA(BUTTON_KIND, g, &ng, NULL);
	ng.ng_LeftEdge = Scr->WBorLeft + ww - 8 - bw;
	ng.ng_GadgetText = (UBYTE *)GS(MSG_GUI_CANCEL);
	ng.ng_GadgetID = 3;
	g = CreateGadgetA(BUTTON_KIND, g, &ng, NULL);
	if (!g) { FreeGadgets(gl); return 0; }

	t[0].ti_Tag = WA_Title;       t[0].ti_Data = (ULONG)title;
	t[1].ti_Tag = WA_InnerWidth;  t[1].ti_Data = ww;
	t[2].ti_Tag = WA_Height;      t[2].ti_Data = ng.ng_TopEdge + ng.ng_Height + 6 + Scr->WBorBottom;
	t[3].ti_Tag = WA_Gadgets;     t[3].ti_Data = (ULONG)gl;
	t[4].ti_Tag = WA_IDCMP;       t[4].ti_Data = IDCMP_CLOSEWINDOW | IDCMP_REFRESHWINDOW | BUTTONIDCMP | STRINGIDCMP | IDCMP_VANILLAKEY;
	t[5].ti_Tag = WA_Flags;       t[5].ti_Data = WFLG_DRAGBAR | WFLG_DEPTHGADGET | WFLG_CLOSEGADGET | WFLG_ACTIVATE;
	t[6].ti_Tag = WA_PubScreen;   t[6].ti_Data = (ULONG)Scr;
	t[7].ti_Tag = WA_Left;        t[7].ti_Data = Win ? Win->LeftEdge + 20 : 40;
	t[8].ti_Tag = WA_Top;         t[8].ti_Data = Win ? Win->TopEdge + 20 : 40;
	t[9].ti_Tag = TAG_DONE;
	w = OpenWindowTagList(NULL, t);
	if (!w) { FreeGadgets(gl); return 0; }
	GT_RefreshWindow(w, NULL);
	ActivateGadget(str, w, NULL);
	if (Win) busy(1);

	while (!done) {
		struct IntuiMessage *m;
		WaitPort(w->UserPort);
		while ((m = GT_GetIMsg(w->UserPort)) != NULL) {
			ULONG cls = m->Class;
			struct Gadget *src = (struct Gadget *)m->IAddress;
			UWORD code = m->Code;
			GT_ReplyIMsg(m);
			if (cls == IDCMP_CLOSEWINDOW) done = 1;
			else if (cls == IDCMP_REFRESHWINDOW) { GT_BeginRefresh(w); GT_EndRefresh(w, TRUE); }
			else if (cls == IDCMP_GADGETUP) {
				if (src->GadgetID == 1 || src->GadgetID == 2) { ok = 1; done = 1; }
				else if (src->GadgetID == 3) done = 1;
			} else if (cls == IDCMP_VANILLAKEY && code == 27) done = 1;
		}
	}
	if (ok) wg_strlcpy(buf, (const char *)((struct StringInfo *)str->SpecialInfo)->Buffer, size);
	CloseWindow(w);
	FreeGadgets(gl);
	if (Win) busy(0);
	return ok && buf[0];
}

/* ---------------------------------------------------------- clipboard */

static int clip_text(const char *s)
{
	struct MsgPort *port = CreateMsgPort();
	struct IOClipReq *io = port ? (struct IOClipReq *)CreateIORequest(port, sizeof(*io)) : NULL;
	u32 n = wg_strlen(s), pad = n & 1, ok = 0;
	u8 hdr[20];
	if (io && !OpenDevice((STRPTR)"clipboard.device", 0, (struct IORequest *)io, 0)) {
		memcpy(hdr, "FORM", 4);
		wg_put_be32(hdr + 4, 12 + n + pad);
		memcpy(hdr + 8, "FTXTCHRS", 8);
		wg_put_be32(hdr + 16, n);
		io->io_Offset = 0;
		io->io_ClipID = 0;
		io->io_Error = 0;
		io->io_Command = CMD_WRITE; io->io_Data = (STRPTR)hdr; io->io_Length = 20;
		DoIO((struct IORequest *)io);
		io->io_Command = CMD_WRITE; io->io_Data = (STRPTR)s; io->io_Length = n;
		DoIO((struct IORequest *)io);
		if (pad) {
			io->io_Command = CMD_WRITE; io->io_Data = (STRPTR)"\0"; io->io_Length = 1;
			DoIO((struct IORequest *)io);
		}
		io->io_Command = CMD_UPDATE;
		ok = DoIO((struct IORequest *)io) == 0;
		CloseDevice((struct IORequest *)io);
	}
	if (io) DeleteIORequest((struct IORequest *)io);
	if (port) DeleteMsgPort(port);
	return ok ? 0 : -1;
}

/* ------------------------------------------------------------ tunnels */

static int path_eq(const char *a, const char *b)
{
	return wg_strcasecmp(a, b) == 0;
}

static void join(char *buf, u32 size, const char *dir, const char *file)
{
	wg_strlcpy(buf, dir, size);
	AddPart((STRPTR)buf, (STRPTR)file, size);
}

static void base_name(char *dst, u32 size, const char *path)
{
	const char *f = (const char *)FilePart((STRPTR)path);
	u32 l;
	wg_strlcpy(dst, f, size);
	l = wg_strlen(dst);
	if (l > 5 && !wg_strcasecmp(dst + l - 5, ".conf")) dst[l - 5] = 0;
}

static void set_label(Tun *t)
{
	if (t->active) wg_snprintf(t->label, sizeof(t->label), GS(MSG_GUI_LIST_UP_FMT), t->name, t->iface);
	else wg_strlcpy(t->label, t->name, sizeof(t->label));
	t->node.ln_Name = t->label;
}

/* Rebuild the tunnel list: the .conf files in TunnelDir plus any tunnel
 * that is up from somewhere else. Keeps the selection by path. */
static void scan(void)
{
	static wgctl_tunnel act[16];
	char keep[256];
	int nact, i, j;
	BPTR dir;
	struct FileInfoBlock *fib;

	keep[0] = 0;
	if (Sel >= 0 && Sel < NTun) wg_strlcpy(keep, Tuns[Sel].path, sizeof(keep));
	if (Win) gt_set(Gad[G_LIST], Win, NULL, GTLV_Labels, ~0UL, TAG_DONE);
	NewList(&TunList);
	NTun = 0;

	dir = Lock((STRPTR)TunnelDir, ACCESS_READ);
	fib = (struct FileInfoBlock *)AllocDosObject(DOS_FIB, NULL);
	if (dir && fib && Examine(dir, fib)) {
		while (NTun < MAX_TUN && ExNext(dir, fib)) {
			const char *fn = (const char *)fib->fib_FileName;
			u32 l = wg_strlen(fn);
			Tun *t = &Tuns[NTun];
			if (fib->fib_DirEntryType > 0 || l < 6 || wg_strcasecmp(fn + l - 5, ".conf")) continue;
			memset(t, 0, sizeof(*t));
			join(t->path, sizeof(t->path), TunnelDir, fn);
			{
				BPTR fl = Lock((STRPTR)t->path, ACCESS_READ);
				if (fl) { NameFromLock(fl, (STRPTR)t->path, sizeof(t->path)); UnLock(fl); }
			}
			base_name(t->name, sizeof(t->name), fn);
			NTun++;
		}
	}
	if (fib) FreeDosObject(DOS_FIB, fib);
	if (dir) UnLock(dir);

	nact = wgctl_list(act, 16);
	for (i = 0; i < nact; i++) {
		for (j = 0; j < NTun; j++) if (act[i].conf[0] && path_eq(Tuns[j].path, act[i].conf)) break;
		if (j == NTun) {
			if (NTun == MAX_TUN) continue;
			memset(&Tuns[j], 0, sizeof(Tuns[j]));
			wg_strlcpy(Tuns[j].path, act[i].conf, sizeof(Tuns[j].path));
			if (act[i].conf[0]) base_name(Tuns[j].name, sizeof(Tuns[j].name), act[i].conf);
			else wg_strlcpy(Tuns[j].name, act[i].iface, sizeof(Tuns[j].name));
			NTun++;
		}
		Tuns[j].active = 1;
		wg_strlcpy(Tuns[j].iface, act[i].iface, sizeof(Tuns[j].iface));
		Tuns[j].unit = act[i].unit;
	}

	/* simple sort by name */
	for (i = 1; i < NTun; i++)
		for (j = i; j > 0 && wg_strcasecmp(Tuns[j - 1].name, Tuns[j].name) > 0; j--) {
			Tun tmp = Tuns[j]; Tuns[j] = Tuns[j - 1]; Tuns[j - 1] = tmp;
		}
	Sel = -1;
	for (i = 0; i < NTun; i++) {
		set_label(&Tuns[i]);
		AddTail(&TunList, &Tuns[i].node);
		if (keep[0] && path_eq(Tuns[i].path, keep)) Sel = i;
	}
	if (Sel < 0 && NTun) Sel = 0;
	if (Win) gt_set(Gad[G_LIST], Win, NULL, GTLV_Labels, (ULONG)&TunList,
	                           GTLV_Selected, (Sel >= 0 ? (ULONG)Sel : ~0UL),
	                           GTLV_MakeVisible, (ULONG)(Sel >= 0 ? Sel : 0), TAG_DONE);
}

static int find_tunnel(const char *path)
{
	int i;
	for (i = 0; i < NTun; i++) if (path_eq(Tuns[i].path, path)) return i;
	return -1;
}

/* --------------------------------------------------------- status box */

static int streq(const char *a, const char *b)
{
	while (*a && *a == *b) { a++; b++; }
	return *a == *b;
}

static void set_text(int g, const char *s)
{
	char *dst = StText[g - G_ST_STATE];
	if (streq(dst, s)) return;
	wg_strlcpy(dst, s, sizeof(StText[0]));
	if (Win) gt_set(Gad[g], Win, NULL, GTTX_Text, (ULONG)dst, TAG_DONE);
}

static void ghost(int g, int off)
{
	if (Win && Gad[g]) gt_set(Gad[g], Win, NULL, GA_Disabled, (ULONG)(off ? TRUE : FALSE), TAG_DONE);
}

static void show_status(void)
{
	struct WgStatus ws;
	char a[16], b[48], c[48];
	Tun *t = (Sel >= 0 && Sel < NTun) ? &Tuns[Sel] : NULL;
	int up = t && t->active;

	ghost(G_CONNECT, !t || up);
	ghost(G_DISCONNECT, !up);
	ghost(G_EDIT, !t || !t->path[0]);
	ghost(G_COPYKEY, !t || !t->path[0]);

	if (!up || wgctl_status(t->unit, &ws) || !ws.ws_Configured) {
		set_text(G_ST_STATE, t ? GS(MSG_GUI_ST_NOT_CONNECTED) : "");
		set_text(G_ST_IFACE, "");
		set_text(G_ST_ADDR, "");
		set_text(G_ST_ENDPOINT, "");
		set_text(G_ST_HANDSHAKE, "");
		set_text(G_ST_SENT, "");
		set_text(G_ST_RECV, "");
		set_text(G_ST_CRYPTO, "");
		return;
	}
	if (!ws.ws_Online) set_text(G_ST_STATE, GS(MSG_GUI_ST_OFFLINE));
	else if (ws.ws_Up) set_text(G_ST_STATE, GS(MSG_GUI_ST_CONNECTED));
	else set_text(G_ST_STATE, GS(MSG_GUI_ST_CONNECTING));
	wg_snprintf(b, sizeof(b), GS(MSG_GUI_IFACE_FMT), t->iface, t->unit);
	set_text(G_ST_IFACE, b);
	wgctl_ip(a, ws.ws_Address);
	set_text(G_ST_ADDR, a);
	wgctl_ip(a, ws.ws_EndpointAddr);
	wg_snprintf(b, sizeof(b), "%s:%u", a, (u32)ws.ws_EndpointPort);
	set_text(G_ST_ENDPOINT, b);
	if (ws.ws_HandshakeAge != 0xffffffffu)
		wg_snprintf(b, sizeof(b), GS(MSG_GUI_HS_AGO_FMT), ws.ws_HandshakeAge);
	else
		wg_snprintf(b, sizeof(b), GS(MSG_GUI_HS_NONE_FMT), ws.ws_Attempts);
	set_text(G_ST_HANDSHAKE, b);
	wgctl_fmt_bytes(c, sizeof(c), ws.ws_TxBytesHi, ws.ws_TxBytesLo);
	wg_snprintf(b, sizeof(b), GS(MSG_GUI_PKTS_FMT), ws.ws_TxPackets, c);
	set_text(G_ST_SENT, b);
	wgctl_fmt_bytes(c, sizeof(c), ws.ws_RxBytesHi, ws.ws_RxBytesLo);
	wg_snprintf(b, sizeof(b), GS(MSG_GUI_PKTS_FMT), ws.ws_RxPackets, c);
	set_text(G_ST_RECV, b);
	set_text(G_ST_CRYPTO, ws.ws_Crypto);
}

/* ------------------------------------------------------------ actions */

static int connect_path(const char *path)
{
	char iface[16];
	ULONG unit;
	LONG rc;
	int i;
	wgctl_tunnel act[16];
	int n = wgctl_list(act, 16);
	char full[256];
	BPTR l = Lock((STRPTR)path, ACCESS_READ);

	wg_strlcpy(full, path, sizeof(full));
	if (l) { NameFromLock(l, (STRPTR)full, sizeof(full)); UnLock(l); }
	for (i = 0; i < n; i++)
		if (act[i].conf[0] && path_eq(act[i].conf, full)) {
			wgctl_msg(GS(MSG_GUI_ALREADY_UP), FilePart((STRPTR)full), act[i].iface);
			return 0;
		}
	if (wgctl_free_slot(iface, &unit)) { wgctl_msg(GS(MSG_GUI_NO_SLOT)); return -1; }
	LastError[0] = 0;
	busy(1);
	rc = wgctl_up(full, iface, unit, UpFlags, 0);
	busy(0);
	return rc == RETURN_FAIL ? -1 : 0;
}

static void do_connect(void)
{
	if (Sel < 0 || Tuns[Sel].active) return;
	if (connect_path(Tuns[Sel].path)) error_req();
	scan();
	show_status();
}

static void do_disconnect(void)
{
	if (Sel < 0 || !Tuns[Sel].active) return;
	busy(1);
	wgctl_down(Tuns[Sel].iface);
	busy(0);
	scan();
	show_status();
}

static void ensure_tunnel_dir(void)
{
	BPTR l = Lock((STRPTR)TunnelDir, ACCESS_READ);
	if (l) { UnLock(l); return; }
	UnLock(CreateDir((STRPTR)"ENVARC:AmiWG"));
	UnLock(CreateDir((STRPTR)TunnelDir));
}

static int exists(const char *path)
{
	BPTR l = Lock((STRPTR)path, ACCESS_READ);
	if (l) UnLock(l);
	return l != 0;
}

static void edit_file(const char *path)
{
	char cmd[400], ed[128];
	struct TagItem t[4];
	BPTR in, outf;
	if (GetVar((STRPTR)"EDITOR", (STRPTR)ed, sizeof(ed), 0) <= 0) wg_strlcpy(ed, "C:Ed", sizeof(ed));
	wg_snprintf(cmd, sizeof(cmd), "%s \"%s\"", ed, path);
	in = Open((STRPTR)"NIL:", MODE_OLDFILE);
	outf = Open((STRPTR)"NIL:", MODE_NEWFILE);
	t[0].ti_Tag = SYS_Input;  t[0].ti_Data = (ULONG)in;
	t[1].ti_Tag = SYS_Output; t[1].ti_Data = (ULONG)outf;
	t[2].ti_Tag = SYS_Asynch; t[2].ti_Data = TRUE;
	t[3].ti_Tag = TAG_DONE;
	if (SystemTagList((STRPTR)cmd, t) == -1) {
		if (in) Close(in);
		if (outf) Close(outf);
		wgctl_msg(GS(MSG_GUI_EDIT_FAILED), ed);
	}
}

static void do_new(void)
{
	char name[64], path[256], priv[45], pub[45], *text;
	BPTR fh;
	u32 len;

	name[0] = 0;
	if (!ask_string(GS(MSG_GUI_NEW_TITLE), GS(MSG_GUI_NEW_PROMPT), name, sizeof(name))) return;
	if (wg_strlen(name) > 5 && !wg_strcasecmp(name + wg_strlen(name) - 5, ".conf")) name[wg_strlen(name) - 5] = 0;
	ensure_tunnel_dir();
	join(path, sizeof(path), TunnelDir, name);
	wg_strlcat(path, ".conf", sizeof(path));
	if (exists(path)) { req("AmiWG", GS(MSG_GUI_EXISTS_FMT), GS(MSG_GUI_OK), path); return; }

	wgctl_newkey(priv, pub);
	text = (char *)AllocVec(2048, MEMF_PUBLIC | MEMF_CLEAR);
	if (!text) return;
	wg_snprintf(text, 2048, GS(MSG_GUI_TEMPLATE), pub, priv);
	len = wg_strlen(text);
	fh = Open((STRPTR)path, MODE_NEWFILE);
	if (fh) { Write(fh, text, (LONG)len); Close(fh); }
	wg_wipe(text, 2048);
	wg_wipe(priv, sizeof(priv));
	FreeVec(text);
	if (!fh) { wgctl_msg(GS(MSG_GUI_WRITE_FAILED), path); error_req(); return; }

	clip_text(pub);
	wgctl_msg(GS(MSG_GUI_NEW_DONE), name, pub);
	scan();
	{
		BPTR l = Lock((STRPTR)path, ACCESS_READ);
		if (l) { NameFromLock(l, (STRPTR)path, sizeof(path)); UnLock(l); }
	}
	Sel = find_tunnel(path);
	scan();
	show_status();
	req(GS(MSG_GUI_NEW_TITLE), GS(MSG_GUI_NEW_INFO), GS(MSG_GUI_OK), pub);
	edit_file(path);
}

static int copy_file(const char *from, const char *to)
{
	char *buf;
	u32 len;
	BPTR fh;
	LONG w;
	if (wgctl_read_file(from, &buf, &len)) return -1;
	fh = Open((STRPTR)to, MODE_NEWFILE);
	w = fh ? Write(fh, buf, (LONG)len) : -1;
	if (fh) Close(fh);
	wg_wipe(buf, len);
	FreeVec(buf);
	return w == (LONG)len ? 0 : -1;
}

static void do_import(void)
{
	struct FileRequester *fr;
	struct TagItem t[8];
	char from[256], to[256];

	if (!AslBase) { wgctl_msg(GS(MSG_GUI_NO_ASL)); error_req(); return; }
	t[0].ti_Tag = ASLFR_TitleText;     t[0].ti_Data = (ULONG)GS(MSG_GUI_IMPORT_TITLE);
	t[1].ti_Tag = ASLFR_Window;        t[1].ti_Data = (ULONG)Win;
	t[2].ti_Tag = ASLFR_InitialPattern; t[2].ti_Data = (ULONG)"#?.conf";
	t[3].ti_Tag = ASLFR_DoPatterns;    t[3].ti_Data = TRUE;
	t[4].ti_Tag = ASLFR_SleepWindow;   t[4].ti_Data = TRUE;
	t[5].ti_Tag = TAG_DONE;
	fr = (struct FileRequester *)AllocAslRequest(ASL_FileRequest, t);
	if (!fr) return;
	if (AslRequest(fr, NULL) && fr->fr_File && fr->fr_File[0]) {
		join(from, sizeof(from), (const char *)fr->fr_Drawer, (const char *)fr->fr_File);
		ensure_tunnel_dir();
		join(to, sizeof(to), TunnelDir, (const char *)fr->fr_File);
		if (wg_strlen(to) < 5 || wg_strcasecmp(to + wg_strlen(to) - 5, ".conf")) wg_strlcat(to, ".conf", sizeof(to));
		if (exists(to) && req("AmiWG", GS(MSG_GUI_OVERWRITE_FMT), GS(MSG_GUI_REPLACE_CANCEL), to) != 1) {
			FreeAslRequest(fr);
			return;
		}
		if (copy_file(from, to)) { wgctl_msg(GS(MSG_GUI_WRITE_FAILED), to); error_req(); }
		else {
			wgctl_msg(GS(MSG_GUI_IMPORTED), (const char *)fr->fr_File);
			scan();
			{
				BPTR l = Lock((STRPTR)to, ACCESS_READ);
				if (l) { NameFromLock(l, (STRPTR)to, sizeof(to)); UnLock(l); }
			}
			Sel = find_tunnel(to);
			scan();
			show_status();
		}
	}
	FreeAslRequest(fr);
}

static void do_copykey(void)
{
	char pub[45];
	if (Sel < 0 || !Tuns[Sel].path[0]) return;
	if (wgctl_conf_pubkey(Tuns[Sel].path, pub)) {
		wgctl_msg(GS(MSG_GUI_NO_PRIVKEY), Tuns[Sel].name);
		error_req();
		return;
	}
	if (clip_text(pub)) wgctl_msg(GS(MSG_GUI_PUBKEY), Tuns[Sel].name, pub);
	else wgctl_msg(GS(MSG_GUI_PUBKEY_COPIED), Tuns[Sel].name, pub);
}

static void do_delete(void)
{
	Tun *t;
	if (Sel < 0) return;
	t = &Tuns[Sel];
	if (t->active) { req("AmiWG", GS(MSG_GUI_DELETE_ACTIVE), GS(MSG_GUI_OK), t->name); return; }
	if (!t->path[0] || req("AmiWG", GS(MSG_GUI_DELETE_FMT), GS(MSG_GUI_DELETE_CANCEL), t->name) != 1) return;
	if (!DeleteFile((STRPTR)t->path)) { wgctl_msg(GS(MSG_GUI_DELETE_FAILED), t->path); error_req(); }
	else {
		char info[262];
		wg_snprintf(info, sizeof(info), "%s.info", t->path);
		DeleteFile((STRPTR)info);
		wgctl_msg(GS(MSG_GUI_DELETED), t->name);
	}
	scan();
	show_status();
}

static void do_about(void)
{
	req(GS(MSG_GUI_ABOUT_TITLE), GS(MSG_GUI_ABOUT), GS(MSG_GUI_OK), (APTR)(AMIWG_VERSTRING + 6));
}

/* -------------------------------------------------------------- window */

enum { M_ABOUT = 1, M_QUIT, M_CONNECT, M_DISCONNECT, M_NEW, M_IMPORT, M_EDIT, M_COPYKEY, M_DELETE, M_RESCAN };

static int build_menus(void)
{
	struct NewMenu nm[16];
	struct TagItem t[2];
	int i = 0;
#define MI(type, label, key, id) do { memset(&nm[i], 0, sizeof(nm[i])); nm[i].nm_Type = (type); \
	nm[i].nm_Label = (STRPTR)(label); nm[i].nm_CommKey = (STRPTR)(key); nm[i].nm_UserData = (APTR)(id); i++; } while (0)
	MI(NM_TITLE, GS(MSG_GUI_MENU_PROJECT), NULL, 0);
	MI(NM_ITEM, GS(MSG_GUI_MENU_ABOUT), "?", M_ABOUT);
	MI(NM_ITEM, NM_BARLABEL, NULL, 0);
	MI(NM_ITEM, GS(MSG_GUI_MENU_QUIT), "Q", M_QUIT);
	MI(NM_TITLE, GS(MSG_GUI_MENU_TUNNEL), NULL, 0);
	MI(NM_ITEM, GS(MSG_GUI_CONNECT), "C", M_CONNECT);
	MI(NM_ITEM, GS(MSG_GUI_DISCONNECT), "D", M_DISCONNECT);
	MI(NM_ITEM, NM_BARLABEL, NULL, 0);
	MI(NM_ITEM, GS(MSG_GUI_NEW), "N", M_NEW);
	MI(NM_ITEM, GS(MSG_GUI_IMPORT), "I", M_IMPORT);
	MI(NM_ITEM, GS(MSG_GUI_EDIT), "E", M_EDIT);
	MI(NM_ITEM, GS(MSG_GUI_COPYKEY), "K", M_COPYKEY);
	MI(NM_ITEM, GS(MSG_GUI_MENU_DELETE), NULL, M_DELETE);
	MI(NM_ITEM, NM_BARLABEL, NULL, 0);
	MI(NM_ITEM, GS(MSG_GUI_MENU_RESCAN), "R", M_RESCAN);
	MI(NM_END, NULL, NULL, 0);
#undef MI
	Menus = CreateMenusA(nm, NULL);
	if (!Menus) return -1;
	t[0].ti_Tag = GTMN_NewLookMenus; t[0].ti_Data = TRUE;
	t[1].ti_Tag = TAG_DONE;
	if (!LayoutMenusA(Menus, VI, t)) return -1;
	return 0;
}

static WORD tlen(const char *s)
{
	return TextLength(&Scr->RastPort, (STRPTR)s, wg_strlen(s));
}

static WORD maxw(const int *ids, int n)
{
	WORD m = 0, w;
	int i;
	for (i = 0; i < n; i++) { w = tlen(GS(ids[i])); if (w > m) m = w; }
	return m;
}

static int open_window(void)
{
	static const int stlabels[N_STATUS] = {
		MSG_GUI_L_STATE, MSG_GUI_L_IFACE, MSG_GUI_L_ADDR, MSG_GUI_L_ENDPOINT,
		MSG_GUI_L_HANDSHAKE, MSG_GUI_L_SENT, MSG_GUI_L_RECV, MSG_GUI_L_CRYPTO };
	static const int btn2[4] = { MSG_GUI_NEW, MSG_GUI_IMPORT, MSG_GUI_EDIT, MSG_GUI_COPYKEY };
	static const int btn1[2] = { MSG_GUI_CONNECT, MSG_GUI_DISCONNECT };
	struct NewGadget ng;
	struct Gadget *g;
	struct TagItem t[16];
	UWORD fh = Scr->Font->ta_YSize;
	WORD left = Scr->WBorLeft + 6, top = Scr->WBorTop + fh + 1 + 4;
	WORD digit = tlen("0"), rowh = fh + 5, bh = fh + 6;
	WORD lw, lbw, vw, w, x2, y, bw, i, lvh, logh;

	lw = 24 * digit;
	if (2 * (maxw(btn1, 2) + 16) + 6 > lw) lw = 2 * (maxw(btn1, 2) + 16) + 6;
	lbw = maxw(stlabels, N_STATUS) + 8;
	vw = 30 * digit;
	w = lw + 10 + lbw + vw;
	bw = (w - 3 * 6) / 4;
	if (bw < maxw(btn2, 4) + 16) { bw = maxw(btn2, 4) + 16; w = 4 * bw + 3 * 6; vw = w - lw - 10 - lbw; }

	GList = NULL;
	g = CreateContextP(&GList);
	memset(&ng, 0, sizeof(ng));
	ng.ng_VisualInfo = VI;
	ng.ng_TextAttr = Scr->Font;

	/* tunnel list, with its label above */
	lvh = N_STATUS * rowh;
	ng.ng_LeftEdge = left;
	ng.ng_TopEdge = top + fh + 4;
	ng.ng_Width = lw;
	ng.ng_Height = lvh;
	ng.ng_GadgetText = (UBYTE *)GS(MSG_GUI_L_TUNNELS);
	ng.ng_Flags = PLACETEXT_ABOVE | NG_HIGHLABEL;
	ng.ng_GadgetID = G_LIST;
	t[0].ti_Tag = GTLV_Labels;      t[0].ti_Data = (ULONG)&TunList;
	t[1].ti_Tag = GTLV_ShowSelected; t[1].ti_Data = 0;
	t[2].ti_Tag = GTLV_Selected;    t[2].ti_Data = (Sel >= 0 ? (ULONG)Sel : ~0UL);
	t[3].ti_Tag = TAG_DONE;
	Gad[G_LIST] = g = CreateGadgetA(LISTVIEW_KIND, g, &ng, t);

	/* status texts */
	x2 = left + lw + 10 + lbw;
	y = ng.ng_TopEdge;
	for (i = 0; i < N_STATUS; i++) {
		ng.ng_LeftEdge = x2;
		ng.ng_TopEdge = y + i * rowh;
		ng.ng_Width = vw;
		ng.ng_Height = fh + 3;
		ng.ng_GadgetText = (UBYTE *)GS(stlabels[i]);
		ng.ng_Flags = PLACETEXT_LEFT;
		ng.ng_GadgetID = G_ST_STATE + i;
		StText[i][0] = 0;
		t[0].ti_Tag = GTTX_Text;   t[0].ti_Data = (ULONG)StText[i];
		t[1].ti_Tag = GTTX_Border; t[1].ti_Data = TRUE;
		t[2].ti_Tag = TAG_DONE;
		Gad[G_ST_STATE + i] = g = CreateGadgetA(TEXT_KIND, g, &ng, t);
	}
	{
		/* "Status" heading over the texts */
		ng.ng_LeftEdge = x2;
		ng.ng_TopEdge = y;
	}

	/* Connect / Disconnect under the list */
	y = y + lvh + 6;
	ng.ng_TopEdge = y;
	ng.ng_Height = bh;
	ng.ng_Width = (lw - 6) / 2;
	ng.ng_Flags = PLACETEXT_IN;
	for (i = 0; i < 2; i++) {
		ng.ng_LeftEdge = left + i * (ng.ng_Width + 6);
		ng.ng_GadgetText = (UBYTE *)GS(btn1[i]);
		ng.ng_GadgetID = G_CONNECT + i;
		Gad[G_CONNECT + i] = g = CreateGadgetA(BUTTON_KIND, g, &ng, NULL);
	}
	y += bh + 4;
	ng.ng_TopEdge = y;
	ng.ng_Width = bw;
	for (i = 0; i < 4; i++) {
		ng.ng_LeftEdge = left + i * (bw + 6);
		ng.ng_GadgetText = (UBYTE *)GS(btn2[i]);
		ng.ng_GadgetID = G_NEW + i;
		Gad[G_NEW + i] = g = CreateGadgetA(BUTTON_KIND, g, &ng, NULL);
	}
	y += bh + fh + 8;

	/* log */
	logh = 6 * (fh + 1) + 4;
	ng.ng_LeftEdge = left;
	ng.ng_TopEdge = y;
	ng.ng_Width = w;
	ng.ng_Height = logh;
	ng.ng_GadgetText = (UBYTE *)GS(MSG_GUI_L_LOG);
	ng.ng_Flags = PLACETEXT_ABOVE | NG_HIGHLABEL;
	ng.ng_GadgetID = G_LOG;
	t[0].ti_Tag = GTLV_Labels;   t[0].ti_Data = (ULONG)&LogList;
	t[1].ti_Tag = GTLV_ReadOnly; t[1].ti_Data = TRUE;
	t[2].ti_Tag = GTLV_Top;      t[2].ti_Data = (ULONG)(NLog ? NLog - 1 : 0);
	t[3].ti_Tag = TAG_DONE;
	Gad[G_LOG] = g = CreateGadgetA(LISTVIEW_KIND, g, &ng, t);
	if (!g) return -1;
	y += logh;

	t[0].ti_Tag = WA_Title;       t[0].ti_Data = (ULONG)"AmiWG";
	t[1].ti_Tag = WA_ScreenTitle; t[1].ti_Data = (ULONG)(AMIWG_VERSTRING + 6);
	t[2].ti_Tag = WA_InnerWidth;  t[2].ti_Data = w + 12;
	t[3].ti_Tag = WA_Height;      t[3].ti_Data = y + 6 + Scr->WBorBottom;
	t[4].ti_Tag = WA_Gadgets;     t[4].ti_Data = (ULONG)GList;
	t[5].ti_Tag = WA_IDCMP;       t[5].ti_Data = IDCMP_CLOSEWINDOW | IDCMP_REFRESHWINDOW | IDCMP_MENUPICK |
	                                             LISTVIEWIDCMP | BUTTONIDCMP;
	t[6].ti_Tag = WA_Flags;       t[6].ti_Data = WFLG_DRAGBAR | WFLG_DEPTHGADGET | WFLG_CLOSEGADGET |
	                                             WFLG_ACTIVATE | WFLG_SMART_REFRESH;
	t[7].ti_Tag = WA_PubScreen;   t[7].ti_Data = (ULONG)Scr;
	t[8].ti_Tag = WA_NewLookMenus; t[8].ti_Data = TRUE;
	t[9].ti_Tag = WA_AutoAdjust;  t[9].ti_Data = TRUE;
	t[10].ti_Tag = TAG_DONE;
	Win = OpenWindowTagList(NULL, t);
	if (!Win) return -1;
	LogPixW = w - 28;           /* minus the scroller and the frame */
	SetMenuStrip(Win, Menus);
	GT_RefreshWindow(Win, NULL);
	return 0;
}

static void close_window(void)
{
	if (Win) {
		ClearMenuStrip(Win);
		CloseWindow(Win);
		Win = NULL;
	}
	if (GList) { FreeGadgets(GList); GList = NULL; }
}

/* A once-a-second tick from timer.device (INTUITICKS only reach the
 * active window, and the status should move while the window is not). */
static struct MsgPort *TickPort;
static struct timerequest *TickReq;
static int TickPending;

static void tick_start(void)
{
	if (!TickReq) return;
	TickReq->tr_node.io_Command = TR_ADDREQUEST;
	TickReq->tr_time.tv_secs = 1;
	TickReq->tr_time.tv_micro = 0;
	SendIO(&TickReq->tr_node);
	TickPending = 1;
}

static void tick_open(void)
{
	TickPort = CreateMsgPort();
	TickReq = TickPort ? (struct timerequest *)CreateIORequest(TickPort, sizeof(*TickReq)) : NULL;
	if (TickReq && OpenDevice((STRPTR)"timer.device", UNIT_VBLANK, &TickReq->tr_node, 0)) {
		DeleteIORequest(&TickReq->tr_node);
		TickReq = NULL;
	}
	tick_start();
}

static void tick_close(void)
{
	if (TickReq) {
		if (TickPending) { AbortIO(&TickReq->tr_node); WaitIO(&TickReq->tr_node); }
		CloseDevice(&TickReq->tr_node);
		DeleteIORequest(&TickReq->tr_node);
		TickReq = NULL;
	}
	if (TickPort) { DeleteMsgPort(TickPort); TickPort = NULL; }
}

static void on_tick(void)
{
	/* tunnels brought up or down elsewhere (Shell) */
	static wgctl_tunnel act[16];
	int i, n = wgctl_list(act, 16), cnt = 0;
	for (i = 0; i < NTun; i++) cnt += Tuns[i].active;
	if (n != cnt) scan();
	show_status();
}

static void event_loop(void)
{
	int quit = 0;
	ULONG tickmask;
	tick_open();
	tickmask = TickPort ? 1UL << TickPort->mp_SigBit : 0;
	while (!quit) {
		struct IntuiMessage *m;
		ULONG sig = Wait((1UL << Win->UserPort->mp_SigBit) | tickmask | SIGBREAKF_CTRL_C);
		if (sig & SIGBREAKF_CTRL_C) break;
		if ((sig & tickmask) && TickReq && CheckIO(&TickReq->tr_node)) {
			WaitIO(&TickReq->tr_node);
			TickPending = 0;
			on_tick();
			tick_start();
		}
		while (!quit && (m = GT_GetIMsg(Win->UserPort)) != NULL) {
			ULONG cls = m->Class;
			UWORD code = m->Code;
			struct Gadget *src = (struct Gadget *)m->IAddress;
			ULONG secs = m->Seconds, micros = m->Micros;
			static ULONG lsecs, lmicros;
			static int lsel = -1;
			GT_ReplyIMsg(m);
			switch (cls) {
			case IDCMP_CLOSEWINDOW:
				quit = 1;
				break;
			case IDCMP_REFRESHWINDOW:
				GT_BeginRefresh(Win);
				GT_EndRefresh(Win, TRUE);
				break;
			case IDCMP_GADGETUP:
				switch (src->GadgetID) {
				case G_LIST:
					/* double-click: connect or disconnect */
					if ((int)code == lsel && DoubleClick(lsecs, lmicros, secs, micros)) {
						lsel = -1;
						if (Tuns[code].active) do_disconnect(); else do_connect();
						break;
					}
					lsel = code; lsecs = secs; lmicros = micros;
					Sel = code;
					show_status();
					break;
				case G_CONNECT: do_connect(); break;
				case G_DISCONNECT: do_disconnect(); break;
				case G_NEW: do_new(); break;
				case G_IMPORT: do_import(); break;
				case G_EDIT: if (Sel >= 0 && Tuns[Sel].path[0]) edit_file(Tuns[Sel].path); break;
				case G_COPYKEY: do_copykey(); break;
				}
				break;
			case IDCMP_MENUPICK:
				while (code != MENUNULL) {
					struct MenuItem *it = ItemAddress(Menus, code);
					if (!it) break;
					switch ((ULONG)GTMENUITEM_USERDATA(it)) {
					case M_ABOUT: do_about(); break;
					case M_QUIT: quit = 1; break;
					case M_CONNECT: do_connect(); break;
					case M_DISCONNECT: do_disconnect(); break;
					case M_NEW: do_new(); break;
					case M_IMPORT: do_import(); break;
					case M_EDIT: if (Sel >= 0 && Tuns[Sel].path[0]) edit_file(Tuns[Sel].path); break;
					case M_COPYKEY: do_copykey(); break;
					case M_DELETE: do_delete(); break;
					case M_RESCAN: scan(); show_status(); break;
					}
					code = it->NextSelect;
				}
				break;
			}
		}
	}
	tick_close();
}

/* ----------------------------------------------------------- tooltypes */

static void read_tooltypes(char *config, u32 csize, int *nowindow)
{
	struct DiskObject *dob;
	struct WBArg *wa;
	char *s;
	BPTR old;
	if (!IconBase || !WBStartupMsg || WBStartupMsg->sm_NumArgs < 1) return;
	wa = &WBStartupMsg->sm_ArgList[0];
	old = CurrentDir(wa->wa_Lock);
	dob = GetDiskObject((STRPTR)wa->wa_Name);
	CurrentDir(old);
	if (!dob) return;
	if ((s = (char *)FindToolType((STRPTR *)dob->do_ToolTypes, (STRPTR)"TUNNELS")) != NULL && *s)
		wg_strlcpy(TunnelDir, s, sizeof(TunnelDir));
	if ((s = (char *)FindToolType((STRPTR *)dob->do_ToolTypes, (STRPTR)"CONFIG")) != NULL && *s)
		wg_strlcpy(config, s, csize);
	if (FindToolType((STRPTR *)dob->do_ToolTypes, (STRPTR)"NOWINDOW")) *nowindow = 1;
	if (FindToolType((STRPTR *)dob->do_ToolTypes, (STRPTR)"DEBUG")) UpFlags |= WGUP_DEBUG;
	if (FindToolType((STRPTR *)dob->do_ToolTypes, (STRPTR)"NOAMISSL")) UpFlags |= WGUP_NOAMISSL;
	if (FindToolType((STRPTR *)dob->do_ToolTypes, (STRPTR)"NOROUTES")) UpFlags |= WGUP_NOROUTES;
	if (FindToolType((STRPTR *)dob->do_ToolTypes, (STRPTR)"NODNS")) UpFlags |= WGUP_NODNS;
	FreeDiskObject(dob);
}

/* Connect what the start asked for: the CONFIG tooltype and any .conf
 * icons passed along (project icons with AmiWG as default tool). Paths
 * are relative to the program's drawer / the icon's drawer. */
static int start_connects(const char *config)
{
	int fails = 0, i;
	BPTR old;
	if (config[0]) {
		old = CurrentDir(WBStartupMsg->sm_ArgList[0].wa_Lock);
		if (connect_path(config)) fails++;
		CurrentDir(old);
	}
	for (i = 1; i < WBStartupMsg->sm_NumArgs; i++) {
		struct WBArg *wa = &WBStartupMsg->sm_ArgList[i];
		if (!wa->wa_Name || !wa->wa_Name[0]) continue;      /* a drawer */
		old = CurrentDir(wa->wa_Lock);
		if (connect_path((const char *)wa->wa_Name)) fails++;
		CurrentDir(old);
	}
	return fails;
}

/* ---------------------------------------------------------------- main */

LONG gui_main(void)
{
	char config[256];
	int nowindow = 0, fails = 0, any;
	LONG rc = RETURN_OK;

	IntuitionBase = (struct IntuitionBase *)OpenLibrary((STRPTR)"intuition.library", 39);
	GfxBase = (struct GfxBase *)OpenLibrary((STRPTR)"graphics.library", 39);
	GadToolsBase = OpenLibrary((STRPTR)"gadtools.library", 39);
	IconBase = OpenLibrary((STRPTR)"icon.library", 37);
	AslBase = OpenLibrary((STRPTR)"asl.library", 38);
	if (!IntuitionBase || !GfxBase || !GadToolsBase) { rc = RETURN_FAIL; goto out; }

	NewList(&TunList);
	NewList(&LogList);
	WgOut = gui_out;
	wgctl_open();
	config[0] = 0;
	read_tooltypes(config, sizeof(config), &nowindow);
	any = config[0] || WBStartupMsg->sm_NumArgs > 1;

	if (nowindow && any) {
		/* WBStartup: connect, report only problems, quit. */
		fails = start_connects(config);
		if (fails) error_req();
		goto out;
	}

	Scr = LockPubScreen(NULL);
	if (!Scr) { rc = RETURN_FAIL; goto out; }
	VI = GetVisualInfoA(Scr, NULL);
	if (!VI || build_menus()) { rc = RETURN_FAIL; goto out; }
	scan();
	if (open_window()) { rc = RETURN_FAIL; goto out; }
	show_status();
	if (any) {
		fails = start_connects(config);
		scan();
		show_status();
		if (fails) error_req();
	}
	event_loop();

out:
	close_window();
	if (Menus) { FreeMenus(Menus); Menus = NULL; }
	if (VI) { FreeVisualInfo(VI); VI = NULL; }
	if (Scr) { UnlockPubScreen(NULL, Scr); Scr = NULL; }
	wgctl_close();
	free_log();
	if (AslBase) CloseLibrary(AslBase);
	if (IconBase) CloseLibrary(IconBase);
	if (GadToolsBase) CloseLibrary(GadToolsBase);
	if (GfxBase) CloseLibrary((struct Library *)GfxBase);
	if (IntuitionBase) CloseLibrary((struct Library *)IntuitionBase);
	return rc;
}
