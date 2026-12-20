/* What the AmiWG tool and wg.device share: the private commands used to
 * hand a tunnel configuration to a unit and to read its state. Both are
 * built from the same sources, so the structures need no versioning
 * beyond a size check. */
#ifndef WG_DEV_H
#define WG_DEV_H

#include <exec/types.h>
#include "wg_conf.h"

#define WG_DEVNAME "wg.device"

/* Private SANA-II commands (any opener, IOSana2Req, ios2_Data = struct). */
#define WGCMD_CONFIGURE 0xF0A0      /* struct WgConfigure; unit must be offline */
#define WGCMD_STATUS    0xF0A1      /* struct WgStatus */
#define WGCMD_RELEASE   0xF0A2      /* close the socket ahead of RemoveInterface */

/* Bumped whenever WgConfigure/WgStatus or the commands change: the tool
 * refuses to talk to a wg.device in memory with another value. */
#define WG_ABI 2

#define WGF_DEBUG 1                 /* log to the serial port (sushi/serial) */
#define WGF_NOAMISSL 2              /* use the built-in crypto even if AmiSSL is installed */

struct WgConfigure {
	ULONG     wc_Size;              /* sizeof(struct WgConfigure) */
	ULONG     wc_Flags;
	wg_config wc_Config;
	ULONG     wc_EndpointAddr;      /* resolved by the tool, host order */
	ULONG     wc_PeerAddr;          /* point-to-point partner shown to the stack */
	UBYTE     wc_Entropy[32];       /* seed material from the tool */
	char      wc_Error[120];        /* out: why it failed */
};

struct WgStatus {
	ULONG ws_Size;
	ULONG ws_Configured;
	ULONG ws_Online;                /* the stack has the interface up */
	ULONG ws_Up;                    /* a session with valid keys exists */
	ULONG ws_HandshakeAge;          /* seconds since the last handshake, ~0 = none yet */
	ULONG ws_Handshakes;
	ULONG ws_Attempts;
	ULONG ws_TxPackets, ws_RxPackets;
	ULONG ws_TxBytesHi, ws_TxBytesLo;
	ULONG ws_RxBytesHi, ws_RxBytesLo;
	ULONG ws_Dropped;
	ULONG ws_NotAllowed;
	ULONG ws_NoReadRequest;         /* packets lost: the stack had no read queued */
	ULONG ws_EndpointAddr;
	UWORD ws_EndpointPort;
	UWORD ws_ListenPort;
	ULONG ws_Address;
	char  ws_LastMessage[120];
	char  ws_Crypto[48];            /* who does ChaCha20-Poly1305 for data packets */
};

#endif
