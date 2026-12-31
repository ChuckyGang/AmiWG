/* Auto-generated from catalogs/AmiWG.cd by support/gencat.py. DO NOT EDIT. */
#ifndef AMIWG_STRINGS_H
#define AMIWG_STRINGS_H

/* Message ids - also the locale.library catalog string numbers. */
#define MSG_ERR_OLD_DEVICE           0
#define MSG_ERR_LOAD_DEVICE          1
#define MSG_ERR_DEVICE_DAMAGED       2
#define MSG_ERR_DEVICE_START         3
#define MSG_ERR_NO_STACK             4
#define MSG_ERR_NOT_ROADSHOW         5
#define MSG_BYTES_FMT                6
#define MSG_ERR_UP_NEEDS_FILE        7
#define MSG_ERR_CANNOT_READ          8
#define MSG_ERR_NO_MEMORY            9
#define MSG_ERR_CONF_FMT             10
#define MSG_ERR_ALREADY_UP           11
#define MSG_ERR_RESOLVE              12
#define MSG_ERR_OPEN_UNIT            13
#define MSG_ERR_DEVICE_FMT           14
#define MSG_ERR_DEVICE_REFUSED       15
#define MSG_ERR_ADD_IFACE            16
#define MSG_ERR_CONFIG_IFACE         17
#define MSG_UP_INFO                  18
#define MSG_WARN_HOST_ROUTE          19
#define MSG_WARN_NO_GATEWAY          20
#define MSG_WARN_ROUTE               21
#define MSG_IPV6_IGNORED             22
#define MSG_CONNECTED                23
#define MSG_CRYPTO_USED              24
#define MSG_NO_HANDSHAKE_YET         25
#define MSG_ERR_NOT_UP               26
#define MSG_WARN_IFACE_KEPT          27
#define MSG_IS_DOWN                  28
#define MSG_NOT_RUNNING              29
#define MSG_ST_HEAD                  30
#define MSG_ST_UP                    31
#define MSG_ST_NOSESSION             32
#define MSG_ST_OFFLINE               33
#define MSG_ST_ENDPOINT              34
#define MSG_ST_LOCALPORT             35
#define MSG_ST_HANDSHAKE             36
#define MSG_ST_NO_HANDSHAKE          37
#define MSG_ST_SENT                  38
#define MSG_ST_RECEIVED              39
#define MSG_ST_DROPPED               40
#define MSG_ST_CRYPTO                41
#define MSG_ST_LAST                  42
#define MSG_ERR_BAD_KEY              43
#define MSG_SELFTEST_RUN             44
#define MSG_SELFTEST_FAIL            45
#define MSG_SELFTEST_OK              46
#define MSG_ERR_NO_TIMER             47
#define MSG_BENCH_X25519             48
#define MSG_BENCH_AEAD               49
#define MSG_BENCH_BUILTIN            50
#define MSG_BENCH_AMISSL             51
#define MSG_BENCH_AMISSL_NOT         52
#define MSG_BENCH_BLAKE2S            53
#define MSG_USAGE_SHORT              54
#define MSG_ERR_IFACE_LONG           55
#define MSG_USAGE                    56
#define MSG_GUI_OK                   57
#define MSG_GUI_CANCEL               58
#define MSG_GUI_CONNECT              59
#define MSG_GUI_DISCONNECT           60
#define MSG_GUI_NEW                  61
#define MSG_GUI_IMPORT               62
#define MSG_GUI_EDIT                 63
#define MSG_GUI_COPYKEY              64
#define MSG_GUI_L_TUNNELS            65
#define MSG_GUI_L_LOG                66
#define MSG_GUI_L_STATE              67
#define MSG_GUI_L_IFACE              68
#define MSG_GUI_L_ADDR               69
#define MSG_GUI_L_ENDPOINT           70
#define MSG_GUI_L_HANDSHAKE          71
#define MSG_GUI_L_SENT               72
#define MSG_GUI_L_RECV               73
#define MSG_GUI_L_CRYPTO             74
#define MSG_GUI_MENU_PROJECT         75
#define MSG_GUI_MENU_ABOUT           76
#define MSG_GUI_MENU_QUIT            77
#define MSG_GUI_MENU_TUNNEL          78
#define MSG_GUI_MENU_DELETE          79
#define MSG_GUI_MENU_RESCAN          80
#define MSG_GUI_LIST_UP_FMT          81
#define MSG_GUI_ST_NOT_CONNECTED     82
#define MSG_GUI_ST_OFFLINE           83
#define MSG_GUI_ST_CONNECTED         84
#define MSG_GUI_ST_CONNECTING        85
#define MSG_GUI_IFACE_FMT            86
#define MSG_GUI_HS_AGO_FMT           87
#define MSG_GUI_HS_NONE_FMT          88
#define MSG_GUI_PKTS_FMT             89
#define MSG_GUI_FAILED               90
#define MSG_GUI_ALREADY_UP           91
#define MSG_GUI_NO_SLOT              92
#define MSG_GUI_EDIT_FAILED          93
#define MSG_GUI_NEW_TITLE            94
#define MSG_GUI_NEW_PROMPT           95
#define MSG_GUI_EXISTS_FMT           96
#define MSG_GUI_TEMPLATE             97
#define MSG_GUI_WRITE_FAILED         98
#define MSG_GUI_NEW_DONE             99
#define MSG_GUI_NEW_INFO             100
#define MSG_GUI_NO_ASL               101
#define MSG_GUI_IMPORT_TITLE         102
#define MSG_GUI_OVERWRITE_FMT        103
#define MSG_GUI_REPLACE_CANCEL       104
#define MSG_GUI_IMPORTED             105
#define MSG_GUI_NO_PRIVKEY           106
#define MSG_GUI_PUBKEY               107
#define MSG_GUI_PUBKEY_COPIED        108
#define MSG_GUI_DELETE_ACTIVE        109
#define MSG_GUI_DELETE_FMT           110
#define MSG_GUI_DELETE_CANCEL        111
#define MSG_GUI_DELETE_FAILED        112
#define MSG_GUI_DELETED              113
#define MSG_GUI_ABOUT_TITLE          114
#define MSG_GUI_ABOUT                115
#define MSG_ROUTE_EXISTS             116
#define MSG_WARN_ROUTE_MASK          117
#define MSG_WARN_ROUTE_FULL          118

#define MSG_COUNT 119

#endif /* AMIWG_STRINGS_H */

/* Built-in (English) defaults - used when no catalog is loaded, e.g.
 * on Kickstart 2.04 where locale.library is absent.  The table is
 * indexed directly by message id (ids are contiguous from 0).
 * Defined out here (past the include guard) so locale_support.c can
 * emit the one instance with DPSTRINGS_DEFINE_TABLE on a 2nd include. */
#ifdef DPSTRINGS_DEFINE_TABLE
#undef DPSTRINGS_DEFINE_TABLE
const char *const DPStringDefaults[MSG_COUNT] = {
    /*   0 MSG_ERR_OLD_DEVICE */ "An older wg.device is in memory and in use. Take every tunnel down\n(AmiWG DOWN, or Disconnect), or reboot, then try again.\n",
    /*   1 MSG_ERR_LOAD_DEVICE */ "Cannot load wg.device (no room in T: or RAM:?)\n",
    /*   2 MSG_ERR_DEVICE_DAMAGED */ "The built-in wg.device is damaged.\n",
    /*   3 MSG_ERR_DEVICE_START */ "wg.device did not start (out of memory?)\n",
    /*   4 MSG_ERR_NO_STACK */ "No bsdsocket.library: start the TCP/IP stack first.\n",
    /*   5 MSG_ERR_NOT_ROADSHOW */ "The TCP/IP stack has no interface or route API (Roadshow and AmiNetXDuo have).\nbsdsocket.library %u.%u: %s\nIf that is UAE's emulated bsdsocket, turn it off in the emulator\nand start one of those instead.\n",
    /*   6 MSG_BYTES_FMT */ "%u bytes",
    /*   7 MSG_ERR_UP_NEEDS_FILE */ "UP needs a configuration file.\n",
    /*   8 MSG_ERR_CANNOT_READ */ "Cannot read %s\n",
    /*   9 MSG_ERR_NO_MEMORY */ "Out of memory.\n",
    /*  10 MSG_ERR_CONF_FMT */ "%s: %s\n",
    /*  11 MSG_ERR_ALREADY_UP */ "%s is already up (take it down first).\n",
    /*  12 MSG_ERR_RESOLVE */ "Cannot resolve %s\n",
    /*  13 MSG_ERR_OPEN_UNIT */ "Cannot open wg.device unit %u\n",
    /*  14 MSG_ERR_DEVICE_FMT */ "wg.device: %s\n",
    /*  15 MSG_ERR_DEVICE_REFUSED */ "it refused the configuration",
    /*  16 MSG_ERR_ADD_IFACE */ "Roadshow did not add interface %s (error %d)\n",
    /*  17 MSG_ERR_CONFIG_IFACE */ "Roadshow did not configure %s (error %d)\n",
    /*  18 MSG_UP_INFO */ "%s: %s -> %s, peer %s:%u\n",
    /*  19 MSG_WARN_HOST_ROUTE */ "Warning: no host route to %s via %s (error %d)\n",
    /*  20 MSG_WARN_NO_GATEWAY */ "Warning: no default gateway found; the endpoint must be on the local network.\n",
    /*  21 MSG_WARN_ROUTE */ "Warning: route %s/%s failed (error %d)\n",
    /*  22 MSG_IPV6_IGNORED */ "(IPv6 entries in the configuration are ignored)\n",
    /*  23 MSG_CONNECTED */ "Connected: handshake with the peer completed.\n",
    /*  24 MSG_CRYPTO_USED */ "Data packets encrypted by: %s\n",
    /*  25 MSG_NO_HANDSHAKE_YET */ "No handshake yet%s%s; wg.device keeps trying in the background.\n",
    /*  26 MSG_ERR_NOT_UP */ "%s is not up.\n",
    /*  27 MSG_WARN_IFACE_KEPT */ "%s is offline; Roadshow kept the interface (error %d)\n",
    /*  28 MSG_IS_DOWN */ "%s is down.\n",
    /*  29 MSG_NOT_RUNNING */ "%s: not running\n",
    /*  30 MSG_ST_HEAD */ "%s (wg.device unit %u): %s, address %s\n",
    /*  31 MSG_ST_UP */ "up",
    /*  32 MSG_ST_NOSESSION */ "online, no session",
    /*  33 MSG_ST_OFFLINE */ "offline",
    /*  34 MSG_ST_ENDPOINT */ "  endpoint   %s:%u",
    /*  35 MSG_ST_LOCALPORT */ ", local port %u",
    /*  36 MSG_ST_HANDSHAKE */ "  handshake  %u seconds ago (%u so far)\n",
    /*  37 MSG_ST_NO_HANDSHAKE */ "  handshake  none yet (%u attempts)\n",
    /*  38 MSG_ST_SENT */ "  sent       %u packets, %s\n",
    /*  39 MSG_ST_RECEIVED */ "  received   %u packets, %s\n",
    /*  40 MSG_ST_DROPPED */ "  dropped    %u bad, %u outside AllowedIPs, %u with no read queued\n",
    /*  41 MSG_ST_CRYPTO */ "  crypto     %s\n",
    /*  42 MSG_ST_LAST */ "  last       %s\n",
    /*  43 MSG_ERR_BAD_KEY */ "Not a valid key.\n",
    /*  44 MSG_SELFTEST_RUN */ "Running the crypto and protocol self-test...\n",
    /*  45 MSG_SELFTEST_FAIL */ "FAILED: %s\n",
    /*  46 MSG_SELFTEST_OK */ "All passed.\n",
    /*  47 MSG_ERR_NO_TIMER */ "No timer.device.\n",
    /*  48 MSG_BENCH_X25519 */ "X25519 (4 per handshake): %u ms each, about %u ms per handshake\n",
    /*  49 MSG_BENCH_AEAD */ "ChaCha20-Poly1305, 1420-byte packets\n",
    /*  50 MSG_BENCH_BUILTIN */ "  built-in: %u KB/s (%u packets in %u ms)\n",
    /*  51 MSG_BENCH_AMISSL */ "  AmiSSL:   %u KB/s (%u packets in %u ms), %s\n",
    /*  52 MSG_BENCH_AMISSL_NOT */ "  AmiSSL:   not used: %s\n",
    /*  53 MSG_BENCH_BLAKE2S */ "BLAKE2s: %u KB/s\n",
    /*  54 MSG_USAGE_SHORT */ "Usage: AmiWG UP <file.conf> | DOWN | STATUS | GENKEY | PUBKEY=<key>\n",
    /*  55 MSG_ERR_IFACE_LONG */ "Interface names are at most 15 characters.\n",
    /*  56 MSG_USAGE */ "Usage: AmiWG UP <file.conf> [INTERFACE=wg0] [UNIT=0] [NOROUTES] [NODNS] [WAIT=10]\n                [DEBUG] [NOAMISSL]\n       AmiWG DOWN [INTERFACE=wg0]\n       AmiWG STATUS [INTERFACE=wg0] [UNIT=0]\n       AmiWG GENKEY\n       AmiWG PUBKEY=<private key>\n       AmiWG SELFTEST | BENCH\nStarted from Workbench, AmiWG opens its window.\n",
    /*  57 MSG_GUI_OK */ "OK",
    /*  58 MSG_GUI_CANCEL */ "Cancel",
    /*  59 MSG_GUI_CONNECT */ "Connect",
    /*  60 MSG_GUI_DISCONNECT */ "Disconnect",
    /*  61 MSG_GUI_NEW */ "New...",
    /*  62 MSG_GUI_IMPORT */ "Import...",
    /*  63 MSG_GUI_EDIT */ "Edit",
    /*  64 MSG_GUI_COPYKEY */ "Copy key",
    /*  65 MSG_GUI_L_TUNNELS */ "Tunnels",
    /*  66 MSG_GUI_L_LOG */ "Log",
    /*  67 MSG_GUI_L_STATE */ "State",
    /*  68 MSG_GUI_L_IFACE */ "Interface",
    /*  69 MSG_GUI_L_ADDR */ "Address",
    /*  70 MSG_GUI_L_ENDPOINT */ "Endpoint",
    /*  71 MSG_GUI_L_HANDSHAKE */ "Handshake",
    /*  72 MSG_GUI_L_SENT */ "Sent",
    /*  73 MSG_GUI_L_RECV */ "Received",
    /*  74 MSG_GUI_L_CRYPTO */ "Crypto",
    /*  75 MSG_GUI_MENU_PROJECT */ "Project",
    /*  76 MSG_GUI_MENU_ABOUT */ "About...",
    /*  77 MSG_GUI_MENU_QUIT */ "Quit",
    /*  78 MSG_GUI_MENU_TUNNEL */ "Tunnel",
    /*  79 MSG_GUI_MENU_DELETE */ "Delete...",
    /*  80 MSG_GUI_MENU_RESCAN */ "Rescan",
    /*  81 MSG_GUI_LIST_UP_FMT */ "%s  [%s]",
    /*  82 MSG_GUI_ST_NOT_CONNECTED */ "Not connected",
    /*  83 MSG_GUI_ST_OFFLINE */ "Offline",
    /*  84 MSG_GUI_ST_CONNECTED */ "Connected",
    /*  85 MSG_GUI_ST_CONNECTING */ "Connecting...",
    /*  86 MSG_GUI_IFACE_FMT */ "%s (unit %u)",
    /*  87 MSG_GUI_HS_AGO_FMT */ "%u seconds ago",
    /*  88 MSG_GUI_HS_NONE_FMT */ "none yet (%u attempts)",
    /*  89 MSG_GUI_PKTS_FMT */ "%u packets, %s",
    /*  90 MSG_GUI_FAILED */ "That did not work (see the log).",
    /*  91 MSG_GUI_ALREADY_UP */ "%s is already connected (%s).\n",
    /*  92 MSG_GUI_NO_SLOT */ "All 16 tunnel units are in use.\n",
    /*  93 MSG_GUI_EDIT_FAILED */ "Could not start the editor %s (set the EDITOR variable).\n",
    /*  94 MSG_GUI_NEW_TITLE */ "New tunnel",
    /*  95 MSG_GUI_NEW_PROMPT */ "Name of the new tunnel:",
    /*  96 MSG_GUI_EXISTS_FMT */ "%s already exists.",
    /*  97 MSG_GUI_TEMPLATE */ "# AmiWG tunnel. Fill in the details from your VPN server and save.\n#\n# This Amiga's public key (give it to the server):\n#   %s\n\n[Interface]\nPrivateKey = %s\nAddress = 10.0.0.2/24\n# DNS = 10.0.0.1\n\n[Peer]\n# The server's public key:\nPublicKey = \nEndpoint = vpn.example.com:51820\nAllowedIPs = 0.0.0.0/0\nPersistentKeepalive = 25\n",
    /*  98 MSG_GUI_WRITE_FAILED */ "Cannot write %s\n",
    /*  99 MSG_GUI_NEW_DONE */ "New tunnel %s. Its public key (in the clipboard):\n%s\n",
    /* 100 MSG_GUI_NEW_INFO */ "A new key pair was made. The public key for the\nserver has been copied to the clipboard:\n\n%s\n\nFill in the server's details in the editor and save.",
    /* 101 MSG_GUI_NO_ASL */ "asl.library is not available.\n",
    /* 102 MSG_GUI_IMPORT_TITLE */ "Import a WireGuard configuration",
    /* 103 MSG_GUI_OVERWRITE_FMT */ "%s already exists.\nReplace it?",
    /* 104 MSG_GUI_REPLACE_CANCEL */ "Replace|Cancel",
    /* 105 MSG_GUI_IMPORTED */ "Imported %s\n",
    /* 106 MSG_GUI_NO_PRIVKEY */ "%s has no valid PrivateKey.\n",
    /* 107 MSG_GUI_PUBKEY */ "Public key of %s:\n%s\n",
    /* 108 MSG_GUI_PUBKEY_COPIED */ "Public key of %s (copied to the clipboard):\n%s\n",
    /* 109 MSG_GUI_DELETE_ACTIVE */ "%s is connected.\nDisconnect it first.",
    /* 110 MSG_GUI_DELETE_FMT */ "Delete the tunnel %s?\nIts configuration file and keys are removed.",
    /* 111 MSG_GUI_DELETE_CANCEL */ "Delete|Cancel",
    /* 112 MSG_GUI_DELETE_FAILED */ "Cannot delete %s\n",
    /* 113 MSG_GUI_DELETED */ "Deleted %s\n",
    /* 114 MSG_GUI_ABOUT_TITLE */ "About AmiWG",
    /* 115 MSG_GUI_ABOUT */ "%s\n\nWireGuard VPN client for AmigaOS 3.x\n\nTunnels stay up when this window is closed.\n\nhttps://github.com/ChuckyGang/AmiWG\n\n\"WireGuard\" is a registered trademark of Jason A. Donenfeld.",
    /* 116 MSG_ROUTE_EXISTS */ "Route %s/%s exists already, left as it is.\n",
    /* 117 MSG_WARN_ROUTE_MASK */ "Warning: route %s/%s not added: this TCP/IP stack cannot do this netmask.\n",
    /* 118 MSG_WARN_ROUTE_FULL */ "Warning: route %s/%s not added: the route table of the TCP/IP stack is full.\n",
};
#endif /* DPSTRINGS_DEFINE_TABLE */
