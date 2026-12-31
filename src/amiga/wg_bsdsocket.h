/* Minimal bsdsocket.library bindings for the Bartman -nostdlib toolchain
 * (same approach as iSCSIMount). Calls take their base from a variable
 * named SocketBase in scope, so each task can use its own base. The
 * Roadshow extensions (interface, route and DNS API) are checked with
 * SocketBaseTagList() before use. */
#ifndef WG_BSDSOCKET_H
#define WG_BSDSOCKET_H

#include <exec/types.h>
#include <utility/tagitem.h>
#include <inline/macros.h>

#define AF_INET       2
#define AF_ROUTE      17
#define SOCK_STREAM   1
#define SOCK_DGRAM    2
#define SOCK_RAW      3
#define SOL_SOCKET    0xffff
#define SO_RCVBUF     0x1002
#define SO_SNDBUF     0x1001
#define FIONBIO       0x8004667eUL          /* _IOW('f', 126, long) */

#define B_EINTR        4
#define B_EWOULDBLOCK  35
#define B_EEXIST       17
#define B_ESRCH        3
#define B_EAFNOSUPPORT 47
#define B_ENOBUFS      55

struct in_addr { ULONG s_addr; };

struct sockaddr_in {
	UBYTE sin_len;
	UBYTE sin_family;
	UWORD sin_port;
	struct in_addr sin_addr;
	UBYTE sin_zero[8];
};

struct sockaddr {
	UBYTE sa_len;
	UBYTE sa_family;
	UBYTE sa_data[14];
};

struct hostent {
	char  *h_name;
	char **h_aliases;
	LONG   h_addrtype;
	LONG   h_length;
	char **h_addr_list;
};

struct bsd_timeval { ULONG tv_sec; ULONG tv_usec; };

typedef struct { ULONG fds_bits[2]; } bsd_fd_set;          /* FD_SETSIZE 64 */
#define BSD_FD_ZERO(s)     ((s)->fds_bits[0] = (s)->fds_bits[1] = 0)
#define BSD_FD_SET(n, s)   ((s)->fds_bits[(n) >> 5] |= 1UL << ((n) & 31))
#define BSD_FD_ISSET(n, s) ((s)->fds_bits[(n) >> 5] & (1UL << ((n) & 31)))

/* SocketBaseTagList() queries (libraries/bsdsocket.h) */
#define SBTM_GETVAL(code)       (TAG_USER | 0x0000 | (((code) & 0x3FFF) << 1) | 0)
#define SBTC_ERRNO              6
#define SBTC_HAVE_ROUTING_API   41
#define SBTC_HAVE_INTERFACE_API 47
#define SBTC_HAVE_DNS_API       54

/* Roadshow interface/route tags */
#define IFA_BASE              (TAG_USER + 1700)
#define IFA_PointToPoint      (IFA_BASE + 7)
#define IFA_RequiresInitDelay (IFA_BASE + 12)
#define IFA_NumReadRequests   (IFA_BASE + 3)
#define IFA_NumWriteRequests  (IFA_BASE + 4)
#define IFA_LimitMTU          (IFA_BASE + 16)
#define IFC_BASE              (TAG_USER + 1800)
#define IFC_Address           (IFC_BASE + 1)
#define IFC_NetMask           (IFC_BASE + 2)
#define IFC_DestinationAddress (IFC_BASE + 3)
#define IFC_State             (IFC_BASE + 8)
#define IFC_AssociatedRoute   (IFC_BASE + 12)
#define IFC_AssociatedDNS     (IFC_BASE + 13)
#define SM_Offline 0
#define SM_Online  1
#define SM_Down    2
#define SM_Up      3

/* AddRouteTagList(): addresses as text, the netmask follows from the class */
#define RTR_BASE              (TAG_USER + 1600)
#define RTA_Gateway           (RTR_BASE + 2)
#define RTA_DestinationHost   (RTR_BASE + 4)
#define RTA_DestinationNet    (RTR_BASE + 5)

/* AmiNetXDuo's NetStackControl(), a call of its own that takes any netmask
 * (include/aminetxduo/netstatus.h there). The library refuses a caller whose
 * version is not exactly its own, so a changed layout is an error and not an
 * accident. */
#define NX_MAGIC         0x414E5351UL
#define NX_VERSION       16
#define NX_REVISION      10       /* the first lib_Revision that has the call */
#define NX_CONTROL_LVO   876
#define NX_ROUTE_ADD     5
#define NX_ROUTE_DELETE  6
struct NxControl {
	ULONG nc_Magic;
	UWORD nc_Version;
	UWORD nc_Index;
	ULONG nc_Destination;
	ULONG nc_NetMask;
	ULONG nc_Gateway;
	UBYTE nc_Rest[276];       /* not used for routes, must be there */
};
#define NetStackControl(magic, op, arg, size) \
	LP4(876, LONG, NetStackControl, ULONG, (magic), d0, ULONG, (op), d1, APTR, (arg), a0, \
	    ULONG, (size), d2, , SocketBase)

/* routing socket messages (net/route.h, RTM_VERSION 3) */
#define RTM_VERSION  3
#define RTM_ADD      1
#define RTM_DELETE   2
#define RTF_UP       0x1
#define RTF_GATEWAY  0x2
#define RTF_HOST     0x4
#define RTF_STATIC   0x800
#define RTA_DST      0x1
#define RTA_GATEWAY  0x2
#define RTA_NETMASK  0x4
#define RTM_HDRLEN   74     /* sizeof(struct rt_msghdr), 2-byte aligned */

#define socket(dom, type, proto) \
	LP3(30, LONG, socket, LONG, (dom), d0, LONG, (type), d1, LONG, (proto), d2, , SocketBase)
#define bind(s, name, len) \
	LP3(36, LONG, bind, LONG, (s), d0, const struct sockaddr *, (name), a0, LONG, (len), d1, , SocketBase)
#define sendto(s, buf, len, flags, to, tolen) \
	LP6(60, LONG, sendto, LONG, (s), d0, const UBYTE *, (buf), a0, LONG, (len), d1, LONG, (flags), d2, \
	    const struct sockaddr *, (to), a1, LONG, (tolen), d3, , SocketBase)
#define send(s, buf, len, flags) \
	LP4(66, LONG, send, LONG, (s), d0, const UBYTE *, (buf), a0, LONG, (len), d1, LONG, (flags), d2, , SocketBase)
#define recvfrom(s, buf, len, flags, from, fromlen) \
	LP6(72, LONG, recvfrom, LONG, (s), d0, UBYTE *, (buf), a0, LONG, (len), d1, LONG, (flags), d2, \
	    struct sockaddr *, (from), a1, LONG *, (fromlen), a2, , SocketBase)
#define setsockopt(s, level, name, val, len) \
	LP5(90, LONG, setsockopt, LONG, (s), d0, LONG, (level), d1, LONG, (name), d2, const void *, (val), a0, \
	    LONG, (len), d3, , SocketBase)
#define IoctlSocket(s, req, arg) \
	LP3(114, LONG, IoctlSocket, LONG, (s), d0, ULONG, (req), d1, char *, (arg), a0, , SocketBase)
#define CloseSocket(s) \
	LP1(120, LONG, CloseSocket, LONG, (s), d0, , SocketBase)
#define WaitSelect(nfds, r, w, e, tv, sigs) \
	LP6(126, LONG, WaitSelect, LONG, (nfds), d0, bsd_fd_set *, (r), a0, bsd_fd_set *, (w), a1, \
	    bsd_fd_set *, (e), a2, struct bsd_timeval *, (tv), a3, ULONG *, (sigs), d1, , SocketBase)
#define Errno() \
	LP0(162, LONG, Errno, , SocketBase)
#define inet_addr(cp) \
	LP1(180, ULONG, inet_addr, const char *, (cp), a0, , SocketBase)
#define gethostbyname(name) \
	LP1(210, struct hostent *, gethostbyname, const char *, (name), a0, , SocketBase)
#define SocketBaseTagList(tags) \
	LP1(294, LONG, SocketBaseTagList, struct TagItem *, (tags), a0, , SocketBase)
#define AddRouteTagList(tags) \
	LP1(414, LONG, AddRouteTagList, struct TagItem *, (tags), a0, , SocketBase)
#define DeleteRouteTagList(tags) \
	LP1(420, LONG, DeleteRouteTagList, struct TagItem *, (tags), a0, , SocketBase)
#define FreeRouteInfo(buf) \
	LP1NR(432, FreeRouteInfo, APTR, (buf), a0, , SocketBase)
#define GetRouteInfo(af, flags) \
	LP2(438, APTR, GetRouteInfo, LONG, (af), d0, LONG, (flags), d1, , SocketBase)
#define AddInterfaceTagList(name, dev, unit, tags) \
	LP4(444, LONG, AddInterfaceTagList, STRPTR, (name), a0, STRPTR, (dev), a1, LONG, (unit), d0, \
	    struct TagItem *, (tags), a2, , SocketBase)
#define ConfigureInterfaceTagList(name, tags) \
	LP2(450, LONG, ConfigureInterfaceTagList, STRPTR, (name), a0, struct TagItem *, (tags), a1, , SocketBase)
#define AddDomainNameServer(addr) \
	LP1(516, LONG, AddDomainNameServer, STRPTR, (addr), a0, , SocketBase)
#define RemoveDomainNameServer(addr) \
	LP1(522, LONG, RemoveDomainNameServer, STRPTR, (addr), a0, , SocketBase)
#define RemoveInterface(name, force) \
	LP2(732, LONG, RemoveInterface, STRPTR, (name), a0, LONG, (force), d0, , SocketBase)

#endif
