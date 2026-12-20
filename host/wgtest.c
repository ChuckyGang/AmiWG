/* Linux test client for the WireGuard core: runs the engine over a UDP
 * socket and talks ICMP through the tunnel, so it can be checked against
 * the kernel's WireGuard (see test/wg_kernel_test.py).
 *
 *   wgtest CONF ping ADDR COUNT [INTERVAL_MS]   echo requests, prints replies
 *   wgtest CONF serve SECONDS                   answer pings from the peer
 *   wgtest CONF stream ADDR SECONDS             ping every 100 ms for SECONDS
 *
 * Options before CONF: -s N  run the engine's clock N times faster
 *                      -v    debug log
 * Exit code 0 when every ping (or, for serve, at least one) got answered. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdarg.h>
#include <time.h>
#include <poll.h>
#include <unistd.h>
#include <fcntl.h>
#include <netdb.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/random.h>

#include "wg.h"
#include "wg_util.h"

static int sock = -1;
static int verbose;
static double clock_scale = 1.0;
static wg_dev dev;
static u32 my_addr;
static int replies, requests_answered;
static unsigned char last_tai[12];

static u64 mono_ms(void)
{
	struct timespec ts;
	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (u64)ts.tv_sec * 1000 + (u64)ts.tv_nsec / 1000000;
}

static u64 t0;
static u32 now_ms(void) { return (u32)((double)(mono_ms() - t0) * clock_scale) + 1000000u; }

static void op_send(void *ctx, const wg_endpoint *ep, const u8 *data, u32 len)
{
	struct sockaddr_in sa;
	(void)ctx;
	memset(&sa, 0, sizeof(sa));
	sa.sin_family = AF_INET;
	sa.sin_addr.s_addr = htonl(ep->addr);
	sa.sin_port = htons(ep->port);
	sendto(sock, data, len, 0, (struct sockaddr *)&sa, sizeof(sa));
}

static u16 csum(const u8 *p, u32 len)
{
	u32 s = 0;
	while (len > 1) { s += (u32)(p[0] << 8 | p[1]); p += 2; len -= 2; }
	if (len) s += (u32)p[0] << 8;
	while (s >> 16) s = (s & 0xffff) + (s >> 16);
	return (u16)~s;
}

static u32 build_icmp(u8 *b, u32 src, u32 dst, int type, u16 id, u16 seq, const u8 *payload, u32 plen)
{
	u32 tot = 20 + 8 + plen;
	u16 c;
	memset(b, 0, 28);
	b[0] = 0x45;
	b[2] = (u8)(tot >> 8); b[3] = (u8)tot;
	b[8] = 64; b[9] = 1;
	wg_put_be32(b + 12, src);
	wg_put_be32(b + 16, dst);
	c = csum(b, 20); b[10] = (u8)(c >> 8); b[11] = (u8)c;
	b[20] = (u8)type;
	b[24] = (u8)(id >> 8); b[25] = (u8)id;
	b[26] = (u8)(seq >> 8); b[27] = (u8)seq;
	memcpy(b + 28, payload, plen);
	c = csum(b + 20, 8 + plen); b[22] = (u8)(c >> 8); b[23] = (u8)c;
	return tot;
}

static void op_deliver(void *ctx, const u8 *ip, u32 len)
{
	(void)ctx;
	if (len < 28 || ip[9] != 1) return;
	if (ip[20] == 0) {                           /* echo reply */
		replies++;
		if (verbose) fprintf(stderr, "reply seq %u\n", (unsigned)(ip[26] << 8 | ip[27]));
	} else if (ip[20] == 8 && wg_be32(ip + 16) == my_addr) {   /* echo request to us */
		static u8 r[WG_MAX_INNER];
		u32 n = build_icmp(r, my_addr, wg_be32(ip + 12), 0, (u16)(ip[24] << 8 | ip[25]),
		                   (u16)(ip[26] << 8 | ip[27]), ip + 28, len - 28);
		requests_answered++;
		wg_output(&dev, r, n, now_ms());
	}
}

static void op_random(void *ctx, u8 *buf, u32 len)
{
	(void)ctx;
	if (getrandom(buf, len, 0) != (ssize_t)len) abort();
}

static void op_tai64n(void *ctx, u8 out[12])
{
	struct timespec ts;
	u64 sec;
	(void)ctx;
	clock_gettime(CLOCK_REALTIME, &ts);
	sec = 0x400000000000000aull + (u64)ts.tv_sec;
	wg_put_be32(out, (u32)(sec >> 32));
	wg_put_be32(out + 4, (u32)sec);
	wg_put_be32(out + 8, (u32)ts.tv_nsec);
	if (memcmp(out, last_tai, 12) <= 0) {       /* never go back */
		memcpy(out, last_tai, 12);
		wg_put_be32(out + 8, wg_be32(out + 8) + 1);
	}
	memcpy(last_tai, out, 12);
}

static void op_log(void *ctx, int level, const char *msg)
{
	(void)ctx;
	if (level <= WG_LOG_INFO || verbose) fprintf(stderr, "wg: %s\n", msg);
}

static int events_up;
static void op_event(void *ctx, int up) { (void)ctx; if (up) events_up++; }

static const wg_ops ops = { op_send, op_deliver, op_random, op_tai64n, op_log, op_event, NULL, NULL };

static void pump(u32 ms)
{
	u64 end = mono_ms() + ms;
	for (;;) {
		struct pollfd pf;
		u64 n = mono_ms();
		int r;
		if (n >= end) break;
		pf.fd = sock; pf.events = POLLIN; pf.revents = 0;
		r = poll(&pf, 1, (int)(end - n < 50 ? end - n : 50));
		if (r > 0) {
			u8 buf[2048];
			struct sockaddr_in from;
			socklen_t fl = sizeof(from);
			ssize_t k = recvfrom(sock, buf, sizeof(buf), 0, (struct sockaddr *)&from, &fl);
			if (k > 0) {
				wg_endpoint ep;
				ep.addr = ntohl(from.sin_addr.s_addr);
				ep.port = ntohs(from.sin_port);
				wg_input(&dev, buf, (u32)k, &ep, now_ms());
			}
		}
		wg_tick(&dev, now_ms());
	}
}

int main(int argc, char **argv)
{
	wg_config cfg;
	char err[200], *text;
	FILE *f;
	long n;
	struct sockaddr_in sa;
	struct addrinfo hints, *ai;
	int a = 1;

	while (a < argc && argv[a][0] == '-') {
		if (!strcmp(argv[a], "-v")) verbose = 1;
		else if (!strcmp(argv[a], "-s") && a + 1 < argc) clock_scale = atof(argv[++a]);
		a++;
	}
	if (argc - a < 2) {
		fprintf(stderr, "usage: wgtest [-v] [-s scale] CONF ping|serve|stream ...\n");
		return 2;
	}
	t0 = mono_ms();
	f = fopen(argv[a], "rb");
	if (!f) { perror(argv[a]); return 2; }
	text = malloc(65536);
	n = (long)fread(text, 1, 65535, f);
	fclose(f);
	if (wg_conf_parse(&cfg, text, (u32)n, err, sizeof(err))) {
		fprintf(stderr, "config: %s\n", err);
		return 2;
	}
	my_addr = cfg.address;

	sock = socket(AF_INET, SOCK_DGRAM, 0);
	memset(&sa, 0, sizeof(sa));
	sa.sin_family = AF_INET;
	sa.sin_port = htons(cfg.listen_port);
	if (bind(sock, (struct sockaddr *)&sa, sizeof(sa))) { perror("bind"); return 2; }

	if (wg_init(&dev, &cfg, &ops, NULL, now_ms())) return 2;
	memset(&hints, 0, sizeof(hints));
	hints.ai_family = AF_INET;
	hints.ai_socktype = SOCK_DGRAM;
	if (getaddrinfo(cfg.endpoint_host, NULL, &hints, &ai)) { fprintf(stderr, "cannot resolve %s\n", cfg.endpoint_host); return 2; }
	wg_set_endpoint(&dev, ntohl(((struct sockaddr_in *)ai->ai_addr)->sin_addr.s_addr), cfg.endpoint_port);
	freeaddrinfo(ai);

	if (!strcmp(argv[a + 1], "ping") && argc - a >= 4) {
		u32 dst;
		int count = atoi(argv[a + 3]), i;
		int interval = argc - a >= 5 ? atoi(argv[a + 4]) : 200;
		u8 pkt[WG_MAX_INNER], payload[56];
		if (wg_parse_ip4(argv[a + 2], &dst)) { fprintf(stderr, "bad address\n"); return 2; }
		for (i = 0; i < 56; i++) payload[i] = (u8)i;
		for (i = 0; i < count; i++) {
			u32 len = build_icmp(pkt, my_addr, dst, 8, 0x4157, (u16)i, payload, sizeof(payload));
			wg_output(&dev, pkt, len, now_ms());
			pump((u32)interval);
		}
		pump(1000);
		printf("sent %d replies %d handshakes %u attempts %u dropped %u\n", count, replies,
		       dev.st.handshakes, dev.st.handshake_attempts, dev.st.dropped);
		return replies == count ? 0 : 1;
	}
	if (!strcmp(argv[a + 1], "stream") && argc - a >= 4) {
		u32 dst;
		int secs = atoi(argv[a + 3]), i = 0;
		u64 end;
		u8 pkt[WG_MAX_INNER], payload[1000];
		if (wg_parse_ip4(argv[a + 2], &dst)) { fprintf(stderr, "bad address\n"); return 2; }
		memset(payload, 0xa5, sizeof(payload));
		end = mono_ms() + (u64)secs * 1000;
		while (mono_ms() < end) {
			u32 len = build_icmp(pkt, my_addr, dst, 8, 0x4157, (u16)i, payload, (u32)(i % 1000));
			wg_output(&dev, pkt, len, now_ms());
			i++;
			pump(100);
		}
		pump(1000);
		printf("sent %d replies %d handshakes %u attempts %u dropped %u\n", i, replies,
		       dev.st.handshakes, dev.st.handshake_attempts, dev.st.dropped);
		return replies >= i - 2 ? 0 : 1;
	}
	if (!strcmp(argv[a + 1], "serve") && argc - a >= 3) {
		pump((u32)atoi(argv[a + 2]) * 1000);
		printf("answered %d handshakes %u\n", requests_answered, dev.st.handshakes);
		return requests_answered > 0 ? 0 : 1;
	}
	fprintf(stderr, "bad command\n");
	return 2;
}
