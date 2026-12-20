#include "wg_conf.h"
#include "wg_util.h"

static int is_space(char c) { return c == ' ' || c == '\t' || c == '\r'; }

static char *trim(char *s)
{
	char *e;
	while (is_space(*s)) s++;
	e = s + wg_strlen(s);
	while (e > s && is_space(e[-1])) *--e = 0;
	return s;
}

static int parse_uint(const char *s, u32 max, u32 *out)
{
	u32 v = 0;
	if (!*s) return -1;
	while (*s >= '0' && *s <= '9') {
		v = v * 10 + (u32)(*s++ - '0');
		if (v > max) return -1;
	}
	if (*s) return -1;
	*out = v;
	return 0;
}

static u32 prefix_mask(u32 bits) { return bits ? 0xffffffffu << (32 - bits) : 0; }

/* "a.b.c.d[/n]"; 1 = parsed, 0 = IPv6 (skipped), -1 = junk. */
static int parse_cidr(char *s, u32 *addr, u32 *mask, u32 defbits)
{
	char *slash;
	u32 bits = defbits;
	s = trim(s);
	if (!*s) return -1;
	slash = s;
	while (*slash && *slash != '/') slash++;
	if (*slash) {
		*slash++ = 0;
		if (parse_uint(trim(slash), 128, &bits)) return -1;
	}
	{
		const char *p;
		for (p = s; *p; p++) if (*p == ':') return 0;
	}
	if (bits > 32) return -1;
	if (wg_parse_ip4(s, addr)) return -1;
	*mask = prefix_mask(bits);
	return 1;
}

/* Split a comma list in place, calling fn on each element. */
typedef int (*item_fn)(wg_config *c, char *item, char *err, u32 errsize);

static int each_item(wg_config *c, char *v, item_fn fn, char *err, u32 errsize)
{
	while (*v) {
		char *e = v;
		while (*e && *e != ',') e++;
		if (*e) *e++ = 0;
		v = trim(v);
		if (*v && fn(c, v, err, errsize)) return -1;
		v = e;
	}
	return 0;
}

static int add_address(wg_config *c, char *item, char *err, u32 errsize)
{
	u32 a, m;
	int r = parse_cidr(item, &a, &m, 32);
	if (r < 0) { wg_snprintf(err, errsize, "bad Address '%s'", item); return -1; }
	if (r == 0) { c->ignored_v6++; return 0; }
	if (!c->address) { c->address = a; c->netmask = m; }
	return 0;
}

static int add_allowed(wg_config *c, char *item, char *err, u32 errsize)
{
	u32 a, m;
	int r = parse_cidr(item, &a, &m, 32);
	if (r < 0) { wg_snprintf(err, errsize, "bad AllowedIPs entry '%s'", item); return -1; }
	if (r == 0) { c->ignored_v6++; return 0; }
	if (c->nallowed >= WG_MAX_ALLOWED) { wg_snprintf(err, errsize, "too many AllowedIPs (max %d)", WG_MAX_ALLOWED); return -1; }
	c->allowed[c->nallowed].net = a & m;
	c->allowed[c->nallowed].mask = m;
	c->nallowed++;
	return 0;
}

static int add_dns(wg_config *c, char *item, char *err, u32 errsize)
{
	u32 a;
	(void)err; (void)errsize;
	/* Non-addresses are search domains and IPv6 servers: not used. */
	if (wg_parse_ip4(item, &a)) return 0;
	if (c->ndns < WG_MAX_DNS) c->dns[c->ndns++] = a;
	return 0;
}

static int parse_endpoint(wg_config *c, char *v, char *err, u32 errsize)
{
	char *colon = NULL, *p;
	u32 port;
	if (*v == '[') {
		wg_snprintf(err, errsize, "IPv6 endpoints are not supported");
		return -1;
	}
	for (p = v; *p; p++) if (*p == ':') colon = p;
	if (!colon) { wg_snprintf(err, errsize, "Endpoint needs host:port"); return -1; }
	*colon = 0;
	if (parse_uint(trim(colon + 1), 65535, &port) || !port) {
		wg_snprintf(err, errsize, "bad Endpoint port");
		return -1;
	}
	v = trim(v);
	if (!*v || wg_strlen(v) >= sizeof(c->endpoint_host)) { wg_snprintf(err, errsize, "bad Endpoint host"); return -1; }
	wg_strlcpy(c->endpoint_host, v, sizeof(c->endpoint_host));
	c->endpoint_port = (u16)port;
	return 0;
}

int wg_conf_parse(wg_config *c, const char *text, u32 len, char *err, u32 errsize)
{
	enum { NONE, IFACE, PEER } sect = NONE;
	char line[512];
	u32 pos = 0;
	int lineno = 0, peers = 0, have_priv = 0, have_pub = 0;

	memset(c, 0, sizeof(*c));
	c->mtu = 1420;
	err[0] = 0;

	while (pos < len) {
		u32 n = 0;
		char *s, *eq, *key, *val;
		lineno++;
		while (pos < len && text[pos] != '\n') {
			if (n + 1 < sizeof(line)) line[n++] = text[pos];
			pos++;
		}
		pos++;
		line[n] = 0;
		for (s = line; *s; s++) if (*s == '#') { *s = 0; break; }
		s = trim(line);
		if (!*s) continue;

		if (*s == '[') {
			if (!wg_strcasecmp(s, "[Interface]")) sect = IFACE;
			else if (!wg_strcasecmp(s, "[Peer]")) {
				sect = PEER;
				if (++peers > 1) {
					wg_snprintf(err, errsize, "line %d: only one [Peer] is supported", lineno);
					return -1;
				}
			} else {
				wg_snprintf(err, errsize, "line %d: unknown section %s", lineno, s);
				return -1;
			}
			continue;
		}
		eq = s;
		while (*eq && *eq != '=') eq++;
		if (!*eq) { wg_snprintf(err, errsize, "line %d: expected Key = Value", lineno); return -1; }
		*eq = 0;
		key = trim(s);
		val = trim(eq + 1);

		if (sect == IFACE) {
			if (!wg_strcasecmp(key, "PrivateKey")) {
				if (wg_b64_decode_key(val, c->priv)) goto badkey;
				have_priv = 1;
			} else if (!wg_strcasecmp(key, "Address")) {
				if (each_item(c, val, add_address, err, errsize)) goto fail;
			} else if (!wg_strcasecmp(key, "DNS")) {
				if (each_item(c, val, add_dns, err, errsize)) goto fail;
			} else if (!wg_strcasecmp(key, "MTU")) {
				u32 v;
				if (parse_uint(val, 1500, &v) || v < 576) { wg_snprintf(err, errsize, "line %d: MTU must be 576-1500", lineno); return -1; }
				c->mtu = (u16)v;
			} else if (!wg_strcasecmp(key, "ListenPort")) {
				u32 v;
				if (parse_uint(val, 65535, &v)) goto badnum;
				c->listen_port = (u16)v;
			}
			/* Table, FwMark, PreUp/PostUp/...: Linux-only, ignored. */
		} else if (sect == PEER) {
			if (!wg_strcasecmp(key, "PublicKey")) {
				if (wg_b64_decode_key(val, c->peer_pub)) goto badkey;
				have_pub = 1;
			} else if (!wg_strcasecmp(key, "PresharedKey")) {
				if (wg_b64_decode_key(val, c->psk)) goto badkey;
				c->has_psk = 1;
			} else if (!wg_strcasecmp(key, "Endpoint")) {
				if (parse_endpoint(c, val, err, errsize)) goto fail;
			} else if (!wg_strcasecmp(key, "AllowedIPs")) {
				if (each_item(c, val, add_allowed, err, errsize)) goto fail;
			} else if (!wg_strcasecmp(key, "PersistentKeepalive")) {
				u32 v;
				if (!wg_strcasecmp(val, "off")) v = 0;
				else if (parse_uint(val, 65535, &v)) goto badnum;
				c->keepalive = (u16)v;
			}
		} else {
			wg_snprintf(err, errsize, "line %d: setting outside a section", lineno);
			return -1;
		}
		continue;
badkey:
		wg_snprintf(err, errsize, "line %d: %s is not a valid key", lineno, key);
		return -1;
badnum:
		wg_snprintf(err, errsize, "line %d: bad number for %s", lineno, key);
		return -1;
fail:
		{
			char tmp[160];
			wg_strlcpy(tmp, err, sizeof(tmp));
			wg_snprintf(err, errsize, "line %d: %s", lineno, tmp);
		}
		return -1;
	}

	if (!have_priv) { wg_snprintf(err, errsize, "no PrivateKey in [Interface]"); return -1; }
	if (!peers || !have_pub) { wg_snprintf(err, errsize, "no [Peer] with a PublicKey"); return -1; }
	if (!c->endpoint_host[0]) { wg_snprintf(err, errsize, "no Endpoint in [Peer]: the Amiga has to start the connection"); return -1; }
	if (!c->address) { wg_snprintf(err, errsize, "no IPv4 Address in [Interface]"); return -1; }
	if (!c->nallowed) { wg_snprintf(err, errsize, "no IPv4 AllowedIPs in [Peer]"); return -1; }
	return 0;
}

int wg_conf_allowed(const wg_config *c, u32 addr)
{
	int i;
	for (i = 0; i < c->nallowed; i++)
		if ((addr & c->allowed[i].mask) == c->allowed[i].net) return 1;
	return 0;
}

int wg_conf_full_tunnel(const wg_config *c)
{
	int i;
	for (i = 0; i < c->nallowed; i++)
		if (c->allowed[i].mask == 0) return 1;
	return 0;
}
