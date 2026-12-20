#include "wg_util.h"

u32 wg_strlen(const char *s)
{
	u32 n = 0;
	while (s[n]) n++;
	return n;
}

void wg_strlcpy(char *d, const char *s, u32 size)
{
	u32 i = 0;
	if (!size) return;
	while (s[i] && i + 1 < size) { d[i] = s[i]; i++; }
	d[i] = 0;
}

void wg_strlcat(char *d, const char *s, u32 size)
{
	u32 n = wg_strlen(d);
	if (n < size) wg_strlcpy(d + n, s, size - n);
}

static int lc(int c) { return (c >= 'A' && c <= 'Z') ? c + 32 : c; }

int wg_strcasecmp(const char *a, const char *b)
{
	while (*a && lc((u8)*a) == lc((u8)*b)) { a++; b++; }
	return lc((u8)*a) - lc((u8)*b);
}

int wg_strncasecmp(const char *a, const char *b, u32 n)
{
	while (n && *a && lc((u8)*a) == lc((u8)*b)) { a++; b++; n--; }
	if (!n) return 0;
	return lc((u8)*a) - lc((u8)*b);
}

typedef struct { char *buf; u32 size, len; } outbuf;

static void put(outbuf *o, char c)
{
	if (o->len + 1 < o->size) o->buf[o->len] = c;
	o->len++;
}

int wg_vsnprintf(char *buf, u32 size, const char *fmt, va_list ap)
{
	outbuf o;
	o.buf = buf; o.size = size; o.len = 0;
	while (*fmt) {
		char tmp[12];
		int width = 0, zero = 0, n = 0, neg = 0;
		const char *s;
		u32 v, base;
		if (*fmt != '%') { put(&o, *fmt++); continue; }
		fmt++;
		if (*fmt == '0') { zero = 1; fmt++; }
		while (*fmt >= '0' && *fmt <= '9') width = width * 10 + (*fmt++ - '0');
		while (*fmt == 'l') fmt++;
		switch (*fmt) {
		case 's':
			s = va_arg(ap, const char *);
			if (!s) s = "(null)";
			n = (int)wg_strlen(s);
			while (width-- > n) put(&o, ' ');
			while (*s) put(&o, *s++);
			break;
		case 'c':
			put(&o, (char)va_arg(ap, int));
			break;
		case 'd': case 'u': case 'x': case 'X':
			if (*fmt == 'd') {
				s32 sv = va_arg(ap, s32);
				if (sv < 0) { neg = 1; v = (u32)(-sv); } else v = (u32)sv;
			} else {
				v = va_arg(ap, u32);
			}
			base = (*fmt == 'x' || *fmt == 'X') ? 16 : 10;
			do {
				u32 d = v % base;
				tmp[n++] = (char)(d < 10 ? '0' + d : (*fmt == 'X' ? 'A' : 'a') + d - 10);
				v /= base;
			} while (v);
			if (neg) {
				if (zero) { put(&o, '-'); width--; }
				else tmp[n++] = '-';
			}
			while (width-- > n) put(&o, zero ? '0' : ' ');
			while (n) put(&o, tmp[--n]);
			break;
		case '%':
			put(&o, '%');
			break;
		case 0:
			fmt--;
			break;
		default:
			put(&o, '%');
			put(&o, *fmt);
			break;
		}
		fmt++;
	}
	if (size) buf[o.len < size ? o.len : size - 1] = 0;
	return (int)o.len;
}

int wg_snprintf(char *buf, u32 size, const char *fmt, ...)
{
	va_list ap;
	int r;
	va_start(ap, fmt);
	r = wg_vsnprintf(buf, size, fmt, ap);
	va_end(ap);
	return r;
}

static int b64v(char c)
{
	if (c >= 'A' && c <= 'Z') return c - 'A';
	if (c >= 'a' && c <= 'z') return c - 'a' + 26;
	if (c >= '0' && c <= '9') return c - '0' + 52;
	if (c == '+') return 62;
	if (c == '/') return 63;
	return -1;
}

int wg_b64_decode_key(const char *s, u8 out[32])
{
	u32 acc = 0;
	int bits = 0, n = 0, i;
	for (i = 0; i < 43; i++) {
		int v = b64v(s[i]);
		if (v < 0) return -1;
		acc = (acc << 6) | (u32)v;
		bits += 6;
		if (bits >= 8) {
			bits -= 8;
			if (n < 32) out[n++] = (u8)(acc >> bits);
		}
	}
	/* The '=' pad may be missing: AmigaDOS ReadArgs ends an unquoted
	 * argument at '='. */
	{
		const char *e = s + 43;
		if (*e == '=') e++;
		if (*e && *e != ' ' && *e != '\t' && *e != '\r' && *e != '\n') return -1;
	}
	if (acc & ((1u << bits) - 1)) return -1;   /* non-canonical trailing bits */
	return n == 32 ? 0 : -1;
}

void wg_b64_encode_key(const u8 in[32], char out[45])
{
	static const char tab[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
	u32 acc = 0;
	int bits = 0, n = 0, i;
	for (i = 0; i < 32; i++) {
		acc = (acc << 8) | in[i];
		bits += 8;
		while (bits >= 6) {
			bits -= 6;
			out[n++] = tab[(acc >> bits) & 63];
		}
	}
	out[n++] = tab[(acc << (6 - bits)) & 63];
	out[n++] = '=';
	out[n] = 0;
}

int wg_parse_ip4(const char *s, u32 *addr)
{
	u32 a = 0;
	int part;
	for (part = 0; part < 4; part++) {
		u32 v = 0;
		int digits = 0;
		while (*s >= '0' && *s <= '9') {
			v = v * 10 + (u32)(*s++ - '0');
			if (++digits > 3 || v > 255) return -1;
		}
		if (!digits) return -1;
		a = (a << 8) | v;
		if (part < 3) {
			if (*s != '.') return -1;
			s++;
		}
	}
	if (*s) return -1;
	*addr = a;
	return 0;
}

void wg_fmt_ip4(char *buf, u32 size, u32 a)
{
	wg_snprintf(buf, size, "%u.%u.%u.%u", a >> 24, (a >> 16) & 255, (a >> 8) & 255, a & 255);
}
