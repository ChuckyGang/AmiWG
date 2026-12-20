/* Freestanding string helpers shared by the Amiga (-nostdlib) and Linux
 * builds. */
#ifndef WG_UTIL_H
#define WG_UTIL_H

#include <stdarg.h>
#include "wg_types.h"

u32  wg_strlen(const char *s);
void wg_strlcpy(char *d, const char *s, u32 size);
void wg_strlcat(char *d, const char *s, u32 size);
int  wg_strcasecmp(const char *a, const char *b);
int  wg_strncasecmp(const char *a, const char *b, u32 n);

/* %s %d %u %x %X %c %%, with optional 0 flag, width and l (ignored). */
int  wg_vsnprintf(char *buf, u32 size, const char *fmt, va_list ap);
int  wg_snprintf(char *buf, u32 size, const char *fmt, ...);

/* Standard base64 of exactly 32 bytes (44 chars with one '=').
 * Decode returns 0 on success. */
int  wg_b64_decode_key(const char *s, u8 out[32]);
void wg_b64_encode_key(const u8 in[32], char out[45]);

/* Dotted quad to host-order address; 0 on success. */
int  wg_parse_ip4(const char *s, u32 *addr);
void wg_fmt_ip4(char *buf, u32 size, u32 addr);

#endif
