/* Basic types and helpers for the portable core (Amiga + Linux). */
#ifndef WG_TYPES_H
#define WG_TYPES_H

typedef unsigned char      u8;
typedef unsigned short     u16;
typedef unsigned int       u32;
typedef unsigned long long u64;
typedef signed int         s32;

#ifndef NULL
#define NULL ((void *)0)
#endif

#ifdef WG_AMIGA
#include "amiga_libc.h"
#else
#include <string.h>
#endif

static inline u32 wg_le32(const u8 *p)
{
	return (u32)p[0] | ((u32)p[1] << 8) | ((u32)p[2] << 16) | ((u32)p[3] << 24);
}

static inline void wg_put_le32(u8 *p, u32 v)
{
	p[0] = (u8)v; p[1] = (u8)(v >> 8); p[2] = (u8)(v >> 16); p[3] = (u8)(v >> 24);
}

static inline void wg_put_le64(u8 *p, u64 v)
{
	wg_put_le32(p, (u32)v);
	wg_put_le32(p + 4, (u32)(v >> 32));
}

static inline u64 wg_le64(const u8 *p)
{
	return (u64)wg_le32(p) | ((u64)wg_le32(p + 4) << 32);
}

static inline u32 wg_be32(const u8 *p)
{
	return ((u32)p[0] << 24) | ((u32)p[1] << 16) | ((u32)p[2] << 8) | (u32)p[3];
}

static inline void wg_put_be32(u8 *p, u32 v)
{
	p[0] = (u8)(v >> 24); p[1] = (u8)(v >> 16); p[2] = (u8)(v >> 8); p[3] = (u8)v;
}

/* Wipe secrets; volatile so the compiler keeps the stores. */
static inline void wg_wipe(void *p, unsigned long n)
{
	volatile u8 *v = (volatile u8 *)p;
	while (n--) *v++ = 0;
}

/* Constant-time compare: 0 if equal. */
static inline int wg_memneq(const void *a, const void *b, unsigned long n)
{
	const u8 *x = (const u8 *)a, *y = (const u8 *)b;
	u8 d = 0;
	while (n--) d |= *x++ ^ *y++;
	return d != 0;
}

#endif
