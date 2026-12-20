/* memcmp for both the device (amiga_libc.c) and the tool (Bartman's
 * gcc8_c_support.c has the rest). */
#include "amiga_libc.h"

int memcmp(const void *a, const void *b, unsigned long n)
{
	const unsigned char *x = a, *y = b;
	while (n--) {
		if (*x != *y) return *x - *y;
		x++; y++;
	}
	return 0;
}
