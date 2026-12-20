/* Runs the portable self-test natively (the Amiga build runs the same
 * code with AmiWG SELFTEST). */
#include <stdio.h>
#include "wg_selftest.h"

int main(void)
{
	char err[128];
	if (wg_selftest(err, sizeof(err))) {
		printf("selftest FAILED: %s\n", err);
		return 1;
	}
	printf("selftest: all passed\n");
	return 0;
}
