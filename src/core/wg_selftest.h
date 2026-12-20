/* Known-answer crypto checks plus a complete handshake and data exchange
 * between two engines in memory. Runs the same on Linux and the Amiga,
 * so it proves the 68k build of the core. */
#ifndef WG_SELFTEST_H
#define WG_SELFTEST_H

#include "wg_types.h"

/* 0 = all passed; otherwise err names the first failure. */
int wg_selftest(char *err, u32 errsize);

#endif
