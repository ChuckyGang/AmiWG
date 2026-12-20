/* Random numbers from an entropy pool: the platform mixes in whatever
 * it has (timer jitter, packet arrival times, a seed file), output is
 * ChaCha20 keystream under a key derived from the pool, and the pool is
 * stirred after every draw so earlier output cannot be recomputed. */
#ifndef WG_RAND_H
#define WG_RAND_H

#include "wg_types.h"

typedef struct { u8 pool[32]; u32 draws; } wg_rand;

void wg_rand_mix(wg_rand *r, const void *data, u32 len);
void wg_rand_bytes(wg_rand *r, u8 *out, u32 len);

#endif
