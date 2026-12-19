#ifndef ERA_CLOCK_BOUNDS_H
#define ERA_CLOCK_BOUNDS_H
#include <stdint.h>

/* Durations are conservatively quantised picoseconds. The caller authenticates
 * their source and establishes the radio/propagation assumptions separately. */
int era_leg_upper_ps(uint64_t round_ps, uint64_t reply_ps,
                     uint32_t round_ppm, uint32_t reply_ppm,
                     uint64_t round_allowance_ps, uint64_t reply_allowance_ps,
                     uint64_t *upper_ps);
int era_pair_upper_ps(uint64_t round_a, uint64_t reply_b,
                      uint64_t round_b, uint64_t reply_a,
                      uint32_t ppm_a, uint32_t ppm_b,
                      uint64_t allowance_ps, uint64_t *upper_ps);
int era_upper_mm(uint64_t upper_ps, uint64_t *upper_mm);
#endif
