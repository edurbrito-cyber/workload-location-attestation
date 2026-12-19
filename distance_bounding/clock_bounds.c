#include "clock_bounds.h"
#include <stddef.h>
#include <limits.h>

#define MAX_PS UINT64_C(100000000000)
#define RATE UINT64_C(1000000)

static uint64_t ceil_div(uint64_t a, uint64_t b) {
    return a / b + (a % b != 0);
}

int era_leg_upper_ps(uint64_t round_ps, uint64_t reply_ps,
                     uint32_t round_ppm, uint32_t reply_ppm,
                     uint64_t round_allowance_ps, uint64_t reply_allowance_ps,
                     uint64_t *upper_ps) {
    if (!upper_ps || !round_ps || round_ps > MAX_PS || reply_ps > MAX_PS ||
        round_ppm > 10000 || reply_ppm > 10000 ||
        round_allowance_ps > MAX_PS || reply_allowance_ps > MAX_PS)
        return 0;
    /* MAX_PS * RATE fits uint64_t, with ample room for both allowances. */
    uint64_t round_hi = ceil_div(round_ps * RATE, RATE - round_ppm)
                        + round_allowance_ps;
    uint64_t reply_lo = reply_ps * RATE / (RATE + reply_ppm);
    reply_lo = reply_lo > reply_allowance_ps ? reply_lo - reply_allowance_ps : 0;
    if (round_hi < reply_lo) return 0;
    *upper_ps = ceil_div(round_hi - reply_lo, 2);
    return 1;
}

int era_pair_upper_ps(uint64_t round_a, uint64_t reply_b,
                      uint64_t round_b, uint64_t reply_a,
                      uint32_t ppm_a, uint32_t ppm_b,
                      uint64_t allowance_ps, uint64_t *upper_ps) {
    uint64_t first, second;
    if (!upper_ps ||
        !era_leg_upper_ps(round_a,reply_b,ppm_a,ppm_b,allowance_ps,allowance_ps,&first) ||
        !era_leg_upper_ps(round_b,reply_a,ppm_b,ppm_a,allowance_ps,allowance_ps,&second))
        return 0;
    *upper_ps = first < second ? first : second;
    return 1;
}

int era_upper_mm(uint64_t upper_ps, uint64_t *upper_mm) {
    if (!upper_mm || upper_ps > 2 * MAX_PS) return 0;
    /* c = 299792458000 mm/s. Split before multiplication to avoid overflow. */
    *upper_mm = (upper_ps / UINT64_C(1000000000)) * UINT64_C(299792458)
              + ceil_div((upper_ps % UINT64_C(1000000000))*UINT64_C(299792458),
                         UINT64_C(1000000000));
    return 1;
}
