#ifndef ERA_RECEIVER_GATE_H
#define ERA_RECEIVER_GATE_H
#include <stdint.h>

/* Experimental DW3110 profile. These are register-domain checks, not a
 * calibrated attack probability or a proof of a distance upper bound.
 * FAST artifact 17295874, analyze.py:is_good_peak, uses max(F1,F2,F3)/4 > T
 * and STS first-path index < 511. Raw F values are unsigned 22-bit U2 fields.
 * The DW3110 first-path index is U9.6. Never compare it directly with 511.
 */
#define ERA_RX_BASELINE 0u
#define ERA_RX_FAST_PEAK 1u
#define ERA_RX_MAX_THRESHOLD 1048576u

enum era_rx_reason {
    ERA_RX_BAD_PROFILE=1u,
    ERA_RX_BAD_FLAGS=2u,
    ERA_RX_BAD_QUALITY=4u,
    ERA_RX_BAD_ACCUMULATION=8u,
    ERA_RX_BAD_FIRST_PATH=16u,
    ERA_RX_BELOW_THRESHOLD=32u,
    ERA_RX_BAD_AMPLITUDE=64u
};

int era_rx_profile_valid(uint8_t profile,uint32_t threshold);
uint16_t era_rx_gate(uint8_t profile,uint32_t threshold,uint8_t sts_length,
                    uint8_t rx_flags,uint16_t length,int16_t quality,
                    uint16_t sts_status,uint16_t diagnostic_errors,
                    uint16_t accumulation,uint16_t first_path,
                    uint32_t f1,uint32_t f2,uint32_t f3);
#endif
