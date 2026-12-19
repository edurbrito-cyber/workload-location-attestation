#ifndef ERA_QORVO_CAPTURE_H
#define ERA_QORVO_CAPTURE_H
#include <stdint.h>

/* Capture adapter only. The caller must freeze radio state, identify the frame,
 * enforce boot/session/deadline context and validate marker/calibration meaning.
 * Call from an approved RX/TX event path before the driver reuses its buffers. */
struct era_rx_capture {
    uint64_t adjusted_ticks, sts_ticks, ipatov_ticks;
    uint32_t sts_f1, sts_f2, sts_f3;
    uint16_t sts_status, sts_accumulation_count, sts_first_path_index;
    int16_t sts_quality;
    int32_t quality_result, status_result;
};
uint64_t era_qorvo_tx_ticks(void);
void era_qorvo_rx_capture(struct era_rx_capture *output);
int era_tick_interval(uint64_t later,uint64_t earlier,uint64_t maximum_ticks,uint64_t *difference);
int era_ticks_to_ps(uint64_t ticks,uint64_t *lower_ps,uint64_t *upper_ps);
#endif
