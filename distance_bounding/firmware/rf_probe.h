#ifndef ERA_RF_PROBE_H
#define ERA_RF_PROBE_H
#include <stdint.h>
#include "deca_device_api.h"
#ifndef ERA_RF_TEST_BUILD
#define ERA_RF_TEST_BUILD 0
#endif

/* Laboratory-only transmit controls. Never admissible as location evidence.
 * Modes 1/2 corrupt one/all SP3 transmissions. Modes 3/4 additionally advance
 * the scheduled transmission by 65536 nominal radio ticks, about 1.026 us.
 * Only the STS generator key changes. The MAC session key is untouched.
 * Secrets remain on the MCU, and diagnostic records expose only counters. */
struct era_rf_probe {
    dwt_sts_cp_key_t key;
    dwt_sts_cp_iv_t saved_iv;
    uint32_t key_loads,tx_calls,sp3_calls,attempted,completed,cancelled,restore_errors;
    uint32_t rx_ok,rx_error,rx_timeout;
    uint32_t original_dx,advanced_dx;
    uint8_t mode,key_seen,active,advanced,stopping;
};
extern struct era_rf_probe era_rf;
int era_rf_mode_valid(uint8_t mode);
void era_rf_reset(uint8_t mode);
void era_rf_note_key(const dwt_sts_cp_key_t *key);
int era_rf_before_tx(uint16_t length);
int era_rf_schedule(uint8_t mode);
void era_rf_restore(void);
void era_rf_abort(void);
#endif
