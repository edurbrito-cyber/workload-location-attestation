/* Test-only interface for the mock radios in the exported unit tests.
 * This is an authored test double, not a Qorvo header or a hardware ABI.
 * Only fields and functions exercised by those tests are declared here.
 */
#ifndef ERA_PORTABLE_RADIO_TEST_API_H
#define ERA_PORTABLE_RADIO_TEST_API_H
#include <stdint.h>
typedef enum { DWT_COMPAT_NONE = 0 } dwt_ip_sts_segment_e;
typedef struct { uint32_t stsF1, stsF2, stsF3; uint16_t stsAccumCount, stsFpIndex; } dwt_rxdiag_t;
typedef struct { uint32_t key0, key1, key2, key3; } dwt_sts_cp_key_t;
typedef struct { uint32_t iv0, iv1, iv2, iv3; } dwt_sts_cp_iv_t;
#define DWT_START_TX_DELAYED 0x02u
void dwt_readtxtimestamp(uint8_t *);
void dwt_readrxtimestamp(uint8_t *, dwt_ip_sts_segment_e);
void dwt_readrxtimestamp_sts(uint8_t *);
void dwt_readrxtimestamp_ipatov(uint8_t *);
int32_t dwt_readstsquality(int16_t *, int32_t);
int32_t dwt_readstsstatus(uint16_t *, int32_t);
void dwt_readdiagnostics(dwt_rxdiag_t *);
void dwt_configurestskey(dwt_sts_cp_key_t *);
void dwt_configurestsiv(dwt_sts_cp_iv_t *);
void dwt_configurestsloadiv(void);
void dwt_setdelayedtrxtime(uint32_t);
void dwt_forcetrxoff(void);
int16_t dwt_readclockoffset(void);
int32_t dwt_readcarrierintegrator(void);
#endif
