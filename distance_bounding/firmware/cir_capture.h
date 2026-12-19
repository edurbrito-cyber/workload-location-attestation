#ifndef ERA_CIR_CAPTURE_H
#define ERA_CIR_CAPTURE_H
#include <stdint.h>
#include "deca_device_api.h"
#define ERA_CIR_SAMPLES 512u
#define ERA_CIR_RECORDS 2u
struct __attribute__((packed)) era_cir_header {
    uint32_t sequence,tick_begin,tick_end,cycles_begin,cycles_end;
    uint64_t sts_timestamp;
    uint32_t event_sequence;
    int32_t carrier_integrator;
    int16_t clock_offset,read_result;
    int16_t quality;
    uint16_t sts_status,receiver_reason;
    uint8_t dgc_decision,accumulator;
    uint32_t sys_status;
    uint16_t sys_status_hi,rx_flags;
    uint16_t samples,sample_offset,diag_bytes,reserved;
#if ERA_CIR_POST_MAC
    uint64_t sts_before_read,sts_after_read;
#endif
};
struct __attribute__((packed)) era_cir_record {
    struct era_cir_header header;
    dwt_rxdiag_t diagnostics;
    uint8_t iq[ERA_CIR_SAMPLES*6u];
};
extern struct era_cir_record era_cir_records[ERA_CIR_RECORDS];
extern uint32_t era_cir_seen,era_cir_kept;
struct era_cir_environment {
    uint32_t tick_begin,tick_end;
    uint8_t vbat,temperature,reference_voltage,reference_temperature;
    int32_t temperature_millicelsius;
    uint32_t voltage_microvolts,flags;
};
extern struct era_cir_environment era_cir_environment;
void era_cir_reset(void);
void era_cir_prepare(uint32_t,uint64_t,uint32_t,int16_t,uint16_t,uint16_t,const dwt_cb_data_t*,uint8_t);
void era_cir_finish(void);
void era_cir_capture(uint32_t,uint64_t,uint32_t,int16_t,uint16_t,uint16_t,const dwt_cb_data_t*,uint8_t);
#endif
