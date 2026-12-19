#ifndef ERA_QUALIFICATION_CAPTURE_H
#define ERA_QUALIFICATION_CAPTURE_H
#include <stdint.h>

#define ERA_QUAL_SAMPLES 32u
#define ERA_QUAL_REGISTERS 24u
struct __attribute__((packed)) era_qual_sample {
    uint32_t observation, tick_ms;
    int32_t carrier_integrator;
    int16_t clock_offset;
    uint8_t dgc_decision, rejected;
    uint64_t sts_timestamp;
};
struct __attribute__((packed)) era_qual_register {uint32_t address,value;};
struct __attribute__((packed)) era_qual_blob {
    struct era_qual_register registers[ERA_QUAL_REGISTERS];
    struct era_qual_sample samples[ERA_QUAL_SAMPLES];
};
extern struct era_qual_blob era_qual;
extern uint32_t era_qual_seen,era_qual_kept;
void era_qual_reset(void);
void era_qual_record(uint32_t,uint64_t,uint8_t);
#endif
