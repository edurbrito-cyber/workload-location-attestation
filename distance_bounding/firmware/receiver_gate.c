#include "receiver_gate.h"

int era_rx_profile_valid(uint8_t profile,uint32_t threshold){
    return (profile==ERA_RX_BASELINE && threshold==0) ||
           (profile==ERA_RX_FAST_PEAK && threshold<=ERA_RX_MAX_THRESHOLD);
}

uint16_t era_rx_gate(uint8_t profile,uint32_t threshold,uint8_t sts_length,
                    uint8_t flags,uint16_t length,int16_t quality,
                    uint16_t status,uint16_t errors,
                    uint16_t accumulation,uint16_t first_path,
                    uint32_t f1,uint32_t f2,uint32_t f3){
    if(!era_rx_profile_valid(profile,threshold) || sts_length>2)return ERA_RX_BAD_PROFILE;
    if(profile==ERA_RX_BASELINE)return 0;
    uint16_t reason=0;
    /* SP3 no-data + CIA-done, with no CIA/STS errors. Normal data/control
     * receptions must not reach this gate or reuse their stale STS registers. */
    if(length!=0 || (flags&0x1eu)!=0x06u)reason|=ERA_RX_BAD_FLAGS;
    if(quality<=0 || status || errors)reason|=ERA_RX_BAD_QUALITY;
    if(accumulation!=(32u<<sts_length))reason|=ERA_RX_BAD_ACCUMULATION;
    if(first_path>=511u*64u)reason|=ERA_RX_BAD_FIRST_PATH;
    if((f1|f2|f3)>0x3fffffu)reason|=ERA_RX_BAD_AMPLITUDE;
    uint32_t peak=f1>f2?f1:f2;if(f3>peak)peak=f3;
    /* Strict comparison retains fractional bits, matching FAST's division
     * by four. A right shift followed by >= would change the boundary. */
    if(peak<=threshold*4u)reason|=ERA_RX_BELOW_THRESHOLD;
    return reason;
}
