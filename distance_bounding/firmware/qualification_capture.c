/* Read-only receiver observations. Clock estimates are diagnostics, not a
 * metrological reference and not trusted against an RF clock attacker. */
#include <string.h>
#include "deca_device_api.h"
#include "dw3000/dw3000_deca_regs.h"
#include "qualification_capture.h"
void dwt_readfromdevice(uint32_t,uint16_t,uint16_t,uint8_t*);
struct era_qual_blob era_qual;
uint32_t era_qual_seen,era_qual_kept;
_Static_assert(sizeof(struct era_qual_sample)==24,"Qualification sample wire format");
static const uint32_t addresses[ERA_QUAL_REGISTERS]={
    SYS_CFG_ID,CHAN_CTRL_ID,STS_CFG0_ID,STS_CONFIG_LO_ID,STS_CONFIG_HI_ID,
    CIA_CONF_ID,DGC_CFG_ID,DGC_CFG0_ID,DGC_CFG1_ID,
    DGC_LUT_0_CFG_ID,DGC_LUT_1_CFG_ID,DGC_LUT_2_CFG_ID,DGC_LUT_3_CFG_ID,
    DGC_LUT_4_CFG_ID,DGC_LUT_5_CFG_ID,DGC_LUT_6_CFG_ID,
    DTUNE0_ID,DTUNE3_ID,IP_CONFIG_LO_ID,TX_POWER_ID,PLL_CFG_ID,XTAL_ID,
    TX_CTRL_LO_ID,TX_CTRL_HI_ID
};
void era_qual_reset(void){memset(&era_qual,0,sizeof(era_qual));era_qual_seen=era_qual_kept=0;}
void era_qual_record(uint32_t tick,uint64_t timestamp,uint8_t rejected){
    era_qual_seen++;
    if(era_qual_kept>=ERA_QUAL_SAMPLES)return;
    if(!era_qual_kept){
        for(unsigned i=0;i<ERA_QUAL_REGISTERS;i++){
            era_qual.registers[i].address=addresses[i];
            /* Only public configuration registers. Never STS keys or IVs. */
            dwt_readfromdevice(addresses[i],0,4,(uint8_t*)&era_qual.registers[i].value);
        }
    }
    struct era_qual_sample *s=&era_qual.samples[era_qual_kept++];
    s->observation=era_qual_seen;s->tick_ms=tick;s->sts_timestamp=timestamp;
    s->carrier_integrator=dwt_readcarrierintegrator();s->clock_offset=dwt_readclockoffset();
    uint32_t dgc=0;dwt_readfromdevice(DGC_DBG_ID,0,4,(uint8_t*)&dgc);
    s->dgc_decision=(dgc>>28)&7u;s->rejected=rejected;
}
