/* Diagnostic-only accumulator snapshots. Reading CIR extends callback time.
 * Keep these experiments separate from protocol latency/security measurements.
 * No session keys, STS IVs or secret registers are exported.
 */
#include <string.h>
#include "nrf.h"
#include "FreeRTOS.h"
#include "task.h"
#include "cir_capture.h"
#include "dw3000/dw3000_deca_regs.h"
void dwt_readfromdevice(uint32_t,uint16_t,uint16_t,uint8_t*);
struct era_cir_record era_cir_records[ERA_CIR_RECORDS];
uint32_t era_cir_seen,era_cir_kept;
static uint8_t pending;
struct era_cir_environment era_cir_environment;
_Static_assert(sizeof(struct era_cir_header)==
#if ERA_CIR_POST_MAC
80
#else
64
#endif
,"CIR diagnostic header");
void era_cir_reset(void){
    memset(era_cir_records,0,sizeof(era_cir_records));era_cir_seen=era_cir_kept=0;pending=0;
    memset(&era_cir_environment,0,sizeof(era_cir_environment));
}
/* Read while the receiver is known to be awake. All polling is bounded and
 * volatile control registers are restored. Never call the SDK's unbounded
 * conversion loop from an idle UCI command after the MAC has slept the radio. */
#if !ERA_CIR_POST_MAC
static int bounded_sar(uint8_t mux,uint8_t *sample){
    uint32_t ldo=dwt_read_reg(LDO_CTRL_ID);
    uint32_t test=dwt_read_reg(SAR_TEST_ID);
    uint32_t ctrl=dwt_read_reg(SAR_CTRL_ID);
    dwt_write_reg(LDO_CTRL_ID,ldo|LDO_CTRL_LDO_VDDMS2_EN_BIT_MASK);
    dwt_write_reg(SAR_TEST_ID,(test&~(SAR_TEST_DIG_AUXADC_ATTN_EN_ULV_BIT_MASK|SAR_TEST_DIG_AUXADC_ATTN_SEL_ULV_BIT_MASK))|SAR_TEST_SAR_RDEN_BIT_MASK);
    dwt_write_reg(SAR_CTRL_ID,SAR_CTRL_SAR_OVR_MUX_EN_BIT_MASK|((uint32_t)mux<<SAR_CTRL_SAR_FORCE_SEL_BIT_OFFSET)|SAR_CTRL_SAR_START_BIT_MASK);
    int done=0;
    for(unsigned i=0;i<32;i++){
        if(dwt_read_reg(SAR_STATUS_ID)&SAR_STATUS_SAR_DONE_BIT_MASK){done=1;break;}
    }
    if(done)*sample=dwt_read_reg(SAR_READING_ID)&255u;
    dwt_write_reg(SAR_CTRL_ID,ctrl&~SAR_CTRL_SAR_START_BIT_MASK);
    dwt_write_reg(SAR_TEST_ID,test);dwt_write_reg(LDO_CTRL_ID,ldo);
    return done;
}
#endif
void era_cir_prepare(uint32_t tick,uint64_t sts,uint32_t event,int16_t quality,
                     uint16_t status,uint16_t reason,const dwt_cb_data_t *callback,uint8_t role){
    pending=0;era_cir_seen++;
#if ERA_CIR_FINAL_ONLY
    /* A responder receives poll then final STS in an ordinary DS-TWR round.
     * Skip its poll, which has a reply deadline. The archived event sequence
     * and timestamps allow later checking against complete exchanges.
     * Loss can disturb this alternation, so pairing is checked after capture.
     */
    if(role!=1 || (era_cir_seen&1u))return;
#endif
    if(era_cir_kept>=ERA_CIR_RECORDS)return;
    struct era_cir_record *r=&era_cir_records[era_cir_kept];
    r->header.sequence=era_cir_kept+1;r->header.tick_begin=tick;
    r->header.cycles_begin=DWT->CYCCNT;r->header.sts_timestamp=sts;
    r->header.event_sequence=event;r->header.carrier_integrator=dwt_readcarrierintegrator();
    r->header.clock_offset=dwt_readclockoffset();r->header.quality=quality;
    r->header.sts_status=status;r->header.receiver_reason=reason;
    uint32_t dgc=0;dwt_readfromdevice(DGC_DBG_ID,0,4,(uint8_t*)&dgc);
    r->header.dgc_decision=(dgc>>28)&7u;r->header.accumulator=DWT_ACC_IDX_STS0_M;
    r->header.sys_status=callback->status;r->header.sys_status_hi=callback->status_hi;
    r->header.rx_flags=callback->rx_flags;r->header.samples=ERA_CIR_SAMPLES;
    r->header.sample_offset=0;r->header.diag_bytes=sizeof(dwt_rxdiag_t);
    dwt_readdiagnostics(&r->diagnostics);
    pending=1;
}
void era_cir_finish(void){
    if(!pending)return;
    pending=0;
    struct era_cir_record *r=&era_cir_records[era_cir_kept];
#if ERA_CIR_POST_MAC
    uint8_t t[5];dwt_readrxtimestamp_sts(t);r->header.sts_before_read=0;
    for(unsigned i=0;i<5;i++)r->header.sts_before_read|=(uint64_t)t[i]<<(8*i);
    if(r->header.sts_before_read==r->header.sts_timestamp){
        r->header.read_result=dwt_readcir_48b(r->iq,DWT_ACC_IDX_STS0_M,0,ERA_CIR_SAMPLES);
    }else r->header.read_result=-10;
    dwt_readrxtimestamp_sts(t);r->header.sts_after_read=0;
    for(unsigned i=0;i<5;i++)r->header.sts_after_read|=(uint64_t)t[i]<<(8*i);
    if(r->header.sts_after_read!=r->header.sts_timestamp)r->header.read_result=-11;
    /* Deferred captures omit ADC supply changes. */
    if(!era_cir_kept)era_cir_environment.flags=8;
#else
    r->header.read_result=dwt_readcir_48b(r->iq,DWT_ACC_IDX_STS0_M,0,ERA_CIR_SAMPLES);
    if(!era_cir_kept){
        struct era_cir_environment *e=&era_cir_environment;
        e->tick_begin=(uint32_t)(__get_IPSR()?xTaskGetTickCountFromISR():xTaskGetTickCount());
        e->reference_voltage=dwt_geticrefvolt();e->reference_temperature=dwt_geticreftemp();
        int t=bounded_sar(2,&e->temperature),v=bounded_sar(1,&e->vbat);
        e->flags=2u|(t&&v?1u:4u);
        if(t)e->temperature_millicelsius=(int32_t)(1000*dwt_convertrawtemperature(e->temperature));
        if(v)e->voltage_microvolts=(uint32_t)(1000000*dwt_convertrawvoltage(e->vbat));
        e->tick_end=(uint32_t)(__get_IPSR()?xTaskGetTickCountFromISR():xTaskGetTickCount());
    }
#endif
    r->header.cycles_end=DWT->CYCCNT;
    r->header.tick_end=(uint32_t)(__get_IPSR()?xTaskGetTickCountFromISR():xTaskGetTickCount());
    __DMB();era_cir_kept++;
}

void era_cir_capture(uint32_t tick,uint64_t sts,uint32_t event,int16_t quality,
                     uint16_t status,uint16_t reason,const dwt_cb_data_t *callback,uint8_t role){
    era_cir_prepare(tick,sts,event,quality,status,reason,callback,role);era_cir_finish();
}
