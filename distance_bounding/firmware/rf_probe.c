#include <string.h>
#include "rf_probe.h"
#include "dw3000/dw3000_deca_regs.h"

/* Compatibility SPI accessor in the pinned SDK's deca_compat.c. */
void dwt_readfromdevice(uint32_t,uint16_t,uint16_t,uint8_t*);
void __real_dwt_configurestskey(dwt_sts_cp_key_t*);
struct era_rf_probe era_rf;

int era_rf_mode_valid(uint8_t mode){return mode==0 || (ERA_RF_TEST_BUILD && mode<=4);}
void era_rf_reset(uint8_t mode){memset(&era_rf,0,sizeof(era_rf));era_rf.mode=mode;}
void era_rf_note_key(const dwt_sts_cp_key_t *key){
    era_rf.key=*key;era_rf.key_seen=1;era_rf.key_loads++;
}

void era_rf_restore(void){
    if(!era_rf.active)return;
    __real_dwt_configurestskey(&era_rf.key);
    dwt_configurestsiv(&era_rf.saved_iv);dwt_configurestsloadiv();
    dwt_sts_cp_key_t check;
    dwt_readfromdevice(STS_KEY0_ID,0,sizeof(check),(uint8_t*)&check);
    if(memcmp(&check,&era_rf.key,sizeof(check)))era_rf.restore_errors++;
    if(era_rf.advanced){dwt_setdelayedtrxtime(era_rf.original_dx);era_rf.advanced=0;}
    memset(&check,0,sizeof(check));era_rf.active=0;
}

int era_rf_before_tx(uint16_t length){
    if(era_rf.stopping && era_rf.mode)return -1;
    era_rf.tx_calls++;
    if(length)return 0;
    era_rf.sp3_calls++;
    if(!era_rf.mode || ((era_rf.mode==1 || era_rf.mode==3) && era_rf.attempted))return 0;
    if(!ERA_RF_TEST_BUILD || !era_rf.key_seen || era_rf.active)return -1;
    dwt_readfromdevice(STS_IV0_ID,0,sizeof(era_rf.saved_iv),(uint8_t*)&era_rf.saved_iv);
    dwt_sts_cp_key_t wrong=era_rf.key;wrong.key0^=1u;
    __real_dwt_configurestskey(&wrong);dwt_configurestsloadiv();
    memset(&wrong,0,sizeof(wrong));era_rf.active=1;era_rf.attempted++;
    return 1;
}

/* Caller excludes the TX-done interrupt. Stop RF before restoring any key or
 * deadline, and refuse new sends while the MAC's asynchronous stop completes. */
void era_rf_abort(void){
    era_rf.stopping=1;
    if(era_rf.active){dwt_forcetrxoff();era_rf.cancelled++;era_rf_restore();}
}

int era_rf_schedule(uint8_t mode){
    if(era_rf.mode<3)return 1;
    if(!ERA_RF_TEST_BUILD || !era_rf.active || !(mode&0x1du))return 0;
    dwt_readfromdevice(DX_TIME_ID,0,4,(uint8_t*)&era_rf.original_dx);
    /* DX_TIME contains bits 39:8 of the nominal radio time. Its low bit is
     * ignored. Subtracting 256 preserves that quantisation. */
    if(!(mode&DWT_START_TX_DELAYED) && era_rf.original_dx<256u)return 0;
    era_rf.advanced_dx=era_rf.original_dx-256u;
    dwt_setdelayedtrxtime(era_rf.advanced_dx);era_rf.advanced=1;return 1;
}
