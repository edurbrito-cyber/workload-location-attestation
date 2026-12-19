#include "qorvo_capture.h"
#include "deca_device_api.h"
#include <string.h>

#define TICK_MASK ((UINT64_C(1)<<40)-1)
#define HALF_WRAP (UINT64_C(1)<<39)

static uint64_t decode40(const uint8_t t[5]) {
    uint64_t value=0;
    for (unsigned i=0;i<5;i++) value|=((uint64_t)t[i])<<(8*i);
    return value;
}

uint64_t era_qorvo_tx_ticks(void) {
    uint8_t stamp[5];
    dwt_readtxtimestamp(stamp);
    return decode40(stamp);
}

void era_qorvo_rx_capture(struct era_rx_capture *output) {
    if (!output) return;
    uint8_t adjusted[5],sts[5],ipatov[5];
    dwt_rxdiag_t diagnostics;
    memset(output,0,sizeof(*output));
    memset(&diagnostics,0,sizeof(diagnostics));
    dwt_readrxtimestamp(adjusted,DWT_COMPAT_NONE);
    dwt_readrxtimestamp_sts(sts);
    dwt_readrxtimestamp_ipatov(ipatov);
    output->quality_result=dwt_readstsquality(&output->sts_quality,0);
    output->status_result=dwt_readstsstatus(&output->sts_status,0);
    dwt_readdiagnostics(&diagnostics);
    output->adjusted_ticks=decode40(adjusted);
    output->sts_ticks=decode40(sts);
    output->ipatov_ticks=decode40(ipatov);
    output->sts_f1=diagnostics.stsF1;
    output->sts_f2=diagnostics.stsF2;
    output->sts_f3=diagnostics.stsF3;
    output->sts_accumulation_count=diagnostics.stsAccumCount;
    output->sts_first_path_index=diagnostics.stsFpIndex;
}

int era_tick_interval(uint64_t later,uint64_t earlier,uint64_t maximum_ticks,uint64_t *difference) {
    if (!difference || later>TICK_MASK || earlier>TICK_MASK || !maximum_ticks || maximum_ticks>=HALF_WRAP)
        return 0;
    uint64_t result=(later-earlier)&TICK_MASK;
    if (!result || result>maximum_ticks) return 0;
    *difference=result;
    return 1;
}

int era_ticks_to_ps(uint64_t ticks,uint64_t *lower_ps,uint64_t *upper_ps) {
    if (!lower_ps || !upper_ps || ticks>=HALF_WRAP) return 0;
    /* 1e12 / (499.2e6 * 128) = 78125 / 4992 exactly. Conversion is nominal:
     * ppm/calibration bounds remain necessary. Product fits uint64_t here. */
    uint64_t scaled=ticks*UINT64_C(78125);
    *lower_ps=scaled/4992;
    *upper_ps=*lower_ps+(scaled%4992!=0);
    return 1;
}
