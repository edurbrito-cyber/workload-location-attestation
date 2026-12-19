/* Experimental managed measurement endpoint. No production root-of-trust claim.
 * Device credentials and ECDH secrets are generated in volatile MCU memory.
 * Debug access must be controlled separately. Public-key operations run in the
 * UCI task, never in a timed radio callback. */
#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include "nrf.h"
#include "FreeRTOS.h"
#include "task.h"
#include "HAL_crypto.h"
#include "qmalloc.h"
#include "deca_device_api.h"
#include "uci/uci_message.h"
#include "uci_backend/uci_backend_core.h"
#include "uwbmac/fira_helper.h"
#include "net/fbs_region_params.h"
#include "l1_config_getter.h"
#include "mbedtls/ecp.h"
#include "mbedtls/ecdsa.h"
#include "mbedtls/ecdh.h"
#include "mbedtls/sha256.h"
#include "mbedtls/hkdf.h"
#include "mbedtls/platform.h"
#include "authority.h"
#include "chain_core.h"
#include "receiver_gate.h"
#include "rf_probe.h"
#include "qualification_capture.h"
#if ERA_CIR_CAPTURE
#include "cir_capture.h"
#endif
#include "qplatform.h"

#define GID 10
#define MAX_EVENTS 48
#define BAD QERR_EINVAL
#define CMD UCI_MESSAGE_TYPE_COMMAND
#define RSP UCI_MESSAGE_TYPE_RESPONSE

struct __attribute__((packed)) event {
    uint32_t sequence;
    uint8_t kind, rx_flags;
    uint16_t length;
    uint32_t status;
    uint16_t status_hi, sts_status;
    uint64_t tx, adjusted, sts, ipatov;
    uint32_t f1,f2,f3;
    int16_t quality;
    uint16_t accumulation, first_path;
    uint8_t header[24];
    uint16_t reserved;
    uint32_t tick_ms;
};
_Static_assert(sizeof(struct event)==96,"Wire event layout");

static mbedtls_ecp_group group;
static mbedtls_mpi signing_private,dh_private;
static mbedtls_ecp_point signing_public,dh_public;
static uint8_t signing_bytes[65],dh_bytes[65],boot[16],context[32],peer_root[65];
static uint8_t session_key[16],key_commitment[32];
#ifndef ERA_WARM_SESSION
#define ERA_WARM_SESSION 0
#endif
#if ERA_WARM_SESSION
/* Diagnostic profile. The cached ECDH value never leaves volatile MCU memory.
 * A warm epoch requires the previous capture to have been sealed, an idle MAC,
 * the same authenticated peer and a fresh authority command. Its KDF also
 * includes the strictly increasing command sequence, preventing repeated STS
 * keys if an authority accidentally repeats a context during this boot. */
static uint8_t warm_peer[130],warm_secret[32];
static uint32_t warm_hits,cold_derivations;
static uint32_t warm_created_ms;
static int warm_valid,warm_last;
#endif
static uint32_t last_command,session_id,session_handle=UINT32_MAX;
static uint32_t key_installs,starts,discarded,hook_installs;
static uint8_t role,sts_length=1;
static uint8_t receiver_profile;
static uint32_t receiver_threshold,receiver_seen,receiver_accepted,receiver_rejected;
static int ready,failed,configured,arm_allowed,started,closed;
static int last_sign_error;
static volatile unsigned capture_armed,event_count;
static struct event events[MAX_EVENTS];
static dwt_callbacks_s original_callbacks;
static uint8_t tx_header[24];
static uint16_t tx_length;
static uint32_t antenna_delay;
static uint16_t hardware_tx_delay,hardware_rx_delay,calibration_seen;
static struct uci_message_handlers handlers;
static struct era_chain chain;
static uint8_t manifest_digest[32],observation_body[128];
static int manifest_valid,observation_valid;
static uint8_t config_bytes[768];
static unsigned config_length,config_overflow;

/* Diagnostic clocks stay separate from DW3110 propagation timestamps.
 * RTOS elapsed ticks include scheduling. DWT counts are a separate CPU-cycle
 * diagnostic and are never substituted for elapsed time across sleep. */
#ifndef ERA_RX_SUBTIMING
#define ERA_RX_SUBTIMING 0
#endif
#if ERA_RX_SUBTIMING
#define TIMING_MAX 128
#else
#define TIMING_MAX 64
#endif
struct timing_mark {uint32_t tick,cycles;};
struct timing_record {uint32_t sequence;uint16_t kind,flags;uint32_t start_tick,end_tick,start_cycles,end_cycles,event_sequence,reference;};
_Static_assert(sizeof(struct timing_record)==32,"Timing wire layout");
static struct timing_record timing_live[TIMING_MAX],timing_frozen[TIMING_MAX];
static volatile unsigned timing_count,timing_dropped;
static unsigned timing_frozen_count,timing_frozen_dropped;
static struct timing_mark last_rx_mark;
static int last_rx_valid,timing_enabled;
static uint32_t timing_ticks(void){return (uint32_t)(__get_IPSR()?xTaskGetTickCountFromISR():xTaskGetTickCount());}
static void timing_init(void){
    if(timing_enabled)return;
    CoreDebug->DEMCR|=CoreDebug_DEMCR_TRCENA_Msk;
    if(!(DWT->CTRL&DWT_CTRL_NOCYCCNT_Msk)){
        DWT->CTRL|=DWT_CTRL_CYCCNTENA_Msk;__DSB();__ISB();
        timing_enabled=(DWT->CTRL&DWT_CTRL_CYCCNTENA_Msk)!=0;
    }
}
static struct timing_mark timing_start(void){struct timing_mark m={timing_ticks(),DWT->CYCCNT};return m;}
static void timing_span(uint16_t kind,struct timing_mark start,struct timing_mark end,uint32_t reference,uint32_t event_sequence){
    uint32_t mask=__get_PRIMASK();__disable_irq();
    unsigned i=timing_count;
    if(i<TIMING_MAX){
        struct timing_record r={i+1,kind,(uint16_t)timing_enabled,start.tick,end.tick,start.cycles,end.cycles,event_sequence,reference};
        timing_live[i]=r;__DMB();timing_count=i+1;
    }else timing_dropped++;
    __set_PRIMASK(mask);
}
static void timing_end(uint16_t kind,struct timing_mark start,uint32_t reference){
    timing_span(kind,start,timing_start(),reference,event_count);
}
#if ERA_RX_SUBTIMING
static void rx_span(uint16_t kind,struct timing_mark start,struct timing_mark end,uint32_t reference){
    if(capture_armed && event_count<MAX_EVENTS)timing_span(kind,start,end,reference,event_count+1);
}
#endif

static uint32_t le32(const uint8_t *p){return (uint32_t)p[0]|((uint32_t)p[1]<<8)|((uint32_t)p[2]<<16)|((uint32_t)p[3]<<24);}
static void put32(uint8_t *p,uint32_t v){for(unsigned i=0;i<4;i++)p[i]=(uint8_t)(v>>(i*8));}
static uint64_t stamp40(const uint8_t *p){uint64_t v=0;for(unsigned i=0;i<5;i++)v|=((uint64_t)p[i])<<(8*i);return v;}
static uint32_t now_ms(void){return (uint32_t)xTaskGetTickCount()*portTICK_PERIOD_MS;}
static void *allocate_zero(size_t n,size_t s){if(s && n>SIZE_MAX/s)return NULL;void*p=qmalloc(n*s);if(p)memset(p,0,n*s);return p;}
static int random_bytes(void *unused,unsigned char *out,size_t n){(void)unused;return crypto_get_random_vector(out,n)==QERR_SUCCESS?0:-1;}
static void sha(const void *p,size_t n,uint8_t out[32]){mbedtls_sha256_ret(p,n,out,0);}

/* Endpoint signing remains available after a ranging session is deinitialised.
 * The SDK otherwise shuts down its shared Nordic RNG with the radio stack. */
enum qerr __real_crypto_deinit(void);
enum qerr __wrap_crypto_deinit(void){return ready?QERR_SUCCESS:__real_crypto_deinit();}

static int init_keys(void){
    if(ready)return 0;
    if(failed)return -1;
    failed=1;
    if(crypto_init()!=QERR_SUCCESS)return -1;
    mbedtls_platform_set_calloc_free(allocate_zero,qfree);
    mbedtls_ecp_group_init(&group);mbedtls_mpi_init(&signing_private);mbedtls_mpi_init(&dh_private);
    mbedtls_ecp_point_init(&signing_public);mbedtls_ecp_point_init(&dh_public);
    size_t n=0;
    if(mbedtls_ecp_group_load(&group,MBEDTLS_ECP_DP_SECP256R1) ||
       mbedtls_ecp_gen_keypair(&group,&signing_private,&signing_public,random_bytes,NULL) ||
       mbedtls_ecp_gen_keypair(&group,&dh_private,&dh_public,random_bytes,NULL) ||
       mbedtls_ecp_point_write_binary(&group,&signing_public,MBEDTLS_ECP_PF_UNCOMPRESSED,&n,signing_bytes,65) || n!=65 ||
       mbedtls_ecp_point_write_binary(&group,&dh_public,MBEDTLS_ECP_PF_UNCOMPRESSED,&n,dh_bytes,65) || n!=65 ||
       random_bytes(NULL,boot,16))return -1;
    ready=1;failed=0;return 0;
}

static int sign_digest(const uint8_t digest[32],uint8_t signature[64]){
    mbedtls_mpi r,s;mbedtls_mpi_init(&r);mbedtls_mpi_init(&s);
    int result=mbedtls_ecdsa_sign(&group,&r,&s,&signing_private,digest,32,random_bytes,NULL);
    if(!result)result=mbedtls_mpi_write_binary(&r,signature,32);
    if(!result)result=mbedtls_mpi_write_binary(&s,signature+32,32);
    mbedtls_mpi_free(&r);mbedtls_mpi_free(&s);last_sign_error=result;return result;
}

static int verify_authority(const char *domain,const uint8_t *data,size_t n,const uint8_t signature[64]){
    uint8_t digest[32];mbedtls_sha256_context hash;
    mbedtls_sha256_init(&hash);mbedtls_sha256_starts_ret(&hash,0);
    mbedtls_sha256_update_ret(&hash,(const uint8_t*)domain,strlen(domain));
    mbedtls_sha256_update_ret(&hash,boot,16);mbedtls_sha256_update_ret(&hash,data,n);
    mbedtls_sha256_finish_ret(&hash,digest);mbedtls_sha256_free(&hash);
    mbedtls_ecp_point pub;mbedtls_ecp_point_init(&pub);
    mbedtls_mpi r,s;mbedtls_mpi_init(&r);mbedtls_mpi_init(&s);
    int result=mbedtls_ecp_point_read_binary(&group,&pub,era_authority_public,65);
    if(!result)result=mbedtls_ecp_check_pubkey(&group,&pub);
    if(!result)result=mbedtls_mpi_read_binary(&r,signature,32);
    if(!result)result=mbedtls_mpi_read_binary(&s,signature+32,32);
    if(!result)result=mbedtls_ecdsa_verify(&group,digest,32,&pub,&r,&s);
    mbedtls_mpi_free(&r);mbedtls_mpi_free(&s);mbedtls_ecp_point_free(&pub);return result;
}
static int verify_peer(const uint8_t public[65],const uint8_t*data,size_t n,const uint8_t signature[64]){
    uint8_t digest[32];sha(data,n,digest);
    mbedtls_ecp_point pub;mbedtls_ecp_point_init(&pub);mbedtls_mpi r,s;mbedtls_mpi_init(&r);mbedtls_mpi_init(&s);
    int q=mbedtls_ecp_point_read_binary(&group,&pub,public,65);
    if(!q)q=mbedtls_ecp_check_pubkey(&group,&pub);
    if(!q)q=mbedtls_mpi_read_binary(&r,signature,32);
    if(!q)q=mbedtls_mpi_read_binary(&s,signature+32,32);
    if(!q)q=mbedtls_ecdsa_verify(&group,digest,32,&pub,&r,&s);
    mbedtls_ecp_point_free(&pub);mbedtls_mpi_free(&r);mbedtls_mpi_free(&s);return q;
}

static void freeze(void){uint32_t mask=__get_PRIMASK();__disable_irq();capture_armed=0;__set_PRIMASK(mask);}
static void append_event(struct event *e){
    if(!capture_armed)return;
    unsigned index=event_count;
    if(index>=MAX_EVENTS){discarded++;return;}
    e->sequence=index+1;events[index]=*e;__DMB();event_count=index+1;
}
static void read_event(const dwt_cb_data_t *d,unsigned kind,struct event *e){
#if ERA_RX_SUBTIMING
    struct timing_mark read_began=timing_start();
#endif
    memset(e,0,sizeof(*e));
    e->kind=kind;e->rx_flags=d->rx_flags;e->status=d->status;e->status_hi=d->status_hi;
    e->tick_ms=(uint32_t)xTaskGetTickCountFromISR()*portTICK_PERIOD_MS;
    uint8_t t[5];
    if(kind==1){dwt_readtxtimestamp(t);e->tx=stamp40(t);e->length=tx_length;memcpy(e->header,tx_header,24);
        e->f1=antenna_delay;e->f2=hardware_tx_delay;e->f3=hardware_rx_delay;e->quality=calibration_seen;
        if(era_rf.active)e->reserved|=0x8000u;
        if(era_rf.active && era_rf.advanced){
            e->reserved|=0x4000u;e->adjusted=(uint64_t)era_rf.original_dx<<8;
            e->sts=(uint64_t)era_rf.advanced_dx<<8;e->ipatov=65536u;
        }
    }
    if(kind==2 || kind==3){
        e->length=d->datalength;dwt_readrxtimestamp(t,DWT_COMPAT_NONE);e->adjusted=stamp40(t);
        dwt_readrxtimestamp_sts(t);e->sts=stamp40(t);dwt_readrxtimestamp_ipatov(t);e->ipatov=stamp40(t);
#if ERA_RX_SUBTIMING
        struct timing_mark stamps_ready=timing_start();
#endif
        int16_t quality=0;uint16_t status=0;
        int qr=dwt_readstsquality(&quality,0),sr=dwt_readstsstatus(&status,0);
        e->quality=quality;e->sts_status=status;e->reserved=(qr<0?1:0)|(sr<0?2:0);
        dwt_rxdiag_t diag;memset(&diag,0,sizeof(diag));dwt_readdiagnostics(&diag);
        e->f1=diag.stsF1;e->f2=diag.stsF2;e->f3=diag.stsF3;
        e->accumulation=diag.stsAccumCount;e->first_path=diag.stsFpIndex;
#if ERA_RX_SUBTIMING
        struct timing_mark diagnostics_ready=timing_start();
        if(kind==2 && (!d->datalength || (d->rx_flags&DWT_CB_DATA_RX_FLAG_ND))){
            rx_span(8,read_began,stamps_ready,0);
            rx_span(9,stamps_ready,diagnostics_ready,0);
        }
#endif
        if(kind==3)e->reserved|=0x40; /* Error-path diagnostic snapshot, may be stale. */
        if(kind==2 && e->length)dwt_readrxdata(e->header,e->length<24?e->length:24,0);
    }
}
static void record_event(const dwt_cb_data_t *d,unsigned kind){
    if(!capture_armed)return;
    struct event e;read_event(d,kind,&e);append_event(&e);
}
static void tx_done(const dwt_cb_data_t *d){
    record_event(d,1);
#if ERA_CIR_POST_MAC
    /* All messages of this ordinary responder exchange are now on air.
     * Preserve its last STS accumulator before the MAC may sleep the radio. */
    if(capture_armed && role==1 && tx_length==49)era_cir_finish();
#endif
    if(era_rf.active){era_rf.completed++;era_rf_restore();}
    if(original_callbacks.cbTxDone)original_callbacks.cbTxDone(d);
}
static void rx_ok(const dwt_cb_data_t *d){
    struct timing_mark began=timing_start();
    if(configured)era_rf.rx_ok++;
    /* Enforce independently of capture capacity. A full log cannot disable
     * receiver rejection. Only no-data SP3 packets carry the ranging STS. */
    if(configured && (!d->datalength || (d->rx_flags&DWT_CB_DATA_RX_FLAG_ND))){
        struct event e;read_event(d,2,&e);
#if ERA_RX_SUBTIMING
        struct timing_mark gate_began=timing_start();
#endif
        uint16_t reason=era_rx_gate(receiver_profile,receiver_threshold,sts_length,
            e.rx_flags,e.length,e.quality,e.sts_status,e.reserved,
            e.accumulation,e.first_path,e.f1,e.f2,e.f3);
#if ERA_RX_SUBTIMING
        struct timing_mark gate_ready=timing_start();
        rx_span(10,gate_began,gate_ready,reason);
        struct timing_mark qualification_began=timing_start();
#endif
        receiver_seen++;
        if(capture_armed)era_qual_record(e.tick_ms,e.sts,reason!=0);
#if ERA_RX_SUBTIMING
        struct timing_mark qualification_ready=timing_start();
        rx_span(11,qualification_began,qualification_ready,reason);
#endif
#if ERA_CIR_CAPTURE
#if ERA_CIR_POST_MAC
        if(capture_armed)era_cir_prepare(e.tick_ms,e.sts,event_count+1,e.quality,e.sts_status,reason,d,role);
#else
        if(capture_armed)era_cir_capture(e.tick_ms,e.sts,event_count+1,e.quality,e.sts_status,reason,d,role);
#endif
#endif
        if(reason){
#if ERA_RX_SUBTIMING
            struct timing_mark append_began=timing_start();
            uint32_t target_event=event_count+1;int keep_timing=capture_armed && event_count<MAX_EVENTS;
#endif
            receiver_rejected++;e.kind=6;e.reserved|=reason<<8;append_event(&e);
#if ERA_RX_SUBTIMING
            if(keep_timing)timing_span(12,append_began,timing_start(),reason,target_event);
#endif
            timing_end(1,began,reason);
            /* Deliver an ordinary receive-error event to the MAC. Never
             * forward this timestamp through its successful RX callback. */
            dwt_cb_data_t rejected=*d;
            rejected.rx_flags|=DWT_CB_DATA_RX_FLAG_CER|DWT_CB_DATA_RX_FLAG_CPER;
            rejected.status&=~((uint32_t)DWT_INT_RXFCG_BIT_MASK|(uint32_t)DWT_INT_RXFR_BIT_MASK);
            rejected.status|=DWT_INT_CIAERR_BIT_MASK|DWT_INT_CPERR_BIT_MASK;
            if(original_callbacks.cbRxErr)original_callbacks.cbRxErr(&rejected);
            return;
        }
#if ERA_RX_SUBTIMING
        struct timing_mark append_began=timing_start();
        uint32_t target_event=event_count+1;int keep_timing=capture_armed && event_count<MAX_EVENTS;
#endif
        receiver_accepted++;append_event(&e);
#if ERA_RX_SUBTIMING
        if(keep_timing)timing_span(12,append_began,timing_start(),0,target_event);
#endif
        last_rx_mark=began;last_rx_valid=1;
    }else record_event(d,2);
    timing_end(1,began,0);
    if(original_callbacks.cbRxOk)original_callbacks.cbRxOk(d);

}
static void rx_error(const dwt_cb_data_t *d){if(configured)era_rf.rx_error++;record_event(d,3);if(original_callbacks.cbRxErr)original_callbacks.cbRxErr(d);}
static void rx_timeout(const dwt_cb_data_t *d){if(configured)era_rf.rx_timeout++;record_event(d,4);if(original_callbacks.cbRxTo)original_callbacks.cbRxTo(d);}

void __real_dwt_configurestskey(dwt_sts_cp_key_t*);
void __wrap_dwt_configurestskey(dwt_sts_cp_key_t *key){era_rf_note_key(key);__real_dwt_configurestskey(key);}
int32_t __real_dwt_starttx(uint8_t);
int32_t __wrap_dwt_starttx(uint8_t mode){
    if(configured && era_rf.stopping && era_rf.mode)return DWT_ERROR;
    int injected=configured?era_rf_before_tx(tx_length):0;
    if(injected<0){era_rf.cancelled++;return DWT_ERROR;}
    if(injected>0 && !era_rf_schedule(mode)){era_rf.cancelled++;era_rf_restore();return DWT_ERROR;}
    int32_t result=__real_dwt_starttx(mode);
    if(result!=DWT_SUCCESS && era_rf.active){era_rf.cancelled++;era_rf_restore();}
    return result;
}

void __real_dwt_setcallbacks(dwt_callbacks_s *);
void __wrap_dwt_setcallbacks(dwt_callbacks_s *callbacks){
    if(!callbacks){memset(&original_callbacks,0,sizeof(original_callbacks));__real_dwt_setcallbacks(callbacks);return;}
    original_callbacks=*callbacks;dwt_callbacks_s wrapped=*callbacks;
    wrapped.cbTxDone=tx_done;wrapped.cbRxOk=rx_ok;wrapped.cbRxErr=rx_error;wrapped.cbRxTo=rx_timeout;
    hook_installs++;__real_dwt_setcallbacks(&wrapped);
}
int32_t __real_dwt_writetxdata(uint16_t,uint8_t*,uint16_t);
int32_t __wrap_dwt_writetxdata(uint16_t n,uint8_t *p,uint16_t offset){
    if(offset<24){unsigned copy=n;if(copy>24-offset)copy=24-offset;memcpy(tx_header+offset,p,copy);}
    return __real_dwt_writetxdata(n,p,offset);
}
void __real_dwt_writetxfctrl(uint16_t,uint16_t,uint8_t);
void __wrap_dwt_writetxfctrl(uint16_t n,uint16_t offset,uint8_t ranging){tx_length=n;if(!n)memset(tx_header,0,24);__real_dwt_writetxfctrl(n,offset,ranging);}
void __real_dwt_configciadiag(uint8_t);
void __wrap_dwt_configciadiag(uint8_t mask){__real_dwt_configciadiag(configured?(mask|1):mask);}
enum qerr __real_l1_config_read_ant_delay(uint8_t,uint8_t,uint32_t*);
enum qerr __wrap_l1_config_read_ant_delay(uint8_t antenna,uint8_t channel,uint32_t*delay){
    enum qerr q=__real_l1_config_read_ant_delay(antenna,channel,delay);
    if(q==QERR_SUCCESS && antenna==0 && channel==1){antenna_delay=*delay;calibration_seen|=1;}
    return q;
}
void __real_dwt_settxantennadelay(uint16_t);
void __wrap_dwt_settxantennadelay(uint16_t delay){hardware_tx_delay=delay;calibration_seen|=2;__real_dwt_settxantennadelay(delay);}
void __real_dwt_setrxantennadelay(uint16_t);
void __wrap_dwt_setrxantennadelay(uint16_t delay){hardware_rx_delay=delay;calibration_seen|=4;__real_dwt_setrxantennadelay(delay);}

/* Preserve the stack's ranging outcome separately from pre-authentication PHY
 * callbacks. A signed RX timestamp alone does not establish MAC acceptance. */
void __real_uci_send_message(struct uci*,uint16_t,struct uci_blk*);
void __wrap_uci_send_message(struct uci*u,uint16_t id,struct uci_blk*p){
    if(capture_armed && id==UCI_MT_GID_OID(UCI_MESSAGE_TYPE_NOTIFICATION,2,0)){
        struct event e;memset(&e,0,sizeof(e));e.kind=5;
        e.tick_ms=(uint32_t)xTaskGetTickCount()*portTICK_PERIOD_MS;
        struct uci_message_parser parser=UCI_MESSAGE_PARSER_INITIALIZER(p);
        e.length=p->total_len;
        unsigned n=e.length<74?e.length:74;
        if(uci_message_get(&parser,(uint8_t*)&e.tx,n)!=n)e.reserved|=4;
        if(e.length>74)e.reserved|=8;
        uint32_t mask=__get_PRIMASK();__disable_irq();
        if(capture_armed){unsigned index=event_count;
            if(index<MAX_EVENTS){e.sequence=index+1;events[index]=e;__DMB();event_count=index+1;}
            else discarded++;
        }
        __set_PRIMASK(mask);
    }
    __real_uci_send_message(u,id,p);
}

enum qerr __real_fira_helper_init_session(struct fira_context*,uint32_t,enum quwbs_fbs_session_type,struct fbs_session_init_rsp*);
enum qerr __wrap_fira_helper_init_session(struct fira_context*c,uint32_t id,enum quwbs_fbs_session_type type,struct fbs_session_init_rsp *r){
    if(!configured || id!=session_id || started)return BAD;
    enum qerr q=__real_fira_helper_init_session(c,id,type,r);
    if(q==QERR_SUCCESS && r->status_code==0)session_handle=r->session_handle;return q;
}
enum qerr __real_fira_helper_set_session_key(struct fira_context*,uint32_t,const void*,uint8_t);
enum qerr __wrap_fira_helper_set_session_key(struct fira_context*c,uint32_t h,const void*k,uint8_t n){
    (void)k;(void)n;if(!configured || h!=session_handle || started)return BAD;
    key_installs++;return __real_fira_helper_set_session_key(c,h,session_key,16);
}
enum qerr __real_fira_helper_set_session_sts_config(struct fira_context*,uint32_t,uint8_t);
enum qerr __wrap_fira_helper_set_session_sts_config(struct fira_context*c,uint32_t h,uint8_t mode){
    (void)mode;if(!configured || h!=session_handle || started)return BAD;
    return __real_fira_helper_set_session_sts_config(c,h,FBS_STS_MODE_PROVISIONED);
}
enum qerr __real_fira_helper_start_session(struct fira_context*,uint32_t);
enum qerr __wrap_fira_helper_start_session(struct fira_context*c,uint32_t h){
    if(!configured || !arm_allowed || started || closed || h!=session_handle ||
       (chain.active && !era_chain_live(&chain,now_ms())))return BAD;
    if(__real_fira_helper_set_session_sts_config(c,h,FBS_STS_MODE_PROVISIONED)!=QERR_SUCCESS ||
       fira_helper_set_session_sts_length(c,h,sts_length)!=QERR_SUCCESS ||
       fira_helper_set_session_rframe_config(c,h,3)!=QERR_SUCCESS ||
       fira_helper_set_session_ranging_round_usage(c,h,2)!=QERR_SUCCESS ||
       fira_helper_set_session_channel_number(c,h,9)!=QERR_SUCCESS ||
       fira_helper_set_session_device_type(c,h,role==0?1:0)!=QERR_SUCCESS ||
       fira_helper_set_session_device_role(c,h,role==0?1:0)!=QERR_SUCCESS ||
       __real_fira_helper_set_session_key(c,h,session_key,16)!=QERR_SUCCESS)return BAD;
    dwt_configciadiag(1);
    key_installs++;event_count=0;discarded=0;capture_armed=1;starts++;
    enum qerr q=__real_fira_helper_start_session(c,h);
    if(q==QERR_SUCCESS)started=1;else freeze();return q;
}
enum qerr __real_fira_helper_stop_session(struct fira_context*,uint32_t);
enum qerr __wrap_fira_helper_stop_session(struct fira_context*c,uint32_t h){
    if(h==session_handle)freeze();
    if(ERA_RF_TEST_BUILD && era_rf.mode)era_rf.stopping=1;
    /* Let the MAC retire its own scheduled work before forcibly cancelling
     * any residual hardware TX. Its timer/job state must close first. */
    enum qerr q=__real_fira_helper_stop_session(c,h);
    if(ERA_RF_TEST_BUILD && era_rf.mode){
        /* SPI completion uses its own interrupt. Exclude only the UWB IRQ
         * while stopping the radio and restoring the test key/deadline. */
        if(qplatform_uwb_interrupt_disable()!=QERR_SUCCESS)return BAD;
        era_rf_abort();
        if(qplatform_uwb_interrupt_enable()!=QERR_SUCCESS)return BAD;
    }
    if(h==session_handle)closed=q==QERR_SUCCESS;
    return q;
}

static enum qerr command(struct uci*,uint16_t,const struct uci_blk*,void*);
void __real_uci_packet_recv(struct uci*,struct uci_blk*);
void __wrap_uci_packet_recv(struct uci *u,struct uci_blk*p){
    if(p->len>=2){unsigned gid=p->data[0]&15,mt=p->data[0]>>5;
        unsigned oid=p->data[1]&63;
        /* The measurement control plane must retain failure evidence even if
         * the vendor ranging backend enters its global error state. */
        if(mt==CMD && gid==GID && !(p->data[0]&16) && p->len>=4 && p->len==4+p->data[3]){
            struct uci_blk payload=*p;payload.next=NULL;payload.data=p->data+4;
            payload.len=p->len-4;payload.total_len=payload.len;
            command(u,UCI_MT_GID_OID(CMD,GID,oid),&payload,NULL);uci_blk_free_all(u,p);return;
        }
        /* No standard configuration getter can expose the internally derived
         * session key. This small lab profile accepts unsegmented commands. */
        if(mt==CMD && ((p->data[0]&16) ||
           (gid==0 && oid!=0 && oid!=2 && oid!=3 && oid!=5 && oid!=8) ||
           (gid==1 && oid!=0 && oid!=1 && oid!=3 && oid!=5 && oid!=6) ||
           (gid==2 && oid!=0 && oid!=1 && oid!=3))){
            uci_send_status(u,UCI_GID_OID(gid,oid),UCI_STATUS_REJECTED);uci_blk_free_all(u,p);return;
        }
        if(mt==CMD && gid==1 && (p->data[1]&63)==0 && p->len>=9 && p->data[8]!=0){
            uci_send_status(u,UCI_GID_OID(gid,0),UCI_STATUS_REJECTED);uci_blk_free_all(u,p);return;
        }
        if(mt==CMD && gid!=0 && gid!=1 && gid!=2 && gid!=GID){
            uci_send_status(u,UCI_GID_OID(gid,p->data[1]&63),UCI_STATUS_REJECTED);uci_blk_free_all(u,p);return;
        }
        if(mt==CMD && gid==1 && started && !closed){
            uci_send_status(u,UCI_GID_OID(gid,p->data[1]&63),UCI_STATUS_REJECTED);uci_blk_free_all(u,p);return;
        }
        if(mt==CMD && gid==1 && oid==3 && configured){
            unsigned n=p->len;
            if(n+2>sizeof(config_bytes)-config_length)config_overflow=1;
            else {config_bytes[config_length++]=n;config_bytes[config_length++]=n>>8;
                  memcpy(config_bytes+config_length,p->data,n);config_length+=n;}
        }
    }
    __real_uci_packet_recv(u,p);
}

static void reply(struct uci*u,unsigned opcode,uint8_t status,const uint8_t*data,size_t n){
    struct uci_message_builder b=UCI_MESSAGE_BUILDER_INITIALIZER(u);
    uci_message_put_8bit(&b,status);if(n)uci_message_put(&b,data,n);
    if(uci_message_validate_builder(&b)==UCI_STATUS_OK)uci_send_message(u,UCI_MT_GID_OID(RSP,GID,opcode),b.message);
}

static enum qerr command(struct uci*u,uint16_t id,const struct uci_blk*p,void*unused){
    (void)unused;unsigned opcode=id&63;uint8_t data[242];
    size_t n=p->total_len;if(n>sizeof(data)){reply(u,opcode,4,NULL,0);return QERR_SUCCESS;}
    struct uci_message_parser parser=UCI_MESSAGE_PARSER_INITIALIZER(p);
    if(uci_message_get(&parser,data,n)!=n){reply(u,opcode,1,NULL,0);return QERR_SUCCESS;}
    if(opcode==4 && n==0){
        uint8_t h[40]={0};put32(h,ready);put32(h+4,failed);put32(h+8,xPortGetFreeHeapSize());
        put32(h+12,(uint32_t)last_sign_error);put32(h+16,event_count);put32(h+20,discarded);
        put32(h+24,session_handle);put32(h+28,hook_installs);put32(h+32,starts);put32(h+36,started|(closed<<1));
        reply(u,opcode,0,h,sizeof(h));return QERR_SUCCESS;
    }
    timing_init();
    if(init_keys()){reply(u,opcode,0x10,NULL,0);return QERR_SUCCESS;}
    if(opcode==16 && n==16){
        if(capture_armed || (started && !closed)){reply(u,opcode,1,NULL,0);return QERR_SUCCESS;}
        uint32_t mask=__get_PRIMASK();__disable_irq();
        timing_frozen_count=timing_count;timing_frozen_dropped=timing_dropped;
        memcpy(timing_frozen,timing_live,timing_frozen_count*sizeof(struct timing_record));__set_PRIMASK(mask);
        uint8_t body[168]={0},out[232],hash[32];memcpy(body,"ERL1",4);memcpy(body+4,boot,16);
        memcpy(body+20,context,32);memcpy(body+52,(const void*)0x10000060,8);memcpy(body+60,era_build_id,8);memcpy(body+68,data,16);
        body[84]=timing_frozen_count;body[86]=sizeof(struct timing_record);
        put32(body+88,configTICK_RATE_HZ);put32(body+92,SystemCoreClock);put32(body+96,timing_frozen_dropped);put32(body+100,timing_enabled);
        memcpy(body+104,manifest_digest,32);
        sha(timing_frozen,timing_frozen_count*sizeof(struct timing_record),body+136);
        sha(body,sizeof(body),hash);memcpy(out,body,sizeof(body));
        if(sign_digest(hash,out+168)){reply(u,opcode,1,NULL,0);return QERR_SUCCESS;}
        reply(u,opcode,0,out,sizeof(out));return QERR_SUCCESS;
    }
    if(opcode==17 && n==3){
        unsigned offset=data[0]|((unsigned)data[1]<<8),length=data[2];
        if(length>192 || offset+length>timing_frozen_count*sizeof(struct timing_record)){
            reply(u,opcode,1,NULL,0);return QERR_SUCCESS;}
        reply(u,opcode,0,(const uint8_t*)timing_frozen+offset,length);return QERR_SUCCESS;
    }
    if(opcode==6 && n==233){
        uint32_t sequence=le32(data+161);
        if((started && !closed) || sequence<=last_command || verify_authority("ERA-BEGIN1",data,169,data+169) ||
           !era_chain_begin(&chain,data,signing_bytes,now_ms(),sha)){
            reply(u,opcode,1,NULL,0);return QERR_SUCCESS;
        }
        last_command=sequence;configured=0;arm_allowed=0;manifest_valid=0;observation_valid=0;
        reply(u,opcode,0,chain.head,32);return QERR_SUCCESS;
    }
    if(opcode==7 && n==128){
        uint8_t ok=era_chain_live(&chain,now_ms()) && era_chain_roster(&chain,data,signing_bytes,sha);
        reply(u,opcode,ok?0:1,NULL,0);return QERR_SUCCESS;
    }
    if(opcode==8 && n==214){
        if(chain.is_responder || verify_peer(chain.responder,data,150,data+150) ||
           !era_chain_advance(&chain,data,now_ms(),sha)){
            reply(u,opcode,1,NULL,0);return QERR_SUCCESS;
        }
        reply(u,opcode,0,chain.head,32);return QERR_SUCCESS;
    }
    if(opcode==9 && n==0){
        struct timing_mark began=timing_start();
        if(!configured || !manifest_valid || !era_chain_live(&chain,now_ms()) ||
           !chain.enrolled || chain.index>=4 || chain.is_responder || chain.index!=chain.own_index){
            reply(u,opcode,1,NULL,0);return QERR_SUCCESS;
        }
        if(!observation_valid){
            memset(observation_body,0,128);memcpy(observation_body,"ERO1",4);memcpy(observation_body+4,boot,16);
            observation_body[20]=chain.index;memcpy(observation_body+21,context,32);memcpy(observation_body+53,manifest_digest,32);
            observation_body[85]=(started && closed && !config_overflow)?0:2;
            observation_body[86]=config_length;observation_body[87]=config_length>>8;
            put32(observation_body+88,discarded);put32(observation_body+92,now_ms());
            sha(config_bytes,config_length,observation_body+96);
            uint8_t digest[32];sha(observation_body,128,digest);
            if(!era_chain_observed(&chain,digest,now_ms())){reply(u,opcode,1,NULL,0);return QERR_SUCCESS;}
            observation_valid=1;
        }
        uint8_t out[192],digest[32];memcpy(out,observation_body,128);sha(out,128,digest);
        if(sign_digest(digest,out+128)){reply(u,opcode,1,NULL,0);return QERR_SUCCESS;}
        timing_end(3,began,le32(digest));
        if(last_rx_valid)timing_end(7,last_rx_mark,le32(digest));
        reply(u,opcode,0,out,192);return QERR_SUCCESS;
    }
    if(opcode==10 && n==192){
        struct timing_mark began=timing_start();
        uint8_t step[32],digest[32];
        if(!chain.is_responder || !manifest_valid || !configured || !closed ||
           !era_chain_step(&chain,step,sha) || memcmp(data,"ERO1",4) || data[20]!=chain.index ||
           memcmp(data+21,step,32) || memcmp(context,step,32) || data[85]>2 ||
           verify_peer(peer_root,data,128,data+128)){
            reply(u,opcode,1,NULL,0);return QERR_SUCCESS;
        }
        uint8_t out[214];memcpy(out,"ERR1",4);memcpy(out+4,boot,16);out[20]=chain.index;memcpy(out+21,context,32);
        sha(data,128,out+53);memcpy(out+85,manifest_digest,32);sha(config_bytes,config_length,out+117);out[149]=data[85]||config_overflow||!started?2:0;
        sha(out,150,digest);
        if(sign_digest(digest,out+150) || !era_chain_observed(&chain,manifest_digest,now_ms()) ||
           !era_chain_advance(&chain,out,now_ms(),sha)){
            reply(u,opcode,1,NULL,0);return QERR_SUCCESS;
        }
        configured=0;arm_allowed=0;started=0;closed=0;
        timing_end(4,began,le32(digest));
        reply(u,opcode,0,out,214);return QERR_SUCCESS;
    }
    if(opcode==11 && n==16){
        uint8_t out[186],digest[32];memset(out,0,sizeof(out));memcpy(out,"ERH1",4);memcpy(out+4,boot,16);
        memcpy(out+20,chain.context,32);memcpy(out+52,chain.head,32);out[84]=chain.index;
        out[85]=chain.active|(chain.enrolled<<1)|(era_chain_live(&chain,now_ms())<<2);
        put32(out+86,(uint32_t)(now_ms()-chain.began_ms));memcpy(out+90,data,16);memcpy(out+106,era_build_id,8);
        put32(out+114,last_command);put32(out+118,chain.ttl_ms);sha(out,122,digest);
        if(sign_digest(digest,out+122)){reply(u,opcode,1,NULL,0);return QERR_SUCCESS;}
        reply(u,opcode,0,out,sizeof(out));return QERR_SUCCESS;
    }
    if(opcode==13 && n==0){uint8_t length[2]={config_length,config_length>>8};reply(u,opcode,0,length,2);return QERR_SUCCESS;}
    if(opcode==13 && n==3){
        unsigned offset=data[0]|((unsigned)data[1]<<8),length=data[2];
        if(capture_armed || length>192 || offset+length>config_length){reply(u,opcode,1,NULL,0);return QERR_SUCCESS;}
        reply(u,opcode,0,config_bytes+offset,length);return QERR_SUCCESS;
    }
#if ERA_CIR_CAPTURE
    if(opcode==20 && n==16){
        if(capture_armed){reply(u,opcode,1,NULL,0);return QERR_SUCCESS;}
        uint8_t body[112]={0},out[176],digest[32];
        memcpy(body,"ERV1",4);memcpy(body+4,boot,16);memcpy(body+20,context,32);
        memcpy(body+52,(const void*)0x10000060,8);memcpy(body+60,era_build_id,8);
        put32(body+68,session_id);memcpy(body+72,data,16);
        put32(body+88,era_cir_environment.tick_begin);
        body[92]=era_cir_environment.vbat;body[93]=era_cir_environment.temperature;
        body[94]=era_cir_environment.reference_voltage;body[95]=era_cir_environment.reference_temperature;
        put32(body+96,era_cir_environment.tick_end);put32(body+100,(uint32_t)era_cir_environment.temperature_millicelsius);
        put32(body+104,era_cir_environment.voltage_microvolts);put32(body+108,era_cir_environment.flags);
        sha(body,sizeof(body),digest);
        if(sign_digest(digest,out+112)){reply(u,opcode,1,NULL,0);return QERR_SUCCESS;}
        memcpy(out,body,sizeof(body));reply(u,opcode,0,out,sizeof(out));return QERR_SUCCESS;
    }
    if(opcode==18 && n==16){
        freeze();
        uint8_t body[144]={0},signature[64],digest[32];
        memcpy(body,"ERC1",4);memcpy(body+4,boot,16);memcpy(body+20,context,32);
        memcpy(body+52,(const void*)0x10000060,8);memcpy(body+60,era_build_id,8);
        put32(body+68,session_id);memcpy(body+72,data,16);
        put32(body+88,era_cir_seen);put32(body+92,era_cir_kept);
        put32(body+96,sizeof(struct era_cir_record));put32(body+100,sizeof(dwt_rxdiag_t));
        put32(body+104,ERA_CIR_SAMPLES);put32(body+108,6);
        sha(era_cir_records,era_cir_kept*sizeof(struct era_cir_record),body+112);
        sha(body,sizeof(body),digest);
        if(sign_digest(digest,signature)){reply(u,opcode,1,NULL,0);return QERR_SUCCESS;}
        uint8_t out[208];memcpy(out,body,sizeof(body));memcpy(out+144,signature,64);
        reply(u,opcode,0,out,sizeof(out));return QERR_SUCCESS;
    }
    if(opcode==19 && n==3){
        unsigned offset=data[0]|((unsigned)data[1]<<8),length=data[2];
        unsigned size=era_cir_kept*sizeof(struct era_cir_record);
        if(capture_armed || length>192 || offset+length>size){reply(u,opcode,1,NULL,0);return QERR_SUCCESS;}
        reply(u,opcode,0,(const uint8_t*)era_cir_records+offset,length);return QERR_SUCCESS;
    }
#endif
    if(opcode==14 && n==16){
        freeze();
        uint8_t body[144]={0},signature[64],digest[32];
        memcpy(body,"ERQ1",4);memcpy(body+4,boot,16);memcpy(body+20,context,32);
        memcpy(body+52,(const void*)0x10000060,8);memcpy(body+60,era_build_id,8);
        put32(body+68,session_id);memcpy(body+72,data,16);
        body[88]=receiver_profile;body[89]=sts_length;put32(body+92,receiver_threshold);
        put32(body+96,era_qual_seen);put32(body+100,era_qual_kept);
        put32(body+104,era_qual_seen-era_qual_kept);
        body[108]=ERA_QUAL_REGISTERS;body[110]=sizeof(struct era_qual_sample);
        unsigned size=ERA_QUAL_REGISTERS*sizeof(struct era_qual_register)+era_qual_kept*sizeof(struct era_qual_sample);
        sha(&era_qual,size,body+112);sha(body,sizeof(body),digest);
        if(sign_digest(digest,signature)){reply(u,opcode,1,NULL,0);return QERR_SUCCESS;}
        uint8_t out[208];memcpy(out,body,sizeof(body));memcpy(out+sizeof(body),signature,64);
        reply(u,opcode,0,out,sizeof(out));return QERR_SUCCESS;
    }
    if(opcode==15 && n==3){
        unsigned offset=data[0]|((unsigned)data[1]<<8),length=data[2];
        unsigned size=ERA_QUAL_REGISTERS*sizeof(struct era_qual_register)+era_qual_kept*sizeof(struct era_qual_sample);
        if(capture_armed || length>192 || offset+length>size){reply(u,opcode,1,NULL,0);return QERR_SUCCESS;}
        reply(u,opcode,0,(const uint8_t*)&era_qual+offset,length);return QERR_SUCCESS;
    }
    if(opcode==0 && n==16){
        uint8_t body[246],hash[32];memcpy(body,"ERA1",4);memcpy(body+4,boot,16);
        memcpy(body+20,(const void*)0x10000060,8);memcpy(body+28,signing_bytes,65);memcpy(body+93,dh_bytes,65);
        memcpy(body+158,era_build_id,8);memcpy(body+166,data,16);sha(body,182,hash);
        if(sign_digest(hash,body+182)){reply(u,opcode,1,NULL,0);return QERR_SUCCESS;}
        reply(u,opcode,0,body,sizeof(body));return QERR_SUCCESS;
    }
    if((opcode==1 || (ERA_WARM_SESSION && opcode==22)) && n==242){
        struct timing_mark began=timing_start();
        uint32_t sequence=le32(data+167);
        int warm=opcode==22;
        if((started && !closed)||sequence<=last_command || data[162]>1 || data[171]>2 ||
           (chain.active && (configured || data[171]!=2 || !era_chain_setup(&chain,data,data+32,data[162],now_ms(),sha))) ||
           !era_rx_profile_valid(data[176],le32(data+172)) || !era_rf_mode_valid(data[177]) ||
           (chain.active && (ERA_RF_TEST_BUILD || data[177])) ||
           !memcmp(data+32,signing_bytes,65) || verify_authority(warm?"ERA-WARM1":"ERA-SETUP1",data,178,data+178)){
            reply(u,opcode,1,NULL,0);return QERR_SUCCESS;
        }
#if ERA_WARM_SESSION
        if(chain.active || (warm && (!warm_valid || !started || !closed || !manifest_valid ||
            (uint32_t)(now_ms()-warm_created_ms)>300000u ||
            session_handle==UINT32_MAX || memcmp(data+32,warm_peer,130) ||
            !memcmp(data,context,32) || data[162]!=role || le32(data+163)!=session_id ||
            data[171]!=sts_length || data[176]!=receiver_profile ||
            le32(data+172)!=receiver_threshold || data[177]))){
            reply(u,opcode,1,NULL,0);return QERR_SUCCESS;
        }
#endif
        mbedtls_ecp_point peer;mbedtls_ecp_point_init(&peer);mbedtls_mpi secret;mbedtls_mpi_init(&secret);
        uint8_t raw[32],info[146+4*ERA_WARM_SESSION];memcpy(info,"ERA-RADIO1",10);
        int r=0;
#if ERA_WARM_SESSION
        if(warm)memcpy(raw,warm_secret,32);
        else
#endif
        {
            r=mbedtls_ecp_point_read_binary(&group,&peer,data+97,65);
            if(!r)r=mbedtls_ecp_check_pubkey(&group,&peer);
            if(!r)r=mbedtls_ecdh_compute_shared(&group,&secret,&peer,&dh_private,random_bytes,NULL);
            if(!r)r=mbedtls_mpi_write_binary(&secret,raw,32);
        }
        unsigned own_first=data[162]==0;
        memcpy(info+10,own_first?signing_bytes:data+32,65);memcpy(info+75,own_first?data+32:signing_bytes,65);
        memcpy(info+140,data+163,4);info[144]=data[171];info[145]=1;
#if ERA_WARM_SESSION
        put32(info+146,sequence);
#endif
        if(!r)r=mbedtls_hkdf(mbedtls_md_info_from_type(MBEDTLS_MD_SHA256),data,32,raw,32,info,sizeof(info),session_key,16);
#if ERA_WARM_SESSION
        if(!r){
            if(!warm){memcpy(warm_peer,data+32,130);memcpy(warm_secret,raw,32);warm_valid=1;warm_created_ms=now_ms();cold_derivations++;}
            else warm_hits++;
            warm_last=warm;
        }
#endif
        mbedtls_ecp_point_free(&peer);mbedtls_mpi_free(&secret);memset(raw,0,sizeof(raw));
        if(r){reply(u,opcode,1,NULL,0);return QERR_SUCCESS;}
        freeze();memcpy(context,data,32);memcpy(peer_root,data+32,65);role=data[162];session_id=le32(data+163);
        last_command=sequence;sts_length=data[171];configured=1;arm_allowed=0;started=0;closed=0;
        receiver_threshold=le32(data+172);receiver_profile=data[176];
        receiver_seen=0;receiver_accepted=0;receiver_rejected=0;
        era_rf_reset(data[177]);
        era_qual_reset();
#if ERA_CIR_CAPTURE
        era_cir_reset();
#endif
        if(!warm)session_handle=UINT32_MAX;
        key_installs=0;starts=0;event_count=0;discarded=0;
        manifest_valid=0;observation_valid=0;config_length=0;config_overflow=0;
        timing_count=0;timing_dropped=0;last_rx_valid=0;
        uint8_t key_input[52];memcpy(key_input,"ERAK",4);memcpy(key_input+4,context,32);memcpy(key_input+36,session_key,16);sha(key_input,52,key_commitment);memset(key_input,0,52);
        uint8_t body[148],hash[32];memcpy(body,boot,16);memcpy(body+16,context,32);put32(body+48,last_command);
        memcpy(body+52,key_commitment,32);sha(body,84,hash);
        if(sign_digest(hash,body+84)){configured=0;reply(u,opcode,1,NULL,0);return QERR_SUCCESS;}
        timing_end(5,began,le32(hash));
        reply(u,opcode,0,body,sizeof(body));return QERR_SUCCESS;
    }
#if ERA_WARM_SESSION
    if(opcode==21 && n==16){
        uint8_t body[136]={0},signature[64];
        memcpy(body,"ERW1",4);memcpy(body+4,boot,16);memcpy(body+20,context,32);
        memcpy(body+52,(const void*)0x10000060,8);memcpy(body+60,era_build_id,8);
        memcpy(body+68,data,16);put32(body+84,last_command);put32(body+88,session_handle);
        put32(body+92,warm_hits);put32(body+96,cold_derivations);
        body[100]=warm_last;body[101]=warm_valid;
        memcpy(body+104,key_commitment,32);
        uint8_t digest[32];sha(body,sizeof(body),digest);
        if(sign_digest(digest,signature)){reply(u,opcode,1,NULL,0);return QERR_SUCCESS;}
        uint8_t out[200];memcpy(out,body,sizeof(body));memcpy(out+sizeof(body),signature,64);
        reply(u,opcode,0,out,sizeof(out));return QERR_SUCCESS;
    }
#endif
    if(opcode==2 && n==100){
        uint32_t sequence=le32(data+32);
        if(!configured || memcmp(data,context,32) || sequence<=last_command ||
           (chain.active && !era_chain_live(&chain,now_ms())) ||
           verify_authority("ERA-ARM1",data,36,data+36)){
            reply(u,opcode,1,NULL,0);return QERR_SUCCESS;
        }
        last_command=sequence;arm_allowed=1;reply(u,opcode,0,NULL,0);return QERR_SUCCESS;
    }
    if(opcode==3 && n==16){
        struct timing_mark began=timing_start();
        freeze();
        uint8_t header[240]={0},hash[32],signature[64];unsigned count=event_count;
        memcpy(header,"ERS5",4);memcpy(header+4,boot,16);memcpy(header+20,context,32);
        memcpy(header+52,(const void*)0x10000060,8);memcpy(header+60,era_build_id,8);
        put32(header+68,last_command);put32(header+72,session_id);sha(peer_root,65,header+76);
        memcpy(header+108,key_commitment,32);header[140]=role;header[141]=sts_length;
        header[142]=configured;header[143]=started;put32(header+144,key_installs);
        header[148]=count;header[149]=sizeof(struct event);header[150]=MAX_EVENTS;header[151]=closed;
        put32(header+152,discarded);memcpy(header+156,data,16);
        put32(header+172,session_handle);
        header[176]=receiver_profile;header[178]=(uint8_t)(32u<<sts_length);
        put32(header+180,receiver_threshold);put32(header+184,receiver_seen);
        put32(header+188,receiver_accepted);put32(header+192,receiver_rejected);
        header[196]=ERA_RF_TEST_BUILD;header[197]=era_rf.mode;header[198]=era_rf.key_seen;header[199]=era_rf.active;
        put32(header+200,era_rf.key_loads);put32(header+204,era_rf.tx_calls);put32(header+208,era_rf.sp3_calls);
        put32(header+212,era_rf.attempted);put32(header+216,era_rf.completed);put32(header+220,era_rf.cancelled);
        put32(header+224,era_rf.restore_errors);put32(header+228,era_rf.rx_ok);put32(header+232,era_rf.rx_error);put32(header+236,era_rf.rx_timeout);
        uint8_t manifest[272];memcpy(manifest,header,sizeof(header));
        sha(events,count*sizeof(struct event),manifest+240);sha(manifest,sizeof(manifest),hash);
        if(sign_digest(hash,signature)){reply(u,opcode,1,NULL,0);return QERR_SUCCESS;}
        memcpy(manifest_digest,hash,32);manifest_valid=1;
        timing_end(2,began,le32(hash));
        if(last_rx_valid)timing_end(6,last_rx_mark,le32(hash));
        struct uci_message_builder b=UCI_MESSAGE_BUILDER_INITIALIZER(u);uci_message_put_8bit(&b,0);
        uci_message_put(&b,manifest,sizeof(manifest));uci_message_put(&b,signature,64);
        if(uci_message_validate_builder(&b)==UCI_STATUS_OK)uci_send_message(u,UCI_MT_GID_OID(RSP,GID,opcode),b.message);
        return QERR_SUCCESS;
    }
    if(opcode==5 && n==3){
        unsigned offset=data[0]|((unsigned)data[1]<<8),length=data[2];
        if(capture_armed || length>192 || offset+length>event_count*sizeof(struct event)){
            reply(u,opcode,1,NULL,0);return QERR_SUCCESS;
        }
        reply(u,opcode,0,(const uint8_t*)events+offset,length);return QERR_SUCCESS;
    }
    reply(u,opcode,4,NULL,0);return QERR_SUCCESS;
}

static const struct uci_message_handler command_handlers[]={
    {.uci_message_id=UCI_MT_GID_OID(CMD,GID,0),.handler=command},
    {.uci_message_id=UCI_MT_GID_OID(CMD,GID,1),.handler=command},
    {.uci_message_id=UCI_MT_GID_OID(CMD,GID,2),.handler=command},
    {.uci_message_id=UCI_MT_GID_OID(CMD,GID,3),.handler=command},
    {.uci_message_id=UCI_MT_GID_OID(CMD,GID,4),.handler=command},
    {.uci_message_id=UCI_MT_GID_OID(CMD,GID,5),.handler=command},
    {.uci_message_id=UCI_MT_GID_OID(CMD,GID,6),.handler=command},
    {.uci_message_id=UCI_MT_GID_OID(CMD,GID,7),.handler=command},
    {.uci_message_id=UCI_MT_GID_OID(CMD,GID,8),.handler=command},
    {.uci_message_id=UCI_MT_GID_OID(CMD,GID,9),.handler=command},
    {.uci_message_id=UCI_MT_GID_OID(CMD,GID,10),.handler=command},
    {.uci_message_id=UCI_MT_GID_OID(CMD,GID,11),.handler=command},
    {.uci_message_id=UCI_MT_GID_OID(CMD,GID,13),.handler=command},
    {.uci_message_id=UCI_MT_GID_OID(CMD,GID,14),.handler=command},
    {.uci_message_id=UCI_MT_GID_OID(CMD,GID,15),.handler=command},
    {.uci_message_id=UCI_MT_GID_OID(CMD,GID,16),.handler=command},
    {.uci_message_id=UCI_MT_GID_OID(CMD,GID,17),.handler=command},
#if ERA_WARM_SESSION
    {.uci_message_id=UCI_MT_GID_OID(CMD,GID,21),.handler=command},
    {.uci_message_id=UCI_MT_GID_OID(CMD,GID,22),.handler=command},
#endif
#if ERA_CIR_CAPTURE
    {.uci_message_id=UCI_MT_GID_OID(CMD,GID,18),.handler=command},
    {.uci_message_id=UCI_MT_GID_OID(CMD,GID,19),.handler=command},
    {.uci_message_id=UCI_MT_GID_OID(CMD,GID,20),.handler=command}
#endif
};
void __real_uci_backend_core_set_vendor_data(struct uci_backend_core_context*,const uint8_t*,size_t);
void __wrap_uci_backend_core_set_vendor_data(struct uci_backend_core_context*c,const uint8_t*d,size_t n){
    __real_uci_backend_core_set_vendor_data(c,d,n);
    freeze();configured=0;arm_allowed=0;started=0;closed=0;session_handle=UINT32_MAX;
#if ERA_WARM_SESSION
    memset(warm_secret,0,sizeof(warm_secret));memset(warm_peer,0,sizeof(warm_peer));
    warm_valid=0;warm_last=0;warm_hits=0;cold_derivations=0;warm_created_ms=0;
#endif
    era_rf_reset(0);era_qual_reset();
#if ERA_CIR_CAPTURE
    era_cir_reset();
#endif
    chain.active=0;manifest_valid=0;observation_valid=0;
    timing_count=0;timing_dropped=0;timing_frozen_count=0;last_rx_valid=0;
    if(ready && random_bytes(NULL,boot,16)){ready=0;failed=1;}
    handlers.next=NULL;handlers.handlers=command_handlers;handlers.n_handlers=sizeof(command_handlers)/sizeof(command_handlers[0]);handlers.user_data=NULL;
    uci_message_handlers_register(c->uci,&handlers);
}
