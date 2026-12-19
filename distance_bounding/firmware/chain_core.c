#include "chain_core.h"
#include <string.h>
static uint32_t read32(const uint8_t*p){return p[0]|((uint32_t)p[1]<<8)|((uint32_t)p[2]<<16)|((uint32_t)p[3]<<24);}
int era_chain_live(const struct era_chain*s,uint32_t now){return s->active && (uint32_t)(now-s->began_ms)<s->ttl_ms;}
int era_chain_begin(struct era_chain*s,const uint8_t b[ERA_BEGIN_SIZE],const uint8_t own[65],uint32_t now,era_hash hash){
    uint32_t ttl=read32(b+165);if(!ttl || ttl>600000)return 0;
    memset(s,0,sizeof(*s));memcpy(s->context,b,32);memcpy(s->roster_digest,b+32,32);
    memcpy(s->responder,b+64,65);memcpy(s->policy,b+129,32);
    s->began_ms=now;s->ttl_ms=ttl;s->active=1;s->own_index=255;s->is_responder=!memcmp(own,s->responder,65);
    uint8_t seed[175];memcpy(seed,"ERA-ROUND1",10);memcpy(seed+10,b,161);memcpy(seed+171,b+165,4);hash(seed,sizeof(seed),s->head);return 1;
}
int era_chain_roster(struct era_chain*s,const uint8_t r[128],const uint8_t own[65],era_hash hash){
    if(!s->active || s->enrolled)return 0;
    uint8_t digest[32],own_hash[32],server_hash[32];hash(r,128,digest);
    if(memcmp(digest,s->roster_digest,32))return 0;
    hash(own,65,own_hash);hash(s->responder,65,server_hash);
    unsigned own_index=255;
    for(unsigned i=0;i<4;i++){
        if(!memcmp(r+32*i,server_hash,32))return 0;
        if(!memcmp(r+32*i,own_hash,32))own_index=i;
        for(unsigned j=0;j<i;j++)if(!memcmp(r+32*i,r+32*j,32))return 0;
    }
    if(!s->is_responder && own_index==255)return 0;
    memcpy(s->roster,r,128);s->own_index=own_index;s->enrolled=1;return 1;
}
int era_chain_step(const struct era_chain*s,uint8_t out[32],era_hash hash){
    if(!s->active || !s->enrolled || s->index>=4)return 0;
    uint8_t b[106];memcpy(b,"ERA-STEP1",9);memcpy(b+9,s->context,32);memcpy(b+41,s->roster_digest,32);
    b[73]=s->index;memcpy(b+74,s->head,32);hash(b,sizeof(b),out);return 1;
}
int era_chain_setup(const struct era_chain*s,const uint8_t ctx[32],const uint8_t peer[65],uint8_t role,uint32_t now,era_hash hash){
    uint8_t step[32],digest[32];
    if(!era_chain_live(s,now) || !era_chain_step(s,step,hash) || memcmp(step,ctx,32) || s->observed)return 0;
    if(s->is_responder){hash(peer,65,digest);return role==1 && !memcmp(digest,s->roster+32*s->index,32);}
    return role==0 && s->index==s->own_index && !memcmp(peer,s->responder,65);
}
int era_chain_observed(struct era_chain*s,const uint8_t digest[32],uint32_t now){
    if(!era_chain_live(s,now) || !s->enrolled || s->index>=4 || (!s->is_responder && s->index!=s->own_index))return 0;
    if(s->observed)return !memcmp(digest,s->own_observation,32);
    memcpy(s->own_observation,digest,32);s->observed=1;return 1;
}
int era_chain_advance(struct era_chain*s,const uint8_t b[ERA_RECEIPT_SIZE],uint32_t now,era_hash hash){
    uint8_t step[32];if(!era_chain_live(s,now) || !era_chain_step(s,step,hash))return 0;
    if(memcmp(b,"ERR1",4) || b[20]!=s->index || memcmp(b+21,step,32) || b[149]>2)return 0;
    if(s->is_responder && !s->observed)return 0;
    if(!s->is_responder && s->index==s->own_index && (!s->observed || memcmp(b+53,s->own_observation,32)))return 0;
    uint8_t input[159];memcpy(input,"ERA-HEAD1",9);memcpy(input+9,b,ERA_RECEIPT_SIZE);hash(input,sizeof(input),s->head);
    s->index++;s->observed=0;memset(s->own_observation,0,32);return 1;
}
