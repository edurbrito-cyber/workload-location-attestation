#ifndef ERA_CHAIN_CORE_H
#define ERA_CHAIN_CORE_H
#include <stdint.h>
#include <stddef.h>
#define ERA_BEGIN_SIZE 169
#define ERA_OBSERVATION_SIZE 128
#define ERA_RECEIPT_SIZE 150
struct era_chain {
    uint8_t context[32],roster_digest[32],responder[65],policy[32];
    uint8_t roster[128],head[32],own_observation[32];
    uint32_t began_ms,ttl_ms;
    uint8_t active,enrolled,index,own_index,is_responder,observed;
};
typedef void (*era_hash)(const void*,size_t,uint8_t[32]);
int era_chain_begin(struct era_chain*,const uint8_t[ERA_BEGIN_SIZE],const uint8_t[65],uint32_t,era_hash);
int era_chain_roster(struct era_chain*,const uint8_t[128],const uint8_t[65],era_hash);
int era_chain_live(const struct era_chain*,uint32_t);
int era_chain_step(const struct era_chain*,uint8_t[32],era_hash);
int era_chain_setup(const struct era_chain*,const uint8_t[32],const uint8_t[65],uint8_t,uint32_t,era_hash);
int era_chain_observed(struct era_chain*,const uint8_t[32],uint32_t);
int era_chain_advance(struct era_chain*,const uint8_t[ERA_RECEIPT_SIZE],uint32_t,era_hash);
#endif
