// Uses the pinned llama.cpp API. The model remains resident across requests.
#include "llama.h"
#include "ggml-backend.h"
#include <nlohmann/json.hpp>
#include <openssl/sha.h>
#include <chrono>
#include <fstream>
#include <iostream>
#include <iomanip>
#include <sstream>
#include <string>
#include <vector>
using json = nlohmann::json;
static int64_t now() {
    return std::chrono::duration_cast<std::chrono::nanoseconds>(
        std::chrono::steady_clock::now().time_since_epoch()).count();
}
static std::string hash(const std::string & s) {
    unsigned char b[SHA256_DIGEST_LENGTH];
    SHA256(reinterpret_cast<const unsigned char *>(s.data()),s.size(),b);
    std::ostringstream o;
    for (auto x:b) o<<std::hex<<std::setw(2)<<std::setfill('0')<<int(x);
    return o.str();
}
static std::string hex(const std::string & s) {
    std::ostringstream o;
    for(unsigned char x:s)o<<std::hex<<std::setw(2)<<std::setfill('0')<<int(x);
    return o.str();
}
static void batch(llama_batch_ext * b,const llama_token * t,int n,llama_pos start) {
    llama_batch_ext_clear(b);
    for(int i=0;i<n;i++) {
        int index=llama_batch_ext_add_token(b,0,t[i]);llama_pos p=start+i;
        llama_batch_ext_set_pos(b,index,&p);
    }
    llama_batch_ext_set_output_logits(b,n-1,true);
}
int main(int argc,char **argv) {
    try {
        if(argc!=3) throw std::runtime_error("usage: checkpoint-infer MODEL LIBRARY_DIRECTORY");
        ggml_backend_load_all_from_path(argv[2]);
        llama_backend_init();
        auto mp=llama_model_default_params();mp.n_gpu_layers=99;
        llama_model * model=llama_model_load_from_file(argv[1],mp);
        if(!model) throw std::runtime_error("model load failed");
        const llama_vocab * vocab=llama_model_get_vocab(model);
        std::cout<<json({{"phase","model-ready"},{"engine_monotonic_ns",now()}}).dump()<<std::endl;
        std::string line;
        while(std::getline(std::cin,line)) {
            auto request=json::parse(line);
            if(request.value("op","")=="stop") break;
            const int64_t began=now();
            const auto prompt=request.at("prompt").get<std::string>();
            const int limit=request.at("max_tokens").get<int>();
            const int stride=request.at("checkpoint_tokens").get<int>();
            if(limit<1||limit>512||stride<1||stride>128||prompt.size()>16384) throw std::runtime_error("request limits");
            std::vector<int> tokens;
            int count=-llama_tokenize(vocab,prompt.data(),prompt.size(),nullptr,0,true,true);
            if(count<1||count>2048) throw std::runtime_error("prompt token limit");
            tokens.resize(count);
            if(llama_tokenize(vocab,prompt.data(),prompt.size(),tokens.data(),count,true,true)!=count) throw std::runtime_error("tokenize");
            auto cp=llama_context_default_params();cp.n_ctx=count+limit+16;cp.n_batch=count;cp.no_perf=false;
            llama_context *ctx=llama_init_from_model(model,cp);
            if(!ctx)throw std::runtime_error("context init");
            auto *b=llama_batch_ext_init(ctx);
            auto *sampler=llama_sampler_init_greedy();
            std::string output;
            std::vector<int> generated;
            int64_t prefill_end=0;
            auto emit=[&](const char *phase) {
                json event={{"phase",phase},{"request_id",request.at("request_id")},
                    {"request_sha256",request.at("request_sha256")},{"prompt_sha256",hash(prompt)},
                    {"prompt_tokens",count},{"generated_tokens",generated.size()},
                    {"token_ids",generated},{"output_bytes_hex",hex(output)},{"output_sha256",hash(output)},
                    {"engine_monotonic_ns",now()},{"request_start_monotonic_ns",began},
                    {"prefill_complete_monotonic_ns",prefill_end},{"checkpoint_tokens",stride}};
                std::cout<<event.dump(-1,' ',false,json::error_handler_t::replace)<<std::endl;
            };
            emit("request-start");
            batch(b,tokens.data(),count,0);
            if(llama_process(ctx,LLAMA_PROCESS_TYPE_DECODE,b))throw std::runtime_error("prefill failed");
            llama_synchronize(ctx);prefill_end=now();emit("prefill-complete");
            // A completed output token is sampled only after synchronized logits.
            // Every non-first output has a preceding one-token decode.
            for(int i=0;i<limit;i++) {
                llama_token token=llama_sampler_sample(sampler,ctx,-1);
                if(llama_vocab_is_eog(vocab,token))break;
                int size=llama_token_to_piece(vocab,token,nullptr,0,0,true);
                if(size<0) size=-size;
                std::vector<char> piece(size+1);
                int written=llama_token_to_piece(vocab,token,piece.data(),piece.size(),0,true);
                if(written<0) throw std::runtime_error("token piece");
                generated.push_back(token);output.append(piece.data(),written);
                if(generated.size()%stride==0)emit("token-checkpoint");
                if(i+1==limit)break;
                batch(b,&token,1,count+i);
                if(llama_process(ctx,LLAMA_PROCESS_TYPE_DECODE,b))throw std::runtime_error("decode failed");
                llama_synchronize(ctx);
            }
            emit("request-complete");
            llama_batch_ext_free(b);llama_sampler_free(sampler);llama_free(ctx);
        }
        llama_model_free(model);llama_backend_free();
        return 0;
    } catch(const std::exception &e) {std::cerr<<e.what()<<std::endl;return 1;}
}
