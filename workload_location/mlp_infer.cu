// Registered two-layer integer MLP stream. No network interface or external tools.
#include <cuda_runtime.h>
#include <openssl/sha.h>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <fstream>
#include <iterator>
#include <unistd.h>
#include <vector>

constexpr int NI=32,NH=64,NO=8,NB=128;
static uint64_t now_ns(){return std::chrono::duration_cast<std::chrono::nanoseconds>(std::chrono::steady_clock::now().time_since_epoch()).count();}
static void check(cudaError_t e,const char *s){if(e!=cudaSuccess){std::fprintf(stderr,"%s: %s\n",s,cudaGetErrorString(e));std::exit(3);}}
static void hex(const unsigned char*p,size_t n,char*out){for(size_t i=0;i<n;i++)std::sprintf(out+2*i,"%02x",p[i]);}
static void hash(const void*p,size_t n,char*out){unsigned char d[32];SHA256((const unsigned char*)p,n,d);hex(d,32,out);}
__global__ void layer1(const int32_t*x,const int32_t*w,const int32_t*b,int32_t*h){
 int i=blockIdx.x*blockDim.x+threadIdx.x;if(i>=NB*NH)return;
 int s=i/NH,j=i%NH;int32_t v=b[j];for(int k=0;k<NI;k++)v+=x[s*NI+k]*w[j*NI+k];h[i]=v>0?v:0;
}
__global__ void layer2(const int32_t*h,const int32_t*w,const int32_t*b,int32_t*y){
 int i=blockIdx.x*blockDim.x+threadIdx.x;if(i>=NB*NO)return;
 int s=i/NO,j=i%NO;int32_t v=b[j];for(int k=0;k<NH;k++)v+=h[s*NH+k]*w[j*NH+k];y[i]=v;
}
int main(int argc,char**argv){
 if(argc!=4 || std::strlen(argv[1])!=64 || std::strspn(argv[1],"0123456789abcdef")!=64)return 2;
 char *end=nullptr;long max_ms=std::strtol(argv[3],&end,10);if(!end || *end || max_ms<100 || max_ms>1200000)return 2;
 std::ifstream file(argv[2],std::ios::binary);std::vector<unsigned char>model((std::istreambuf_iterator<char>(file)),{});
 constexpr size_t count=NI*NH+NH+NH*NO+NO;
 if(model.size()!=20+4*count || std::memcmp(model.data(),"ERAMLP1\0",8))return 2;
 uint32_t dims[3];std::memcpy(dims,model.data()+8,12);if(dims[0]!=NI || dims[1]!=NH || dims[2]!=NO)return 2;
 std::vector<int32_t>weights(count);std::memcpy(weights.data(),model.data()+20,4*count);
 for(auto v:weights)if(v< -8 || v>8)return 2;
 uint32_t initial_seed=0;for(unsigned i=0;i<4;i++){char byte[3]={argv[1][2*i],argv[1][2*i+1],0};initial_seed|=uint32_t(std::strtoul(byte,nullptr,16))<<(8*i);}
 uint64_t begun=now_ns();check(cudaSetDevice(0),"device");
 cudaDeviceProp prop;check(cudaGetDeviceProperties(&prop,0),"properties");char uuid[33]={};hex((const unsigned char*)prop.uuid.bytes,16,uuid);
 int32_t *dw,*dx,*dh,*dy;check(cudaMalloc(&dw,model.size()),"weights allocation");check(cudaMalloc(&dx,NB*NI*4),"input allocation");
 check(cudaMalloc(&dh,NB*NH*4),"hidden allocation");check(cudaMalloc(&dy,NB*NO*4),"output allocation");
 check(cudaMemcpy(dw,weights.data(),count*4,cudaMemcpyHostToDevice),"weights copy");
 uint64_t setup_ns=now_ns()-begun;fcntl(STDIN_FILENO,F_SETFL,fcntl(STDIN_FILENO,F_GETFL)|O_NONBLOCK);
 std::vector<int32_t>x(NB*NI),y(NB*NO);char mh[65]={},ih[65]={},oh[65]={};hash(model.data(),model.size(),mh);
 uint32_t counter=0;uint64_t infer_ns=0;bool stop=false;const char*reason="deadline";
 do{
  char command[32];ssize_t got=read(STDIN_FILENO,command,sizeof(command));
  if(got>0){if(got!=5 || std::memcmp(command,"STOP\n",5))return 4;stop=true;reason="authorised_stop";}
  if(stop && counter)break;
  uint32_t seed=initial_seed^(counter*0x9e3779b9u);
  for(uint32_t i=0;i<x.size();i++)x[i]=int32_t(((i*17u+seed)^(seed>>(i%13)))%17u)-8;
  uint64_t t=now_ns();check(cudaMemcpy(dx,x.data(),x.size()*4,cudaMemcpyHostToDevice),"input copy");
  layer1<<<(NB*NH+255)/256,256>>>(dx,dw,dw+NI*NH,dh);check(cudaGetLastError(),"layer1");
  layer2<<<(NB*NO+255)/256,256>>>(dh,dw+NI*NH+NH,dw+NI*NH+NH+NH*NO,dy);check(cudaGetLastError(),"layer2");
  check(cudaDeviceSynchronize(),"completion");check(cudaMemcpy(y.data(),dy,y.size()*4,cudaMemcpyDeviceToHost),"output copy");
  infer_ns+=now_ns()-t;hash(x.data(),x.size()*4,ih);hash(y.data(),y.size()*4,oh);counter++;
  if(counter==1 || counter%128==0){
   std::printf("{\"type\":\"progress\",\"completed_batches\":%u,\"last_counter\":%u,\"input_sha256\":\"%s\",\"output_sha256\":\"%s\",\"elapsed_ns\":%llu}\n",counter,counter-1,ih,oh,(unsigned long long)(now_ns()-begun));std::fflush(stdout);
  }
 }while(now_ns()-begun<uint64_t(max_ms)*1000000u && counter<20000000u);
 std::printf("{\"type\":\"complete\",\"job\":\"registered-int32-mlp-stream\",\"challenge_hex\":\"%s\",\"model_sha256\":\"%s\",\"gpu_uuid_hex\":\"%s\",\"completed_batches\":%u,\"last_counter\":%u,\"input_sha256\":\"%s\",\"output_sha256\":\"%s\",\"setup_ns\":%llu,\"inference_host_elapsed_ns\":%llu,\"elapsed_ns\":%llu,\"termination\":\"%s\"}\n",argv[1],mh,uuid,counter,counter-1,ih,oh,(unsigned long long)setup_ns,(unsigned long long)infer_ns,(unsigned long long)(now_ns()-begun),reason);
 check(cudaFree(dy),"free");check(cudaFree(dh),"free");check(cudaFree(dx),"free");check(cudaFree(dw),"free");return 0;
}
