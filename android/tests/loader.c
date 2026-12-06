#include <dlfcn.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

struct pair { uint64_t a, b; };
typedef uint64_t (*mix_fn)(uint64_t, uint64_t);
typedef uint32_t (*flags_fn)(uint32_t, uint32_t);
typedef uint64_t (*mem_fn)(uint32_t*, uint64_t);
typedef struct pair (*pair_fn)(uint64_t, uint64_t);
typedef uint64_t (*checksum_fn)(const unsigned char*,uint64_t);
static uint64_t mix(uint64_t a,uint64_t b) {
    for(int i=0;i<6;i++){a=(a*17)^b;b+=3;}
    return a;
}
int main(int argc,char**argv){
    if(argc!=2) return 2;
    void* h=dlopen(argv[1],RTLD_NOW|RTLD_LOCAL);
    if(!h){fprintf(stderr,"%s\n",dlerror());return 3;}
    mix_fn m=(mix_fn)dlsym(h,"cp_mix");
    flags_fn f=(flags_fn)dlsym(h,"cp_flags");
    mem_fn mm=(mem_fn)dlsym(h,"cp_memory");
    pair_fn p=(pair_fn)dlsym(h,"cp_pair");
    checksum_fn checksum=(checksum_fn)dlsym(h,"cp_c_checksum");
    flags_fn license=(flags_fn)dlsym(h,"cp_c_license");
    if(!m||!f||!mm||!p||!checksum||!license) return 4;
    unsigned cases=0;
    uint64_t state=0x123456789abcdef;
    for(int i=0;i<2000;i++){
        state=state*6364136223846793005ULL+1;
        uint64_t a=state,b=state>>7;
        if(m(a,b)!=mix(a,b)) return 10;
        uint32_t x=(uint32_t)a,y=(uint32_t)b,r=x+y;
        unsigned carry=((uint64_t)x+y)>>32;
        unsigned overflow=((~(x^y)&(x^r))>>31)&1;
        unsigned want=carry|(overflow<<1)|((r==0)<<2);
        if(f(x,y)!=want) return 11;
        struct pair result=p(a,b);
        if(result.a!=a+7||result.b!=(b^0x55))return 12;
        uint32_t cx=x^(y*0x9e3779b9U);
        cx^=cx>>16;cx*=0x85ebca6bU;cx^=cx>>13;
        if(license(x,y)!=(cx==0x12345678U?1U:(cx&0xffffU)))return 17;
        cases+=4;
    }
    const uint32_t boundaries[]={0,1,0x7fffffff,0x80000000,0xffffffff};
    for(unsigned i=0;i<5;i++)for(unsigned j=0;j<5;j++){
        uint32_t x=boundaries[i],y=boundaries[j],r=x+y;
        unsigned want=(((uint64_t)x+y)>>32)|((((~(x^y)&(x^r))>>31)&1)<<1)|((r==0)<<2);
        if(f(x,y)!=want)return 13;
        cases++;
    }
    uint32_t words[]={0,1,0xffffffff,0x80000000};
    uint64_t total=0;
    for(unsigned i=0;i<4;i++)total+=(words[i]^0x55);
    if(mm(words,4)!=total)return 14;
    if(words[0]!=0x55||words[1]!=0x54||words[2]!=0xffffffaa||words[3]!=0x80000055)return 15;
    cases++;
    if(mm(words,0)!=0)return 16;
    cases++;
    unsigned char bytes[129];
    for(unsigned i=0;i<129;i++)bytes[i]=(unsigned char)(i*97);
    for(unsigned length=0;length<=129;length++){
        uint64_t expected=0xcbf29ce484222325ULL;
        for(unsigned i=0;i<length;i++)expected=(expected^bytes[i])*0x100000001b3ULL;
        if(checksum(bytes,length)!=expected)return 18;
        cases++;
    }
    dlclose(h);
    printf("ARM64_NATIVE_PASS cases=%u\n",cases);
    return 0;
}
