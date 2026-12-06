// SPDX-License-Identifier: GPL-3.0-only
#include <array>
#include <atomic>
#include <barrier>
#include <cstdint>
#include <fstream>
#include <iterator>
#include <vector>
#include <cstring>
#include <iostream>
#include <filesystem>
#include <thread>
#include <sys/mman.h>
using Block=std::array<std::uint64_t,2>;
using Fn=std::uint64_t(*)(void*,std::uint64_t,std::uint64_t,Block*);
struct Image{
 void*p;std::size_t size;
 explicit Image(const std::filesystem::path& file){std::ifstream f(file,std::ios::binary);std::vector<char>b((std::istreambuf_iterator<char>(f)),{});size=(b.size()+4095)&~std::size_t(4095);p=mmap(nullptr,size,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);if(p==MAP_FAILED)throw std::runtime_error("mmap");std::memcpy(p,b.data(),b.size());__builtin___clear_cache((char*)p,(char*)p+b.size());if(mprotect(p,size,PROT_READ|PROT_EXEC))throw std::runtime_error("mprotect");}
 ~Image(){munmap(p,size);}Fn fn()const{return reinterpret_cast<Fn>(p);}
};
int main(int argc,char**argv){
 if(argc!=2)return 2;
 const std::filesystem::path out=argv[1];std::ifstream rows(out/"rows.tsv");std::vector<std::array<unsigned,3>> cases;unsigned kind,width,clear;
 while(rows>>kind>>width>>clear)cases.push_back({kind,width,clear});
 std::uint64_t checks=0;
 for(unsigned i=0;i<64;++i){auto [type,w,fail]=cases[i];
  Image original(out/("original-"+std::to_string(i)+".bin"));
  for(unsigned key=0;key<8;++key){Image image(out/("image-"+std::to_string(i)+"-"+std::to_string(key)+".bin"));
   for(unsigned n=0;n<64;++n){alignas(16)Block a{n*0x123456789abcdeull,0xfedcba9876543210ull+n},b=a;Block expected{},actual{};
    std::uint64_t one=0xabcdef1234567890ull+n,two=0x100000008ull+n;
    if(type==2)one=(n&1)?a[0]:a[0]^1;
    auto result=original.fn()(a.data(),one,two,&expected),got=image.fn()(b.data(),one,two,&actual);
    if(result!=got||a!=b||actual!=expected||(type!=2&&got!=fail)){std::cerr<<"atomic i="<<i<<" key="<<key<<" n="<<n<<" status="<<got<<" expected="<<result<<" width="<<w<<'\n';return 3;}++checks;
   }
  }
 }
 unsigned messages=0;
 for(unsigned key=0;key<8;++key){Image pub(out/("image-64-"+std::to_string(key)+".bin")),sub(out/("image-65-"+std::to_string(key)+".bin"));
  alignas(64)std::uint64_t data=0;alignas(64)std::uint64_t flag=0;alignas(64)std::atomic<unsigned>ack{0};std::atomic<bool>good{true};
  auto publish=reinterpret_cast<void(*)(void*,void*,std::uint64_t)>(pub.p);auto consume=reinterpret_cast<std::uint64_t(*)(void*,void*,std::uint64_t)>(sub.p);
  std::thread writer([&]{for(unsigned n=1;n<=2000;++n){while(ack.load(std::memory_order_acquire)!=n-1)std::this_thread::yield();publish(&data,&flag,n);}});
  for(unsigned n=1;n<=2000;++n){if(consume(&data,&flag,n)!=n)good=false;ack.store(n,std::memory_order_release);++messages;}writer.join();if(!good)return 4;
 }
 unsigned litmus=0;
 for(unsigned op=66;op<68;++op)for(unsigned key=0;key<8;++key){Image image(out/("image-"+std::to_string(op)+"-"+std::to_string(key)+".bin"));
  alignas(64)std::uint64_t a=0;alignas(64)std::uint64_t b=0;std::uint64_t ra=0,rb=0;std::barrier gate(3);
  auto f=reinterpret_cast<std::uint64_t(*)(void*,void*,std::uint64_t)>(image.p);
  std::thread one([&]{for(unsigned n=0;n<1000;++n){gate.arrive_and_wait();ra=f(&a,&b,1);gate.arrive_and_wait();}});
  std::thread two([&]{for(unsigned n=0;n<1000;++n){gate.arrive_and_wait();rb=f(&b,&a,1);gate.arrive_and_wait();}});
  bool good=true;
  for(unsigned n=0;n<1000;++n){a=b=0;gate.arrive_and_wait();gate.arrive_and_wait();if(ra==0&&rb==0)good=false;++litmus;}
  one.join();two.join();if(!good)return 5;
 }
 std::cout<<"A15_MATRIX_NATIVE_PASS checks="<<checks<<" messages="<<messages<<" litmus="<<litmus<<" forbidden00=0 exclusive_clear_failures=exact pair_and_cas_widths=exact\n";
}
