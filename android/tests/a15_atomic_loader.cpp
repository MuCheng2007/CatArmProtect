// SPDX-License-Identifier: GPL-3.0-only
#include <atomic>
#include <cstdint>
#include <fstream>
#include <iterator>
#include <vector>
#include <thread>
#include <cstring>
#include <iostream>
#include <sys/mman.h>
int main(int argc,char**argv){if(argc!=2)return 2;std::ifstream f(argv[1],std::ios::binary);std::vector<char> bytes((std::istreambuf_iterator<char>(f)),{});auto size=(bytes.size()+4095)&~std::size_t(4095);void* code=mmap(nullptr,size,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);if(code==MAP_FAILED)return 3;memcpy(code,bytes.data(),bytes.size());__builtin___clear_cache((char*)code,(char*)code+bytes.size());if(mprotect(code,size,PROT_READ|PROT_EXEC))return 4;alignas(64) std::uint64_t counter=0;auto fn=reinterpret_cast<std::uint64_t(*)(std::uint64_t*)>(code);std::vector<std::thread> threads;for(unsigned t=0;t<4;++t)threads.emplace_back([&]{for(unsigned n=0;n<1000;++n)fn(&counter);});for(auto&t:threads)t.join();if(counter!=4000){std::cerr<<counter<<'\n';return 5;}munmap(code,size);std::cout<<"A15_ATOMIC_NATIVE_PASS increments=4000 threads=4\n";}
