#!/usr/bin/env python3
"""Build and run the explicit call-lab APK; formal APK protection remains leaf-only."""
import argparse
import importlib.util
import json
import os
import re
from pathlib import Path
import subprocess
import sys
import time
import zipfile

ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT/'android/tools'))
from ndk_environment import LOCK,doctor
from build_ndk_corpus import run
spec=importlib.util.spec_from_file_location('calls',ROOT/'android/tests/call_integration.py')
calls=importlib.util.module_from_spec(spec)
spec.loader.exec_module(calls)


from tool_paths import java_home_default,sdk_default

def main():
    p=argparse.ArgumentParser()
    p.add_argument('--output',type=Path,required=True)
    p.add_argument('--sdk',type=Path,default=sdk_default(),required=sdk_default() is None)
    p.add_argument('--java-home',type=Path,default=java_home_default(),required=java_home_default() is None)
    p.add_argument('--ndk',type=Path,default=ROOT/'build/android-lab/toolchains'/LOCK['ndk']['archive_root'])
    p.add_argument('--serial',required=True)
    p.add_argument('--binary-guard',action='store_true',help='protect an input compiled without the stack SDK')
    p.add_argument('--auto-pthread',action='store_true',help='test native pthread workers without SDK calls')
    p.add_argument('--thread-entries',action='store_true',help='test scoped JNI exports from Java-owned threads')
    p.add_argument('--dynamic-jni',action='store_true',help='register hidden natives through a declared static JNI table')
    p.add_argument('--auto-tls',action='store_true',help='test protected pthread-key destructor callbacks')
    p.add_argument('--auto-cpp-tls',action='store_true',help='test compiler-generated C++ thread_local destructors')
    p.add_argument('--runtime-jni',action='store_true',help='adapt a RegisterNatives BLR that receives a stack-built table')
    p.add_argument('--protected-jni',action='store_true',help='virtualize GetVersion/GetArrayLength JNI function bodies')
    p.add_argument('--protected-canary',action='store_true',help='virtualize a real NDK stack-protected JNI function')
    p.add_argument('--indexed-canary',action='store_true',help='use a masked variable stack index in the protected NDK canary')
    p.add_argument('--protected-utf',action='store_true',help='virtualize UTF string acquire/release and exception handling')
    p.add_argument('--protected-bytes',action='store_true',help='virtualize byte array elements with copy/direct release modes')
    p.add_argument("--a12",action="store_true")
    p.add_argument("--mode",choices=calls.lab.cp.PROTECTION_MODES,default="vm")
    a=p.parse_args();out=a.output.resolve()
    if a.protected_bytes and not a.protected_utf:p.error('--protected-bytes requires --protected-utf')
    if a.protected_utf and not a.protected_jni:p.error('--protected-utf requires --protected-jni')
    java_checks=(3072 if a.protected_canary else 2560 if a.protected_jni else 2048 if a.dynamic_jni else 1024)+(1536 if a.protected_utf else 0)+(512 if a.protected_bytes else 0)
    if a.indexed_canary and not a.protected_canary:p.error('--indexed-canary requires --protected-canary')
    if a.protected_canary and not a.protected_jni:p.error('--protected-canary requires --protected-jni')
    if a.dynamic_jni:a.thread_entries=True
    if a.runtime_jni and not a.dynamic_jni:p.error('--runtime-jni requires --dynamic-jni')
    if a.protected_jni and not a.runtime_jni:p.error('--protected-jni requires --runtime-jni')
    if a.auto_pthread and not a.binary_guard:p.error('--auto-pthread requires --binary-guard')
    if a.thread_entries and not a.binary_guard:p.error('--thread-entries requires --binary-guard')
    if a.auto_tls and not a.binary_guard:p.error('--auto-tls requires --binary-guard')
    if a.auto_cpp_tls and not a.binary_guard:p.error('--auto-cpp-tls requires --binary-guard')
    if out.exists():raise RuntimeError('use a new output directory')
    env=doctor(a.ndk.resolve(),a.sdk.resolve(),a.java_home.resolve())
    if not env['ready']:raise RuntimeError(json.dumps(env))
    out.mkdir(parents=True)
    (out/'environment.json').write_text(json.dumps(env,indent=2)+'\n')
    calls.fixtures(out)
    if a.a12:
        path=out/'calls.S';assembly=path.read_text();needle='cp_leaf:\nmov x1,#3\nmul x0,x0,x1\nadd x0,x0,#7\nret'
        assert assembly.count(needle)==1
        assembly=assembly.replace(needle,needle.replace('\nret','\neor x0,x0,#0xff\neor x0,x0,#0xff\nret'));path.write_text(assembly)

    native=r'''
#include <jni.h>
#include <stdint.h>
typedef uint64_t(*fn)(uint64_t);
#define DECL(n) extern uint64_t cp_call##n(uint64_t);
DECL(0) DECL(1) DECL(8) DECL(9) DECL(16)
extern uint64_t cp_indirect(uint64_t),cp_callback(uint64_t),cp_reentry(uint64_t),cp_recursive(uint64_t),cp_internal(uint64_t),cp_tail(uint64_t);
struct pair{uint64_t a,b;};struct triple{uint64_t a,b,c;};
extern struct pair cp_paircall(uint64_t,uint64_t);
extern struct triple cp_sretcall(uint64_t,uint64_t);
extern uint64_t cp_probe(void*,uint64_t);
JNIEXPORT jlong JNICALL Java_org_catprotect_calllab_MainActivity_nativeCase(JNIEnv*e,jclass c,jlong a,jint k){
 (void)e;(void)c;
 fn functions[]={cp_call0,cp_call1,cp_call8,cp_call9,cp_call16,cp_indirect,cp_callback,cp_reentry,cp_recursive,cp_internal,cp_tail};
 if(k<0||k>=11)return -1;return functions[k](a);
}
JNIEXPORT jint JNICALL Java_org_catprotect_calllab_MainActivity_nativeExtra(JNIEnv*e,jclass c,jlong a,jlong b){
 (void)e;(void)c;struct pair p=cp_paircall(a,b);struct triple t=cp_sretcall(a,b);
 return (p.a!=(uint64_t)a+7)||(p.b!=((uint64_t)b^0x55))||t.a!=(uint64_t)a||t.b!=(uint64_t)b||t.c!=(uint64_t)a+(uint64_t)b||cp_probe((void*)cp_callback,a);
}
'''
    if a.auto_pthread:
        native+=r'''
#include <pthread.h>
#include <stdatomic.h>
static _Atomic unsigned worker_count,worker_checks;
static void* auto_worker(void* argument){
 for(unsigned i=0;i<16;i++){
  if(cp_callback(i)!=i*3+27||cp_recursive(i%4)!=3+(i%4)*(i%4+1)/2)return (void*)1;
  atomic_fetch_add(&worker_checks,2);
 }
 atomic_fetch_add(&worker_count,1);
 if(argument)pthread_exit((void*)73);
 return (void*)73;
}
JNIEXPORT jint JNICALL Java_org_catprotect_calllab_MainActivity_nativeThreads(JNIEnv* e,jclass c){
 (void)e;(void)c;atomic_store(&worker_count,0);atomic_store(&worker_checks,0);
 for(unsigned mode=0;mode<2;mode++)for(unsigned i=0;i<132;i++){
  pthread_t t;void* result;
  if(pthread_create(&t,0,auto_worker,(void*)(uintptr_t)mode)||pthread_join(t,&result)||result!=(void*)73)return 1;
 }
 pthread_t t[4];for(unsigned i=0;i<4;i++)if(pthread_create(t+i,0,auto_worker,0))return 2;
 for(unsigned i=0;i<4;i++){void* result;if(pthread_join(t[i],&result)||result!=(void*)73)return 3;}
 return atomic_load(&worker_count)!=268||atomic_load(&worker_checks)!=8576;
}
'''
    if a.auto_tls:
        native+=r'''
#include <pthread.h>
#include <stdatomic.h>
static pthread_key_t tls_test_key;
static _Atomic unsigned tls_test_callbacks,tls_test_errors;
static void tls_test_a(void* value){
 uintptr_t n=(uintptr_t)value;
 if(n<1||n>3||cp_callback(n)!=n*3+27)atomic_fetch_add(&tls_test_errors,1);
 atomic_fetch_add(&tls_test_callbacks,1);
 if(n>1&&pthread_setspecific(tls_test_key,(void*)(n-1)))atomic_fetch_add(&tls_test_errors,1);
}
static void tls_test_b(void* value){
 if(value!=(void*)3||cp_recursive(3)!=9)atomic_fetch_add(&tls_test_errors,1);
 atomic_fetch_add(&tls_test_callbacks,1);
}
static void* tls_test_worker(void* exit_now){
 if(pthread_setspecific(tls_test_key,(void*)3))return (void*)1;
 if(exit_now)pthread_exit((void*)73);return (void*)73;
}
JNIEXPORT jint JNICALL Java_org_catprotect_calllab_MainActivity_nativeTLS(JNIEnv* e,jclass c){
 (void)e;(void)c;atomic_store(&tls_test_callbacks,0);atomic_store(&tls_test_errors,0);
 for(unsigned i=0;i<160;i++){
  if(pthread_key_create(&tls_test_key,i%2?tls_test_b:tls_test_a))return 1;
  pthread_t t;void* r;if(pthread_create(&t,0,tls_test_worker,(void*)(uintptr_t)(i%2))||pthread_join(t,&r)||r!=(void*)73)return 2;
  if(pthread_key_delete(tls_test_key))return 3;
 }
 if(pthread_key_create(&tls_test_key,tls_test_a))return 4;
 pthread_t threads[8];for(unsigned i=0;i<8;i++)if(pthread_create(threads+i,0,tls_test_worker,0))return 5;
 for(unsigned i=0;i<8;i++){void* r;if(pthread_join(threads[i],&r)||r!=(void*)73)return 6;}
 if(pthread_key_delete(tls_test_key))return 7;
 return atomic_load(&tls_test_errors)||atomic_load(&tls_test_callbacks)!=344;
}
'''
    if a.auto_cpp_tls:
        native+='\nextern int cp_test_cpp_tls(void);\nJNIEXPORT jint JNICALL Java_org_catprotect_calllab_MainActivity_nativeCPP(JNIEnv* e,jclass c){(void)e;(void)c;return cp_test_cpp_tls();}\n'
    if a.dynamic_jni:
        native=native.replace('JNIEXPORT jlong JNICALL Java_org_catprotect_calllab_MainActivity_nativeCase','static jlong JNICALL registered_case')
        native=native.replace('JNIEXPORT jint JNICALL Java_org_catprotect_calllab_MainActivity_nativeExtra','static jint JNICALL registered_extra')
        native=native.replace('JNIEXPORT jint JNICALL Java_org_catprotect_calllab_MainActivity_nativeThreads','static jint JNICALL registered_threads')
        native=native.replace('JNIEXPORT jint JNICALL Java_org_catprotect_calllab_MainActivity_nativeTLS','static jint JNICALL registered_tls')
        native=native.replace('JNIEXPORT jint JNICALL Java_org_catprotect_calllab_MainActivity_nativeCPP','static jint JNICALL registered_cpp')
        native+=r'''
static jint JNICALL registered_array(JNIEnv* e,jclass c,jbyteArray array){(void)c;return (*e)->GetArrayLength(e,array);}
static jlong JNICALL registered_many(JNIEnv* e,jclass c,jlong a,jlong b,jlong d,jlong f,jlong g,jlong h,jlong i,jlong j){
 (void)e;(void)c;return (jlong)((uint64_t)a+(uint64_t)b*2+(uint64_t)d*3+(uint64_t)f*4+(uint64_t)g*5+(uint64_t)h*6+(uint64_t)i*7+(uint64_t)j*8);
}
__attribute__((visibility("hidden"))) const JNINativeMethod cp_jni_methods[]={
 {"nativeCase","(JI)J",(void*)registered_case},
 {"nativeExtra","(JJ)I",(void*)registered_extra},
 {"nativeArray","([B)I",(void*)registered_array},
 {"nativeMany","(JJJJJJJJ)J",(void*)registered_many},
'''
        if a.auto_pthread:native+=' {"nativeThreads","()I",(void*)registered_threads},\n'
        if a.auto_tls:native+=' {"nativeTLS","()I",(void*)registered_tls},\n'
        if a.auto_cpp_tls:native+=' {"nativeCPP","()I",(void*)registered_cpp},\n'
        native+=r'''};
JNIEXPORT jint JNICALL JNI_OnLoad(JavaVM* vm,void* reserved){
 (void)reserved;JNIEnv* e=0;if((*vm)->GetEnv(vm,(void**)&e,JNI_VERSION_1_6)!=JNI_OK)return JNI_ERR;
 jclass c=(*e)->FindClass(e,"org/catprotect/calllab/MainActivity");if(!c)return JNI_ERR;
 jint result=(*e)->RegisterNatives(e,c,cp_jni_methods,sizeof(cp_jni_methods)/sizeof(cp_jni_methods[0]));
 (*e)->DeleteLocalRef(e,c);return result==JNI_OK?JNI_VERSION_1_6:JNI_ERR;
}
'''
    if a.runtime_jni:
        native=native.replace('jint result=(*e)->RegisterNatives(e,c,cp_jni_methods,sizeof(cp_jni_methods)/sizeof(cp_jni_methods[0]));',
            'JNINativeMethod runtime_methods[sizeof(cp_jni_methods)/sizeof(cp_jni_methods[0])];\n'
            'for(unsigned i=0;i<sizeof(cp_jni_methods)/sizeof(cp_jni_methods[0]);i++)runtime_methods[i]=cp_jni_methods[i];\n'
            'jint result=(*e)->RegisterNatives(e,c,runtime_methods,sizeof(runtime_methods)/sizeof(runtime_methods[0]));')
    if a.protected_jni:
        native=native.replace('static jint JNICALL registered_array','__attribute__((visibility("protected"))) jint JNICALL cp_jni_array')
        native=native.replace('(void*)registered_array','(void*)cp_jni_array')
        native=native.replace('__attribute__((visibility("hidden"))) const JNINativeMethod cp_jni_methods[]={',
            '__attribute__((visibility("protected"))) jint JNICALL cp_jni_version(JNIEnv* e,jclass c){(void)c;return (*e)->GetVersion(e);}\n'
            '__attribute__((visibility("hidden"))) const JNINativeMethod cp_jni_methods[]={\n {"nativeVersion","()I",(void*)cp_jni_version},')
    if a.protected_canary:
        native=native.replace('__attribute__((visibility("hidden"))) const JNINativeMethod cp_jni_methods[]={',
            '__attribute__((noinline,visibility("protected"))) jint JNICALL cp_jni_canary(JNIEnv* e,jclass c,jlong a){(void)e;(void)c;volatile unsigned char buffer[64];__asm__ volatile(""::"r"(buffer):"memory");buffer[0]=(unsigned char)a;return buffer[0];}\n'
            '__attribute__((visibility("hidden"))) const JNINativeMethod cp_jni_methods[]={\n {"nativeCanary","(J)I",(void*)cp_jni_canary},')
    if a.indexed_canary:
        native=native.replace('buffer[0]=(unsigned char)a;return buffer[0];','unsigned index=((uint64_t)a>>8)&63;buffer[index]=(unsigned char)a;return buffer[index];')
    if a.protected_utf:
        native=native.replace('__attribute__((visibility("hidden"))) const JNINativeMethod cp_jni_methods[]={',
            'extern uint64_t cp_jni_utf(JNIEnv*,jstring);\n'
            'static jlong JNICALL registered_utf(JNIEnv* e,jclass c,jstring text,jint pending){(void)c;if(pending){jclass x=(*e)->FindClass(e,"java/lang/IllegalStateException");if(!x)return -7;if((*e)->ThrowNew(e,x,"fixture pending exception")){(*e)->DeleteLocalRef(e,x);return -8;}(*e)->DeleteLocalRef(e,x);}return (jlong)cp_jni_utf(e,text);}\n'
            '__attribute__((visibility("hidden"))) const JNINativeMethod cp_jni_methods[]={\n {"nativeUTF","(Ljava/lang/String;I)J",(void*)registered_utf},')
    if a.protected_bytes:
        from jni_bytes_fixture import NATIVE_WRAPPER
        native=native.replace('__attribute__((visibility("hidden"))) const JNINativeMethod cp_jni_methods[]={',
            NATIVE_WRAPPER+'\n__attribute__((visibility("hidden"))) const JNINativeMethod cp_jni_methods[]={\n {"nativeBytes","([BII)J",(void*)registered_bytes},')
    (out/'jni.c').write_text(native)
    (out/'MainActivity.java').write_text('''package org.catprotect.calllab;
import android.app.Activity;import android.os.Bundle;import android.util.Log;import android.widget.TextView;
public class MainActivity extends Activity {
 static{System.loadLibrary("catprotectcalls");}
 private static native long nativeCase(long a,int k);private static native int nativeExtra(long a,long b);
 @Override public void onCreate(Bundle saved){super.onCreate(saved);int cases=0,failures=0;
 long[] values={0,1,0xffffffffL,0x100000000L,0x100000005L,Long.MIN_VALUE,Long.MAX_VALUE,-1};
 int[] counts={0,1,8,9,16,16};
 for(long input:values){for(int k=0;k<11;k++){long a=input,want=0;
  if(k<6){want=33;for(int i=0;i<counts[k];i++)want+=(a+i)*(i+1);}
  else if(k==6)want=a*3+27;else if(k==7){a=input&3;want=5+a*3;}
  else if(k==8){a=input&15;want=3+a*(a+1)/2;}else if(k==9)want=a+11;else want=a+33;
  if(nativeCase(a,k)!=want)failures++;cases++;}
 if(nativeExtra(input,97)!=0)failures++;cases++;}
 String result="CATPROTECT_CALLS cases="+cases+" failures="+failures;Log.i("CatProtectCalls",result);
 TextView label=new TextView(this);label.setText(result);setContentView(label);
 if(failures!=0)throw new AssertionError(result);}}
''')
    if a.auto_pthread:
        java_source=(out/'MainActivity.java').read_text()
        java_source=java_source.replace('private static native long nativeCase',
            'private static native int nativeThreads();private static native long nativeCase')
        java_source=java_source.replace('String result="CATPROTECT_CALLS',
            'if(nativeThreads()!=0)failures++;Log.i("CatProtectCalls","AUTO_PTHREAD threads=268 checks=8576 failures="+failures);\nString result="CATPROTECT_CALLS')
        (out/'MainActivity.java').write_text(java_source)
    if a.auto_tls:
        java_source=(out/'MainActivity.java').read_text()
        java_source=java_source.replace('private static native long nativeCase',
            'private static native int nativeTLS();private static native long nativeCase')
        java_source=java_source.replace('String result="CATPROTECT_CALLS',
            'if(nativeTLS()!=0)failures++;Log.i("CatProtectCalls","TLS_DESTRUCTORS threads=168 callbacks=344 failures="+failures);\nString result="CATPROTECT_CALLS')
        (out/'MainActivity.java').write_text(java_source)
    if a.auto_cpp_tls:
        java_source=(out/'MainActivity.java').read_text()
        java_source=java_source.replace('private static native long nativeCase','private static native int nativeCPP();private static native long nativeCase')
        java_source=java_source.replace('String result="CATPROTECT_CALLS','if(nativeCPP()!=0)failures++;Log.i("CatProtectCalls","CPP_TLS destructors=32 failures="+failures);\nString result="CATPROTECT_CALLS')
        (out/'MainActivity.java').write_text(java_source)
    if a.thread_entries:
        java_source=(out/'MainActivity.java').read_text()
        java_source=java_source.replace('String result="CATPROTECT_CALLS', '''
 final java.util.concurrent.atomic.AtomicInteger errors=new java.util.concurrent.atomic.AtomicInteger();
 Thread[] pool=new Thread[8];
 for(int t=0;t<pool.length;t++){final int id=t;pool[t]=new Thread(new Runnable(){public void run(){
  try{for(int i=0;i<64;i++){long a=Long.MIN_VALUE+id*97+i;
   if(nativeCase(a,6)!=a*3+27)errors.incrementAndGet();
   if(nativeExtra(a,97)!=0)errors.incrementAndGet();
  }}catch(Throwable e){errors.incrementAndGet();}
 }});pool[t].start();}
 for(Thread thread:pool){try{thread.join();}catch(InterruptedException e){throw new RuntimeException(e);}}
 failures+=errors.get();Log.i("CatProtectCalls","JAVA_THREADS threads=8 checks=1024 failures="+errors.get());
 String result="CATPROTECT_CALLS''')
        (out/'MainActivity.java').write_text(java_source)
    if a.dynamic_jni:
        java_source=(out/'MainActivity.java').read_text()
        java_source=java_source.replace('private static native long nativeCase',
            'private static native int nativeArray(byte[] a);private static native long nativeMany(long a,long b,long c,long d,long e,long f,long g,long h);private static native long nativeCase')
        java_source=java_source.replace('if(nativeExtra(a,97)!=0)errors.incrementAndGet();',
            'if(nativeExtra(a,97)!=0)errors.incrementAndGet();\n'
            'if(nativeArray(new byte[(i&15)+1])!=(i&15)+1)errors.incrementAndGet();\n'
            'long want=0;for(int k=0;k<8;k++)want+=(a+k)*(k+1);\n'
            'if(nativeMany(a,a+1,a+2,a+3,a+4,a+5,a+6,a+7)!=want)errors.incrementAndGet();')
        java_source=java_source.replace('checks=1024','checks=2048')
        (out/'MainActivity.java').write_text(java_source)
    if a.protected_jni:
        java_source=(out/'MainActivity.java').read_text()
        java_source=java_source.replace('private static native long nativeCase','private static native int nativeVersion();private static native long nativeCase')
        java_source=java_source.replace('final java.util.concurrent.atomic.AtomicInteger errors=',
            'final int jniVersion=nativeVersion();if(jniVersion<=0)failures++;\nfinal java.util.concurrent.atomic.AtomicInteger errors=')
        java_source=java_source.replace('if(nativeArray(new byte[(i&15)+1])!=(i&15)+1)errors.incrementAndGet();',
            'if(nativeArray(new byte[(i&15)+1])!=(i&15)+1)errors.incrementAndGet();\nif(nativeVersion()!=jniVersion)errors.incrementAndGet();')
        java_source=java_source.replace('checks=2048','checks=2560')
        (out/'MainActivity.java').write_text(java_source)
    if a.protected_canary:
        java_source=(out/'MainActivity.java').read_text()
        java_source=java_source.replace('private static native int nativeVersion();','private static native int nativeCanary(long a);private static native int nativeVersion();')
        java_source=java_source.replace('if(nativeVersion()!=jniVersion)errors.incrementAndGet();','if(nativeVersion()!=jniVersion)errors.incrementAndGet();\nif(nativeCanary(a)!=(int)(a&255))errors.incrementAndGet();')
        java_source=java_source.replace('checks=2560','checks=3072')
        (out/'MainActivity.java').write_text(java_source)
    if a.protected_utf:
        java_source=(out/'MainActivity.java').read_text()
        java_source=java_source.replace('private static native int nativeVersion();',
            'private static native long nativeUTF(String text,int pending);private static native int nativeVersion();')
        java_source=java_source.replace(' @Override public void onCreate',
            ' private static long utfExpected(String s){if(s==null)return -1;int h=0,n=0;for(int j=0;j<s.length();j++){int c=s.charAt(j);if(c>=0xd800&&c<=0xdbff&&j+1<s.length()&&s.charAt(j+1)>=0xdc00&&s.charAt(j+1)<=0xdfff){int v=0x10000+((c-0xd800)<<10)+(s.charAt(++j)-0xdc00);h=h*33+(240|(v>>18));h=h*33+(128|((v>>12)&63));h=h*33+(128|((v>>6)&63));h=h*33+(128|(v&63));n+=4;}else if(c>=1&&c<=127){h=h*33+c;n++;}else if(c<=2047){h=h*33+(192|(c>>6));h=h*33+(128|(c&63));n+=2;}else{h=h*33+(224|(c>>12));h=h*33+(128|((c>>6)&63));h=h*33+(128|(c&63));n+=3;}}return ((long)n<<32)|(h&0xffffffffL);}\n @Override public void onCreate')
        java_source=java_source.replace('final java.util.concurrent.atomic.AtomicInteger errors=',
            'final String[] utfTexts={null,"","ASCII","a"+(char)0+"b","中文",new String(new char[]{(char)0xd83d,(char)0xde00}),new String(new char[]{(char)0xd800}),"q"+(char)0xdfff+"Z"};\nfinal java.util.concurrent.atomic.AtomicInteger errors=')
        java_source=java_source.replace('if(nativeVersion()!=jniVersion)errors.incrementAndGet();',
            'if(nativeVersion()!=jniVersion)errors.incrementAndGet();\nString text=utfTexts[i%utfTexts.length];long utfGot=nativeUTF(text,0),utfWant=utfExpected(text);if(utfGot!=utfWant){errors.incrementAndGet();if(i<8)Log.i("CatProtectCalls","UTF_MISMATCH index="+(i%utfTexts.length)+" got="+Long.toHexString(utfGot)+" want="+Long.toHexString(utfWant));}\nif(nativeUTF(text,1)!=-2)errors.incrementAndGet();\nif(nativeUTF("after",0)!=utfExpected("after"))errors.incrementAndGet();')
        java_source=java_source.replace('checks='+str(java_checks-1536),'checks='+str(java_checks))
        (out/'MainActivity.java').write_text(java_source)
    if a.protected_bytes:
        from jni_bytes_fixture import JAVA_HELPERS
        java_source=(out/'MainActivity.java').read_text().replace(' @Override public void onCreate',JAVA_HELPERS+'\n @Override public void onCreate')
        java_source=java_source.replace('if(nativeVersion()!=jniVersion)errors.incrementAndGet();','if(nativeVersion()!=jniVersion)errors.incrementAndGet();\nif(!bytesCheck(a))errors.incrementAndGet();')
        java_source=java_source.replace(' String result="CATPROTECT_CALLS',
            ' Log.i("CatProtectCalls","BYTE_BUFFERS copy="+bytesCopies.get()+" direct="+bytesDirect.get());\n String result="CATPROTECT_CALLS')
        (out/'MainActivity.java').write_text(java_source)
    java_source=(out/'MainActivity.java').read_text()
    java_source=re.sub(r'JAVA_THREADS threads=8 checks=\d+',f'JAVA_THREADS threads=8 checks={java_checks}',java_source)
    (out/'MainActivity.java').write_text(java_source)
    (out/'AndroidManifest.xml').write_text('''<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="org.catprotect.calllab">
<uses-sdk android:minSdkVersion="23" android:targetSdkVersion="35"/><application android:label="CatProtect Call Lab" android:extractNativeLibs="false" android:allowBackup="false">
<activity android:name=".MainActivity" android:exported="true"><intent-filter><action android:name="android.intent.action.MAIN"/><category android:name="android.intent.category.LAUNCHER"/></intent-filter></activity></application></manifest>''')
    tools=a.ndk/'toolchains/llvm/prebuilt'/LOCK['ndk']['host']/'bin'
    extra_objects=[]
    if a.auto_cpp_tls:
        (out/'cpp_tls.cc').write_text(r'''
#include <pthread.h>
#include <stdint.h>
#include <atomic>
extern "C" uint64_t cp_callback(uint64_t);
extern "C" int __cxa_thread_atexit_impl(void(*)(void*),void*,void*);
extern "C" __attribute__((visibility("hidden"))) int __cxa_thread_atexit(void(*fn)(void*),void* obj,void* dso){return __cxa_thread_atexit_impl(fn,obj,dso);}
static std::atomic<unsigned> callbacks;static std::atomic<uint64_t> sum;
struct Item{uint64_t value;~Item(){sum+=cp_callback(value);callbacks++;}};
static void* work(void* p){thread_local Item a,b;uint64_t n=(uintptr_t)p;a.value=n;b.value=n+1;return 0;}
extern "C" int cp_test_cpp_tls(void){
 callbacks=0;sum=0;pthread_t threads[16];
 for(unsigned i=0;i<16;i++)if(pthread_create(threads+i,0,work,(void*)(uintptr_t)(i+1)))return 1;
 for(unsigned i=0;i<16;i++)if(pthread_join(threads[i],0))return 2;
 return callbacks!=32||sum!=1728;
}
''')
        obj=out/'cpp_tls.o'
        run(tools/'clang++.exe','--target=aarch64-linux-android23','-std=c++17','-O1','-fPIC','-fno-exceptions','-fno-rtti','-mno-outline-atomics','-c',out/'cpp_tls.cc','-o',obj)
        extra_objects.append(obj)
    original=out/'baseline.so'
    run(tools/'clang.exe','--target=aarch64-linux-android23','-shared','-fPIC','-O1',*(['-fstack-protector-strong'] if a.protected_canary else []),
        '-Wl,-z,max-page-size=16384','-Wl,-soname,libcatprotectcalls.so',out/'calls.S',out/'jni.c',
        *extra_objects,*([ROOT/'android/examples/jni_utf.c'] if a.protected_utf else []),*([ROOT/'android/examples/jni_bytes.c'] if a.protected_bytes else []),*([] if a.binary_guard else [ROOT/'android/runtime/stack_guard.c']),'-o',original)
    data=original.read_bytes();config=calls.config_for(data)
    if a.protected_jni:
        import struct
        elf=calls.lab.cp.Elf(data)
        for name,slot,args in [('cp_jni_array',171,3),('cp_jni_version',4,2)]:
            va,size=elf.symbol(name);offset=elf.offset(va,size)
            found=[i*4 for i,(w,) in enumerate(struct.iter_unpack('<I',data[offset:offset+size])) if w&0xfffffc1f in (0xd61f0000,0xd63f0000)]
            assert len(found)==1,found
            config['functions'][name]=dict(signature=dict(arguments=['pointer']*args,result='u64'),calls=[dict(
                offset=hex(found[0]),target=dict(jni_slot=slot),signature=dict(arguments=['pointer']*(1 if slot==4 else 2),result='u64'))])
    if a.protected_utf:
        from jni_utf_fixture import selection,verify_header
        verify_header(tools.parent/'sysroot/usr/include/jni.h')
        config['functions']['cp_jni_utf']=selection(calls.lab,data)
    if a.protected_bytes:
        from jni_utf_fixture import selection
        config['functions']['cp_jni_bytes']=selection(calls.lab,data,'cp_jni_bytes',{17,171,184,192,228},['pointer','pointer','u64'],stack_failure=True)
    if a.protected_canary:
        import struct
        elf=calls.lab.cp.Elf(data);va,size=elf.symbol('cp_jni_canary');offset=elf.offset(va,size)
        words=list(struct.unpack('<'+'I'*(size//4),data[offset:offset+size]))
        assert any(w&0xffffffe0==0xd53bd040 for w in words),'NDK canary lacks TPIDR_EL0'
        sites=[]
        for i,w in enumerate(words):
            if w&0xfc000000==0x94000000:
                imm=w&0x3ffffff
                if imm&(1<<25):imm-=1<<26
                sites.append(dict(offset=hex(i*4),target=hex(va+i*4+imm*4),signature=dict(arguments=[],result='void'),noreturn=True))
        assert len(sites)==1,sites
        target=int(sites[0]['target'],0)
        adrp,ldr,add,br=struct.unpack_from('<IIII',data,elf.offset(target,16))
        assert adrp&0x9f00001f==0x90000010 and ldr&0xffc003ff==0xf9400211 and br==0xd61f0220
        imm=((adrp>>5)&0x7ffff)<<2 | ((adrp>>29)&3)
        if imm&(1<<20):imm-=1<<21
        got=(target&~4095)+(imm<<12)+(((ldr>>10)&4095)*8)
        assert any(r['target']==got and r['type']==1026 and elf.metadata.symbols[r['symbol']]['name']=='__stack_chk_fail' for r in elf.metadata.relocations),'canary BL must resolve to __stack_chk_fail PLT'
        config['functions']['cp_jni_canary']=dict(signature=dict(arguments=['pointer','pointer','i64'],result='u64'),calls=sites)
    if a.dynamic_jni:
        from android.guard_injector import _symbols
        matches=[row[4] for name,row in _symbols(calls.lab.cp.Elf(data),2) if name=='cp_jni_methods']
        assert len(matches)==1
        if a.runtime_jni:
            va,size=calls.lab.cp.Elf(data).symbol('JNI_OnLoad');offset=calls.lab.cp.Elf(data).offset(va,size)
            import struct
            words=list(struct.unpack('<'+'I'*(size//4),data[offset:offset+size]));sites=[]
            for i,word in enumerate(words):
                if word&0xfffffc1f!=0xd63f0000:continue
                reg=(word>>5)&31
                if any(w&0xffc0001f==0xf9400000|reg and (w>>10)&4095==215 for w in words[max(0,i-12):i]):sites.append(dict(va=hex(va+i*4),register=reg))
            assert len(sites)==1,sites
            config['register_natives_sites']=sites
        else:config['jni_tables']=[dict(va=hex(matches[0]),count=4+int(a.auto_pthread)+int(a.auto_tls)+int(a.auto_cpp_tls))]
        unstripped=out/'unstripped.so';original.rename(unstripped)
        run(tools/'llvm-strip.exe','--strip-all','-o',original,unstripped)
        data=original.read_bytes();stripped=calls.lab.cp.Elf(data)
        assert not any(s[1]==2 for s in stripped.sections)
        assert not any(s['name'].startswith(('Java_','registered_')) for s in stripped.metadata.symbols)
    elif a.thread_entries:
        config['thread_entries']={
            'Java_org_catprotect_calllab_MainActivity_nativeCase':dict(arguments=['pointer','pointer','i64','u64'],result='i64'),
            'Java_org_catprotect_calllab_MainActivity_nativeExtra':dict(arguments=['pointer','pointer','i64','i64'],result='u64')}
        if a.auto_pthread:
            config['thread_entries']['Java_org_catprotect_calllab_MainActivity_nativeThreads']=dict(arguments=['pointer','pointer'],result='u64')
        if a.auto_tls:
            config['thread_entries']['Java_org_catprotect_calllab_MainActivity_nativeTLS']=dict(arguments=['pointer','pointer'],result='u64')
        if a.auto_cpp_tls:config['thread_entries']['Java_org_catprotect_calllab_MainActivity_nativeCPP']=dict(arguments=['pointer','pointer'],result='u64')
    provider=None
    if a.binary_guard:
        component=out/'stack-provider.so'
        run(tools/'clang.exe','--target=aarch64-linux-android23','-shared','-nostdlib','-fPIC','-O2',
            '-mno-outline-atomics','-fno-stack-protector','-fno-unwind-tables','-fno-asynchronous-unwind-tables',
            '-Wl,-z,max-page-size=16384,--hash-style=sysv,-Bsymbolic,--pack-dyn-relocs=none',
            ROOT/'android/runtime/stack_guard.c','-o',component)
        provider=component.read_bytes()
    (out/'selection.json').write_text(json.dumps(config,indent=2)+'\n')
    java=a.java_home/'bin/java.exe';bt=a.sdk/'build-tools'/LOCK['build_tools'];jar=a.sdk/'platforms'/LOCK['platform']/'android.jar'
    classes=out/'classes';classes.mkdir();dex=out/'dex';dex.mkdir()
    run(a.java_home/'bin/javac.exe','-source','8','-target','8','-bootclasspath',jar,'-d',classes,out/'MainActivity.java')
    run(java,'-cp',bt/'lib/d8.jar','com.android.tools.r8.D8','--min-api','23','--lib',jar,'--output',dex,*classes.rglob('*.class'))
    resource=out/'resources.apk'
    run(bt/'aapt2.exe','link','-I',jar,'--manifest',out/'AndroidManifest.xml','-o',resource)
    key=out/'test-key.p12';os.environ['CATPROTECT_TEST_PASSWORD']='android-test-only'
    run(a.java_home/'bin/keytool.exe','-genkeypair','-keystore',key,'-alias','catprotect-test',
        '-storepass:env','CATPROTECT_TEST_PASSWORD','-keypass:env','CATPROTECT_TEST_PASSWORD',
        '-dname','CN=CatProtect Call Lab','-keyalg','RSA','-keysize','2048','-validity','365')
    artifacts=[('baseline',data,None)]
    for i in range(3):
        work=out/f'work-{i}';work.mkdir()
        protected,report=calls.lab.protect(data,config,calls.lab.cp.BACKEND,work,
            stack_provider=provider,platform='android' if provider else None,auto_pthread=a.auto_pthread,auto_tls=a.auto_tls,auto_cpp_tls=a.auto_cpp_tls,a12=a.a12,mode=a.mode)
        (out/f'protected-{i}.so').write_bytes(protected)
        (out/f'protected-{i}.json').write_text(json.dumps(report,indent=2)+'\n')
        artifacts.append((f'protected-{i}',protected,report))
    adb=a.sdk/'platform-tools/adb.exe'
    def device(*args):return run(adb,'-s',a.serial,*args)
    deadline=time.monotonic()+180
    while True:
        ready=subprocess.run([str(adb),'-s',a.serial,'shell','getprop','sys.boot_completed'],capture_output=True,text=True,timeout=10)
        if ready.returncode==0 and ready.stdout.strip()=='1':break
        if time.monotonic()>deadline:raise RuntimeError('Android boot timeout')
        time.sleep(2)
    report=dict(experimental=True,formal_profile_enabled=False,binary_guard=a.binary_guard,auto_pthread=a.auto_pthread,auto_tls=a.auto_tls,auto_cpp_tls=a.auto_cpp_tls,runtime_jni=a.runtime_jni,protected_jni=a.protected_jni,protected_canary=a.protected_canary,protected_utf=a.protected_utf,protected_bytes=a.protected_bytes,indexed_canary=a.indexed_canary,thread_entries=a.thread_entries,dynamic_jni=a.dynamic_jni,serial=a.serial,
        abi=device('shell','getprop','ro.product.cpu.abilist'),bridge=device('shell','getprop','ro.dalvik.vm.native.bridge'),
        page_size=device('shell','getconf','PAGE_SIZE'),checkjni=device('shell','getprop','debug.checkjni'),runs=[])
    subprocess.run([str(adb),'-s',a.serial,'uninstall','org.catprotect.calllab'],capture_output=True,timeout=30)
    for name,library,_ in artifacts:
        unsigned=out/(name+'-unsigned.apk');aligned=out/(name+'-aligned.apk');apk=out/(name+'.apk')
        with zipfile.ZipFile(resource) as src,zipfile.ZipFile(unsigned,'w') as dst:
            for info in src.infolist():dst.writestr(info,src.read(info))
            dst.write(dex/'classes.dex','classes.dex',compress_type=zipfile.ZIP_DEFLATED)
            dst.writestr('lib/arm64-v8a/libcatprotectcalls.so',library,compress_type=zipfile.ZIP_STORED)
        run(bt/'zipalign.exe','-P','16','-f','4',unsigned,aligned)
        run(java,'-jar',bt/'lib/apksigner.jar','sign','--ks',key,'--ks-key-alias','catprotect-test','--ks-pass','env:CATPROTECT_TEST_PASSWORD','--out',apk,aligned)
        run(java,'-jar',bt/'lib/apksigner.jar','verify','--verbose',apk)
        run(bt/'zipalign.exe','-c','-P','16','4',apk)
        device('install','-r',apk)
        for i in range(2):
            device('shell','am','force-stop','org.catprotect.calllab');device('logcat','-c')
            launch=device('shell','am','start','-W','-n','org.catprotect.calllab/.MainActivity')
            deadline=time.monotonic()+25
            while True:
                log=device('logcat','-d','-s','CatProtectCalls:I','AndroidRuntime:E','libc:F')
                if ('CATPROTECT_CALLS cases=96 failures=0' in log
                    and (not a.auto_pthread or 'AUTO_PTHREAD threads=268 checks=8576 failures=0' in log)
                    and (not a.auto_tls or 'TLS_DESTRUCTORS threads=168 callbacks=344 failures=0' in log)
                    and (not a.auto_cpp_tls or 'CPP_TLS destructors=32 failures=0' in log)
                    and (not a.thread_entries or f'JAVA_THREADS threads=8 checks={java_checks} failures=0' in log)):break
                if 'FATAL EXCEPTION' in log or time.monotonic()>deadline:
                    (out/'failure.log').write_text(launch+'\n'+log);raise AssertionError(name+' failed: '+log)
                time.sleep(1)
            report['runs'].append(dict(artifact=name,iteration=i,apk_sha256=calls.lab.cp.sha(apk.read_bytes()),cases=96,failures=0,log=log))
            if a.auto_pthread:report['runs'][-1].update(worker_threads=268,worker_checks=8576)
            if a.thread_entries:report['runs'][-1].update(java_threads=8,java_thread_checks=java_checks)
            if a.protected_bytes:
                counts=re.search(r'BYTE_BUFFERS copy=(\d+) direct=(\d+)',log)
                assert counts and sum(map(int,counts.groups()))==2048
                report['runs'][-1].update(byte_array_copy_observations=int(counts[1]),byte_array_direct_observations=int(counts[2]),byte_array_entry_calls=4096)
            if a.auto_tls:report['runs'][-1].update(tls_threads=168,tls_callbacks=344)
            if a.auto_cpp_tls:report['runs'][-1].update(cpp_tls_destructors=32)
            print(name,f'run={i} ANDROID_CALL_PASS cases=96',flush=True)
    (out/'device-results.json').write_text(json.dumps(report,indent=2)+'\n')
    print('ANDROID_CALL_LAB_PASS baseline and 3 layouts; 2 runs each')


if __name__=='__main__':main()
