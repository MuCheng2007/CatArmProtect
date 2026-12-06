"""Native entry and Java-side array effects checks for the controlled APK."""
NATIVE_WRAPPER = r'''
extern uint64_t cp_jni_bytes(JNIEnv*,jbyteArray,jint);
static jlong JNICALL registered_bytes(JNIEnv* e,jclass c,jbyteArray array,jint mode,jint pending){
 (void)c;if(pending){jclass x=(*e)->FindClass(e,"java/lang/IllegalStateException");if(!x)return -7;
 if((*e)->ThrowNew(e,x,"fixture pending exception")){(*e)->DeleteLocalRef(e,x);return -8;}(*e)->DeleteLocalRef(e,x);}
 return (jlong)cp_jni_bytes(e,array,mode);
}
'''

JAVA_HELPERS = r'''
 private static native long nativeBytes(byte[] array,int mode,int pending);
 private static final java.util.concurrent.atomic.AtomicInteger bytesCopies=new java.util.concurrent.atomic.AtomicInteger(),bytesDirect=new java.util.concurrent.atomic.AtomicInteger();
 private static boolean bytesCheck(long input){
  for(int mode=0;mode<4;mode++){
   byte[] array=new byte[(int)((input>>>8)&31)];int sum=0;
   for(int j=0;j<array.length;j++){array[j]=(byte)(input+j*17);int value=array[j]&255;if(mode!=2)value=(value+1)&255;sum=sum*33+value;}
   byte[] before=array.clone();long got=nativeBytes(array,mode,0);boolean copy=(got&Long.MIN_VALUE)!=0;
   if((got&Long.MAX_VALUE)!=(((long)array.length<<32)|(sum&0xffffffffL)))return false;
   if(copy)bytesCopies.incrementAndGet();else bytesDirect.incrementAndGet();
   for(int j=0;j<array.length;j++){int value=before[j]&255;if(mode!=2&&!(mode==3&&copy))value=(value+1)&255;if((array[j]&255)!=value)return false;}
  }
  return nativeBytes(null,0,0)==-1&&nativeBytes(new byte[0],7,0)==-4&&nativeBytes(new byte[0],0,1)==-2&&(nativeBytes(new byte[0],0,0)&Long.MAX_VALUE)==0;
 }
'''
