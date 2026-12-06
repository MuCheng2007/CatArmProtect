package org.catprotect.corpus;
import android.app.Activity;
import android.os.Bundle;
import android.util.Log;
import android.widget.TextView;
public class MainActivity extends Activity {
    static { System.loadLibrary("catprotectcorpus"); }
    private static native long nativeCase(long a,long b,int kind);
    @Override public void onCreate(Bundle saved) {
        super.onCreate(saved);
        long[] values={0,1,0xffffffffL,0x100000000L,0x100000005L,
            Long.MIN_VALUE,Long.MAX_VALUE,-1};
        int failures=0,cases=0;
        for(long a:values) for(long b:values) {
            long x=(int)a==0?a+5:a;
            int c=(int)a,y=(int)b;
            for(int i=0;i<3;i++){c=(c*33)^y;y+=7;}
            long[] expected={(x*17)^(b+3),a+0x1234,a&255,c&0xffffffffL};
            for(int k=0;k<4;k++) {
                cases++;
                if(nativeCase(a,b,k)!=expected[k]) failures++;
            }
        }
        String result="CATPROTECT_NDK cases="+cases+" failures="+failures;
        Log.i("CatProtectCorpus",result);
        TextView label=new TextView(this);
        label.setText(result);
        setContentView(label);
        if(failures!=0)throw new AssertionError(result);
    }
}
