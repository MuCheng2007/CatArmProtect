package org.catprotect.demo;

import android.app.Activity;
import android.os.Bundle;
import android.util.Log;
import android.widget.TextView;

public class MainActivity extends Activity {
    static { System.loadLibrary("catprotectdemo"); }
    private static native long nativeCheck(int a, int b);
    private static native long nativeWidth(long a, long b);

    private static long expected(int a, int b) {
        long x = a, y = b;
        for (int i=0; i<6; ++i) { x = (x * 17) ^ y; y += 3; }
        return x;
    }

    @Override public void onCreate(Bundle saved) {
        super.onCreate(saved);
        int failures = 0;
        for (int i=0; i<256; ++i) {
            int a = (i * 104729) ^ 0x80000000;
            int b = i * -97;
            if (nativeCheck(a,b) != expected(a,b)) ++failures;
        }
        long[] widths = {0,1,0xffffffffL,0x100000000L,0x100000005L,
            Long.MIN_VALUE,Long.MAX_VALUE,-1};
        for (long a : widths) {
            long expected = ((int)a == 0 ? a+5 : a) & 0xffffffffL;
            if (nativeWidth(a,7) != expected) ++failures;
        }
        Log.i("CatProtectTest", "CATPROTECT_WIDTH cases=8 failures=" + failures);
        String result = "CATPROTECT_NATIVE cases=256 failures=" + failures;
        Log.i("CatProtectTest", result);
        TextView label = new TextView(this);
        label.setText(result);
        setContentView(label);
        if (failures != 0) throw new AssertionError(result);
    }
}
