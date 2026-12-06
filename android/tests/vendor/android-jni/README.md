# Test-only JNI reference header

`jni.h` is an unmodified AOSP libnativehelper header, pinned to commit
`aef2939781fc0b57b4477df7160935cdf5697919`. The original Android Open Source
Project copyright and Apache-2.0 notice are retained, with the complete license.
`UPSTREAM.json` records its source path and exact SHA-256.

It is used only to compile the Linux/QEMU UTF and byte-array test hosts and
fixtures. It is not part of the protector backend or injected runtime. The
tests check the nine used JNI table slots before compilation. Android APK
builders additionally check the actual installed NDK header; the pinned AOSP
header is not claimed byte-identical to that NDK revision.
