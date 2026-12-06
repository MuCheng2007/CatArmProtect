# Third-party notices

| Component | Version/source | License | Inclusion |
| --- | --- | --- | --- |
| myVMP | `03b625498db4ff72f48eade29d3d8f874b3aa2d3`, [upstream](https://github.com/TephrocactusMYC/myVMP) | GPL-3.0-only | Modified `include`, `src`, `runtime` subset and original notices |
| AOSP JNI reference header | libnativehelper `aef2939781fc0b57b4477df7160935cdf5697919`, [source](https://android.googlesource.com/platform/libnativehelper/+/aef2939781fc0b57b4477df7160935cdf5697919/include_jni/jni.h) | Apache-2.0 | One unchanged test-only header; copyright, license and origin hashes in `android/tests/vendor/android-jni/` |
| GNU compiler / C++ library, QEMU | Installed by the developer | Their respective upstream licenses | Build/test tools; binaries are not bundled |
| Android SDK/NDK, LLVM, JDK | Reference versions in `android/toolchain.lock.json` | Their respective upstream terms | External build tools; binaries not bundled. Test JNI header listed separately above |

The upstream modification inventory and patch are included alongside its sources. The upstream research bibliography is retained to resolve its NOTICE link; citations are not incorporated source dependencies. No VMPacker, VmpProject or proprietary VMProtect code is included in this source candidate.

Generated runtime `.inc` files are retained with the assembly/specifications and regeneration scripts. They are generated from this GPL-covered source; the compiler itself is not redistributed here.
