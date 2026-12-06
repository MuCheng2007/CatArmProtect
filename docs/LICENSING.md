# Licensing and provenance

The component retains its existing **GPL-3.0-only** license. The complete text is at the repository root and in the vendored myVMP directory. The pinned upstream NOTICE explicitly specifies version 3 only; its copyright and disclaimer remain intact.

The vendored fork is based on [myVMP commit 03b625498db4ff72f48eade29d3d8f874b3aa2d3](https://github.com/TephrocactusMYC/myVMP/tree/03b625498db4ff72f48eade29d3d8f874b3aa2d3). `UPSTREAM.json`, `PATCHES.json` and `upstream.patch` describe the retained subset, exact file hashes and modifications. Additional runtime/SDK files are also covered by the component license.

No additional linking or runtime exception is supplied. Protected output can contain interpreter/SDK code from this distribution. Its redistribution and corresponding-source requirements need to be assessed for that embedded code; licensing the command-line tool does not by itself settle the license of every input or output application. See sections 5 and 6 of [the retained GPL text](../LICENSE).

Android SDK/NDK, LLVM, GNU tools, QEMU and the JDK are external tools. Their binaries, operating-system libraries, production keys and commercial analysis inputs are not bundled in this source candidate. The reference toolchain lock records tested inputs, not permission to relicense them.

The single test-only `android/tests/vendor/android-jni/jni.h` is pinned directly to AOSP libnativehelper under Apache-2.0, with original copyright, full license and source/hash metadata retained. It is not linked into the protector or injected runtime; its original license is not replaced by the component's GPL declaration.
