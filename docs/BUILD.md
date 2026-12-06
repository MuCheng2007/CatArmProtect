# Build and environment

The backend uses C++20 and Python 3.10+. GNU/Linux and Ubuntu/WSL are the supported build/test hosts for this preview. Python tooling has no third-party package requirement.

```sh
sudo apt-get install build-essential python3 cmake qemu-user \
  gcc-aarch64-linux-gnu g++-aarch64-linux-gnu binutils-aarch64-linux-gnu
sh android/backend/build.sh
```

The canonical build uses `-O2 -Wall -Wextra -Werror -fno-rtti` and writes `build/android-native/catprotect-arm64`.

An independent CMake entry is also supplied:

```sh
cmake -S . -B build/cmake -DCMAKE_BUILD_TYPE=Release
cmake --build build/cmake -j2
ctest --test-dir build/cmake --output-on-failure
```

CMake writes the backend to the same CLI location. Its optimization/link ordering can differ from the canonical build. The public test driver rebuilds the canonical backend before taking its source/backend identity.

For Windows APK tools, set `ANDROID_SDK_ROOT` (or `ANDROID_HOME`) and `JAVA_HOME`; optionally set `LLVM_BIN`. Explicit `--sdk`, `--java-home`, `--llvm` and `--adb` arguments take precedence. No workstation drive or account is embedded in defaults. The currently pinned NDK installer targets Windows; Linux backend/QEMU tests do not need the NDK.

```sh
python3 android/tools/public_regression.py --output build/quick
python3 android/tools/public_regression.py --full --output build/full
```

The driver builds the public JNI/ELF fixture from `android/examples/native.S` and `portable.c`. Existing output directories are rejected. Inputs, SDK archives and historical evidence are not downloaded implicitly by the tests.

`--jobs 2` through `--jobs 4` run suites concurrently with separate logs/output directories; the default is sequential. Shared fixtures and the backend are built once before workers start. The driver records every suite's command/exit status, finishes the requested set even if a suite fails, and succeeds only when all suites pass with unchanged source identity.

UTF/byte-array Linux tests use the included, pinned Apache-2.0 AOSP JNI header. They verify its hash and nine table slots before compiling. They need no NDK installation; Android APK builders continue to use/check the real installed NDK header.

To check generated blobs, install compatible LLVM tools and run:

```sh
python3 android/tools/generate_field_codec.py --check
python3 android/tools/generate_dispatch_layout.py --check
python3 android/tools/regenerate_runtime.py --llvm /path/to/llvm/bin --check
```
