# CatArmProtect（CAP）

面向 Android ARM64 原生代码的开源二进制保护项目。项目处于开发初期，兼容性、保护强度、性能和工具体验仍有不足，将根据测试结果与实际接入持续迭代。

**项目交流群：1106271867**。欢迎交流、测试、反馈问题和参与开发。

Binary-level protection for selected complete functions in `arm64-v8a` ELF shared libraries, with APK repackaging, signing and 16 KiB ZIP alignment. The input library does not need source-level virtualization markers. Java/Kotlin DEX protection is outside the current component.

The backend supports native Mutation and VM. VM always performs a PC/length-preserving native mutation pass before lifting and virtualization. VM features include per-function handlers, relative dispatch variants, register-role permutations, reversible bytecode field/state encoding, CFG boundary checks and optional A12 sibling state/fusion. Field encoding is not authenticated encryption.

The default `integer-leaf-v1` profile handles the supported integer/pointer leaf subset. Explicit experimental configurations add native/JNI ABI calls, thread budgets, FP/HFA/HVA and fixed NEON, atomics, PAC/BTI handling, unwind, guest catch/cleanup and signal/nonlocal contexts. Unknown instructions, incomplete functions and unsupported ABI shapes are rejected. Extended features require declarations and, where documented, the matching SDK.

Build and test from the repository root in GNU/Linux or WSL:

```sh
sh android/backend/build.sh
python3 android/tools/public_regression.py --output build/public-quick
python3 android/tools/public_regression.py --full --output build/public-full
```

The public runner builds its fixture from [example assembly](examples/native.S) and [portable C](examples/portable.c). It does not require the parent Windows project or historical evidence. Older milestone runners retain their original archival conventions; use `public_regression.py` for an independent checkout.

```sh
python3 android/catprotect_android.py inspect input.so report.json --symbol verify
python3 android/catprotect_android.py so input.so protected.so --symbol verify
python3 android/tools/product.py --help
```

For APK development set `ANDROID_SDK_ROOT` (or `ANDROID_HOME`) and `JAVA_HOME`; use explicit paths for build-tools, signing keys and input/output. Outputs must be new paths. The NDK environment lock is in [toolchain.lock.json](toolchain.lock.json); its installer and Android fixture builders currently target Windows.

SDK documentation: [thread budgets](runtime/README.md), [binary guard injection](runtime/BINARY-INJECTION.md), [guest EH and signal/nonlocal contexts](CONTEXTS.md). Software evidence and remaining hardware acceptance are described in [VALIDATION.md](VALIDATION.md).

The standalone root includes build/usage/contribution guides, CI configuration, source manifest and SPDX SBOM. This component and its modified myVMP dependency use GPL-3.0-only; retain [LICENSE](LICENSE), the upstream [NOTICE](vendor/myvmp/NOTICE), and the [modification inventory](vendor/myvmp/CHANGES.md). No additional runtime/linking exception is supplied.
