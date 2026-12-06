# CatArmProtect（CAP）

**面向 Android ARM64 原生代码的开源二进制保护项目。**

CatArmProtect，简称 **CAP**，目前主要探索对 `arm64-v8a` 的 `.so` 函数进行代码变换与虚拟化保护，并提供 APK 重打包、对齐和签名工具。希望逐步建立一套可理解、可验证、能够持续演进的 ARM64 原生代码保护基础。

> **项目仍处于开发初期。** 当前实现还有很多不足，兼容性、保护强度、性能和使用体验都需要继续打磨。现阶段适合研究、交流和在测试项目中验证；后续会根据测试结果、实际接入和社区反馈持续迭代。

## 项目交流群

**交流群：1106271867**

欢迎交流 ARM64、Android Native、虚拟机设计、代码保护与逆向分析，也欢迎反馈问题、分享测试结果和参与开发。

## 目前在做什么

CAP 以已编译的 ARM64 ELF 共享库为输入，对明确选择的完整函数进行处理。目前提供两种保护路径：

| 模式 | 主要思路 |
| --- | --- |
| Mutation | 对原生指令进行等价改写和布局修复 |
| VM | 固定先执行保留 PC/指令长度的原生变异，再提升为 IR、生成字节码并虚拟化执行 |

选择 VM（含默认配置）就会执行前置变异，无需额外开关。报告记录变异与 VM 两个 pass、固定 PC 标记及实际改写数量；没有匹配变异规则的函数如实记录零次改写。

现阶段重点是 ARM64 `.so` 保护。APK 工具负责将处理后的库重新打包、对齐并签名；Java/Kotlin 的 DEX 保护尚未纳入当前范围。

基础配置支持部分整数、分支和内存操作。原生/JNI 调用、FP/NEON、原子操作、异常处理及 signal/longjmp 等扩展能力需要显式配置，其中部分功能还需要链接配套 SDK。具体接入条件见[使用说明](docs/USAGE.md)和[上下文 SDK](android/CONTEXTS.md)。

## 一些设计上的取舍

- **围绕实际二进制建立完整流程。** 从 ARM64 解码、语义表示、字节码生成到 ELF 写回和 APK 工具，尽量让各层职责清楚，便于定位问题和独立改进。
- **以函数为单位组合保护。** 可以根据函数特点选择保护模式，配合按需 handler、操作码与字段布局变化、寄存器角色布局、分派变体和整数状态转换，探索不同成本下的保护方式。
- **保留明确的语义与 ABI 边界。** 对调用、栈、寄存器和异常路径建立契约；遇到不支持或无法证明安全的形态时给出拒绝原因，方便逐步扩大覆盖范围。
- **运行时与生成器一起维护。** 汇编源码、生成规格、字节码编解码和生成后的运行时文件一并保留，并通过检查减少两边实现不一致的问题。
- **重视可复现验证。** 维护可从源码构建的测试语料、保护前后的执行对比、负例检查和独立构建入口，让后续修改有依据可查。

这些设计提供了继续迭代的基础，实际保护效果仍需要通过持续的对抗分析来检验。字节码编码与状态变换主要用于增加分析成本，当前不对抗逆向强度作等级承诺。

## 当前不足

- **覆盖范围仍有限。** 尚不能透明处理任意 ARM64 函数或任意 APK；复杂调用、编译器形态和真实业务场景还需要更多适配。
- **保护机制仍需深化。** 运行时模板、多样化和状态保护还有提升空间，对自动化语义恢复的抵抗能力需要专项验证。
- **真机与性能数据不足。** 目前主要依靠源码测试、QEMU 和模拟器验证，真实 ARM64 4 KiB/16 KiB 页设备验收、函数级性能和长期稳定性仍待补齐。
- **工具体验还比较早期。** 目前以命令行和显式选择配置为主，文档、诊断信息和接入流程会继续改进。

当前验证范围及结果的说明见[验证文档](docs/VALIDATION.md)。

## 后续迭代方向

接下来会围绕真实 ARM64 设备与业务语料扩大兼容性覆盖，补充延迟、内存和体积开销测量；同时建立面向实际产物的抗逆向基准，逐步改进 VM 多样化、状态表示和保护效果。构建、配置、错误诊断和文档也会持续整理。

项目会保持“小步实现、实际验证、记录边界”的迭代方式。欢迎带最小复现、编译选项和执行结果的问题反馈，也欢迎针对具体模块提交改进。

## 构建与试用

独立后端与源码回归使用 GNU/Linux 或 Ubuntu/WSL，要求 Python 3.10+ 和 C++20 工具链：

```sh
sudo apt-get update
sudo apt-get install build-essential python3 cmake qemu-user \
  gcc-aarch64-linux-gnu g++-aarch64-linux-gnu binutils-aarch64-linux-gnu
sh android/backend/build.sh
python3 android/tools/product.py profiles
python3 android/tools/public_regression.py --output build/public-quick
```

保护选定的整数叶函数示例：

```sh
python3 android/catprotect_android.py inspect input.so capabilities.json --symbol my_function
python3 android/catprotect_android.py so input.so output.so --symbol my_function
```

完整回归支持可选的并发执行：

```sh
python3 android/tools/public_regression.py --full --jobs 4 --output build/public-full
```

后端目前输出到 `build/android-native/catprotect-arm64`，脚本和 SDK 沿用现有技术标识。详细环境要求、输入约束、APK 签名和扩展配置请参阅[构建说明](docs/BUILD.md)与[使用说明](docs/USAGE.md)。

## 源码与文档

| 路径 | 内容 |
| --- | --- |
| `android/backend/` | 独立后端、类型化代码生成、字段编码与栈分析 |
| `android/vendor/myvmp/` | 固定版本的 myVMP 源码子集及修改记录 |
| `android/runtime/` | 栈预算、异常与 signal/nonlocal SDK |
| `android/tools/` | CLI、构建、生成、验证与源码导出工具 |
| `android/tests/`、`android/examples/` | 测试语料、示例与执行对比 |
| `docs/` | 构建、架构、使用、验证及许可说明 |

更多信息：[架构设计](docs/ARCHITECTURE.md) · [参与贡献](CONTRIBUTING.md) · [问题与安全报告](SECURITY.md)

## 来源与许可证

CAP 在固定版本的 [myVMP](https://github.com/TephrocactusMYC/myVMP/tree/03b625498db4ff72f48eade29d3d8f874b3aa2d3) 基础上进行 Android ARM64 集成与扩展，保留上游版权、许可证及修改记录。感谢上游项目和相关开源工具提供的基础。

项目主体采用 **GPL-3.0-only**，没有额外的运行时或链接例外。测试使用的单一 AOSP JNI 头文件保留 **Apache-2.0** 许可证及原始声明。具体边界见 [LICENSE](LICENSE)、[第三方说明](THIRD_PARTY_NOTICES.md)和[许可说明](docs/LICENSING.md)。

欢迎加入 **CatArmProtect（CAP）交流群：1106271867**，一起测试、讨论和逐步完善这个项目。
