# VM 函数异常、signal 与非局部跳转

2026-12-06。本扩展仍采用二进制 ARM64 lifter 与运行时保护；输入库需链接本页的上下文 SDK。通过 `arm64-extended-lab-v1`、`--experimental` 显式开启，支持 VM 模式与 `--a12`。当前不把这一扩展声明为任意 ARM64 指令或任意 APK 的透明保护。

## C++ catch 与 cleanup

配置 `unwind: true, guest_eh: true`。解析原输入 ELF 的 CIE/FDE、LSDA call-site、action、type table 与 exception specification，保留原有语言 personality/typeinfo。依据原始调用 PC 建立紧凑 LSDA 调用坐标，由原 personality 决定匹配的 catch、cleanup 或继续传播。guest EH SDK ABI 为 2；合成调用坐标始终落在同一 FDE 内，兼容 LLVM libunwind 更新 IP 时重新查找 FDE 的行为。FDE 与 LSDA 之间有显式结束记录，landing stub 也有对应 FDE。

LSDA landing pad 重定向到 BTI native stub，再回到映射后的 VM 字节码 PC。异常对象与 selector 放回 guest x0/x1，关闭中断的字段窗口，继续执行原函数的 handler/析构指令；A12 的 owner 状态转换沿用同一 dispatch 路径。自身递归使用独立原生 VM 帧，因此 native unwinder 能逐层执行 cleanup。原始入口 callee-save snapshot 仍用于离开 VM 的 native unwind。

工具自动补充已知的 `__cxa_*`、`_Unwind_Resume`、GCC/Clang terminate helper 的调用契约。业务调用仍须声明签名。不能覆盖选中区域的 FDE、区域外 landing pad、未知编码和损坏/循环 action table 会被拒绝。旧的 `unwind: true` 单独配置仍保留原来的 throw-through-VM 范围。

## setjmp / longjmp

配置 `nonlocal: true`，使用 nonlocal SDK ABI 2 与对应 guard registration ABI 2。系统 libc 保有自己的 `jmp_buf` 格式、PAC、signal mask 与返回值语义。SDK 用汇编恢复原始 native SP/LR 后 tailcall libc，避免 returns-twice C 包装函数保存已经退出的临时栈帧。`longjmp(env,0)` 在跨 libc/native bridge 入口前规范为返回 1。

在选中函数内，工具把已验证的直接 `setjmp`、`_setjmp`、`sigsetjmp`/`__sigsetjmp`、`longjmp`、`_longjmp`、`siglongjmp` 调用重绑定到 SDK。VM 另存 guest callee-save GPR、SP、低 d8–d15、字段窗口及整个私有字节码状态；跳转时恢复目标、清理被跳过的 VM 帧，并恢复保护预算深度。volatile guest 局部变量所在的内存不回滚。

仍留在 native 的调用者或 helper 必须使用 `nonlocal.h` 中的 `catprotect_setjmp` / `catprotect_sigsetjmp` 等配对接口，尤其是跳回 VM 外部的目标。工具不猜测系统私有 `jmp_buf`，不接受未知或已经退出的 VM 帧对应的缓冲区。跨活跃 C++ 析构对象的 longjmp 不改变 C++ 语言本身的规则。

## signal

SDK `catprotect_sigaction` 保留用户 handler、mask 与 flags，转发原始 `siginfo_t` / native `ucontext`，支持普通 handler、SA_SIGINFO、SA_NODEFER、SA_ONSTACK 与 SA_RESETHAND。一次性 handler 的身份独立记录，兼容 native bridge 查询缓存。默认/忽略 disposition 直接交给 libc。

信号打断运行中的 VM 时，内核保存实际机器上下文；handler 可再次进入保护函数，正常返回后继续原 VM。备用信号栈会临时切换登记的栈边界与预算，返回或 siglongjmp 离开 handler 时恢复。同步 SIGSEGV 可跳回已登记的 sigsetjmp。测试信号显式解屏蔽并恢复原 mask/disposition，不假设 Java 工作线程继承的默认 mask 为零。

`ucontext` 的 PC 是生成后的真实机器 PC。这里不提供把任意原始 guest PC 写进 signal context 并恢复执行的接口。异步 bookkeeping 使用预分配上下文和阻塞信号的短临界区，handler 中不分配保存池。

## SDK 接入

将以下文件与输入库一起链接：

- C：`runtime/stack_guard.c`、`runtime/nonlocal.c`。
- 汇编：`runtime/nonlocal.S`。
- C++：`runtime/unwind.cpp`、`runtime/guest_eh.cpp`（开启 C++ 异常扩展时）。

C 文件按 C 编译，再由 C++ linker 链接，避免原子/TLS 语言 ABI 混用。使用 NDK AArch64 工具链、PIC、16 KiB 最大页布局；输入须保留 EH metadata 与选中函数的有效符号/范围。示例构建命令集中在 `tests/build_context_apk.py`、`tests/a18_guest_eh_integration.py` 和 `tests/a19_nonlocal_integration.py`。

每个调用线程先 `catprotect_stack_register(...)`，它在安全线程入口准备上下文池。新的 pthread、JNI 外部线程与 TLS 回调继续使用已有登记流程。退出前恢复应用 signal handler，并在无活跃 VM 时 unregister；池中保存的字节码在释放前清零。注册预算不会扩大线程实际栈：项目 APK 的深层 VM 递归使用显式 8 MiB Java 工作线程栈，并注册 4 MiB 预算。推荐备用信号栈至少 2 MiB，实际 VM 重入深度仍由注册预算和物理栈边界共同限制。

每个线程上下文最多 128 个活跃 VM 帧、128 个参与库的 guard、16 个 jump buffer、16 层信号作用域；保存池约 1.3 MiB。每份 SDK 有 128 个不可重用的 signal action 身份。容量不足停止/拒绝，不能静默跳过保护。

跨 `.so` 跳转时，两边 SDK 在同一线程、进入 VM 前绑定同一 opaque token：

```cpp
void* token = owner_catprotect_context_token();
int result = peer_catprotect_context_bind(token);
// 同时为两边库登记本线程栈。token 不跨线程转移。
```

绑定函数地址从对应库的导出符号获取；共享引用在各库安全 unregister 时解除。每个参与库都须满足自己的栈登记与 SDK ABI。备用信号栈同时切换全部已绑定 guard；跳转同时恢复各库的预算深度，涵盖 guard 已入栈但 VM 帧尚未发布、以及退出发布与预算扣减之间的间隔。SDK 的本地 weak hooks 与 protected exports 隔离各库状态，RTLD_GLOBAL 也不会隐式合并上下文。独立上下文不接受对方的 jump buffer；重新绑定会使本库旧上下文中的缓冲区失效。

## 复验

Linux/WSL：

```text
python3 android/tools/public_regression.py --full --output <new-regression-directory>
```

独立入口从源码生成输入，包含四项 Android 架构检查及集成回归，总计 45 组。新增语料包含 typed/catch-all、RAII 顺序、guest throw、重抛、递归、普通/信号跳转、跨 DSO、嵌套 signal、备用栈、SIGSEGV 恢复和 timer 中断。跨库 LOCAL/GLOBAL 两组还各强制中断 16 次帧发布前的入栈过程，含 8 次备用栈跳转。未知、失效缓冲区及未绑定 GLOBAL 库的反例必须故障；损坏 metadata 另有单测。

Windows Android 模拟器：

```text
python android/tests/build_context_apk.py --output <new-apk-directory> --serial emulator-5580
```

默认 baseline 与三份随机化 A12 APK，各执行两轮；每轮 1283 项，以及 4000 次原子争用递增。`--variants 0 --iterations 1` 仅供基线诊断，不能作为完整验收。当前 emulator 的 ARM64 native bridge 结果不替代真实 ARM64 4 KiB / 16 KiB 设备结果。

当前范围和历史软件基线见 [VALIDATION.md](VALIDATION.md)。`tools/context_bundle.py` 保留原工程冻结档案的复验协议；新独立源码应使用上述公开回归入口。软件测试不会打开硬件/正式发布门禁。
