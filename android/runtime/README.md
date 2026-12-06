# 实验调用的线程预算组件

`integer-call-lab-v1`在分配135984字节VM frame之前检查当前线程的实际栈范围、注册预算和活动VM深度。缺失/不兼容组件或未注册线程均不放行；正式leaf工具仍可独立使用。

可以把`stack_guard.c`作为原生目标的一部分链接（例如CMake的`target_sources`），也可以使用[纯二进制内嵌接入](BINARY-INJECTION.md)，直接处理未链接SDK的已编译so。两种路径共用相同预算ABI；组件源文件需同时保留tls_slots.inc及dynamic_jni.inc。二进制内嵌支持pthread、pthread-key/C++ TLS析构、声明的导出入口/静态JNI表/运行时注册调用点，并在初始化时只读化组件GOT。范围和配置见接入说明；正式配置仍受真机门禁限制。

```cmake
target_sources(my_native PRIVATE /path/to/android/runtime/stack_guard.c)
target_include_directories(my_native PRIVATE /path/to/android/runtime)
```

组件构造优先级101：为加载线程尝试注册默认2MiB预算、8层活动VM、16KiB native reserve；默认优先级的业务构造函数在其后执行。组件析构在普通业务析构之后执行。未被自动pthread路径覆盖的新线程须在安全的线程入口显式注册，结束前注销；pthread-key析构也会清理正常退出线程的槽位。业务pthread-key析构中再次进入保护函数，可通过二进制内嵌的`--auto-tls`适配，范围及128个不同函数地址上限见[接入说明](BINARY-INJECTION.md)。

```c
if (catprotect_stack_register(2 * 1024 * 1024, 8, 16384) != 0) {
    /* 不调用保护函数；交给应用自己的初始化失败路径。 */
    return NULL;
}
protected_business_function();
catprotect_stack_unregister();
```

`catprotect_stack_status`返回栈范围、floor、checkpoint、预算和深度。活动VM期间重配/注销返回`-EBUSY`，不能动态放宽已生效的预算。注册失败返回负errno；它与进入VM时的`BRK #0xc007`准入拒绝分开。

注册成功表示策略已经安装，不保证此后任意栈深度都能进入VM；每次入口仍按当前SP检查。

逻辑范围来自`pthread_getattr_np`及`pthread_attr_getstack`，并保守排除reported guard；不以`/proc/maps`中的大块RW映射冒充线程栈。floor为逻辑下界+16KiB应急区与注册checkpoint-预算的较大值。入口要求`SP-frame-64-native_reserve >= floor`，且SP不超过逻辑上界并满足16字节对齐。

入口先将整数寄存器暂存至ABI caller-scratch向量寄存器，通过gettid定位128槽注册表；检查完成前不调整SP、不向线程栈写入、不调用C函数。依据Linux文档，syscall保留V0..V31：[System call behaviour](https://www.kernel.org/doc/html/latest/arch/arm64/sve.html#system-call-behaviour)。扩展 FP/SIMD 调用须显式声明 ABI 并使用对应配置。

预算约束保护函数的入口准入及跨native回调的累计栈位置；未插桩native代码本身的任意大栈分配不在证明范围内。native reserve须覆盖应用允许的native调用栈需求。所有注册线程应在模块卸载前退出或注销；跨VM异常及signal/longjmp须使用[上下文 SDK](../CONTEXTS.md)及其显式配置；普通预算接入不会自动获得这些能力。pthread_exit、fork或异步取消越过活跃VM仍不支持。

验证：`android/tests/thread_budget_integration.py`覆盖分配前拒绝、自定义逻辑栈哨兵、TLS退出清理、容量、活动VM重配拒绝和业务构造/析构顺序；软件基线及设备范围见[VALIDATION.md](../VALIDATION.md)。
