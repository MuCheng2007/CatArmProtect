# 已编译 ARM64 so 的预算组件内嵌

实验调用保护现可处理未链接预算SDK的输入so。注入器把组件的LOAD内容、动态符号和重定位合并进原文件，输出一个自包含so，不增加sidecar运行时依赖。仅编译我们自己的组件，输入业务so不需重编译。目标so通过导入的pthread_create创建的线程，可使用下方的自动注册选项。

## 命令

在工程根目录执行。输出及对应报告必须不存在；工具不覆盖原件。

```powershell
python android/tools/build_stack_provider.py build/stack-provider.so --platform android
python android/tools/protect_call_lab.py input.so protected.so --selection calls.json --stack-provider build/stack-provider.so --platform android
```

`calls.json`沿用实验调用配置：每个选中函数的入口签名，以及每个native调用点的offset、目标和签名。完整配置生成示例见公开测试 `android/tests/guard_injection_integration.py`。自动注入不推断未知调用的类型契约。

只做注入而不虚拟化：

```powershell
python android/tools/inject_stack_guard.py input.so initialized.so --provider build/stack-provider.so --platform android
```

Linux/QEMU验证组件须由Linux AArch64编译器独立生成：

```sh
python3 android/tools/build_stack_provider.py build/stack-provider-linux.so --platform linux --compiler /usr/bin/aarch64-linux-gnu-gcc
```

不要混用Android和glibc组件。平台选项显式指定libc名称；已知输入libc冲突拒绝。组件自身只允许无版本导入、无DT_NEEDED/TLS、普通RELA；未知重定位拒绝。

## 布局与生命周期

- 原LOAD的VA、原动态符号索引、原重定位记录及原依赖顺序保留。组件LOAD按16KiB对齐附加，保持W^X。
- 重建dynstr、dynsym、SysV hash、RELA和必要的VERSYM扩展；原版本依赖的字符串偏移保持有效。新增符号为未版本化导入。组件PLT重定位转为立即解析的GLOB_DAT，不借用原GOT的惰性绑定上下文。
- 更新PT_DYNAMIC、PT_PHDR、ELF头及相关节表。原GNU hash不再作为动态标签使用，组合表由新SysV hash描述。
- DT_INIT包装器先运行预算初始化，再调用原DT_INIT，随后由loader正常运行原INIT_ARRAY；保留loader传入的argc/argv/envp。DT_FINI包装器在原FINI_ARRAY和原DT_FINI后运行预算清理。
- 原GNU_RELRO区不修改。新增组件的GOT/relro区在构造初始化前通过mprotect只读化，按当前4096/16384页取整，真实mutable BSS不得重叠；LLD专用.relro_padding允许在只读区内。失败终止，不回退RW。该方案避免新增第二个PT_GNU_RELRO导致加载器遗漏原区域。

加载线程默认注册2MiB/8层/16KiB reserve。未被下面自动路径覆盖的新工作线程和外部JNI线程仍须在进入保护函数前注册；未注册继续在VM大帧分配前BRK拒绝。模块卸载前必须结束或注销其他注册线程，详见[预算契约](README.md)。

## 目标so创建的pthread自动注册

```powershell
python android/tools/build_stack_provider.py build/stack-provider-new.so --platform android
python android/tools/protect_call_lab.py input.so protected.so --selection calls.json --stack-provider build/stack-provider-new.so --platform android --auto-pthread
```

独立注入命令`inject_stack_guard.py`也支持`--auto-pthread`。组件需由包含`catprotect_pthread_create`的新源码生成。没有可适配的pthread_create导入重定位时拒绝，避免输出声称自动注册却没有实际入口。

注入器只将原输入的pthread_create函数指针重定位改为指向native线程创建包装器，覆盖JUMP_SLOT、GLOB_DAT、ABS64三种普通RELA形式，要求未定义函数导入、零addend和唯一写入位置。重定向的PLT记录从JMPREL移至RELA，以RELATIVE指向同文件包装器；其他原始符号及重定位不变。组件自身的pthread_create导入保持指向libc，防止递归创建。

包装器原样传递pthread_t输出、attr、业务入口和参数。子线程在进入业务入口前安装2MiB/8层/16KiB reserve默认策略；正常返回显式清理，pthread_exit及延迟取消经pthread-key析构清理。返回值和退出结果保持原样。启动上下文分配失败返回ENOMEM；原pthread_create失败时释放上下文并返回原错误。成功创建后若子线程注册失败，子线程abort；不会悄悄跳过业务入口。

范围与约束：

- 只适配该so的导入调用，包括其重定位后的函数指针；其他so、Java虚拟机、dlsym获取的pthread_create、直接clone创建的线程不覆盖。外部JNI线程仍需单独注册适配。
- 线程应正常返回、在无活动VM时pthread_exit，或在native区域接受延迟取消；不支持异步取消和跨活动VM的非局部退出。
- 线程退出的pthread-key析构函数需要下方`--auto-tls`适配；它与线程入口的`--auto-pthread`独立启用。
- 模块卸载前必须join所有使用包装器或保护函数的线程；未增加跨模块卸载的代码驻留机制。原有线程属性传入pthread_create，实际栈容量仍由每次VM入口检查。

报告`automatic_worker_registration="target-pthread-create-only"`、`external_jni_threads_registered=false`，并列出实际重定向槽位。原重定位确有指定变化，因此`original_symbols_and_relocations_preserved=false`，`other_original_relocations_preserved=true`；保护阶段的metadata_preserved只描述注入后输入到虚拟化输出之间。

## pthread-key 析构回调注册

```powershell
python android/tools/build_stack_provider.py build/stack-provider-tls.so --platform android
python android/tools/protect_call_lab.py input.so protected.so --selection calls.json --stack-provider build/stack-provider-tls.so --platform android --auto-tls
```

可与`--auto-pthread`、`thread_entries`及`jni_tables`组合；独立`inject_stack_guard.py`也支持`--auto-tls`。必须重新生成包含`catprotect_pthread_key_create`的新组件；输入需要有可适配的pthread_key_create导入，缺失时拒绝。

注入器仅重定向原输入的pthread_key_create普通RELA导入槽位，组件自己的key创建仍调用libc。每个非空析构函数地址绑定一个固定native回调身份；回调开始时通过scoped入口借用或注册预算，调用原析构函数，正常返回后清理本次临时注册。TLS value不包装、不改写，pthread_getspecific/setspecific及key_delete继续使用原API，重复析构轮次由libc控制。

成功发布的回调身份在组件生命期内不重新绑定。key被删除、编号被复用后，libc已取出的旧回调仍调用原析构函数，不会错调新key的析构函数。相同析构函数反复创建/删除key复用同一身份；创建失败的新身份回收，原错误返回；空析构函数直接透传。

当前每个组件最多绑定128个不同的非空析构函数地址，达到上限后创建新的地址返回EAGAIN；这是不同函数数目限制，非key数量限制。已绑定函数仍可继续创建key。用mutex串行创建，用原子指针发布供并发退出回调读取；不在运行时生成或修改可执行代码。

覆盖目标so通过适配导入注册的pthread-key析构函数；不自动覆盖其他模块创建的key、dlsym获取的key_create或直接TLS访问。C++ thread_atexit采用下一节的单独选项。回调必须正常返回，不支持跨活动VM展开、longjmp或异步取消。卸载前须等待所有相关线程退出/回调完成，并删除业务key；组件不会代替应用删除业务key，也不额外固定模块驻留。

报告`tls_destructor_registration="target-pthread-key-create-only"`，列出pthread_key_create重定向槽位及128身份上限。key_delete不需要重定向，成功身份的保留正是为了避免旧回调与key编号复用之间的混淆。

## C++ thread_local 析构

`protect_call_lab.py`及`inject_stack_guard.py`增加`--auto-cpp-tls`。它适配原输入导入的`__cxa_thread_atexit`/`__cxa_thread_atexit_impl`，只选择实际存在的未定义导入，未找到则拒绝。原object和DSO句柄原样传给系统impl，回调借用或临时注册预算；不改C++对象、不模拟异常展开。

它与pthread-key析构共用128个稳定函数身份，已发布身份不重绑；容量不足返回-1/ENOMEM，系统创建失败返回原状态并回收未发布身份。要求系统提供thread_atexit_impl；不存在时返回-1/ENOSYS。Linux用标准libstdc++实测原DSO寿命及实际卸载；Android用NDK生成thread_local对象，测试TU含直通系统impl的隐藏__cxa_thread_atexit转发函数，未打包libc++，不将该结果扩展为任意libc++版本兼容。

## 外部线程的导出入口注册

在现有`schema=1`、`functions`选择配置中添加`thread_entries`字段，声明由外部线程进入的native导出入口及整数/指针签名。例如：

```json
{
  "thread_entries": {
    "Java_com_example_Native_calc": {
      "arguments": ["pointer", "pointer", "i64"],
      "result": "i64"
    }
  }
}
```

这里前两个pointer分别为JNIEnv及jclass/jobject；配置使用机器字ABI。32位整数参数/结果可按u64寄存器载体转发低32位；不转换其数值。FP、变参、跨VM展开不支持。thread_entries与VM选择functions使用不同函数：JNI入口保持native，内部业务函数虚拟化。

仍使用`protect_call_lab.py --selection ... --stack-provider ... --platform android`，配置字段自动启用相应入口；可与`--auto-pthread`组合，无需增加Java/业务源码中的注册调用。组件必须由包含`catprotect_stack_enter/leave`的新源码生成。

注入器给声明的唯一可见导出函数生成native包装器，并更新dynsym及可选调试符号。对已定义导出符号的普通符号重定位会随符号地址指向包装器；原始函数实现和VA保留。包装器用256字节native帧保存整数参数/x8/x18/LR、转发最多64字节栈参数，调用原函数，再保存x0/x1结果并执行清理。

没有预算的线程进入时临时注册默认策略，返回时清理；已有预算则借用原记录，保留checkpoint、floor、预算及当前活动VM深度，嵌套回调不重配。外部线程可在入口返回后继续存活；测试确认四个外部线程存活时模块已实际卸载，随后线程退出没有残留key回调。

范围限于声明的导出符号查找入口。JNI按名称查找的Java_*入口已验证；RegisterNatives静态表采用下一节的独立配置，其他指向原VA的RELATIVE指针和直接分支没有自动改写。需要业务入口正常返回，不能用longjmp、pthread_exit、取消或C++展开越过包装器的清理。pthread-key析构再入可用上一节的独立选项适配。模块加载线程原有注册仍按预算契约清理；跨线程卸载前须注销加载线程。

报告列出每个入口的原VA、包装VA、签名及栈参数长度；`external_thread_registration_scope="declared-export-lookups"`。Android的`external_jni_threads_registered=true`表示已启用这些声明入口，不表示任意JNI入口都被发现或注册。

## RegisterNatives 静态方法表

在现有选择配置中声明已定位的JNINativeMethod表VA及元素数：

```json
{
  "jni_tables": [
    {"va": "0x12340", "count": 3}
  ]
}
```

该片段需与`schema=1`及业务VM选择`functions`合并。仍由`protect_call_lab.py --selection ... --stack-provider ... --platform android`执行；可与`thread_entries`、`--auto-pthread`组合。VA/count必须来自实际输入文件，工具不扫描猜测注册表，也不要求JNI实现有导出名或保留调试符号。

每项按ARM64的24字节JNINativeMethod读取name/signature/fnPtr，要求三者都有唯一、已解析的普通RELA指针。方法名/描述符限ASCII、1024字节内终止。工具解析JNI描述符以生成常规JNI的隐式JNIEnv、jclass/jobject及显式参数签名；支持整数、引用/数组、void和最多14个显式机器字参数，FP标量拒绝，FP数组仍按引用转发。不支持CriticalNative的无JNIEnv调用约定。

fnPtr支持R_AARCH64_RELATIVE或指向完整已定义函数的ABS64。注入器为每项生成scoped包装器，将该fnPtr重定位规范化为指向包装器的RELATIVE记录；保留方法名、描述符、表VA及其他记录。原有RELACOUNT前缀不删减。表可位于原RELRO段。输入没有符号表时仍从重定位取得本地JNI实现VA。

该选项仅改写声明的静态表；运行时构造表采用下一节的调用点适配。REL/RELR/APS2编码的静态表指针尚不改写。JNI包装实现与VM函数选择保持分离。表元素数由调用方明确提供，不意味着工具已证明RegisterNatives所有调用点的实际count。

报告列出每个方法的名称、描述符、原实现VA、包装VA和fnPtr槽位，并给出`jni_table_rewritten_slots`。只有表配置时，作用域为`declared-static-jni-tables`；与导出入口组合时为`declared-exports-and-jni-tables`。包装器的预算注册/清理及退出限制同上一节。

## 运行时 RegisterNatives 调用点

选择配置可声明保持native的RegisterNatives调用点：

```json
{
  "register_natives_sites": [
    {"va": "0x12340", "register": 8}
  ]
}
```

地址必须对应原始`BLR x8`。寄存器可为x4..x29但不含平台x18；不接受x30，因为注入BL会更新LR。调用点不得位于VM选区。小型native桩传入原真实目标，helper核对它等于当前JNIEnv表的RegisterNatives槽位215，随后复制当前方法表、解析实际描述符并包装函数指针。不修改原表，也不修改进程JNI函数表。

因此支持堆/栈上构造、复制或解密后传入的表。只适配声明调用点，其他模块或未声明点不覆盖。仅常规整数/引用JNI；拒绝FP、变参、CriticalNative和多于16个总机器字参数。每次1..256个方法，零count透传；每个组件最多128个不同的(函数地址,栈参数字节数)绑定。容量失败在调用真实registrar前回滚新绑定；真实registrar返回错误后保留已发布绑定，以兼容部分注册。原错误码原样返回。

运行时入口使用预编译固定RX桩及256字节native保存帧，不生成可写可执行代码。函数身份在组件生命期内保持稳定，临时预算在正常返回时清理；正常返回及卸载约束同其他包装入口。配置提供方须确认这是常规JNI调用约定，单独so无法推断DEX中的CriticalNative注解。

## 已执行验收

- `guard_injection_integration.py`：原件无SDK，包含版本化libc导入、原DT_INIT/DT_FINI和业务构造/析构。原件、注入件及三组随机保护布局逐项对比；每组8192次调用通过。包含跨native回调、递归、栈参数、pair/sret、x18/callee-saved、四工作线程显式注册和四次装卸；受保护构造结果34、析构及原DT_FINI组合结果116。
- 9类拒绝：重复组件、已知libc平台冲突、错误组件、缺平台、错误ABI、错误注册表、未知重定位、文本重定位、无节表。
- `build_call_apk.py --binary-guard`：NDK输入不链接SDK；基线及三组保护APK各启动两次，每次96项，共768项通过。签名及16KiB ZIP对齐通过。
- Android环境为4096页x86_64系统上的`libndk_translation.so`，APK仅携带ARM64库；尚无真实ARM64/16KiB设备结果。普通so/apk命令仍保持leaf-only。

证据：`build/android-milestones/A06-binary-guard/results.json`、`build/android-milestones/A06-binary-guard-apk/device-results.json`及`build/android-milestones/A06-binary-guard-summary.json`。

自动线程接入增量：`pthread_integration.py`完成三种重定位×三组保护布局，每组522个线程、66816次比较；含正常返回、pthread_exit、延迟取消、并发、重载及注册槽回收。未注册/128KiB栈负例均由信号处理器核对BRK C007后退出77；非零addend、窄指针和无导入拒绝。独立包装器测试验证ENOMEM/EAGAIN及分配/释放各一次。Android自动接入APK完成8轮、2144个线程、68608次线程内比较及768次原JNI检查。证据索引`build/android-milestones/A06-auto-pthread-summary.json`；Android仍为转译模拟器，未新增真实设备结论。

外部导出入口增量：`thread_entry_integration.py`三组各6720次入口调用，覆盖16参数、pair/sret、x18/callee-saved、嵌套入口及活动VM回调借用策略；每组四个外部线程存活期间，三次用dl_iterate_phdr确认模块实际卸载。五类配置负例拒绝。Android组合运行基线及三布局共八轮：64个Java工作线程、8192次线程内JNI检查，并通过2144个native线程/68608次比较及768项原JNI检查。证据索引`build/android-milestones/A06-thread-entry-summary.json`。

静态方法表增量：`jni_table_integration.py`三组各2880次方法表调用，覆盖本地RELATIVE及导出ABS64实现、四个外部线程、14个显式机器字参数和重复装卸；12类错误表/描述符配置拒绝。Android输入先strip-all，确认无调试符号表、无Java_*或registered_*导出，再由JNI_OnLoad实际RegisterNatives；五个注册方法包括数组引用和八个long的栈参数方法。基线/三保护布局共八轮通过：64个Java线程、16384次线程内检查，另有2144个native线程/68608次比较及768项原检查。JNI描述符单元测试加入后共34项通过。证据索引`build/android-milestones/A06-jni-table-summary.json`；仍是ARM转译模拟器。

TLS析构增量：`tls_destructor_integration.py`六组（独立TLS/组合pthread各三布局），各1024线程/2016回调，共6144线程/12096回调；涵盖正常返回、pthread_exit、延迟取消、三轮析构、并发key创建、key删除复用、两种预算key回收顺序及实际模块卸载。128个不同析构地址容量/空回调透传通过；独立故障注入证明删除编号复用后旧回调身份不变、原生创建失败回收身份。禁用TLS选项两个负例核对C007后退出77，缺少key_create导入拒绝。Android组合运行八轮新增1344个TLS测试线程/2752次回调，其他Java/native检查保持通过。证据`build/android-milestones/A06-tls-destructor-summary.json`。

A06最终增量：RELRO写入故障、运行时JNI表及C++ TLS/DSO寿命三能力均通过；完整软件回归16组全部通过。Android完整组合八轮包括256次编译器生成的C++ TLS析构、2752次pthread-key回调、16384次Java线程检查和原并发检查。正式审查及真机补验入口见[验证说明](../VALIDATION.md)。

上述验收数字为历史实现记录。独立源码使用 `public_regression.py --full` 重新复验。本二进制预算注入接口的正常返回约束仍适用；guest EH及signal/nonlocal扩展另需链接[上下文 SDK](../CONTEXTS.md)。
