# Architecture

The public component is a separate C++/Python Android pipeline. It does not link the parent project's Windows PE engine.

```mermaid
flowchart LR
  ELF[Selected ARM64 ELF function] --> Lift[Decoder and semantic IR]
  Lift --> Stack[Bounded stack / ABI checks]
  Stack --> Mode{Protection mode}
  Mode --> Mutation[Native mutation]
  Mode --> Pre[Fixed PC and length native mutation]
  Pre --> VM[Profiles, field codec and VM emission]
  VM --> Write[ELF metadata-preserving writer]
  Mutation --> Write
  Write --> APK[Optional APK repack, align and sign]
```

`android/backend` owns typed A64 emission/fixups, dispatch layouts, operand/field codecs and static stack analysis. `vendor/myvmp` supplies the pinned lifter, value IR, bytecode, state transformation and runtime foundation. Generated blobs remain paired with their assembly, layout definitions and generators.

C++ production objects have concrete value semantics. `check_architecture.py` checks virtual/RTTI keywords, component include boundaries, header cycles and the generated/build source set. It inspects Android source only, so a clean standalone checkout cannot pass by scanning an absent Windows tree.

The basic ELF writer preserves existing segment VAs and dynamic metadata, appends mapped payloads, redirects complete selected entries and destroys their old tails. APK tooling checks names, preserves DEX, aligns stored native libraries and signs only with the caller's explicit key. Output publication is transactional.

Call/FP/JNI forms use explicit contracts. The native guard checks stack bounds and budget before frame allocation. The context SDK delegates C++ language matching to the input library's personality and manages VM frames/windows, signal scopes and nonlocal restoration. See [the SDK guide](../android/CONTEXTS.md).

Other architectures retained in the upstream C++ subset are not advertised Android CLI targets. Runtime/ELF/parser changes require native QEMU comparisons and, for formal device claims, real ARM64 acceptance.

VM always performs the fixed-PC native mutation pass before lifting, including call, FP/atomic, unwind and nonlocal profiles. The selected function size, call-site addresses and EH/nonlocal PC maps remain unchanged. The Python writer independently reconstructs the mutation recipes and rejects missing or inconsistent pre-pass evidence. Functions without eligible recipes still carry a full fixed-PC pass record and zero rewrites.
