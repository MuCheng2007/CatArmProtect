# Bounded AArch64 code generation

The C++20 value-object module is independent of VM/ELF ownership and has no
virtual dispatch or RTTI. `a64.hpp` provides role-aware instructions, labels,
literal data and transactional typed fixups. Unsupported operands, distances,
unknown fixups, overflow and overlapping patch sites throw.

`entry.hpp` plans B26, PIC ADRP+ADD+BR, non-PIE absolute entries and typed BRK
body erasure. Shared objects never use an unrelocated absolute entry. The ELF
writer independently decodes generated entries/tails before writing. If the
appended payload cannot be reached, it allocates a bounded near RX payload
segment in an unoccupied page-aligned VA hole; no hole means an explicit refusal.

`handler.hpp` is the declarative native handler/gateway plan used by the real
binary guard injector: constructor/destructor wrappers, thread gateways, RELRO
bootstrap and JNI registration stubs. It tracks saved-slot provenance, frame
bounds, call clobbers and return obligations for x18, x19..x29 and LR. Only a
matched saved platform slot can restore x18. Calls reserve a fixed three-word
slot: near BL plus NOP padding, or ADRP+ADD+BLR using ABI IP0. Both are PIC;
unsupported farther calls are refused. Raw one-word BL patch sites still require
B26 reach because the original instruction span is one word.

`allocation.hpp` allocates explicit half-open live intervals from declared
x9..17/x19..28 banks, returns a callee-saved preservation list, reuses registers
only across nonoverlapping intervals and rejects unplanned spills. It does not
infer IR liveness or silently spill. The gateway uses this allocator for its
bounded stack-copy temporary. `patch.hpp` applies template comparisons and
registry literals as checked transactions; comparison scans are constrained to
the dispatcher region rather than matching unrelated handler instructions.

The assembly VM remains the semantic template. A09 `dispatch.hpp` retains only
reachable semantic bodies, specializes fixed variant bits, relocates internal
control/address references and emits alias gates plus a signed relative table.
The runtime checks the byte index and gate range/alignment before BR. The host
and Python writer check exact assigned entry targets. Field/CFG codecs belong
to A10.
The allocator does not rewrite that template's register assignments.

In WSL Ubuntu:

```text
sh android/backend/build.sh
python3 android/tools/public_regression.py --full --output <new-directory>
```

The standalone runner includes GNU assembler comparisons and actual generated-code execution under QEMU AArch64. Historical milestone runners retain their original archival conventions. See [validation](../../VALIDATION.md) for current scope. Later field/CFG encoding and dispatch/register layouts are implemented in adjacent modules and assembly generators.
