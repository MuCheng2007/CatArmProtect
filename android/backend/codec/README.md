# Field codec and CFG contract

`spec.json` is the versioned source of truth, included in source identity.
`generate_field_codec.py` emits C++ constants/step order and the actual A64
transform routine; `regenerate_runtime.py` refuses stale generated files.

`field.hpp` implements 8/16/32/64-bit reversible steps, explicit endian and
forward/backward storage-field layouts, transactional window transforms,
low-width state updates and PC-derived canonical entry state. Fields partition
an operand window in 8/4/2/1-byte chunks and are restored to canonical LE before
handlers read semantic operands. Outer stream and block/profile constants are
shared with the assembly runtime. This is an encoding protocol, not an AEAD.

`cfg.hpp` validates instruction coverage, block ownership and boundary placement,
static branch/call destinations and call continuations. Its immutable bitmap is
consumed by the actual dispatcher before opcode fetch. The active operand window
is re-encoded on the next dispatch and before top-level return. New code uses
local per-frame state; it does not change VM register assignments.

Use `public_regression.py --full` for standalone execution. Historical milestone runners retain their original archival conventions. See [validation](../../VALIDATION.md) for scope and reproduction.
