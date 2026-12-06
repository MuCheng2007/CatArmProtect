# Changelog

## Unreleased — 0.1.0-dev

- Removed the separate Ultra mode. VM now always executes fixed-PC/length native mutation before virtualization; `--mode ultra` is rejected.
- Require complete pre-mutation evidence for VM outputs and retain native Mutation as the second mode.

- Named the project CatArmProtect (CAP) and added its Chinese introduction, early-development status, iteration direction and community group.

- Prepared the standalone Android ARM64 source preview and source-only export.
- Added public build, architecture, validation, contribution and provenance documentation.
- Added a self-contained 45-suite test driver with source-built fixtures.
- Replaced workstation-specific SDK/Java/LLVM defaults with explicit arguments/environment discovery.
- Retained the tested lifter, VM/Mutation engine, SDK and generated runtime sources.
- Recorded guest C++ catch/cleanup and signal/nonlocal SDK ABI 2, including cross-DSO state restoration.

No public release is asserted by this entry. Real ARM64 4 KiB/16 KiB acceptance remains pending.
