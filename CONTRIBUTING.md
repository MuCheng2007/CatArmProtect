# Contributing to CatArmProtect (CAP)

Use a focused branch and keep input fixtures synthetic and source-buildable. Do not add third-party APKs, commercial executables, analysis databases, signing keys or local evidence directories.

Before a change, inspect Git status and read the build/architecture guides. Keep C++ production code concrete and free of virtual dispatch and RTTI. Preserve upstream copyright/license notices and update the vendor modification inventory when changing vendored files.

```sh
python3 android/tools/public_regression.py --output build/contributor-quick
python3 android/tools/public_regression.py --full --output build/contributor-full
```

Run the full driver for lifter/runtime/codec/ABI changes. Explain the concrete before/after behavior, actual target execution and remaining validation scope. Rebuild blobs from their sources when changing the runtime assembly; include specifications and generators.

The legacy `a06`–`a20` names identify source fixtures and historical stages. The public driver supplies their fixtures and Android architecture checks without a parent Windows repository. Historical acceptance tools require matching evidence and must not be used to relabel an unrelated build as admitted.

Only submit code you have permission to contribute under GPL-3.0-only. Keep unsupported instructions/ABI forms rejected; do not add silent NOP or zero-result fallbacks. Report emulator/native-bridge and real-device results separately.
