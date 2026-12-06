# Validation and reproducibility

Run `python3 android/tools/public_regression.py --full --output build/public-full` from a fresh standalone checkout under Linux/WSL. The runner builds both the backend and fixture from source, then executes 45 suites: four Android architecture checks, Python units, integration/differential tests and width/leaf regressions. It writes actual exit codes, logs and source/backend identity to the requested directory. Quick mode runs ten suites. The unit count is read from the execution log.

The four standalone checks cover value objects without virtual dispatch/RTTI, local module boundaries, header dependency cycles and the canonical source/blob set. These are Android checks; parent Windows scripts are not required by the public checkout.

The JNI-slot and TST tests retain optional comparisons against an archived old backend when that local artifact exists. The public archive does not include that binary: current execution, differential, wrong-target and malformed-contract checks still run, and JNI results explicitly record whether the historical comparison ran.

The software checkpoint preceding source preparation passed 45 suites, 109 Python units and 40 project APK runs. Its source identity was `2fb1951209f48728426bd48e8d6fa8a33178a17aada915b0352e31f770eeaac1`, with canonical backend SHA-256 `0171e42add40d12aa04d805201d84d9b196f5cbc87880b00a5869279aeaa1d7e`. This historical checkpoint is distinct from new source-preparation receipts. Frozen source, test logs and delivery archives remain in the original local evidence store and are not bundled in a source-only release.

That checkpoint included 1008 GNU guest catch/cleanup comparisons; six 90-case signal/nonlocal layouts; LOCAL/GLOBAL cross-DSO jumps with alternate stacks and interrupted guard admission; three expected nonlocal aborts; and 113664 compiler-shape comparisons. Two full protected images were rebuilt byte-for-byte and executed again. Extended SDK contracts and reproduction commands are in [CONTEXTS.md](CONTEXTS.md).

Android evidence uses project test APKs, CheckJNI and an x86_64 emulator translating ARM64 native code on 4096-byte pages. Physical ARM64 4096/16384-byte device acceptance remains pending. `hardware_verified`, `formal_profile_enabled` and `release_eligible` remain false. Source publication preparation does not change those product acceptance flags.

Generated code can be checked using `generate_field_codec.py --check`, `generate_dispatch_layout.py --check` and `regenerate_runtime.py --llvm /path/to/llvm/bin --check` in `android/tools/`. The standalone source exporter audits local documentation links, source-only scope, credential patterns, vendor deltas, manifest hashes and SBOM hashes. Hosted CI results exist only after the supplied workflow runs on a hosting service.
