# Validation scope

The software checkpoint used to prepare this preview passed 45 suites, 109 Python units, four parent engineering checks and 40 project APK runs. Its source identity was `2fb1951209f48728426bd48e8d6fa8a33178a17aada915b0352e31f770eeaac1`; the canonical backend hash was `0171e42add40d12aa04d805201d84d9b196f5cbc87880b00a5869279aeaa1d7e`. This is historical provenance, not an admission receipt for newly edited tooling or a new compiler build.

That checkpoint included 1008 GNU guest catch/cleanup comparisons, six 90-case nonlocal/signal layouts, LOCAL/GLOBAL cross-DSO tests with alternate stacks and forced interrupted admissions, three nonlocal failure cases, and 113664 compiler-shape comparisons. Two full protected images were rebuilt byte-for-byte and executed again.

Android evidence used project APKs, CheckJNI, 4096-byte pages and an x86_64 emulator with ARM64 native translation. Real ARM64 4096/16384-byte device acceptance remains pending. No actual business APK is included.

The public checkout has a separate source-only driver:

```sh
python3 android/tools/public_regression.py --output build/public-quick
python3 android/tools/public_regression.py --full --output build/public-full
```

Quick mode executes ten suites. Full mode executes 45, replacing the unavailable parent Windows checks with four Android-specific architecture checks. It bootstraps fixtures from source, records source/backend identity before target tests, rejects changes during execution, and writes actual command exit codes and logs. Current unit count is taken from the run output. The CI workflow is supplied as configuration; hosted results exist only after running it on a hosting service.

Do not equate build-only, static eligibility, QEMU, native-bridge and physical-device results. Public source preparation does not turn `formal_profile_enabled` or `release_eligible` on. The output under `build/` is local evidence and is excluded from the source manifest/archive.

JNI-slot and TST historical old-backend comparisons are optional and use only an actual local archived binary, never the newly built backend. They are absent from a source-only checkout. The current execution/differential and negative ABI checks remain mandatory; JNI receipts say whether the historical comparison ran.
