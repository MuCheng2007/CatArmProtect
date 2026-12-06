# Usage

First build the backend and inspect the exact input. A selection should come from trustworthy symbols or a matching map/range. Only complete functions are accepted; the tool does not virtualize an entire APK automatically.

```sh
python3 android/catprotect_android.py inspect input.so report.json --symbol verify
python3 android/catprotect_android.py so input.so output.so --symbol verify
python3 android/catprotect_android.py so input.so output.so --region 0x12340:0x80
```

For the unified product CLI, a leaf selection file looks like:

```json
{"schema":1,"profile":"integer-leaf-v1","libraries":{"lib/arm64-v8a/libbusiness.so":[{"symbol":"verify"}]}}
```

```sh
python3 android/tools/product.py so input.so output.so --selection selection.json --a12
```

APK signing requires explicit Android build-tools, Java and key paths. `SIGNING_PASSWORD` is an environment variable name, not a checked-in password:

```sh
python3 android/tools/product.py apk input.apk output.apk --selection selection.json \
  --build-tools /path/to/sdk/build-tools/36.1.0 --java /path/to/jdk/bin/java \
  --keystore /private/path/release.keystore --alias release --password-env SIGNING_PASSWORD
```

Use native executable names (`.exe`) for the Windows tools. Keep production keys outside the checkout. Source-only test builders create their own local test keys under ignored `build/` directories.

Experimental call/extended selections use a configuration object per library instead of a leaf list. Declare every native call's argument/return ABI. `fp`, `atomic`, `hardened`, `unwind`, `guest_eh` and `nonlocal` enable their respective extended checks. Guest EH and nonlocal contexts require the linked SDK; nonlocal/guard registration ABI 2 and guest EH ABI 2 must match. See [SDK details](../android/CONTEXTS.md) and the source in `android/tests/build_context_apk.py` for a complete configuration assembled from linked symbols.

`--mode mutation|vm` chooses native mutation or VM protection. VM (including the default) always runs PC/length-preserving native mutation before lifting/virtualization. Its report must contain both passes and the fixed-PC mutation evidence. The old `--mode ultra` option is removed and rejected. Guest EH/nonlocal support currently requires VM mode. `--a12` enables supported sibling-state/fusion behavior. An unsupported shape is a rejection, not a partial protection result.
