# Android fork modifications

Modified 2026-12-06, relative to upstream `03b625498db4ff72f48eade29d3d8f874b3aa2d3`. The original GPL/NOTICE remain unchanged.

The fork adds Android ABI/guard integration, typed native emission, field/state codecs, dispatch variants, source/exception CFG mapping and a VM exception-resume entry. Its canonical AArch64 assembly is paired with regenerated blobs/layouts. Other upstream architectures are retained as dependency source, not advertised Android CLI targets.

`PATCHES.json` lists every retained/omitted path and normalized content hash. `upstream.patch` contains the textual delta with repository-relative paths. Counts: {"added": 20, "modified": 26, "omitted": 0, "unchanged": 40}.
