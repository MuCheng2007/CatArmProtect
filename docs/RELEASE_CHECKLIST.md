# Source-preview release checklist

- Inspect the generated source manifest, provenance records and secret/path audit.
- Build from a fresh source archive and run the public test driver.
- Check the generated blobs with LLVM when assembly/specifications change.
- Retain GPL text, upstream notices, modifications and corresponding source.
- Review the contribution rights for newly supplied code and keep signing keys outside the repository.
- Choose the public hosting namespace, maintainer identity and private security-reporting channel.
- Review the exact staged files before creating a public repository or pushing a tag.
- Label this version a source preview; keep physical-device acceptance and stable binary-release claims separate.

The export tool prepares local files and a reproducible archive. It does not create a remote, push commits, publish releases or change repository visibility.

Verify an unchanged prepared snapshot and archive its registered files:

```sh
python3 android/tools/open_source.py verify .
python3 android/tools/open_source.py archive . --output ../source-preview.zip
```

The source manifest/SBOM describe a specific exported snapshot. Verification should fail after source edits until a new snapshot is prepared; do not reuse an old receipt for edited code.
