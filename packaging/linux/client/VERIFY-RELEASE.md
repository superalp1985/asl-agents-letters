# Verify an ASL Linux client release

`verify-release.sh` is self-contained for Linux client artifacts. It does not
read modules, keys, manifests, or helper files from the source repository and
does not require `PYTHONPATH`.

## What the signature covers

The Linux client release domain is exactly:

```text
ASL-LINUX-CLIENT-RELEASE-v1
```

The Ed25519 signature covers this byte sequence:

```text
UTF-8(domain) || 0x00 || manifest.json bytes
```

`manifest.json` is not reserialized by the verifier. The exact file bytes are
covered. A valid Linux client manifest is compact canonical JSON: ASCII,
sorted object keys, no insignificant whitespace, and exactly one trailing LF.
It binds the artifact filename, format version, platform, byte size, version,
and SHA-256:

```json
{"filename":"asl-client-linux-x86_64-1.0.0.tar.gz","format_version":1,"platform":"linux-x86_64-tar-gz","sha256":"<64 lowercase hex>","size":123,"version":"1.0.0"}
```

For `asl-client_<version>_amd64.deb`, `platform` is
`linux-x86_64-deb`. The artifact SHA-256 and size in the signed manifest must
match the actual artifact before the signature is accepted as covering the
release.

## One command

From the extracted tar package (the artifact and `signatures/` are one level
above the package directory), or after installing the deb:

```bash
# tar package
./verify-release.sh \
  ../asl-client-linux-x86_64-1.0.0.tar.gz \
  ../signatures/tar/asl-client-linux-x86_64-1.0.0.tar.gz.sig \
  ../signatures/tar/asl-client-linux-x86_64-1.0.0.tar.gz.release-key.pem \
  ASL-LINUX-CLIENT-RELEASE-v1 \
  ../signatures/tar/asl-client-linux-x86_64-1.0.0.tar.gz.sha256 \
  a7d2549b7b3444be1e530924e0d731dd3a5974274b8f2cd101337daf58a215f1

# installed deb
asl-verify-release \
  asl-client_1.0.0_amd64.deb \
  signatures/deb/asl-client_1.0.0_amd64.deb.sig \
  signatures/deb/asl-client_1.0.0_amd64.deb.release-key.pem \
  ASL-LINUX-CLIENT-RELEASE-v1 \
  signatures/deb/asl-client_1.0.0_amd64.deb.sha256 \
  a7d2549b7b3444be1e530924e0d731dd3a5974274b8f2cd101337daf58a215f1
```

The verifier checks:

1. The independently supplied public-key SHA-256.
2. The detached Ed25519 signature over the exact payload above.
3. The canonical manifest bytes.
4. The manifest's filename, platform, version, size, and SHA-256 against the
   actual tar or deb.
5. The adjacent SHA-256 sidecar when supplied.

The public-key fingerprint in the example is the project test-release key. For
any other release, obtain its fingerprint through an independent channel and
replace it. `SHA256SUMS` and `.sha256` files prove consistency only; they do
not prove who produced a package.
