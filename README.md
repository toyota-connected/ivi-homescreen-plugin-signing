# ivi-homescreen-plugin-signing

Ed25519 keypair generation and ELF-section signing/verification tools
for [`ivi-homescreen`](https://github.com/toyota-connected/ivi-homescreen)
dynamic plugins.

## What this provides

Two small CLI tools used by build pipelines and the runtime plugin
verifier:

| Tool | Purpose |
|---|---|
| `keygen` | Generates a fresh Ed25519 keypair (32-byte raw seed + 32-byte raw public key) using OpenSSL's CSPRNG. Prints the SHA-256 fingerprint of the public key. |
| `sign_plugin` | Embeds an Ed25519 signature into the `.note.homescreen.sig` ELF section of a plugin `.so`, or verifies an existing signature. |

The signed message is:

    basename(plugin.so) || 0x00 || file_bytes_with_signature_zeroed

Plain Ed25519 (PureEdDSA, RFC 8032) is used so the tools work against
any OpenSSL >= 3.0; the entire `.so` is buffered in memory during sign
or verify, which is fine for plugin-sized files.

## Build

Requirements:

- CMake 3.19+
- OpenSSL 3.0+ (`libcrypto`)
- elfutils libelf
- GNU `objcopy` (or `llvm-objcopy`) — used at run time to embed the
  signature section
- C++17 compiler

```sh
cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build build
ctest --test-dir build --output-on-failure
```

## Usage

### Generate a keypair

```sh
./build/tools/keygen --secret plugin_sign.sec --public plugin_sign.pub
# prints: <sha256 fingerprint of public key>
```

The seed file is created with mode `0600` and must never be committed
or shipped. Commit only the `.pub` file.

### Sign a plugin

```sh
./build/tools/sign_plugin --sign \
    --key plugin_sign.sec \
    --input libfoo_plugin.so
```

`sign_plugin` shells out to `objcopy` to add (or replace) the
`.note.homescreen.sig` section, then patches the actual signature bytes
into the section in place. The original file is replaced atomically.

### Verify a plugin

```sh
./build/tools/sign_plugin --verify \
    --pubkey plugin_sign.pub \
    --input libfoo_plugin.so
```

Exit codes:

| Code | Meaning |
|---|---|
| 0 | Signature valid |
| 1 | I/O / parse error |
| 2 | Bad arguments or signature mismatch |

## Tests

Two layers:

- **Unit tests** (`tests/unit/`, GoogleTest, fetched via FetchContent):
  exercise `signing_core` and the `RunKeygenCli` / `RunSignPluginCli`
  entry points directly. Cover argument parsing, I/O failure, sign /
  verify roundtrip, tamper detection, wrong-key detection, key file
  size validation, and overwrite-protection semantics.
- **Integration tests** (`tests/integration/`): bash scripts that
  exercise the actual `keygen` and `sign_plugin` binaries end-to-end.

```sh
ctest --test-dir build --output-on-failure
ctest --test-dir build -L unit            # only unit tests
ctest --test-dir build -L integration     # only integration tests
```

## CI

GitHub Actions matrix in `.github/workflows/build.yml`:

| Job | Runner | Compilers |
|---|---|---|
| `linux` | ubuntu-22.04, ubuntu-24.04 | gcc, clang |
| `fedora` | fedora:latest container | gcc |
| `coverage` | ubuntu-24.04 | gcc + gcov + lcov + Codecov upload |

The `coverage` job builds with `--coverage`, runs the full test suite,
filters out `_deps/`, `/usr/`, and `tests/` from the report, and
uploads to [Codecov](https://about.codecov.io/). Set the
`CODECOV_TOKEN` repository secret to enable uploads (the action is
configured `fail_ci_if_error: false` so the job is non-blocking).

## Key rotation

Generate a new keypair, rebuild `homescreen` with the new public key
embedded, re-sign all plugins, and deploy as a full system update (the
host binary changes, so this is **not** a plugin-only OTA).

## Threat model

- The signing seed is sensitive and lives only in the CI key vault and
  on offline-signing operator machines. `keygen` writes it with mode
  `0600` and `sign_plugin` wipes it from memory before exit. The seed
  is never logged or copied into build artefacts.
- The verifier (this tool, and the runtime equivalent in
  `ivi-homescreen`) parses an attacker-controlled `.so`. It uses
  libelf's section walking — never `dlopen` — and bounds-checks all
  derived offsets against the file size before reading.
- Ed25519 signature verification is constant-time inside OpenSSL.
- This tool is one of several layers; on production targets it sits
  alongside dm-verity, IMA appraisal, and RAUC bundle signing. See
  the integration plan in
  `dynamic-plugins-integration/integration_plan.md` for the full
  trust chain.

## License

Apache 2.0. See `LICENSE`.
