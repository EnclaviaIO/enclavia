# Changelog

## Unreleased

- Regenerated the bindings with uniffi-dart `dde1fa0` (was tag
  `v0.2.1+v0.31.2`). The generated code now frees the native buffers it
  uses to pass arguments to Rust and the `RustBuffer`s Rust returns, and
  copies byte arrays out of them, so request and response data no longer
  stays in native memory after a call. The shared runtime now lives in
  `lib/uniffi_runtime.dart`, re-exported by `enclavia_ffi.dart`.

## 0.2.0

- First version prepared for pub.dev (adds the required `LICENSE` and
  `CHANGELOG.md`; published archives pin `enclavia-ffi` to the matching
  release tag).
- Tracks the 0.2.0 SDK release: transparent reconnect with re-verified
  attestation, and the shared 32 KiB vsock write chunking in
  `enclavia-protocol`.

## 0.1.0

- Initial release: UniFFI-based Dart bindings for the enclavia client SDK
  (`Client.connect` + `Client.fetch` over an attested Noise tunnel), with
  the native library built locally via Dart Native Assets.
