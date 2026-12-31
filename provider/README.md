# PIV age PKCS#11 bridge

This experimental module exposes one read-only virtual token to VeraCrypt. Its private data object is named `vault-key`, reachable as `token://slot/1/file/vault-key`.

The provider asks the adjacent `piv-age-helper` executable to identify an enrolled, connected YubiKey. VeraCrypt's normal token PIN dialog supplies the PIV PIN to `C_Login`. The provider sends that PIN and the selected identity to the helper through a private standard-input pipe. A successful helper operation returns exactly 64 keyfile bytes through a private standard-output pipe.

The token PIN dialog displays the selected identity's label. Opening a session binds that identity and label for the session lifetime. Login checks physical availability again and fails before passing the PIN if a different identity is now selected. Normal token-information calls reuse that selection, while idle presence probes are cached briefly.

`PIV_AGE_BRIDGE_CONFIG` must contain the absolute path of the selected configuration file. A launcher should set it only in the child process environment. The helper executable is resolved from the provider's own directory.

The provider implements PKCS#11 version 2.40 with token-wide login state. All sessions are read-only. The 64-byte keyfile is held in process memory while authenticated and cleared on logout, closing the last session, finalization, or provider unload. The library has no credential enrollment, object mutation, or cryptographic mechanism implementation. Private-key operations are supplied by the upstream age and YubiKey software used by the helper.

Helper failures return `CKR_DEVICE_ERROR`. This deliberately avoids VeraCrypt's automatic retry behavior for `CKR_PIN_INCORRECT`. Cancellation, an incorrect PIN, or an expired touch window requires an explicit new unlock attempt. Removing a YubiKey does not unmount an already-open VeraCrypt volume.

The Windows ABI uses 1-byte structure packing as required by VeraCrypt. `CK_ULONG` is `unsigned long`, including its platform-dependent width. Linux uses native structure alignment. The Windows child process runs in a private job with an inherited-handle allowlist. Linux uses private file descriptors and a separate process group. Helper timeouts terminate the process group and bound captured output.

## Build

Configure from the repository root or directly from this directory with CMake and a C++20 compiler. Windows builds use the static MSVC runtime. Linux builds require the normal platform C/C++ runtime and threading support.

The vendored Cryptoki headers are the unmodified OASIS PKCS#11 v2.40 Errata 1 headers. Their notices and source locations are recorded in `third_party/pkcs11/README.md`.

## Validation status

The provider requires integration testing with stock VeraCrypt and real YubiKeys before protecting personal data. The synthetic smoke test exercises the ABI, authentication gate, helper output-length rejection, session cleanup, and immutable-object behavior without accessing hardware.
