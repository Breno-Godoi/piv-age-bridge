# PIV age PKCS#11 bridge

This experimental module exposes one read-only virtual token to VeraCrypt. Its private data object is named `vault-key`, reachable as `token://slot/1/file/vault-key`.

The provider asks the adjacent `piv-age-helper` executable to identify an enrolled, connected YubiKey. VeraCrypt's normal token PIN dialog supplies the PIV PIN to `C_Login`. The provider sends that PIN and the selected identity to the helper through a private standard-input pipe. A successful helper operation returns exactly 64 keyfile bytes through a private standard-output pipe.

The token PIN dialog displays the selected identity's label. Opening a session binds that identity and label for the session lifetime. Login checks physical availability again and fails before passing the PIN if a different identity is now selected. Normal token-information calls reuse that selection, while idle presence probes are cached briefly.

`PIV_AGE_BRIDGE_CONFIG` must contain the absolute path of the selected configuration file. A launcher should set it only in the child process environment. The helper executable is resolved from the provider's own directory.

On Windows, a desktop frontend can set `PIV_AGE_BRIDGE_PIN_PIPE` to a simple local pipe name (1–128 ASCII letters, digits, dots, underscores, or hyphens) and `PIV_AGE_BRIDGE_UI_PID` to its decimal process ID. Both values must be valid or initialization fails. When both are absent, the existing native VeraCrypt PIN dialog is used.

With a configured channel, the token advertises `CKF_PROTECTED_AUTHENTICATION_PATH`. VeraCrypt calls `C_Login` with a null PIN, and the provider requests the PIN from the frontend over the local pipe. This is an application-controlled authentication path, not a hardware PIN pad. The client connects with `SECURITY_IDENTIFICATION`, checks the server process ID before sending anything, and applies one 30-second deadline to connect/write/read. The frontend must restrict its pipe to the intended account and verify that its client is the specific VeraCrypt child before asking for or sending a PIN.

The protocol is one UTF-8 JSON line in each direction, at most 8192 bytes. Request: `{"version":1,"identity":"identities/identity-1.txt","label":"PIV identity-1"}`. Response: either `{"version":1,"pin":"…"}` or `{"version":1,"cancel":true}`. Unexpected fields, duplicate fields, versions other than 1, and empty/oversized PINs fail closed. A cancellation returns `CKR_FUNCTION_CANCELED`; other channel failures return `CKR_DEVICE_ERROR`. No PIN retry is automatic. The selected identity is checked again after receiving the PIN, and owned secret buffers are cleared on exit. A channel failure never falls back to a second native PIN dialog.

The provider implements PKCS#11 version 2.40 with token-wide login state. All sessions are read-only. The 64-byte keyfile is held in process memory while authenticated and cleared on logout, closing the last session, finalization, or provider unload. The library has no credential enrollment, object mutation, or cryptographic mechanism implementation. Private-key operations are supplied by the upstream age and YubiKey software used by the helper.

Helper failures return `CKR_DEVICE_ERROR`. This deliberately avoids VeraCrypt's automatic retry behavior for `CKR_PIN_INCORRECT`. Cancellation, an incorrect PIN, or an expired touch window requires an explicit new unlock attempt. Removing a YubiKey does not unmount an already-open VeraCrypt volume.

The Windows ABI uses 1-byte structure packing as required by VeraCrypt. `CK_ULONG` is `unsigned long`, including its platform-dependent width. Linux uses native structure alignment. The Windows child process runs in a private job with an inherited-handle allowlist. Linux uses private file descriptors and a separate process group. Helper timeouts terminate the process group and bound captured output.

## Build

Configure from the repository root or directly from this directory with CMake and a C++20 compiler. Windows builds use the static MSVC runtime. Linux builds require the normal platform C/C++ runtime and threading support.

The vendored Cryptoki headers are the unmodified OASIS PKCS#11 v2.40 Errata 1 headers. Their notices and source locations are recorded in `third_party/pkcs11/README.md`.

## Validation status

The provider requires integration testing with stock VeraCrypt and real YubiKeys before protecting personal data. The synthetic smoke test exercises the ABI, authentication gate, helper output-length rejection, session cleanup, and immutable-object behavior without accessing hardware.
