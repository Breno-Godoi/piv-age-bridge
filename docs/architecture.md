# Architecture

The connector exposes an age-encrypted keyfile through a private PKCS#11 data object. It connects age-compatible PIV credentials with applications that consume such objects. VeraCrypt is the first application integration. The filesystem and encryption formats remain those of the upstream projects.

## Windows desktop flow

1. The small native `Open Vault.exe` bootstrap locates `.piv-age-bridge/app/PivAgeBridge.Desktop.exe` beside itself and launches it with the absolute support-directory path. It does not elevate the GUI or require an installed .NET runtime.
2. The unelevated GUI validates the package, reads the current mount state, and probes for an enrolled YubiKey without a PIN. It displays the selected public identity label. If multiple enrolled keys are connected, the helper selects the first matching identity in configured order.
3. The user enters the PIV PIN in the masked app field. On Open, the GUI creates a private control pipe and starts a separate copy of itself in elevated broker mode through Windows UAC. The control channel carries the requested operation, pipe identifiers, and public process metadata; it does not carry the PIN or plaintext keyfile.
4. The broker validates the control server's PID, executable path, session, and pipe-owner account. The GUI accepts only the broker PID it started. The broker revalidates package paths, serializes package operations, and starts the stock VeraCrypt executable with the provider module and the `vault-key` URI. It reports the exact VeraCrypt child PID to the GUI.
5. In desktop mode, the PKCS#11 token advertises a protected authentication path. This means an application-managed PIN channel, not a physical hardware PIN pad. The provider checks the GUI pipe server's PID and requests the selected identity. The GUI's one-use PIN server restricts access to its Windows account, verifies the exact VeraCrypt client PID and selected identity, and returns the PIN. A channel failure does not fall back to another PIN dialog.
6. The provider starts its adjacent key helper using private standard-input/output pipes. The configuration path is a public command-line argument; the PIN and selected identity are JSON on standard input. The helper uses the official age plugin client to decrypt the key envelope. Supported provisioning uses PIV PIN policy `Always` and touch policy `Always`; the YubiKey and plugin enforce those configured policies.
7. The helper returns exactly 64 authenticated keyfile bytes. The provider exposes them as one private, read-only PKCS#11 data object named `vault-key` through `C_GetAttributeValue`. Stock VeraCrypt supplies the encrypted volume format and mounts the filesystem. The GUI opens Explorer from its unelevated process only after the backend verifies that the expected container is mounted.
8. Lock uses the broker to verify the container path and mounted-volume identity before asking VeraCrypt to unmount. It does not force a dismount of open files. Removing a YubiKey does not close a mounted volume. The provider clears its retained keyfile on logout, closing its last session, finalization, or unload.

The provider must reject mutation operations. Enrolling, resetting, deleting, or replacing YubiKey credentials is outside its interface.

The legacy PowerShell/CMD integration remains under `integrations/veracrypt`. Without the desktop pipe environment, the provider uses VeraCrypt's native PIN dialog. The native-dialog workflow and the newer desktop authentication channel have separate validation histories.

## Private messages and secret handling

Named Windows pipes use unpredictable names and an explicit ACL for the current account. The explicit account ACL allows the same user's elevated child to connect; `.NET`'s `CurrentUserOnly` restriction also compares elevation and is not used for this boundary. PID checks bind each channel to its intended peer. The PIN response is additionally bound to the selected identity. Messages have size limits and operations have timeouts; a rejected PIN does not trigger an automatic retry.

The GUI-to-broker control pipe contains no authentication secret. The GUI-to-provider PIN pipe and provider-to-helper standard-input pipe carry the PIN in memory. The helper returns the plaintext 64-byte keyfile only through its private output pipe. Connector code does not write either secret to disk, environment variables, diagnostic output, or process arguments. Managed text controls, libraries, paging, and crash dumps limit guarantees about removal of all copies; see [security scope](../SECURITY.md).

## Portable layout

The drive root contains the visible native launcher. Its sibling `.piv-age-bridge` support folder contains `bridge.json`, the encrypted keyfile, public PIV identity descriptors, the container, `bin` connector files, and `tools/windows` upstream components. `app` holds the complete self-contained, multifile .NET desktop publication. It is deliberately not a single-file bundle that extracts its native runtime onto the host. The folder's hidden attribute is cosmetic and does not provide data protection.

Configuration paths are relative to the support directory, so moving the drive does not depend on an original drive letter or user profile. The package resolver rejects paths outside that directory and redirected filesystem paths. New-vault creation is a separately confirmed operation for a new `vault.hc`; it neither migrates personal files nor reprograms keys. Existing vault files must not be overwritten.

Windows uses VeraCrypt's signed driver with administrator approval. The GUI and native bootstrap are Windows-only. Linux helper/provider builds need a separate frontend plus suitable filesystem support, privileges, and PC/SC access. Operating-system compatibility must be tested explicitly. Source code, offline instructions, and a standard encrypted keyfile envelope support recovery planning if the launcher becomes unavailable; the independent manual workflow still needs validation.

## Current evidence

The earlier command-launcher workflow opened a disposable volume with three physical YubiKeys. The desktop code builds, its labeled preview has been inspected, and synthetic tests exercise message bounds, path confinement, cancellation, PIN-copy cleanup, and exact PID/identity matching without hardware. Those results do not establish successful desktop PIV authentication or mounted-volume behavior. End-to-end desktop hardware testing and a clean replacement-computer test remain pending.

## Validation before a production release

- Open the same dummy vault with three independently enrolled physical keys.
- Verify PIN cancellation, absent keys, removal during authentication, and wrong-PIN handling without automatic retries.
- Mount, read, write, compare hashes, lock, and reopen on an offline Windows computer.
- Repeat on a clean Linux environment and document actual dependencies and required permissions.
- Check that keyfiles and PINs are absent from process arguments, diagnostic output, and files created by the connector.
- Confirm ordinary VeraCrypt and age tools can perform documented manual recovery.

## Upstream adoption

VeraCrypt's [security-token interface](https://veracrypt.io/en/Keyfiles%20in%20VeraCrypt.html) and [implementation](https://github.com/veracrypt/VeraCrypt/blob/master/src/Common/SecurityToken.cpp) supply the integration boundary. Any upstream proposal should include the tested behavior, component versions, threat model, and licensing review. Acceptance is a decision for the upstream maintainers.
