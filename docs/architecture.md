# Architecture

The connector exposes an age-encrypted keyfile through a private PKCS#11 data object. It connects age-compatible PIV credentials with applications that consume such objects. VeraCrypt is the first application integration. The filesystem and encryption formats remain those of the upstream projects.

## Components

1. The launcher locates its bridge directory and bundled tools, requests operating-system privileges when required, and starts VeraCrypt with a PKCS#11 module and keyfile URI.
2. The PKCS#11 provider exposes one private, read-only data object named `vault-key`. VeraCrypt requests a PIN through its own user interface and calls the provider's `C_Login` function.
3. The provider starts the key helper using private pipes and passes the configuration path as a command-line argument. The selected public identity and PIN are sent together as JSON through standard input.
4. The helper uses the official age plugin client to decrypt an age envelope addressed to the enrolled YubiKeys. Supported provisioning uses PIV PIN policy `Always` and touch policy `Always`. The YubiKey and plugin enforce those configured policies.
5. The helper returns exactly 64 keyfile bytes. The authenticated provider supplies those bytes through `C_GetAttributeValue`. VeraCrypt mounts the ordinary volume and opens the system file manager.
6. Locking unmounts the volume. Closing the token session clears the provider's retained keyfile buffer.

The provider must reject mutation operations. Enrolling, resetting, deleting, or replacing YubiKey credentials is outside its interface.

## Portable layout

The proposed runtime directory contains a generic `bridge.json`, the encrypted keyfile, public PIV identity descriptors, the optional container, the connector executables, and upstream portable tools. Paths are relative to that directory so moving the drive between computers does not depend on an original drive letter or user profile.

Windows uses VeraCrypt's signed driver with administrator approval. Linux needs suitable filesystem support and PC/SC access. Operating-system compatibility must be tested explicitly. Source code, offline instructions, and a recoverable standard keyfile envelope support recovery if the launcher becomes unavailable.

## Validation before a production release

- Open the same dummy vault with three independently enrolled physical keys.
- Verify PIN cancellation, absent keys, removal during authentication, and wrong-PIN handling without automatic retries.
- Mount, read, write, compare hashes, lock, and reopen on an offline Windows computer.
- Repeat on a clean Linux environment and document actual dependencies and required permissions.
- Check that keyfiles and PINs are absent from process arguments, diagnostic output, and files created by the connector.
- Confirm ordinary VeraCrypt and age tools can perform documented manual recovery.

## Upstream adoption

VeraCrypt's [security-token interface](https://veracrypt.io/en/Keyfiles%20in%20VeraCrypt.html) and [implementation](https://github.com/veracrypt/VeraCrypt/blob/master/src/Common/SecurityToken.cpp) supply the integration boundary. Any upstream proposal should include the tested behavior, component versions, threat model, and licensing review. Acceptance is a decision for the upstream maintainers.
