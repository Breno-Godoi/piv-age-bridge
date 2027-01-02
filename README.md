# PIV age bridge

A portable PKCS#11 connector for age-encrypted keyfiles protected by YubiKey PIV credentials. VeraCrypt is the first integration target. Other applications that consume private PKCS#11 data objects may be able to use the same interface after compatibility testing.

The Windows desktop integration provides one root entry, `Open Vault.exe`. Its window accepts the YubiKey PIV PIN, requests Windows administrator approval for mounting, and prompts for the physical key touch. Once Windows confirms the vault is mounted, the unelevated app opens its contents in Explorer. The same window can lock the vault afterward.

**Project status — experimental prototype.** The earlier command-launcher integration created, opened, wrote to, locked, and reopened a disposable Windows VeraCrypt container with three independently enrolled YubiKeys. The newer desktop app, native root launcher, and PIN channel have separate build and synthetic-test coverage; the complete desktop PIN/touch/mount workflow has not yet been verified with hardware or on a clean replacement computer. Windows and Linux CI have passed helper and provider tests. Linux hardware mounting, failure handling, and manual recovery still require validation. See the [validation record](docs/validation.md).

## How it works

VeraCrypt supplies the encrypted volume format and filesystem integration. The connector exposes a private keyfile through VeraCrypt's PKCS#11 interface. A companion helper uses the official age library and age-plugin-yubikey to decrypt that keyfile with an enrolled PIV credential.

The 64-byte unlock keyfile is encrypted for multiple independent YubiKeys. The encrypted keyfile and public identity descriptors travel with the vault. During unlocking, the desktop app sends the PIN through a one-use local pipe restricted to the Windows account, the selected identity, and the exact VeraCrypt child process. The provider passes it to the helper through private standard-input pipes. The connector does not put the PIN or plaintext keyfile in command arguments, environment variables, or files.

The GUI stays unelevated. A separate elevated broker starts portable VeraCrypt and verifies the actual volume when mounting or locking. Portable Windows mounting requires administrator approval to load VeraCrypt's driver; some driver state can remain until reboot. The prototype targets Windows x64 first. The desktop GUI and root launcher are Windows-only; Linux is a development target for the helper/provider and needs separate filesystem, privilege, and PC/SC integration.

## Upstream projects

- [VeraCrypt](https://github.com/veracrypt/VeraCrypt) provides the vault format, portable application, and signed Windows filesystem driver.
- [age](https://github.com/FiloSottile/age) provides the file-encryption implementation and plugin client.
- [age-plugin-yubikey](https://github.com/str4d/age-plugin-yubikey) provides PIV operations on supported YubiKeys.

This independently maintained integration is intended to be small enough for review and possible upstream adoption. Upstream maintainers decide whether to accept any contribution.

## Development

The helper uses Go 1.25 or later. The provider and Windows native root launcher use C++20 and CMake 3.20 or later. The Windows desktop app uses .NET 10 and publishes a self-contained, multifile runtime. CI runs helper tests and native provider tests on Windows and Linux without hardware.

On Windows with a C++ build environment and Go available, run `scripts/build.ps1`. A portable LLVM/MinGW compiler can be supplied through `-CxxExecutable`, and a portable Go binary through `-GoExecutable`. Outputs go into `build/bin`.

On Linux, build and test the helper from `helper` with `go test ./...` and `go build ./cmd/piv-age-helper`. Configure the provider from the repository root with `cmake -S . -B build/native -DBUILD_TESTING=ON`, then build with `cmake --build build/native` and test with `ctest --test-dir build/native --output-on-failure`.

See the [desktop build, preview, and self-test instructions](desktop/README.md) for the Windows app. `--ui-preview` is an explicitly labeled simulation with no authentication, hardware access, or mounted drive.

See [the architecture](docs/architecture.md), [contribution guide](CONTRIBUTING.md), [security scope](SECURITY.md), [manual recovery](docs/recovery.md), and [validation record](docs/validation.md).

## Portable Windows desktop layout

The native `Open Vault.exe` entry lives at the drive or package root. Its support files stay together in the hidden `.piv-age-bridge` directory beside it:

```text
Open Vault.exe
.piv-age-bridge/
  app/PivAgeBridge.Desktop.exe   (with its complete .NET runtime files)
  bridge.json
  bin/piv-age-helper.exe
  bin/piv-age-pkcs11.dll
  tools/windows/                (verified portable upstream components)
  identities/                   (public identity descriptors)
  vault-key.age
  vault.hc                      (or a disposable example-volume.hc)
```

The bootstrap derives the support path from its own location. Configuration paths are relative to that support directory, so changing the external drive letter does not require editing them. The app's .NET runtime is shipped in `app`; it does not need a .NET installation and does not extract a single-file runtime to the host. Hiding the support folder is a presentation choice; encryption of the volume protects its contents.

Use a disposable test container first. Creating a new vault is an explicit operation and does not copy personal files into it or enroll/reset a YubiKey. The app distinguishes the small test vault from a full-size vault. A portable package still needs a compatible Windows system and permission to use VeraCrypt's driver; portability is not a guarantee that it works on every computer.

### Legacy command launchers

`integrations/veracrypt` retains the earlier PowerShell/CMD workflow with its own package-root layout. `Unlock.cmd` uses VeraCrypt's native PIN dialog; `Lock.cmd` verifies the mounted container before unmounting. These scripts remain available as a legacy integration. The historical three-key hardware checks in the [validation record](docs/validation.md) used this workflow, not the newer desktop PIN channel.

Runtime vaults, encrypted keyfiles, identity descriptors, personal files, and downloaded third-party binaries belong outside the source repository. The checked-in configuration uses generic filenames.

### Mounted-drive appearance

The optional `volume_label` setting names the mounted drive; the example uses `PIV VAULT`. Labels accept up to 11 ASCII letters, digits, spaces, underscores, or hyphens, beginning with a letter or digit, for compatibility with the FAT test volume. The optional `volume_icon` is a relative path to an ICO file. Copy `integrations/veracrypt/assets/vault.ico` to `assets/vault.ico` in the portable package when using the example configuration.

The legacy PowerShell launcher keeps appearance files inside the mounted volume and uses an icon-only `autorun.inf`, with no launch commands. It preserves unrelated existing appearance files and makes no drive-icon registry changes. The desktop integration supplies the root application icon and configured mounted-volume label; custom Explorer drive-icon display is not verified. Windows policies and [VeraCrypt's reported custom-icon limitation](https://github.com/veracrypt/VeraCrypt/issues/1654) can prevent that icon appearing. A mounted volume is unlocked regardless of its icon.

The original safe icon is MIT licensed. Its SVG source and a deterministic Windows ICO renderer are included; run `scripts/New-VaultIcon.ps1` to regenerate the multi-resolution ICO.

## License

Original connector code is licensed under the [MIT License](LICENSE). Upstream components retain their own licenses. See [third-party notices](THIRD_PARTY_NOTICES.md).
