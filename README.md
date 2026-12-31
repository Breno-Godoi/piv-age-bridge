# PIV age bridge

A portable PKCS#11 connector for age-encrypted keyfiles protected by YubiKey PIV credentials. VeraCrypt is the first integration target. Other applications that consume private PKCS#11 data objects may be able to use the same interface after compatibility testing.

For the VeraCrypt integration, the intended workflow is to connect an external drive, run the launcher, approve any required operating-system permission prompt, enter the YubiKey PIV PIN, and touch the key. Any enrolled recovery key should be able to open the same vault.

**Project status — experimental prototype.** The Windows integration has created, opened, written to, locked, and reopened a disposable VeraCrypt container. Three independently enrolled YubiKeys have opened the same test volume. Windows and Linux CI pass helper and provider tests. Clean replacement-computer use, Linux hardware mounting, failure handling, and manual recovery still require validation before a production release. See the [validation record](docs/validation.md).

## How it works

VeraCrypt supplies the encrypted volume format and filesystem integration. The connector exposes a private keyfile through VeraCrypt's PKCS#11 interface. A companion helper uses the official age library and age-plugin-yubikey to decrypt that keyfile with an enrolled PIV credential.

The 64-byte unlock keyfile is encrypted for multiple independent YubiKeys. The encrypted keyfile and public identity descriptors travel with the vault. During unlocking, the PIN and decrypted keyfile pass through process memory and private pipes.

The prototype targets Windows x64 first. Linux support is a development target with its own filesystem, privilege, and PC/SC requirements. Portable Windows mounting requires administrator approval to load VeraCrypt's driver. Some driver state can remain until reboot.

## Upstream projects

- [VeraCrypt](https://github.com/veracrypt/VeraCrypt) provides the vault format, portable application, and signed Windows filesystem driver.
- [age](https://github.com/FiloSottile/age) provides the file-encryption implementation and plugin client.
- [age-plugin-yubikey](https://github.com/str4d/age-plugin-yubikey) provides PIV operations on supported YubiKeys.

This independently maintained integration is intended to be small enough for review and possible upstream adoption. Upstream maintainers decide whether to accept any contribution.

## Development

The helper uses Go 1.25 or later. The provider uses C++20 and CMake 3.20 or later. CI runs helper tests and native provider tests on Windows and Linux without hardware.

On Windows with a C++ build environment and Go available, run `scripts/build.ps1`. A portable LLVM/MinGW compiler can be supplied through `-CxxExecutable`, and a portable Go binary through `-GoExecutable`. Outputs go into `build/bin`.

On Linux, build and test the helper from `helper` with `go test ./...` and `go build ./cmd/piv-age-helper`. Configure the provider from the repository root with `cmake -S . -B build/native -DBUILD_TESTING=ON`, then build with `cmake --build build/native` and test with `ctest --test-dir build/native --output-on-failure`.

See [the architecture](docs/architecture.md), [contribution guide](CONTRIBUTING.md), [security scope](SECURITY.md), [manual recovery](docs/recovery.md), and [validation record](docs/validation.md).

## VeraCrypt prototype

The files in `integrations/veracrypt` provide the Windows launcher. Copy them to the portable package root next to `bridge.json`. Keep `piv-age-helper.exe` and `piv-age-pkcs11.dll` together in `bin`. Add the verified upstream executables under `tools/windows` and the PIV identity descriptors under `identities`. Start with a small disposable container and the configuration in `examples/bridge.example.json`.

`Unlock.cmd` invokes VeraCrypt's native PIN interface and opens the mounted volume in Explorer. `Lock.cmd` unmounts the drive recorded by that launcher after checking its path and volume serial number. The launcher's process execution-policy option applies only to that PowerShell process. The [validation record](docs/validation.md) describes the tested behavior and remaining compatibility work.

Runtime vaults, encrypted keyfiles, identity descriptors, personal files, and downloaded third-party binaries belong outside the source repository. The checked-in configuration uses generic filenames.

### Mounted-drive appearance

The optional `volume_label` setting names the mounted drive; the example uses `PIV VAULT`. Labels accept up to 11 ASCII letters, digits, spaces, underscores, or hyphens, beginning with a letter or digit, for compatibility with the FAT test volume. The optional `volume_icon` is a relative path to an ICO file. Copy `integrations/veracrypt/assets/vault.ico` to `assets/vault.ico` in the portable package when using the example configuration.

The launcher keeps appearance files inside the mounted volume and uses an icon-only `autorun.inf`, with no launch commands. It preserves unrelated existing appearance files and makes no drive-icon registry changes. Windows policies and [VeraCrypt's reported custom-icon limitation](https://github.com/veracrypt/VeraCrypt/issues/1654) can prevent the icon appearing. The icon identifies the vault; a mounted volume is unlocked.

The original safe icon is MIT licensed. Its SVG source and a deterministic Windows ICO renderer are included; run `scripts/New-VaultIcon.ps1` to regenerate the multi-resolution ICO.

## License

Original connector code is licensed under the [MIT License](LICENSE). Upstream components retain their own licenses. See [third-party notices](THIRD_PARTY_NOTICES.md).
