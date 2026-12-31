# PIV age bridge

A portable PKCS#11 connector for age-encrypted keyfiles protected by YubiKey PIV credentials. VeraCrypt is the first integration target. Other applications that consume private PKCS#11 data objects may be able to use the same interface after compatibility testing.

For the VeraCrypt integration, the intended workflow is to connect an external drive, run the launcher, approve any required operating-system permission prompt, enter the YubiKey PIV PIN, and touch the key. Any enrolled recovery key should be able to open the same vault.

**Project status — experimental implementation under development.** Hardware authentication, VeraCrypt mounting, cancellation, and recovery require end-to-end validation before a production release.

## How it works

VeraCrypt supplies the encrypted volume format and filesystem integration. The connector exposes a private keyfile through VeraCrypt's PKCS#11 interface. A companion helper uses the official age library and age-plugin-yubikey to decrypt that keyfile with an enrolled PIV credential.

The unlock keyfile is encrypted for multiple independent YubiKeys. The encrypted keyfile and public identity descriptors travel with the vault. During unlocking, the PIN and decrypted keyfile pass through process memory and private pipes.

The prototype targets Windows x64 first. Linux support is a development target with its own filesystem, privilege, and PC/SC requirements. Portable Windows mounting requires administrator approval to load VeraCrypt's driver. Some driver state can remain until reboot.

## Upstream projects

- [VeraCrypt](https://github.com/veracrypt/VeraCrypt) provides the vault format, portable application, and signed Windows filesystem driver.
- [age](https://github.com/FiloSottile/age) provides the file-encryption implementation and plugin client.
- [age-plugin-yubikey](https://github.com/str4d/age-plugin-yubikey) provides PIV operations on supported YubiKeys.

This independently maintained integration is intended to be small enough for review and possible upstream adoption. Upstream maintainers decide whether to accept any contribution.

## Development

See [the architecture](docs/architecture.md), [contribution guide](CONTRIBUTING.md), and [security scope](SECURITY.md). Build instructions will track the executable components as they become available.

Runtime vaults, encrypted keyfiles, identity descriptors, personal files, and downloaded third-party binaries belong outside the source repository. The checked-in configuration uses generic filenames.

## License

Original connector code is licensed under the [MIT License](LICENSE). Upstream components retain their own licenses. See [third-party notices](THIRD_PARTY_NOTICES.md).

