# Validation record

This record covers the experimental connector and a disposable test volume. It describes observed behavior and the work remaining before a production release.

## Windows hardware prototype

The prototype was exercised on Windows 11 x64 with stock VeraCrypt 1.26.31, the age 1.4.0 library, and age-plugin-yubikey 0.6.0. A 32 MB AES/FAT container used a random 64-byte keyfile encrypted to three existing TagPQ PIV recipients. The PIV credentials were provisioned with PIN policy `Always` and touch policy `Always`.

| Check | Observed result |
| --- | --- |
| Create an ordinary VeraCrypt test container through the provider | Passed with the first YubiKey 5C NFC and its existing PIV credential |
| Open the test volume and write sample files | Passed through the native PIN interface and physical key touch |
| Lock the mounted test volume | Passed through the Windows launcher |
| Reopen with a YubiKey 5C Nano connected by itself | Passed, with both sample files matching their original SHA-256 hashes |
| Reopen with the third YubiKey, a second 5C NFC, connected by itself | Passed, with both sample files matching their original SHA-256 hashes |
| Reuse the same encrypted keyfile and container with all three keys | Passed |

These checks establish interoperability with one Windows environment. A larger volume, a different internal filesystem, or a different operating system needs its own functional checks.

## Automated builds and tests

The [initial implementation run](https://github.com/Breno-Godoi/piv-age-bridge/actions/runs/52877013120) passed on fresh Windows and Ubuntu runners for commit `80a3b4e`. The [launcher completion update](https://github.com/Breno-Godoi/piv-age-bridge/actions/runs/52877356980) also passed both jobs for commit `efc099b`.

Each job ran helper tests, `go vet`, helper compilation, provider configuration, provider compilation, and provider tests. The tests exercise path confinement, authenticated key length, malformed inputs, deterministic key selection, PIN retry prevention, immutable token behavior, session cleanup, and helper timeouts using synthetic fixtures.

The Linux CI result establishes compilation and synthetic test coverage. Linux PIV hardware authentication and mounted-volume behavior remain pending.

## Remaining validation

- Repeat opening, reading, writing, locking, and reopening on a clean replacement Windows computer while offline.
- Exercise the complete PIV and filesystem workflow on a clean Linux environment and record the required privileges and dependencies.
- Verify cancellation, removal during authentication, wrong-PIN handling, process termination, and unsuccessful unmounts with hardware.
- Check Windows driver cleanup and behavior after unexpected process exit or reboot.
- Exercise the documented upstream-tool recovery workflow independently of the connector.
- Provision and test a separate recovery method for plans that must cover loss of every enrolled hardware key.

Runtime volumes, identity descriptors, and authentication material are excluded from this repository. See the [security scope](../SECURITY.md) and [manual recovery](recovery.md) for the applicable assumptions.
