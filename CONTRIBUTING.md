# Contributing

Issues and pull requests are welcome. Describe the operating system, CPU architecture, component versions, observed behavior, and expected result. Use synthetic vaults and disposable test credentials when reproducing a problem.

The project aims to keep cryptographic operations in age and age-plugin-yubikey, and volume mounting in VeraCrypt. Proposed changes should preserve compatibility with the upstream vault format and a documented manual recovery route.

Changes to the PKCS#11 module need validation of ABI layout, session lifecycle, cancellation, bounded subprocess I/O, and clearing of retained secrets. Changes to the helper need tests for configuration validation, credential selection, and exact plaintext length.

Hardware tests should explicitly record which YubiKey model and firmware were tested. Record failures as well as successes. Distinguish compiled support from a successful real mount.

Keep PINs, PUKs, recovery material, real identity descriptors, device serial numbers, personal filenames, and decrypted content out of issue reports and test fixtures. Use the private reporting process in SECURITY.md for security findings.

Submissions are licensed under the project's MIT License unless the change clearly identifies separately licensed material. Preserve upstream notices whenever importing third-party code.

