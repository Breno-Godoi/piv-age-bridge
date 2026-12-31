# Security scope

This is experimental software for offline encrypted containers. Production readiness depends on end-to-end testing and review.

## Design boundaries

The operating system, executable files, and VeraCrypt driver must be trusted when unlocking. While a volume is mounted, applications on that computer can access its contents according to operating-system permissions. Physical removal of the YubiKey does not itself unmount an already open volume.

PINs and decrypted keyfiles are runtime secrets. The intended transport is process memory and anonymous pipes. Operating-system paging, crash dumps, and a compromised host remain outside the connector's control. Memory-clearing code has practical limits in managed runtimes and third-party libraries.

Every unlock must use an enrolled PIV credential. Cancellation, missing hardware, helper failure, or invalid decrypted length must leave the provider unauthenticated. A failed PIN attempt must not trigger automatic retries.

Provision supported PIV credentials with PIN policy `Always` and touch policy `Always` for the intended PIN-and-touch unlock flow. Authentication policy enforcement belongs to the YubiKey and the upstream plugin. This prototype relies on that provisioning and currently performs no independent runtime check of the credential's hardware policies. The connector supplies the entered PIN at most once per unlock attempt.

Vault data, identity descriptors, recovery information, and executables require backups. Retaining three hardware keys helps with individual key loss. A separately secured independent recovery method can cover loss of all hardware keys.

## Reporting a vulnerability

Use the repository's private vulnerability reporting feature when available. Otherwise open an issue requesting a private reporting channel and include only a general description. Keep exploit details and sensitive material out of public reports until maintainers coordinate disclosure.
