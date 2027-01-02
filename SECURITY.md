# Security scope

This is experimental software for offline encrypted containers. Production readiness depends on end-to-end testing and review. Historical three-key hardware checks used the command-launcher integration. The newer Windows desktop GUI, bootstrap, and PIN channel have build and synthetic-test coverage; their complete hardware workflow and clean replacement-computer use have not yet been verified.

## Design boundaries

The operating system, executable files, and VeraCrypt driver must be trusted when unlocking. While a volume is mounted, applications on that computer can access its contents according to operating-system permissions. Physical removal of the YubiKey does not itself unmount an already open volume.

The root native launcher and GUI run with the invoking user's normal privileges. Only a separate broker requests elevation to start portable VeraCrypt for mounting, locking, or explicitly creating a vault. The GUI opens Explorer after checking the mounted container and does not launch Explorer from an elevated process. Portable use still loads VeraCrypt's Windows driver; it does not promise zero host state or universal compatibility.

PINs and decrypted keyfiles are runtime secrets. The desktop PIN travels over a one-use local named pipe restricted to the Windows account, expected VeraCrypt child PID, and selected identity. The provider verifies the GUI server PID. The elevated broker has a separate control pipe, bound to the intended processes/account, that carries no PIN. Provider/helper communication uses private standard-input/output pipes. Pipe names, public process IDs, and package paths can be process arguments or environment values; the PIN and plaintext keyfile must not be.

Connector code does not intentionally write the PIN or decrypted keyfile to disk or diagnostics. It clears owned PIN/key buffers where practical. Operating-system paging, crash dumps, managed text/string copies, third-party libraries, and a compromised host limit guarantees about removing all copies. A process running as the user, an administrator, or the kernel may be able to inspect or modify authentication processes; pipe ACLs and PID checks do not make an untrusted computer safe.

Every unlock must use an enrolled PIV credential. Cancellation, missing hardware, helper failure, or invalid decrypted length must leave the provider unauthenticated. A failed PIN attempt must not trigger automatic retries.

Provision supported PIV credentials with PIN policy `Always` and touch policy `Always` for the intended PIN-and-touch unlock flow. Authentication policy enforcement belongs to the YubiKey and the upstream plugin. This prototype relies on that provisioning and currently performs no independent runtime check of the credential's hardware policies. The connector supplies the entered PIN at most once per unlock attempt.

Vault data, identity descriptors, recovery information, and executables require backups. Retaining three hardware keys helps with individual key loss. A separately secured independent recovery method can cover loss of all hardware keys.

The hidden `.piv-age-bridge` folder is a packaging choice, not an access-control boundary. Keep the whole self-contained `app` directory and upstream components together. The desktop preview is explicitly simulated and cannot establish that a real vault is protected. Creating a new vault requires a separate confirmation; it must preserve existing files and must not enroll, reset, or replace hardware credentials. The old command launchers remain available as a legacy integration with a different native PIN interface.

## Reporting a vulnerability

Use the repository's private vulnerability reporting feature when available. Otherwise open an issue requesting a private reporting channel and include only a general description. Keep exploit details and sensitive material out of public reports until maintainers coordinate disclosure.
