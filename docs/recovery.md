# Manual recovery

The connector uses an ordinary VeraCrypt container and an ordinary age envelope containing its 64-byte keyfile. Keep compatible upstream tools and these instructions with an offline copy of the package.

Recovery requires one enrolled YubiKey and its PIV PIN, a matching public identity descriptor, the encrypted keyfile, and the intact volume. The YubiKey plugin needs appropriate smart-card support on the recovery operating system.

## Recovery without the connector

1. Obtain compatible, verified age, age-plugin-yubikey, and VeraCrypt executables. Add the plugin directory to the current process's search path.
2. Decrypt `vault-key.age` using age and the matching hardware identity. In this emergency workflow, choose a private recovery location for the resulting `recovered.key` file. That file contains the complete volume unlock key.
3. In VeraCrypt select the existing container, enable keyfiles, add `recovered.key`, and use an empty volume password for a container created by this integration. Preserve any separately configured volume settings.
4. Mount the volume and recover the files to the intended destination.
5. Unmount when finished and secure the recovered keyfile as carefully as any other recovery key.

For example, the age decryption command uses the following relative filenames. The PIN is entered interactively and the key is touched when requested.

```text
age -d -i identities/identity-1.txt -o recovered.key vault-key.age
```

This workflow recovers the same standard keyfile that the connector exposes in memory. It is useful when the connector executable is unavailable or incompatible with a recovery computer. Protect a separate independent recovery method if the recovery plan must also cover loss of every enrolled hardware key.

## Long-term copies

Preserve the volume, encrypted keyfile, public identity descriptors, component versions, licenses, source code, and recovery instructions. Test a representative copy periodically on another computer. Future executable and operating-system compatibility must be checked as platforms change.
