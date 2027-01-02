# Desktop self-tests

These dependency-free Windows console checks use temporary dummy package files,
a visibly simulated backend, and synthetic child processes. They do not invoke a
YubiKey, the real key helper, VeraCrypt, a formatter, Explorer, or the GUI backend.
The test PIN is a fixed, deliberately non-device fixture in source. It is never
sent through process arguments or printed.

```powershell
dotnet run --project desktop/PivAgeBridge.Desktop.SelfTest -c Release
```

The default run needs no elevation or user interaction. It checks path confinement,
bounded private messages, canceled preview state, copied-PIN cleanup, PID binding,
identity binding, and acceptance of a valid child after rejecting an unrelated PID.
Only test names and pass/fail status appear in output; child output must be empty.

To manually validate the same user's private pipe across the UAC boundary:

```powershell
dotnet run --project desktop/PivAgeBridge.Desktop.SelfTest -c Release -- --elevation-selftest
```

Run this optional check from an **unelevated** terminal. It asks Windows to elevate
only this self-test executable in its synthetic pipe-client mode. Approve that one
UAC prompt to continue. It never touches a hardware key or an actual vault. Canceling
the prompt makes this optional check fail safely. Do not run the optional check in CI.
