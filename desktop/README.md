# Windows desktop shell

This is the experimental Windows x64 interface for PIV age bridge. The app stays
unelevated; a separately elevated broker starts portable VeraCrypt when needed.
The self-contained app needs no .NET installation. Mounting still needs Windows
administrator approval for VeraCrypt's driver and a compatible operating system.

Builds, labeled UI previews, and synthetic channel tests have passed locally. The
complete desktop PIN/touch/mount workflow has not yet been verified with hardware
or on a clean replacement computer. The historical three-key hardware validation
used the earlier command launchers, not this desktop channel.

The small native `Open Vault.exe` root launcher opens
`.piv-age-bridge/app/PivAgeBridge.Desktop.exe` with
`--package-dir` set to the absolute path of the sibling `.piv-age-bridge` folder.
The application resolves `bridge.json` from that package folder. The backend validates
configured paths and verifies the actual container before mounting or locking. Keep
the hidden support folder complete; its hidden attribute is not encryption.

`--ui-preview` explicitly selects a simulation. It does not access a YubiKey,
authenticate, mount a drive, create a vault, or launch Explorer. The preview banner
remains visible throughout. Run the executable without that flag for the real backend.
An incomplete package displays **Not configured**. A disposable test volume is
explicitly labeled as a test; creating a new full-size vault is a separate confirmation
and does not copy personal files or modify enrolled keys.

Build with the .NET 10 SDK:

```powershell
$env:DOTNET_GENERATE_ASPNET_CERTIFICATE = 'false'
$env:DOTNET_CLI_TELEMETRY_OPTOUT = '1'
dotnet build desktop/PivAgeBridge.Desktop/PivAgeBridge.Desktop.csproj
dotnet publish desktop/PivAgeBridge.Desktop/PivAgeBridge.Desktop.csproj -c Release `
  -r win-x64 --self-contained true -o build/desktop/app
dotnet run --project desktop/PivAgeBridge.Desktop.SelfTest -c Release
```

The process-local environment values avoid SDK first-run development-certificate
generation and opt that build process out of .NET CLI telemetry.

The self-contained output is deliberately a directory, not a single-file bundle.
Keep its runtime files inside the hidden support folder beside the root launcher.
The root launcher is the only entry the user needs to open.

Build the native root launcher with CMake on Windows:

```powershell
cmake -S . -B build/native -DBUILD_TESTING=ON
cmake --build build/native --config Release
```

The CMake target `piv-age-bootstrap` produces `Open Vault.exe`. Package that executable
beside `.piv-age-bridge`, and place the complete published desktop output in its `app`
subdirectory. Add the provider/helper, verified upstream tools, encrypted key envelope,
public identity descriptors, and a disposable volume as described in the [root README](../README.md).

Preview the app directly without hardware:

```powershell
.\build\desktop\app\PivAgeBridge.Desktop.exe --ui-preview
```

The default self-test console checks confinement, cancellation, message bounds, copied
PIN cleanup, and exact child PID/identity binding with synthetic processes. It needs
no elevation and never invokes a key, formatter, or actual vault. See its
[instructions](PivAgeBridge.Desktop.SelfTest/README.md) for the optional manual UAC
boundary check. A synthetic pipe test is not a substitute for real PIV/mount testing.

The interface clears the PIN textbox and its temporary character array after an
attempt. Windows Forms and the managed runtime can retain temporary string copies;
this is not a claim of guaranteed removal from process memory. The backend must never
log a PIN or pass it through command-line arguments, environment variables, or files,
and must not retry a rejected PIN. The GUI sends the PIN directly to the provider
through an account-restricted pipe bound to the exact VeraCrypt child and selected
identity. The elevated broker's control channel carries only operation metadata.

Closing while an operation is active requests cancellation and keeps the window open
until the backend finishes. A canceled unlock must still report any mounted volume.
Closing an open vault offers to lock it first. The app only opens Explorer from its
unelevated process and only for a drive root returned by the verified backend.

The GUI and root launcher are Windows-only. Linux compilation of the helper/provider
does not provide a Linux desktop workflow or establish Linux hardware compatibility.
The CMD/PowerShell files under `integrations/veracrypt` remain a legacy integration.
