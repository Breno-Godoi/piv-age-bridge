using System.Diagnostics;
using System.Globalization;
using System.Text.Json;

namespace PivAgeBridge.Desktop.Broker;

internal sealed class VaultOperations(VaultPackage package, BrokerWriter output)
{
    private const long GiB = 1024L * 1024 * 1024;
    private const string KeyObject = "token://slot/1/file/vault-key";

    public Task<BrokerResult> ExecuteAsync(BrokerRequest request, CancellationToken cancellationToken) => request.Operation switch
    {
        "state" => Task.FromResult(NativeMountReader.GetSnapshot(package)),
        "unlock" => UnlockAsync(request, cancellationToken),
        "lock" => LockAsync(request, cancellationToken),
        "create" => CreateAsync(request, cancellationToken),
        _ => throw new BrokerException("The vault operation is not supported.")
    };

    private async Task<BrokerResult> UnlockAsync(BrokerRequest request, CancellationToken cancellationToken)
    {
        if (!File.Exists(package.VolumePath))
            throw new BrokerException("The encrypted vault file has not been created yet.");
        BrokerResult existing = NativeMountReader.GetSnapshot(package);
        if (existing.Mounted) return existing;
        char letter = ChooseDriveLetter();
        await output.ProgressAsync("Opening the encrypted vault. Enter the YubiKey PIN when asked, then touch the key.", cancellationToken).ConfigureAwait(false);
        var arguments = new List<string>
        {
            "/v", package.VolumePath, "/l", letter.ToString(), "/tokenlib", package.ProviderPath,
            "/k", KeyObject, "/tryemptypass", "y", "/c", "n", "/h", "n", "/q"
        };
        if (package.VolumeLabel is not null) { arguments.Add("/m"); arguments.Add("label=" + package.VolumeLabel); }
        int exitCode = await RunChildAsync(package.VeraCryptPath, arguments, request,
            TimeSpan.FromMinutes(5), "Waiting for YubiKey authentication and the vault filesystem.", cancellationToken).ConfigureAwait(false);
        // Portable VeraCrypt can return before its driver finishes. Its exit code alone never proves a mount.
        BrokerResult? mounted = await WaitForOwnMountAsync(shouldExist: true, cancellationToken).ConfigureAwait(false);
        if (mounted is not null)
        {
            ApplyFileSystemLabel(mounted);
            return NativeMountReader.GetSnapshot(package);
        }
        if (exitCode != 0)
            throw new BrokerException("The vault did not open. Authentication may have been cancelled or failed; check the key and try again when ready.");
        throw new BrokerException("VeraCrypt finished, but this vault did not appear within thirty seconds. Check its state before trying again.");
    }

    private async Task<BrokerResult> LockAsync(BrokerRequest request, CancellationToken cancellationToken)
    {
        BrokerResult snapshot = NativeMountReader.GetSnapshot(package);
        if (!snapshot.Mounted) return snapshot;
        string drive = snapshot.Drive!;
        if (drive[0] is < 'E' or > 'Z' || snapshot.Serial is null)
            throw new BrokerException("The open drive does not match the expected vault mount.");
        BrokerResult checkedSnapshot = NativeMountReader.GetSnapshot(package);
        if (!checkedSnapshot.Mounted || checkedSnapshot.Drive != drive || checkedSnapshot.Serial != snapshot.Serial ||
            !NativeMountReader.IsOwnVolume(drive, package.VolumePath))
            throw new BrokerException("The mounted drive changed before it could be locked. Check its state and try again.");
        await output.ProgressAsync("Locking the vault. Open files can prevent it from closing safely.", cancellationToken).ConfigureAwait(false);
        _ = await RunChildAsync(package.VeraCryptPath, ["/u", drive[..1], "/q"], request,
            TimeSpan.FromMinutes(2), "Waiting for Windows to close the vault safely.", cancellationToken).ConfigureAwait(false);
        BrokerResult? result = await WaitForOwnMountAsync(shouldExist: false, cancellationToken).ConfigureAwait(false);
        if (result is not null) return result;
        throw new BrokerException("The vault is still open. Close its files and folder windows, then choose Lock again. No forced dismount was attempted.");
    }

    private async Task<BrokerResult> CreateAsync(BrokerRequest request, CancellationToken cancellationToken)
    {
        string volume = package.NewVolumePath;
        if (File.Exists(volume))
            throw new BrokerException("A vault.hc file already exists. It has been preserved; creation cannot overwrite it.");
        if (NativeMountReader.FindOwnVolume(volume) is not null)
            throw new BrokerException("The new vault path is already mounted. It has been preserved.");
        long bytes = checked(request.CapacityGiB * GiB);
        if (!NativeMountReader.GetDiskFreeSpaceExW(package.DirectoryPath, out ulong free, out _, out _) ||
            free < (ulong)checked(bytes + 64 * GiB))
            throw new BrokerException("There is not enough free space for this vault while keeping 64 GiB free on the external drive.");
        string hostRoot = Path.GetPathRoot(volume)!;
        if (new DriveInfo(hostRoot).DriveFormat.Equals("FAT32", StringComparison.OrdinalIgnoreCase))
            throw new BrokerException("The external drive filesystem cannot hold a vault this large.");
        string formatter = package.GetFormatterPath();
        await output.ProgressAsync("Creating the encrypted vault. This can take time; keep the drive and YubiKey connected.", cancellationToken).ConfigureAwait(false);
        // No force, dynamic, FastCreateFile, partition target, copy, enrollment or configuration switch.
        var arguments = new List<string>
        {
            "/create", volume, "/size", bytes.ToString(CultureInfo.InvariantCulture),
            "/filesystem", "ExFAT", "/encryption", "AES", "/hash", "sha512",
            "/tokenlib", package.ProviderPath, "/keyfile", KeyObject,
            "/password", "", "/quick", "/silent"
        };
        // Repeat the absence check immediately before invoking the stock formatter. /force is deliberately absent.
        if (File.Exists(volume)) throw new BrokerException("A vault.hc file appeared before creation. It has been preserved.");
        int exitCode = await RunChildAsync(formatter, arguments, request, TimeSpan.FromHours(6),
            "Creating the encrypted vault. Keep the external drive connected.", cancellationToken).ConfigureAwait(false);
        if (exitCode != 0 || !File.Exists(volume) || new FileInfo(volume).Length != bytes)
            throw new BrokerException("Vault creation did not finish successfully. Any partial vault.hc file has been preserved for inspection.");
        VaultPackage.EnsureNoRedirects(volume, mustExist: true, expectDirectory: false);
        var result = new BrokerResult
        {
            Volume = volume, Bytes = bytes, Label = package.VolumeLabel, FileSystem = "exFAT", Created = true
        };
        WriteCreationRecord(result);
        return result;
    }

    private async Task<int> RunChildAsync(string executable, IReadOnlyList<string> arguments, BrokerRequest request,
        TimeSpan timeout, string progress, CancellationToken cancellationToken)
    {
        var start = new ProcessStartInfo(executable)
        {
            UseShellExecute = false,
            WorkingDirectory = Environment.SystemDirectory,
            WindowStyle = ProcessWindowStyle.Normal,
            CreateNoWindow = false
        };
        foreach (string argument in arguments) start.ArgumentList.Add(argument);
        start.Environment["PIV_AGE_BRIDGE_CONFIG"] = package.ConfigurationPath;
        // Names and a public PID are identifiers only. The PIN is never an environment value or command argument.
        start.Environment.Remove("PIV_AGE_BRIDGE_PIN_PIPE");
        start.Environment.Remove("PIV_AGE_BRIDGE_UI_PID");
        if (request.Operation is "unlock" or "create")
        {
            start.Environment["PIV_AGE_BRIDGE_PIN_PIPE"] = request.PinPipe!;
            start.Environment["PIV_AGE_BRIDGE_UI_PID"] = request.UiPid.ToString(CultureInfo.InvariantCulture);
        }
        using var child = new Process { StartInfo = start };
        if (!child.Start()) throw new BrokerException("The portable vault component could not be started.");
        try
        {
            // The GUI must bind the private PIN server to this PID before the provider connects.
            await output.ChildStartedAsync(child.Id, request.Operation, cancellationToken).ConfigureAwait(false);
            using var deadline = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            deadline.CancelAfter(timeout);
            Task exited = child.WaitForExitAsync(deadline.Token);
            while (!exited.IsCompleted)
            {
                Task tick = Task.Delay(TimeSpan.FromSeconds(5), deadline.Token);
                if (await Task.WhenAny(exited, tick).ConfigureAwait(false) == exited) break;
                await tick.ConfigureAwait(false);
                await output.ProgressAsync(progress, deadline.Token).ConfigureAwait(false);
            }
            await exited.ConfigureAwait(false);
            return child.ExitCode;
        }
        catch
        {
            // Only the process this broker started is cancelled. Never dismount a drive or kill unrelated applications.
            try { if (!child.HasExited) child.Kill(entireProcessTree: true); }
            catch (InvalidOperationException) { }
            catch (System.ComponentModel.Win32Exception) { }
            throw;
        }
    }

    private async Task<BrokerResult?> WaitForOwnMountAsync(bool shouldExist, CancellationToken cancellationToken)
    {
        var elapsed = Stopwatch.StartNew();
        while (elapsed.Elapsed < TimeSpan.FromSeconds(30))
        {
            cancellationToken.ThrowIfCancellationRequested();
            NativeMount? mount = NativeMountReader.FindOwnVolume(package.VolumePath);
            if (!shouldExist && mount is null) return NativeMountReader.GetSnapshot(package);
            if (shouldExist && mount is not null)
            {
                try { return NativeMountReader.GetMountedSnapshot(package.VolumePath, mount); }
                catch (BrokerException) when (elapsed.Elapsed < TimeSpan.FromSeconds(29)) { }
            }
            await Task.Delay(250, cancellationToken).ConfigureAwait(false);
        }
        return null;
    }

    private static char ChooseDriveLetter()
    {
        var occupied = new HashSet<char>(Environment.GetLogicalDrives().Select(d => char.ToUpperInvariant(d[0])));
        foreach (NativeMount mount in NativeMountReader.ReadMounts()) occupied.Add(mount.Drive[0]);
        foreach (char letter in "XYZWVUTSRQPONMLKJIHGFE")
            if (!occupied.Contains(letter)) return letter;
        throw new BrokerException("There is no free drive letter available for the vault.");
    }

    private void ApplyFileSystemLabel(BrokerResult mounted)
    {
        if (package.VolumeLabel is null || mounted.Drive is null) return;
        try
        {
            if (NativeMountReader.IsOwnVolume(mounted.Drive, package.VolumePath))
                new DriveInfo(mounted.Drive).VolumeLabel = package.VolumeLabel;
        }
        catch (IOException) { }
        catch (UnauthorizedAccessException) { }
    }

    private void WriteCreationRecord(BrokerResult result)
    {
        string destination = package.Resolve(".desktop-created.json", mustExist: false);
        string temporary = package.Resolve(".desktop-created-" + Guid.NewGuid().ToString("N") + ".tmp", mustExist: false);
        try
        {
            using (var file = new FileStream(temporary, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            {
                JsonSerializer.Serialize(file, new
                {
                    schema_version = 1, volume = "vault.hc", bytes = result.Bytes,
                    filesystem = result.FileSystem, created_utc = DateTimeOffset.UtcNow
                });
                file.Flush(flushToDisk: true);
            }
            File.Move(temporary, destination, overwrite: true);
        }
        finally { if (File.Exists(temporary)) File.Delete(temporary); }
    }
}
