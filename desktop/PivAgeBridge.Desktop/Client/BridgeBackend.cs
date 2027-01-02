using System.ComponentModel;
using System.Diagnostics;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using PivAgeBridge.Desktop.Broker;

namespace PivAgeBridge.Desktop.Client;

public sealed class BridgeBackend(PackagePaths paths) : IVaultBackend
{
    public bool IsPreview => false;
    private readonly SemaphoreSlim _operation = new(1, 1);
    private static readonly JsonSerializerOptions JsonOptions = new() { PropertyNameCaseInsensitive = false, MaxDepth = 8 };

    public async Task<VaultSnapshot> GetStateAsync(CancellationToken cancellationToken)
    {
        try
        {
            VaultPackage package = VaultPackage.Load(paths.ComponentDirectory);
            BrokerResult state = NativeMountReader.GetSnapshot(package);
            bool test = Path.GetFileName(package.VolumePath).Equals("example-volume.hc", StringComparison.OrdinalIgnoreCase);
            string description = test ? "32 MiB test vault — personal files have not been copied here."
                : $"Encrypted vault · {state.Bytes / (1024d * 1024 * 1024):0.#} GiB";
            if (state.Mounted)
                return new(VaultState.Open, "Your vault is open. Use it like a normal drive.",
                    state.Drive, false, CanCreateVault: false, VaultDescription: description);
            if (!File.Exists(package.VolumePath))
                return new(VaultState.NotConfigured, "Create your empty encrypted vault to get started.",
                    RequiresPin: true, CanCreateVault: !File.Exists(package.NewVolumePath), VaultDescription: description);
            ProbeResult probe = await ProbeAsync(package, cancellationToken).ConfigureAwait(false);
            return new(VaultState.Locked, probe.Available ? "Enter your PIV PIN, then touch your YubiKey when it flashes."
                : "Connect one of your enrolled YubiKeys, then select Refresh.",
                RequiresPin: true, IdentityLabel: probe.Available ? probe.Label : "No enrolled YubiKey detected",
                CanCreateVault: test && !File.Exists(package.NewVolumePath), VaultDescription: description);
        }
        catch (OperationCanceledException) { throw; }
        catch { return new(VaultState.NotConfigured, "The portable vault package is missing or incomplete. Keep its support files together."); }
    }

    public async Task<VaultSnapshot> UnlockAsync(Memory<char> pin, IProgress<VaultProgress> progress, CancellationToken ct)
    {
        bool entered = false;
        try
        {
            await _operation.WaitAsync(ct).ConfigureAwait(false);
            entered = true;
            VaultPackage package = VaultPackage.Load(paths.ComponentDirectory);
            BrokerResult current = NativeMountReader.GetSnapshot(package);
            if (current.Mounted) return await GetStateAsync(ct).ConfigureAwait(false);
            ProbeResult probe = await ProbeAsync(package, ct).ConfigureAwait(false);
            if (!probe.Available || string.IsNullOrEmpty(probe.Identity)) throw new VaultUserException("Connect an enrolled YubiKey and try again.");
            using var auth = new PinPipeServer(pin, probe.Identity, progress);
            BrokerResult opened = await RunBrokerAsync("unlock", auth, 500, progress, ct).ConfigureAwait(false);
            ct.ThrowIfCancellationRequested();
            // Elevated and ordinary accounts can resolve a drive letter differently
            // (for example, a per-user mapped network drive). Verify the ordinary
            // account's view before giving its path to Explorer or the UI.
            BrokerResult visible = NativeMountReader.GetSnapshot(package);
            VerifyOpenedView(package.VolumePath, opened, visible);
            bool test = Path.GetFileName(package.VolumePath).Equals("example-volume.hc", StringComparison.OrdinalIgnoreCase);
            string description = test ? "32 MiB test vault — personal files have not been copied here."
                : $"Encrypted vault · {visible.Bytes / (1024d * 1024 * 1024):0.#} GiB";
            return new(VaultState.Open, "Your vault is open. Use it like a normal drive.",
                visible.Drive, false, CanCreateVault: false, VaultDescription: description);
        }
        catch (Win32Exception ex) when (ex.NativeErrorCode == 1223) { throw new VaultUserException("Windows permission was cancelled. The vault remains locked."); }
        finally { pin.Span.Clear(); if (entered) _operation.Release(); }
    }

    public async Task<VaultSnapshot> LockAsync(CancellationToken ct)
    {
        await _operation.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            await RunBrokerAsync("lock", null, 500, new Progress<VaultProgress>(), ct).ConfigureAwait(false);
            VaultSnapshot result = await GetStateAsync(ct).ConfigureAwait(false);
            if (result.State == VaultState.Open) throw new VaultUserException("The vault is still open. Close its files and try Lock again.");
            return result;
        }
        catch (Win32Exception ex) when (ex.NativeErrorCode == 1223) { throw new VaultUserException("Windows permission was cancelled. The vault is still open."); }
        finally { _operation.Release(); }
    }

    public async Task<VaultSnapshot> SetupAsync(CreateVaultOptions options, Memory<char> pin,
        IProgress<VaultProgress> progress, CancellationToken ct)
    {
        bool entered = false;
        try
        {
            await _operation.WaitAsync(ct).ConfigureAwait(false);
            entered = true;
            VaultPackage package = VaultPackage.Load(paths.ComponentDirectory);
            if (File.Exists(package.NewVolumePath)) throw new VaultUserException("A vault.hc file already exists. It will not be overwritten.");
            ProbeResult probe = await ProbeAsync(package, ct).ConfigureAwait(false);
            if (!probe.Available || string.IsNullOrEmpty(probe.Identity)) throw new VaultUserException("Connect an enrolled YubiKey before creating the vault.");
            using var auth = new PinPipeServer(pin, probe.Identity, progress);
            BrokerResult created = await RunBrokerAsync("create", auth, checked((int)options.CapacityGiB), progress, ct).ConfigureAwait(false);
            if (!created.Created || !created.Volume.Equals(package.NewVolumePath, StringComparison.OrdinalIgnoreCase)
                || !File.Exists(package.NewVolumePath) || new FileInfo(package.NewVolumePath).Length != checked(options.CapacityGiB * 1024L * 1024 * 1024))
                throw new VaultUserException("The new vault did not pass its creation checks. Your earlier files were preserved.");
            JsonObject config = JsonNode.Parse(await File.ReadAllTextAsync(package.ConfigurationPath, ct).ConfigureAwait(false))!.AsObject();
            config["volume"] = "vault.hc";
            string temporary = package.ConfigurationPath + "." + Guid.NewGuid().ToString("N") + ".tmp";
            try
            {
                await File.WriteAllTextAsync(temporary, config.ToJsonString(new JsonSerializerOptions { WriteIndented = true }), new UTF8Encoding(false), ct).ConfigureAwait(false);
                File.Move(temporary, package.ConfigurationPath, true);
            }
            finally { if (File.Exists(temporary)) File.Delete(temporary); }
            return await GetStateAsync(ct).ConfigureAwait(false);
        }
        catch (Win32Exception ex) when (ex.NativeErrorCode == 1223) { throw new VaultUserException("Creation was cancelled before Windows permission was granted."); }
        finally { pin.Span.Clear(); if (entered) _operation.Release(); }
    }

    private async Task<BrokerResult> RunBrokerAsync(string operation, PinPipeServer? auth, int capacity,
        IProgress<VaultProgress> progress, CancellationToken ct)
    {
        string name = PrivatePipe.NewName();
        using var pipe = PrivatePipe.Create(name);
        string executable = Environment.ProcessPath ?? throw new VaultUserException("The vault application path is unavailable.");
        var start = new ProcessStartInfo(executable) { UseShellExecute = true, Verb = "runas", WorkingDirectory = Environment.SystemDirectory, WindowStyle = ProcessWindowStyle.Hidden };
        foreach (string argument in new[] { "--broker", "--pipe", name, "--parent-pid", Environment.ProcessId.ToString(), "--package-dir", paths.ComponentDirectory }) start.ArgumentList.Add(argument);
        progress.Report(new VaultProgress("Approve the Windows permission prompt…"));
        using Process broker = Process.Start(start) ?? throw new VaultUserException("The vault permission helper could not start.");
        using var lifetime = CancellationTokenSource.CreateLinkedTokenSource(ct);
        lifetime.CancelAfter(operation == "create" ? TimeSpan.FromHours(12) : TimeSpan.FromMinutes(3));
        using var connection = CancellationTokenSource.CreateLinkedTokenSource(lifetime.Token);
        connection.CancelAfter(TimeSpan.FromSeconds(30));
        await PrivatePipe.AcceptAsync(pipe, broker.Id, connection.Token).ConfigureAwait(false);
        await PrivatePipe.WriteJsonAsync(pipe, new BrokerRequest { Version = 1, Operation = operation,
            PinPipe = auth?.Name, UiPid = Environment.ProcessId, CapacityGiB = capacity }, lifetime.Token).ConfigureAwait(false);
        Task? authTask = auth?.ServeAsync(lifetime.Token);
        try
        {
            while (true)
            {
                byte[] line = await AwaitAuthenticationAsync(
                    PrivatePipe.ReadLineAsync(pipe, 32768, lifetime.Token), authTask).ConfigureAwait(false);
                using JsonDocument document = JsonDocument.Parse(line);
                JsonElement message = document.RootElement;
                string? type = message.GetProperty("type").GetString();
                if (type == "child_started") { auth?.BindChild(message.GetProperty("pid").GetInt32()); }
                else if (type == "progress") { progress.Report(new VaultProgress(message.GetProperty("message").GetString() ?? "Working…")); }
                else if (type == "error") { throw new VaultUserException(message.GetProperty("message").GetString() ?? "The vault operation failed."); }
                else if (type == "result")
                {
                    BrokerResult result = JsonSerializer.Deserialize<BrokerResult>(line, JsonOptions)
                        ?? throw new VaultUserException("The vault helper returned an empty result.");
                    if (authTask is not null && authTask.IsCompleted) await authTask.ConfigureAwait(false);
                    return result;
                }
                else throw new VaultUserException("The vault helper returned an unexpected response.");
            }
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested) { throw new VaultUserException("The vault operation timed out. Check its current state before trying again."); }
        catch (IOException) { throw new VaultUserException("The vault helper closed unexpectedly. Select Refresh to check the drive state."); }
        finally
        {
            lifetime.Cancel();
            auth?.Dispose();
            pipe.Dispose(); // Broker detects the disconnect and cancels only its owned child.
            if (authTask is not null) { try { await authTask.ConfigureAwait(false); } catch { /* Preserve the original operation result/error. */ } }
        }
    }

    internal static async Task<T> AwaitAuthenticationAsync<T>(Task<T> operation, Task? authentication)
    {
        if (authentication is not null && !authentication.IsCompletedSuccessfully)
        {
            if (!authentication.IsCompleted) await Task.WhenAny(operation, authentication).ConfigureAwait(false);
            if (authentication.IsCompleted) await authentication.ConfigureAwait(false);
        }
        return await operation.ConfigureAwait(false);
    }

    internal static void VerifyOpenedView(string expectedVolume, BrokerResult elevated, BrokerResult visible)
    {
        if (!elevated.Mounted || !visible.Mounted ||
            !string.Equals(elevated.Volume, expectedVolume, StringComparison.OrdinalIgnoreCase) ||
            !string.Equals(visible.Volume, expectedVolume, StringComparison.OrdinalIgnoreCase) ||
            !PackagePaths.IsMountedDriveRoot(elevated.Drive) ||
            !PackagePaths.IsMountedDriveRoot(visible.Drive) ||
            !string.Equals(elevated.Drive, visible.Drive, StringComparison.OrdinalIgnoreCase) ||
            elevated.Serial is null || visible.Serial is null || elevated.Serial != visible.Serial)
            throw new VaultUserException("Windows could not confirm the same vault drive in your account. The vault may still be mounted; no folder was opened.");
    }

    private async Task<ProbeResult> ProbeAsync(VaultPackage package, CancellationToken ct)
    {
        var start = new ProcessStartInfo(package.Resolve("bin/piv-age-helper.exe"))
        {
            UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true,
            RedirectStandardError = true, WorkingDirectory = Environment.SystemDirectory
        };
        foreach (string argument in new[] { "probe", "--config", package.ConfigurationPath }) start.ArgumentList.Add(argument);
        using Process process = Process.Start(start) ?? throw new VaultUserException("The YubiKey helper could not start.");
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeout.CancelAfter(TimeSpan.FromSeconds(20));
        try
        {
            Task<byte[]> output = PrivatePipe.ReadLineAsync(process.StandardOutput.BaseStream, 16384, timeout.Token);
            await process.WaitForExitAsync(timeout.Token).ConfigureAwait(false);
            byte[] bytes = await output.ConfigureAwait(false);
            if (process.ExitCode != 0) throw new VaultUserException("The connected YubiKeys could not be checked.");
            using JsonDocument json = JsonDocument.Parse(bytes);
            JsonElement root = json.RootElement;
            return new(root.GetProperty("available").GetBoolean(), root.GetProperty("label").GetString() ?? "YubiKey",
                root.GetProperty("identity").GetString());
        }
        finally { if (!process.HasExited) { try { process.Kill(true); } catch { } } }
    }

    private sealed record ProbeResult(bool Available, string Label, string? Identity);
}
