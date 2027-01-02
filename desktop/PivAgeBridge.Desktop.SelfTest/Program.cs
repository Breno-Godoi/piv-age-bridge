using System.Collections.Concurrent;
using System.Diagnostics;
using System.IO.Pipes;
using System.Reflection;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using PivAgeBridge.Desktop;
using PivAgeBridge.Desktop.Broker;
using PivAgeBridge.Desktop.Client;

namespace PivAgeBridge.Desktop.SelfTest;

internal static class Program
{
    // An intentionally invalid device PIN. This fixture never reaches real hardware.
    private const string FixturePin = "self-test-only-not-a-device-pin";
    private const string FixtureIdentity = "identities/synthetic-only.txt";
    private const string WrongIdentity = "identities/not-selected.txt";
    private static readonly TimeSpan TestTimeout = TimeSpan.FromSeconds(25);
    private static int _passed;

    private static async Task<int> Main(string[] args)
    {
        if (args.Length > 0 && args[0] == "--broker")
            return await BrokerMode.RunAsync(args).ConfigureAwait(false);
        if (args.Length > 0 && args[0].StartsWith("--pipe-client", StringComparison.Ordinal))
        {
            // Never print exception details, protocol messages, or the synthetic PIN.
            try { return await RunChildAsync(args).ConfigureAwait(false); }
            catch { return 90; }
        }

        bool elevation = args.Length == 1 && args[0] == "--elevation-selftest";
        bool brokerElevation = args.Length == 1 && args[0] == "--broker-elevation-selftest";
        if (args.Length != 0 && !elevation && !brokerElevation)
        {
            Console.Error.WriteLine("FAIL: unsupported self-test arguments.");
            return 1;
        }
        try
        {
            if (brokerElevation)
                await RunAsync("authenticated elevated broker rejection", BrokerElevationTests.RunAsync);
            else if (elevation)
            {
                using WindowsIdentity identity = WindowsIdentity.GetCurrent();
                Check(!new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator),
                    "Run the elevation self-test from an unelevated terminal.");
                await RunAsync("same-user elevated synthetic child", () => ValidChildAsync(elevated: true));
            }
            else
            {
                await RunAsync("launcher component path validation", LauncherPathsAsync);
                await RunAsync("portable package path confinement", PackageConfinementAsync);
                await RunAsync("mount identity and DOS-device validation", () => { MountValidationTests.Run(); return Task.CompletedTask; });
                await RunAsync("authentication failure interrupts pending broker read", AuthenticationFailureAsync);
                await RunAsync("bounded private message handling", BoundedMessagesAsync);
                await RunAsync("canceled preview remains locked", PreviewCancellationAsync);
                await RunAsync("PIN copy cleared after canceled server", CanceledServerAsync);
                await RunAsync("exact child receives synthetic PIN once", () => ValidChildAsync(elevated: false));
                await RunAsync("wrong identity receives no PIN", WrongIdentityAsync);
                await RunAsync("untrusted PID rejected before valid child", RejectThenAcceptAsync);
            }
            Console.WriteLine($"PASS: {_passed} desktop self-tests. No hardware or vault operations were used.");
            return 0;
        }
        catch (CheckFailure error)
        {
            Console.Error.WriteLine("FAIL: " + error.Message);
            return 1;
        }
        catch
        {
            Console.Error.WriteLine("FAIL: a self-test could not finish. No hardware or vault operations were used.");
            return 1;
        }
    }

    private static async Task RunAsync(string name, Func<Task> action)
    {
        try { await action().ConfigureAwait(false); }
        catch (CheckFailure) { throw; }
        catch { throw new CheckFailure(name + " did not finish."); }
        _passed++;
        Console.WriteLine("PASS: " + name);
    }

    private static Task LauncherPathsAsync()
    {
        string root = Path.GetTempPath();
        foreach (string invalid in new[] { "", " ", ".", "..", "../outside", @"..\outside", "x/y", @"x\y", "x:y", "x\0y", @"C:\absolute" })
            Throws<ArgumentException>(() => _ = new PackagePaths(root, invalid), "An unsafe component folder was accepted.");
        Throws<ArgumentException>(() => PackagePaths.FromComponentDirectory("relative"), "A relative package path was accepted.");
        var paths = new PackagePaths(root);
        Check(paths.ComponentDirectory == Path.Combine(Path.GetFullPath(root), ".piv-age-bridge"), "Default component directory changed.");
        Check(paths.ConfigurationPath == Path.Combine(paths.ComponentDirectory, "bridge.json"), "Configuration is not relative to components.");
        foreach (string valid in new[] { @"X:\", @"e:\", @"Z:\" })
            Check(PackagePaths.IsMountedDriveRoot(valid), "A normal drive root was rejected.");
        foreach (string? invalid in new string?[] { null, "", "X:", "X:/", @"X:\folder", @"\\server\share", "https://example.invalid", "explorer.exe", @"X:\ & something" })
            Check(!PackagePaths.IsMountedDriveRoot(invalid), "An unsafe Explorer target was accepted.");
        return Task.CompletedTask;
    }

    private static Task PackageConfinementAsync()
    {
        using var fixture = new PackageFixture();
        VaultPackage package = fixture.Load();
        Check(package.DirectoryPath == fixture.PackageDirectory, "Package root changed.");
        foreach (string invalid in new[] { "../outside.txt", @"..\outside.txt", @"nested\..\..\outside.txt", "file:stream", "bad\0path", @"C:\outside.txt", @"\outside.txt" })
            Throws<BrokerException>(() => package.Resolve(invalid, mustExist: false), "A configured path escaped confinement.");
        Check(package.Resolve("new-vault.hc", mustExist: false) == Path.Combine(fixture.PackageDirectory, "new-vault.hc"),
            "A missing leaf inside the package was rejected.");
        Throws<BrokerException>(() => package.Resolve("missing-directory/file.bin", mustExist: false), "A missing parent directory was accepted.");
        foreach (string field in new[] { "volume", "veracrypt", "key_envelope", "plugin", "volume_icon", "identities" })
        {
            fixture.WriteConfiguration(field, field == "identities" ? new[] { "../outside.txt" } : "../outside.txt");
            Throws<BrokerException>(() => fixture.Load(), "A traversing configuration field was accepted.");
        }
        fixture.WriteConfiguration();
        string oversized = new(' ', 33 * 1024);
        File.WriteAllText(Path.Combine(fixture.PackageDirectory, "bridge.json"), oversized);
        Throws<BrokerException>(() => fixture.Load(), "An oversized configuration was accepted.");
        return Task.CompletedTask;
    }

    private static async Task BoundedMessagesAsync()
    {
        using (var valid = new MemoryStream("ok\n"u8.ToArray()))
        {
            byte[] result = await PrivatePipe.ReadLineAsync(valid, 4, CancellationToken.None);
            try { Check(result.AsSpan().SequenceEqual("ok"u8), "A bounded message changed."); }
            finally { CryptographicOperations.ZeroMemory(result); }
        }
        using (var oversized = new MemoryStream("long-message\n"u8.ToArray()))
            await ThrowsAsync<InvalidDataException>(() => PrivatePipe.ReadLineAsync(oversized, 4, CancellationToken.None),
                "An oversized private message was accepted.");
        using (var truncated = new MemoryStream("short"u8.ToArray()))
            await ThrowsAsync<EndOfStreamException>(() => PrivatePipe.ReadLineAsync(truncated, 16, CancellationToken.None),
                "An unterminated private message was accepted.");
    }

    private static async Task PreviewCancellationAsync()
    {
        var backend = new PreviewBackend();
        var progress = new CaptureProgress();
        using var cancel = new CancellationTokenSource();
        Task<VaultSnapshot> unlock = backend.UnlockAsync(Memory<char>.Empty, progress, cancel.Token);
        cancel.Cancel();
        await ThrowsAsync<OperationCanceledException>(() => unlock, "Canceled preview unlocking succeeded.");
        VaultSnapshot state = await backend.GetStateAsync(CancellationToken.None);
        Check(state.State == VaultState.Locked && state.MountedPath is null && backend.IsPreview,
            "A canceled preview reported an open drive.");
        Check(progress.Messages.All(message => !message.Contains(FixturePin, StringComparison.Ordinal)), "A progress message exposed PIN data.");
    }

    private static async Task CanceledServerAsync()
    {
        var progress = new CaptureProgress();
        char[] source = FixturePin.ToCharArray();
        var server = new PinPipeServer(source.AsMemory(), FixtureIdentity, progress);
        char[] copy = PinCopy(server);
        using var cancel = new CancellationTokenSource();
        Task serving = server.ServeAsync(cancel.Token); // Canceled before any child is authorized.
        cancel.Cancel();
        try { await ThrowsAsync<OperationCanceledException>(() => serving, "Canceled PIN serving did not stop."); }
        finally { server.Dispose(); }
        Check(copy.All(character => character == '\0'), "A canceled server retained its copied PIN after disposal.");
        Check(source.All(character => character == '\0'), "A canceled server retained the caller's PIN buffer.");
        Check(progress.Messages.Count == 0, "Canceled PIN serving reported authentication progress.");
    }

    private static async Task ValidChildAsync(bool elevated)
    {
        var progress = new CaptureProgress();
        char[] source = FixturePin.ToCharArray();
        using var server = new PinPipeServer(source.AsMemory(), FixtureIdentity, progress);
        char[] copy = PinCopy(server);
        using var timeout = new CancellationTokenSource(TestTimeout);
        using var child = StartChild(elevated, "--pipe-client", server.Name);
        server.BindChild(child.Process.Id);
        Task serving = server.ServeAsync(timeout.Token);
        await Task.WhenAll(serving, child.RequireSuccessAsync(timeout.Token));
        Check(copy.All(character => character == '\0'), "Successful serving retained its copied PIN.");
        Check(source.All(character => character == '\0'), "Successful delivery retained the caller's PIN while later vault work continued.");
        Check(progress.Messages.Count == 1 && progress.Messages.All(message => !message.Contains(FixturePin, StringComparison.Ordinal)),
            "Unexpected or secret-bearing PIN progress was emitted.");
    }

    private static async Task WrongIdentityAsync()
    {
        var progress = new CaptureProgress();
        var server = new PinPipeServer(FixturePin.ToCharArray().AsMemory(), FixtureIdentity, progress);
        char[] copy = PinCopy(server);
        using var timeout = new CancellationTokenSource(TestTimeout);
        using var child = StartChild(false, "--pipe-client-wrong-identity", server.Name);
        server.BindChild(child.Process.Id);
        try
        {
            await ThrowsAsync<VaultUserException>(() => server.ServeAsync(timeout.Token), "An unselected identity received the PIN.");
        }
        finally { server.Dispose(); }
        await child.RequireSuccessAsync(timeout.Token);
        Check(copy.All(character => character == '\0'), "Denied identity retained its copied PIN after disposal.");
        Check(progress.Messages.Count == 0, "Denied identity reported successful PIN delivery.");
    }

    private static async Task RejectThenAcceptAsync()
    {
        var progress = new CaptureProgress();
        using var server = new PinPipeServer(FixturePin.ToCharArray().AsMemory(), FixtureIdentity, progress);
        char[] copy = PinCopy(server);
        string gateName = PrivatePipe.NewName();
        using var gate = PrivatePipe.Create(gateName);
        using var timeout = new CancellationTokenSource(TestTimeout);
        using var trusted = StartChild(false, "--pipe-client-gated", server.Name, gateName);
        server.BindChild(trusted.Process.Id);
        Task serving = server.ServeAsync(timeout.Token);
        await PrivatePipe.AcceptAsync(gate, trusted.Process.Id, timeout.Token);
        using (var rogue = StartChild(false, "--pipe-client-untrusted", server.Name))
            await rogue.RequireSuccessAsync(timeout.Token);
        Check(!serving.IsCompleted, "The untrusted process ended the trusted PIN channel.");
        await gate.WriteAsync(new byte[] { 1 }, timeout.Token);
        await gate.FlushAsync(timeout.Token);
        await Task.WhenAll(serving, trusted.RequireSuccessAsync(timeout.Token));
        Check(copy.All(character => character == '\0'), "Trusted delivery retained its copied PIN.");
        Check(progress.Messages.Count == 1 && progress.Messages.All(message => !message.Contains(FixturePin, StringComparison.Ordinal)),
            "The untrusted PID received authentication progress.");
    }

    private static char[] PinCopy(PinPipeServer server) =>
        typeof(PinPipeServer).GetField("_pin", BindingFlags.Instance | BindingFlags.NonPublic)?.GetValue(server) as char[]
        ?? throw new CheckFailure("The PIN cleanup assertion could not inspect its test buffer.");

    private static async Task AuthenticationFailureAsync()
    {
        var pending = new TaskCompletionSource<byte[]>(TaskCreationOptions.RunContinuationsAsynchronously);
        var auth = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        Task<byte[]> waiting = BridgeBackend.AwaitAuthenticationAsync(pending.Task, auth.Task);
        auth.SetException(new VaultUserException("Synthetic authentication refusal."));
        await ThrowsAsync<VaultUserException>(() => waiting, "A failed PIN channel waited for the broker instead of failing immediately.");
        Check(!pending.Task.IsCompleted, "The test broker read unexpectedly completed.");
    }

    private static ChildProcess StartChild(bool elevated, params string[] arguments)
    {
        string executable = Path.Combine(AppContext.BaseDirectory, "PivAgeBridge.Desktop.SelfTest.exe");
        Check(File.Exists(executable), "The self-test child executable is missing.");
        var start = new ProcessStartInfo(executable)
        {
            UseShellExecute = elevated,
            CreateNoWindow = !elevated,
            RedirectStandardOutput = !elevated,
            RedirectStandardError = !elevated,
            WorkingDirectory = Environment.SystemDirectory,
            WindowStyle = ProcessWindowStyle.Hidden
        };
        if (elevated) start.Verb = "runas";
        foreach (string argument in arguments) start.ArgumentList.Add(argument);
        return new ChildProcess(Process.Start(start) ?? throw new CheckFailure("The synthetic child did not start."), !elevated);
    }

    private static async Task<int> RunChildAsync(string[] args)
    {
        bool gated = args[0] == "--pipe-client-gated";
        bool deny = args[0] is "--pipe-client-wrong-identity" or "--pipe-client-untrusted";
        if (args.Length != (gated ? 3 : 2)) return 91;
        if (args[0] is not ("--pipe-client" or "--pipe-client-gated" or "--pipe-client-wrong-identity" or "--pipe-client-untrusted")) return 92;
        using var timeout = new CancellationTokenSource(TestTimeout);
        if (gated)
        {
            using var gate = new NamedPipeClientStream(".", args[2], PipeDirection.InOut, PipeOptions.Asynchronous);
            await gate.ConnectAsync(timeout.Token);
            byte[] release = new byte[1];
            if (await gate.ReadAsync(release, timeout.Token) != 1 || release[0] != 1) return 93;
        }
        using var pipe = new NamedPipeClientStream(".", args[1], PipeDirection.InOut, PipeOptions.Asynchronous);
        await pipe.ConnectAsync(timeout.Token);
        try
        {
            await PrivatePipe.WriteJsonAsync(pipe, new { version = 1,
                identity = args[0] == "--pipe-client-wrong-identity" ? WrongIdentity : FixtureIdentity }, timeout.Token);
            byte[] line;
            try { line = await PrivatePipe.ReadLineAsync(pipe, 1024, timeout.Token); }
            catch (IOException) when (deny) { return 0; }
            try
            {
                if (deny) return 94; // Even one returned line is a denial failure.
                using JsonDocument message = JsonDocument.Parse(line);
                return message.RootElement.GetProperty("version").GetInt32() == 1
                    && message.RootElement.GetProperty("pin").GetString() == FixturePin ? 0 : 95;
            }
            finally { CryptographicOperations.ZeroMemory(line); }
        }
        catch (IOException) when (deny) { return 0; }
    }

    private static void Check(bool condition, string message)
    {
        if (!condition) throw new CheckFailure(message);
    }

    private static void Throws<T>(Action action, string message) where T : Exception
    {
        try { action(); }
        catch (T) { return; }
        throw new CheckFailure(message);
    }

    private static async Task ThrowsAsync<T>(Func<Task> action, string message) where T : Exception
    {
        try { await action().ConfigureAwait(false); }
        catch (T) { return; }
        throw new CheckFailure(message);
    }

    private sealed class CheckFailure(string message) : Exception(message);

    private sealed class CaptureProgress : IProgress<VaultProgress>
    {
        private readonly ConcurrentQueue<string> _messages = new();
        internal IReadOnlyCollection<string> Messages => _messages.ToArray();
        public void Report(VaultProgress value) => _messages.Enqueue(value.Message);
    }

    private sealed class ChildProcess(Process process, bool redirected) : IDisposable
    {
        internal Process Process => process;
        private readonly Task<string>? _stdout = redirected ? process.StandardOutput.ReadToEndAsync() : null;
        private readonly Task<string>? _stderr = redirected ? process.StandardError.ReadToEndAsync() : null;

        internal async Task RequireSuccessAsync(CancellationToken ct)
        {
            await process.WaitForExitAsync(ct).ConfigureAwait(false);
            Check(process.ExitCode == 0, "A synthetic child rejected its expected pipe outcome.");
            if (_stdout is not null) Check((await _stdout.ConfigureAwait(false)).Length == 0, "A synthetic child wrote unexpected output.");
            if (_stderr is not null) Check((await _stderr.ConfigureAwait(false)).Length == 0, "A synthetic child wrote unexpected diagnostics.");
        }

        public void Dispose()
        {
            if (!process.HasExited) { try { process.Kill(entireProcessTree: true); } catch { } }
            process.Dispose();
        }
    }

    private sealed class PackageFixture : IDisposable
    {
        private readonly string _temporary = Path.Combine(Path.GetTempPath(), "piv-age-bridge-selftest-" + Guid.NewGuid().ToString("N"));
        internal string PackageDirectory { get; }

        internal PackageFixture()
        {
            PackageDirectory = Path.Combine(_temporary, "package");
            Directory.CreateDirectory(PackageDirectory);
            foreach (string relative in new[] { "tools/windows/VeraCrypt-x64.exe", "tools/windows/age-plugin-yubikey.exe",
                "bin/piv-age-pkcs11.dll", "bin/piv-age-helper.exe", "vault-key.age", FixtureIdentity })
            {
                string path = Path.Combine(PackageDirectory, relative);
                Directory.CreateDirectory(Path.GetDirectoryName(path)!);
                File.WriteAllText(path, "Synthetic package fixture. Never execute.");
            }
            File.WriteAllText(Path.Combine(_temporary, "outside.txt"), "Outside confinement fixture.");
            WriteConfiguration();
        }

        internal VaultPackage Load() => VaultPackage.Load(PackageDirectory);

        internal void WriteConfiguration(string? field = null, object? value = null)
        {
            var configuration = new Dictionary<string, object>
            {
                ["schema_version"] = 1,
                ["key_envelope"] = "vault-key.age",
                ["identities"] = new[] { FixtureIdentity },
                ["volume"] = "example-volume.hc",
                ["veracrypt"] = "tools/windows/VeraCrypt-x64.exe",
                ["plugin"] = "tools/windows/age-plugin-yubikey.exe"
            };
            if (field is not null) configuration[field] = value!;
            File.WriteAllText(Path.Combine(PackageDirectory, "bridge.json"), JsonSerializer.Serialize(configuration));
        }

        public void Dispose()
        {
            string path = Path.GetFullPath(_temporary);
            string expected = Path.GetFullPath(Path.GetTempPath()).TrimEnd(Path.DirectorySeparatorChar) + Path.DirectorySeparatorChar;
            if (!path.StartsWith(expected, StringComparison.OrdinalIgnoreCase)
                || !Path.GetFileName(path).StartsWith("piv-age-bridge-selftest-", StringComparison.Ordinal))
                throw new CheckFailure("Temporary fixture cleanup rejected its target.");
            Directory.Delete(path, recursive: true);
        }
    }
}
