using System.Diagnostics;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text.Json;
using PivAgeBridge.Desktop.Broker;
using PivAgeBridge.Desktop.Client;

namespace PivAgeBridge.Desktop.SelfTest;

/// <summary>Opt-in real UAC/control-channel check. It rejects its request before package loading or native volume access.</summary>
internal static class BrokerElevationTests
{
    internal static async Task RunAsync()
    {
        using WindowsIdentity identity = WindowsIdentity.GetCurrent();
        if (new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator))
            throw new InvalidOperationException("Run the broker elevation self-test from an ordinary terminal.");

        string executable = Path.Combine(AppContext.BaseDirectory, "PivAgeBridge.Desktop.SelfTest.exe");
        if (!File.Exists(executable))
            throw new InvalidOperationException("The self-test executable is missing.");
        string name = PrivatePipe.NewName();
        using var pipe = PrivatePipe.Create(name);
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(45));
        // Deliberately nonexistent. The rejected operation must never reach VaultPackage.Load.
        string package = Path.Combine(Path.GetTempPath(), "piv-age-bridge-broker-selftest-" + Guid.NewGuid().ToString("N"));
        var start = new ProcessStartInfo(executable)
        {
            UseShellExecute = true, Verb = "runas",
            WorkingDirectory = Environment.SystemDirectory, WindowStyle = ProcessWindowStyle.Hidden
        };
        foreach (string argument in new[] { "--broker", "--pipe", name, "--parent-pid", Environment.ProcessId.ToString(), "--package-dir", package })
            start.ArgumentList.Add(argument);
        using Process broker = Process.Start(start)
            ?? throw new InvalidOperationException("The elevated synthetic broker could not start.");
        try
        {
            // This verifies the client PID returned by RunAs; BrokerMode independently
            // checks our server PID, executable path, session and pipe owner's SID.
            await PrivatePipe.AcceptAsync(pipe, broker.Id, timeout.Token).ConfigureAwait(false);
            await PrivatePipe.WriteJsonAsync(pipe, new BrokerRequest
            {
                Version = 1, Operation = "synthetic-operation-that-is-not-supported", UiPid = Environment.ProcessId
            }, timeout.Token).ConfigureAwait(false);
            byte[] response = await PrivatePipe.ReadLineAsync(pipe, 4096, timeout.Token).ConfigureAwait(false);
            try
            {
                using JsonDocument json = JsonDocument.Parse(response);
                JsonElement result = json.RootElement;
                if (result.GetProperty("type").GetString() != "error" ||
                    result.GetProperty("message").GetString() != "The vault request is not supported.")
                    throw new InvalidOperationException("The elevated broker did not reach the expected authenticated request rejection.");
            }
            finally { CryptographicOperations.ZeroMemory(response); }
            await broker.WaitForExitAsync(timeout.Token).ConfigureAwait(false);
            if (broker.ExitCode != 1)
                throw new InvalidOperationException("The elevated broker returned an unexpected rejection exit code.");
        }
        finally
        {
            // Only the synthetic broker owned by this test can be stopped. No native child is launched.
            if (!broker.HasExited)
            {
                try { broker.Kill(entireProcessTree: true); }
                catch (InvalidOperationException) { }
                catch (System.ComponentModel.Win32Exception) { }
            }
        }
    }
}
