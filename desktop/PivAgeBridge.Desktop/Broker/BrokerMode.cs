using System.Diagnostics;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using Microsoft.Win32.SafeHandles;

namespace PivAgeBridge.Desktop.Broker;

/// <summary>One authenticated GUI request per elevated process. No user secret travels on this control channel.</summary>
public static class BrokerMode
{
    public static async Task<int> RunAsync(string[] arguments, CancellationToken cancellationToken = default)
    {
        BrokerWriter? output = null;
        NamedPipeClientStream? pipe = null;
        StreamWriter? writer = null;
        StreamReader? reader = null;
        try
        {
            BrokerArguments options = ParseArguments(arguments);
            using WindowsIdentity identity = WindowsIdentity.GetCurrent();
            if (!new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator))
                throw new BrokerException("Administrator permission is required to open or close the encrypted drive.");
            pipe = new NamedPipeClientStream(".", options.Pipe, PipeDirection.InOut,
                PipeOptions.Asynchronous, TokenImpersonationLevel.Identification);
            using (var connectDeadline = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken))
            {
                connectDeadline.CancelAfter(TimeSpan.FromSeconds(20));
                await pipe.ConnectAsync(connectDeadline.Token).ConfigureAwait(false);
            }
            VerifyServer(pipe, options.ParentPid, identity.User?.Value);
            writer = new StreamWriter(pipe, new UTF8Encoding(false), 4096, leaveOpen: true);
            reader = new StreamReader(pipe, new UTF8Encoding(false, true), false, 4096, leaveOpen: true);
            output = new BrokerWriter(writer);
            BrokerRequest request;
            using (var readDeadline = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken))
            {
                readDeadline.CancelAfter(TimeSpan.FromSeconds(20));
                string line = await ReadBoundedLineAsync(reader, readDeadline.Token).ConfigureAwait(false);
                try
                {
                    request = JsonSerializer.Deserialize<BrokerRequest>(line, BrokerJson.Options)
                        ?? throw new BrokerException("The vault request is empty.");
                }
                catch (JsonException) { throw new BrokerException("The vault request is invalid."); }
            }
            ValidateRequest(request, options.ParentPid);
            VaultPackage package = VaultPackage.Load(options.PackageDirectory);
            string mutexId = Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(
                Encoding.UTF8.GetBytes(package.ConfigurationPath.ToUpperInvariant())));
            using var operationGate = new Semaphore(1, 1, @"Local\PivAgeBridge_Desktop_" + mutexId);
            if (!operationGate.WaitOne(0))
                throw new BrokerException("Another operation for this vault is already running.");
            try
            {
                var operations = new VaultOperations(package, output);
                BrokerResult result = await operations.ExecuteAsync(request, cancellationToken).ConfigureAwait(false);
                await output.WriteAsync(result, cancellationToken).ConfigureAwait(false);
            }
            finally { operationGate.Release(); }
            return 0;
        }
        catch (Exception error)
        {
            // Never reflect malformed requests, subprocess arguments, environment or PIN input.
            string message = error switch
            {
                BrokerException => error.Message,
                OperationCanceledException => "The vault operation timed out or was cancelled. Check the drive state before trying again.",
                IOException => "The portable drive or its control connection became unavailable. Check the drive state before trying again.",
                UnauthorizedAccessException => "Windows denied access to a required portable vault file.",
                _ => "The vault operation could not be completed. Check the drive and try again."
            };
            if (output is not null)
            {
                try { await output.WriteAsync(new { type = "error", message }, CancellationToken.None).ConfigureAwait(false); }
                catch (IOException) { }
                catch (ObjectDisposedException) { }
            }
            return 1;
        }
        finally
        {
            reader?.Dispose();
            try { writer?.Dispose(); }
            catch (IOException) { }
            pipe?.Dispose();
        }
    }

    private static BrokerArguments ParseArguments(string[] arguments)
    {
        if (arguments.Length != 7 || arguments[0] != "--broker")
            throw new BrokerException("The vault broker arguments are invalid.");
        var values = new Dictionary<string, string>(StringComparer.Ordinal);
        for (int index = 1; index < arguments.Length; index += 2)
        {
            if (arguments[index] is not ("--pipe" or "--parent-pid" or "--package-dir") ||
                !values.TryAdd(arguments[index], arguments[index + 1]))
                throw new BrokerException("The vault broker arguments are invalid.");
        }
        if (!values.TryGetValue("--pipe", out string? pipe) || !IsPipeName(pipe) ||
            !values.TryGetValue("--parent-pid", out string? parentText) ||
            !int.TryParse(parentText, out int parentPid) || parentPid <= 0 || parentPid == Environment.ProcessId ||
            !values.TryGetValue("--package-dir", out string? package) || !Path.IsPathFullyQualified(package))
            throw new BrokerException("The vault broker arguments are invalid.");
        return new BrokerArguments(pipe, parentPid, package);
    }

    private static void ValidateRequest(BrokerRequest request, int parentPid)
    {
        if (request.Version != 1 || request.UiPid != parentPid || request.Operation is not ("state" or "unlock" or "lock" or "create"))
            throw new BrokerException("The vault request is not supported.");
        if (request.Operation is "unlock" or "create")
        {
            if (request.PinPipe is null || !IsPipeName(request.PinPipe))
                throw new BrokerException("The private authentication channel is missing.");
        }
        else if (request.PinPipe is not null)
            throw new BrokerException("This operation does not accept an authentication channel.");
        if (request.Operation == "create" && request.CapacityGiB is < 64 or > 8192)
            throw new BrokerException("Choose a vault capacity between 64 and 8192 GiB.");
    }

    private static bool IsPipeName(string name) =>
        Regex.IsMatch(name, "^[A-Za-z0-9_.-]{1,128}$", RegexOptions.CultureInvariant);

    private static async Task<string> ReadBoundedLineAsync(StreamReader reader, CancellationToken cancellationToken)
    {
        var result = new StringBuilder();
        char[] character = new char[1];
        while (result.Length <= 16 * 1024)
        {
            if (await reader.ReadAsync(character.AsMemory(), cancellationToken).ConfigureAwait(false) == 0)
                throw new BrokerException("The vault control connection closed before a request arrived.");
            if (character[0] == '\n') return result.ToString().TrimEnd('\r');
            result.Append(character[0]);
        }
        throw new BrokerException("The vault request is too large.");
    }

    private static void VerifyServer(NamedPipeClientStream pipe, int expectedPid, string? userSid)
    {
        if (!GetNamedPipeServerProcessId(pipe.SafePipeHandle, out uint actualPid) || actualPid != (uint)expectedPid)
            throw new BrokerException("The vault control channel belongs to a different application.");
        using Process server = Process.GetProcessById(expectedPid);
        using Process self = Process.GetCurrentProcess();
        if (server.SessionId != self.SessionId || server.HasExited)
            throw new BrokerException("The vault control application is no longer available.");
        string ownPath = Environment.ProcessPath ?? throw new BrokerException("The vault executable path is unavailable.");
        var serverPath = new StringBuilder(32768);
        int capacity = serverPath.Capacity;
        if (!QueryFullProcessImageNameW(server.SafeHandle, 0, serverPath, ref capacity) ||
            !Path.GetFullPath(serverPath.ToString()).Equals(Path.GetFullPath(ownPath), StringComparison.OrdinalIgnoreCase))
            throw new BrokerException("The vault control channel belongs to a different executable.");
        uint securityError = GetSecurityInfo(pipe.SafePipeHandle, 6, 1, out IntPtr owner,
            out _, out _, out _, out IntPtr descriptor);
        try
        {
            if (securityError != 0 || owner == IntPtr.Zero || userSid is null ||
                !new SecurityIdentifier(owner).Value.Equals(userSid, StringComparison.Ordinal))
                throw new BrokerException("The vault control channel belongs to a different Windows account.");
        }
        finally { if (descriptor != IntPtr.Zero) LocalFree(descriptor); }
    }

    private sealed record BrokerArguments(string Pipe, int ParentPid, string PackageDirectory);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetNamedPipeServerProcessId(SafePipeHandle pipe, out uint processId);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool QueryFullProcessImageNameW(SafeProcessHandle process, uint flags, StringBuilder path, ref int capacity);
    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern uint GetSecurityInfo(SafePipeHandle handle, int objectType, uint information,
        out IntPtr owner, out IntPtr group, out IntPtr dacl, out IntPtr sacl, out IntPtr descriptor);
    [DllImport("kernel32.dll")]
    private static extern IntPtr LocalFree(IntPtr memory);
}
