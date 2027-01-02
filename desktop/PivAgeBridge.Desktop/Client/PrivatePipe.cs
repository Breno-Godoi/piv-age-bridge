using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text.Json;
using Microsoft.Win32.SafeHandles;

namespace PivAgeBridge.Desktop.Client;

internal static class PrivatePipe
{
    internal static string NewName() => "piv-age-bridge-" + Convert.ToHexString(RandomNumberGenerator.GetBytes(24));

    internal static NamedPipeServerStream Create(string name)
    {
        SecurityIdentifier user = WindowsIdentity.GetCurrent().User
            ?? throw new VaultUserException("Windows could not identify this user.");
        var security = new PipeSecurity();
        security.SetAccessRuleProtection(true, false);
        security.SetOwner(user);
        security.AddAccessRule(new PipeAccessRule(user, PipeAccessRights.FullControl, AccessControlType.Allow));
        // An explicit user ACL permits the same user's elevated child. CurrentUserOnly
        // also demands identical elevation on Windows and cannot serve this boundary.
        return NamedPipeServerStreamAcl.Create(name, PipeDirection.InOut, 1,
            PipeTransmissionMode.Byte, PipeOptions.Asynchronous | PipeOptions.FirstPipeInstance,
            8192, 8192, security, HandleInheritability.None);
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool GetNamedPipeClientProcessId(SafePipeHandle pipe, out uint processId);

    internal static bool IsPeer(NamedPipeServerStream pipe, int expectedPid) => expectedPid > 0
        && GetNamedPipeClientProcessId(pipe.SafePipeHandle, out uint actual) && actual == (uint)expectedPid;

    internal static async Task AcceptAsync(NamedPipeServerStream pipe, int expectedPid, CancellationToken ct)
    {
        for (int rejected = 0; rejected < 16; rejected++)
        {
            await pipe.WaitForConnectionAsync(ct).ConfigureAwait(false);
            if (IsPeer(pipe, expectedPid)) return;
            pipe.Disconnect();
        }
        throw new VaultUserException("The vault could not establish its private connection.");
    }

    internal static async Task<byte[]> ReadLineAsync(Stream stream, int maximum, CancellationToken ct)
    {
        var buffer = new byte[maximum];
        var single = new byte[1];
        int count = 0;
        try
        {
            while (count < maximum)
            {
                int read = await stream.ReadAsync(single.AsMemory(), ct).ConfigureAwait(false);
                if (read == 0) throw new EndOfStreamException();
                if (single[0] == (byte)'\n') return buffer.AsSpan(0, count).ToArray();
                buffer[count++] = single[0];
            }
            throw new InvalidDataException("Private message exceeded its limit.");
        }
        finally { CryptographicOperations.ZeroMemory(buffer); CryptographicOperations.ZeroMemory(single); }
    }

    internal static async Task WriteJsonAsync<T>(Stream stream, T value, CancellationToken ct)
    {
        byte[] bytes = JsonSerializer.SerializeToUtf8Bytes(value);
        try
        {
            await stream.WriteAsync(bytes, ct).ConfigureAwait(false);
            await stream.WriteAsync(new byte[] { (byte)'\n' }, ct).ConfigureAwait(false);
            await stream.FlushAsync(ct).ConfigureAwait(false);
        }
        finally { CryptographicOperations.ZeroMemory(bytes); }
    }
}
