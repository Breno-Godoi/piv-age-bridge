using System.IO.Pipes;
using System.Security.Cryptography;
using System.Text.Json;

namespace PivAgeBridge.Desktop.Client;

/// <summary>One-use PIN delivery, bound to the exact VeraCrypt child and selected identity.</summary>
internal sealed class PinPipeServer : IDisposable
{
    private readonly NamedPipeServerStream _pipe;
    private readonly char[] _pin;
    private readonly Memory<char> _source;
    private readonly string _identity;
    private readonly IProgress<VaultProgress> _progress;
    private readonly TaskCompletionSource<int> _child = new(TaskCreationOptions.RunContinuationsAsynchronously);
    internal string Name { get; } = PrivatePipe.NewName();

    internal PinPipeServer(Memory<char> pin, string identity, IProgress<VaultProgress> progress)
    {
        if (pin.Length is < 1 or > 128)
        {
            pin.Span.Clear();
            throw new VaultUserException("Enter your existing PIV PIN.");
        }
        _source = pin;
        _pin = pin.ToArray();
        _identity = identity;
        _progress = progress;
        try { _pipe = PrivatePipe.Create(Name); }
        catch { ClearPin(); throw; }
    }

    internal void BindChild(int processId) => _child.TrySetResult(processId);

    internal async Task ServeAsync(CancellationToken ct)
    {
        try { await ServeCoreAsync(ct).ConfigureAwait(false); }
        catch { _pipe.Dispose(); throw; }
        finally { ClearPin(); }
    }

    private async Task ServeCoreAsync(CancellationToken ct)
    {
        int child = await _child.Task.WaitAsync(ct).ConfigureAwait(false);
        await PrivatePipe.AcceptAsync(_pipe, child, ct).ConfigureAwait(false);
        byte[] request = await PrivatePipe.ReadLineAsync(_pipe, 8192, ct).ConfigureAwait(false);
        try
        {
            using JsonDocument json = JsonDocument.Parse(request, new JsonDocumentOptions { MaxDepth = 4 });
            JsonElement root = json.RootElement;
            if (root.GetProperty("version").GetInt32() != 1
                || root.GetProperty("identity").GetString() != _identity
                || !PrivatePipe.IsPeer(_pipe, child))
                throw new VaultUserException("The selected YubiKey changed. Check the connected key and try again.");

            using var message = new MemoryStream();
            using (var writer = new Utf8JsonWriter(message))
            {
                writer.WriteStartObject();
                writer.WriteNumber("version", 1);
                writer.WriteString("pin", _pin.AsSpan());
                writer.WriteEndObject();
            }
            byte[] content = message.GetBuffer();
            try
            {
                await _pipe.WriteAsync(content.AsMemory(0, checked((int)message.Length)), ct).ConfigureAwait(false);
                await _pipe.WriteAsync(new byte[] { (byte)'\n' }, ct).ConfigureAwait(false);
                await _pipe.FlushAsync(ct).ConfigureAwait(false);
            }
            finally { CryptographicOperations.ZeroMemory(content); ClearPin(); }
            _progress.Report(new VaultProgress("Touch your YubiKey when it flashes…"));
        }
        finally { CryptographicOperations.ZeroMemory(request); }
    }

    private void ClearPin() { Array.Clear(_pin); _source.Span.Clear(); }
    public void Dispose() { ClearPin(); _pipe.Dispose(); }
}
