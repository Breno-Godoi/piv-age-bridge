using System.Text.Json;
using System.Text.Json.Serialization;

namespace PivAgeBridge.Desktop.Broker;

public sealed record BrokerRequest
{
    [JsonPropertyName("version")] public int Version { get; init; }
    [JsonPropertyName("operation")] public string Operation { get; init; } = "";
    [JsonPropertyName("pin_pipe")] public string? PinPipe { get; init; }
    [JsonPropertyName("ui_pid")] public int UiPid { get; init; }
    [JsonPropertyName("capacity_gib")] public int CapacityGiB { get; init; } = 500;
}

public sealed record BrokerResult
{
    [JsonPropertyName("type")] public string Type => "result";
    [JsonPropertyName("mounted")] public bool Mounted { get; init; }
    [JsonPropertyName("drive")] public string? Drive { get; init; }
    [JsonPropertyName("volume")] public string Volume { get; init; } = "";
    [JsonPropertyName("label")] public string? Label { get; init; }
    [JsonPropertyName("bytes")] public long Bytes { get; init; }
    [JsonPropertyName("filesystem")] public string? FileSystem { get; init; }
    [JsonPropertyName("serial")] public uint? Serial { get; init; }
    [JsonPropertyName("created")] public bool Created { get; init; }
}

internal static class BrokerJson
{
    internal static readonly JsonSerializerOptions Options = new()
    {
        PropertyNameCaseInsensitive = false,
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
        MaxDepth = 8
    };
}

internal sealed class BrokerException(string message) : Exception(message);

internal sealed class BrokerWriter(StreamWriter writer)
{
    public Task ProgressAsync(string message, CancellationToken cancellationToken) =>
        WriteAsync(new { type = "progress", message }, cancellationToken);

    public Task ChildStartedAsync(int pid, string operation, CancellationToken cancellationToken) =>
        WriteAsync(new { type = "child_started", pid, operation }, cancellationToken);

    public async Task WriteAsync<T>(T response, CancellationToken cancellationToken)
    {
        string json = JsonSerializer.Serialize(response, BrokerJson.Options);
        await writer.WriteLineAsync(json.AsMemory(), cancellationToken).ConfigureAwait(false);
        await writer.FlushAsync(cancellationToken).ConfigureAwait(false);
    }
}
