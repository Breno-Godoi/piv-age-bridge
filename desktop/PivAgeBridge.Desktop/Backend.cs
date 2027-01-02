namespace PivAgeBridge.Desktop;

public enum VaultState
{
    NotConfigured,
    Locked,
    Unlocking,
    Open,
    Error
}

/// <summary>Only user-safe messages belong in snapshots or progress updates.</summary>
public sealed record VaultSnapshot(
    VaultState State,
    string Message,
    string? MountedPath = null,
    bool RequiresPin = false,
    string? IdentityLabel = null,
    bool CanCreateVault = false,
    string? VaultDescription = null);

public sealed record VaultProgress(string Message);
public sealed record CreateVaultOptions(long CapacityGiB);

/// <summary>
/// Implementations must not retry PINs, log secrets, put a PIN in process arguments,
/// or open Explorer from an elevated process. Cancellation must reconcile mounts.
/// PIN memory is transferred to the backend and cleared upon consumption or failure.
/// </summary>
public interface IVaultBackend
{
    bool IsPreview { get; }
    Task<VaultSnapshot> GetStateAsync(CancellationToken cancellationToken);
    Task<VaultSnapshot> UnlockAsync(Memory<char> pin,
        IProgress<VaultProgress> progress, CancellationToken cancellationToken);
    Task<VaultSnapshot> LockAsync(CancellationToken cancellationToken);
    Task<VaultSnapshot> SetupAsync(CreateVaultOptions options, Memory<char> pin,
        IProgress<VaultProgress> progress, CancellationToken cancellationToken)
    {
        pin.Span.Clear();
        return Task.FromException<VaultSnapshot>(new VaultNotConfiguredException());
    }
}

/// <summary>A message reviewed for display; never wrap raw subprocess output here.</summary>
public class VaultUserException(string message) : Exception(message);

public sealed class VaultNotConfiguredException() : VaultUserException(
    "This app is not connected to a vault backend yet. No files have been changed.");

/// <summary>Explicit integration boundary: this backend never authenticates or mounts.</summary>
public sealed class NotConfiguredBackend : IVaultBackend
{
    public bool IsPreview => false;

    public Task<VaultSnapshot> GetStateAsync(CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        return Task.FromResult(new VaultSnapshot(VaultState.NotConfigured,
            new VaultNotConfiguredException().Message));
    }

    public Task<VaultSnapshot> UnlockAsync(Memory<char> pin,
        IProgress<VaultProgress> progress, CancellationToken cancellationToken)
    {
        pin.Span.Clear();
        return Task.FromException<VaultSnapshot>(new VaultNotConfiguredException());
    }

    public Task<VaultSnapshot> LockAsync(CancellationToken cancellationToken) =>
        Task.FromException<VaultSnapshot>(new VaultNotConfiguredException());
}

/// <summary>Only selected by the explicit --ui-preview flag. Does not access files or hardware.</summary>
public sealed class PreviewBackend : IVaultBackend
{
    private bool _open;
    public bool IsPreview => true;

    public Task<VaultSnapshot> GetStateAsync(CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        return Task.FromResult(Snapshot());
    }

    public async Task<VaultSnapshot> UnlockAsync(Memory<char> pin,
        IProgress<VaultProgress> progress, CancellationToken cancellationToken)
    {
        try
        {
            progress.Report(new VaultProgress("Preview: checking for a YubiKey…"));
            await Task.Delay(1200, cancellationToken);
            progress.Report(new VaultProgress("Preview: this is where the touch prompt appears."));
            await Task.Delay(2200, cancellationToken);
            _open = true;
            return Snapshot();
        }
        finally { pin.Span.Clear(); }
    }

    public async Task<VaultSnapshot> LockAsync(CancellationToken cancellationToken)
    {
        await Task.Delay(450, cancellationToken);
        _open = false;
        return Snapshot();
    }

    private VaultSnapshot Snapshot() => _open
        ? new(VaultState.Open, "Preview only. No drive has been mounted and no files were accessed.")
        : new(VaultState.Locked, "Preview only. Open the vault to see the window’s interaction.");
}
