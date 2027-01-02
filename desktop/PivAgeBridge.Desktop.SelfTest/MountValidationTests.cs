using PivAgeBridge.Desktop.Broker;
using PivAgeBridge.Desktop.Client;

namespace PivAgeBridge.Desktop.SelfTest;

/// <summary>Pure mount-identity checks. No driver query, drive access, formatter or hardware is used.</summary>
internal static class MountValidationTests
{
    internal static void Run()
    {
        const string volume = @"E:\synthetic-package\vault.hc";
        var confirmed = new BrokerResult
        {
            Mounted = true, Drive = @"X:\", Volume = volume, Serial = 12345678, Bytes = 1024
        };

        BridgeBackend.VerifyOpenedView(volume, confirmed, confirmed);
        Reject(volume, confirmed, confirmed with { Serial = 87654321 }, "A different filesystem serial was accepted.");
        Reject(volume, confirmed, confirmed with { Serial = null }, "A missing filesystem serial was accepted.");
        Reject(volume, confirmed, confirmed with { Drive = @"Y:\" }, "A different ordinary-account drive was accepted.");
        Reject(volume, confirmed, confirmed with { Volume = @"E:\other-package\vault.hc" }, "A different ordinary-account container was accepted.");
        Reject(volume, confirmed with { Volume = @"E:\other-package\vault.hc" }, confirmed, "A different elevated container was accepted.");
        Reject(volume, confirmed, confirmed with { Mounted = false }, "An unmounted ordinary-account view was accepted.");
        Reject(volume, confirmed with { Mounted = false }, confirmed, "An unmounted elevated view was accepted.");

        Check(NativeMountReader.IsExpectedDeviceTarget('X', @"\Device\VeraCryptVolumeX"),
            "The expected VeraCrypt DOS device was rejected.");
        Check(!NativeMountReader.IsExpectedDeviceTarget('X', @"\Device\VeraCryptVolumeY"),
            "A different VeraCrypt DOS device was accepted.");
        Check(!NativeMountReader.IsExpectedDeviceTarget('X', @"\Device\LanmanRedirector\server\share"),
            "A mapped network drive was accepted as the vault.");
    }

    private static void Reject(string expectedVolume, BrokerResult elevated, BrokerResult ordinary, string failure)
    {
        try { BridgeBackend.VerifyOpenedView(expectedVolume, elevated, ordinary); }
        catch (VaultUserException) { return; }
        throw new InvalidOperationException(failure);
    }

    private static void Check(bool condition, string failure)
    {
        if (!condition) throw new InvalidOperationException(failure);
    }
}
