using System.Runtime.InteropServices;
using System.Text;
using Microsoft.Win32.SafeHandles;

namespace PivAgeBridge.Desktop.Broker;

/// <summary>Read-only access to the bundled VeraCrypt 1.26 driver. This never loads a driver or requests elevation.</summary>
public static class NativeMountReader
{
    private const int MountListBytes = 17424;

    public static BrokerResult GetSnapshot(string packageDirectory) => GetSnapshot(VaultPackage.Load(packageDirectory));

    public static BrokerResult GetSnapshot(VaultPackage package)
    {
        NativeMount? mount = FindOwnVolume(package.VolumePath);
        if (mount is null)
            return new BrokerResult
            {
                Volume = package.VolumePath,
                Label = package.VolumeLabel,
                Bytes = File.Exists(package.VolumePath) ? new FileInfo(package.VolumePath).Length : 0
            };
        return GetMountedSnapshot(package.VolumePath, mount);
    }

    internal static BrokerResult GetMountedSnapshot(string volumePath, NativeMount mount)
    {
        VerifyDriveMapping(mount.Drive);
        var label = new StringBuilder(261);
        var fileSystem = new StringBuilder(261);
        if (!GetVolumeInformationW(mount.Drive, label, label.Capacity, out uint serial,
            out _, out _, fileSystem, fileSystem.Capacity))
            throw new BrokerException("The vault is mounted, but Windows has not made its filesystem available yet.");
        if (!GetDiskFreeSpaceExW(mount.Drive, out _, out ulong total, out _))
            throw new BrokerException("Windows could not read the mounted vault capacity.");
        if (!IsOwnVolume(mount.Drive, volumePath))
            throw new BrokerException("The mounted drive changed while its identity was being checked.");
        VerifyDriveMapping(mount.Drive);
        return new BrokerResult
        {
            Mounted = true, Drive = mount.Drive, Volume = volumePath,
            Label = label.ToString(), Bytes = checked((long)total),
            FileSystem = fileSystem.ToString(), Serial = serial
        };
    }

    internal static NativeMount? FindOwnVolume(string volumePath)
    {
        NativeMount[] matches = ReadMounts().Where(m => SameSource(m.Source, volumePath)).ToArray();
        if (matches.Length > 1)
            throw new BrokerException("This vault is mounted more than once. Close the extra mount in VeraCrypt first.");
        return matches.SingleOrDefault();
    }

    internal static bool IsOwnVolume(string drive, string volumePath)
    {
        if (drive.Length != 3 || drive[1] != ':' || drive[2] != '\\') return false;
        return ReadMounts().Any(m => m.Drive.Equals(drive, StringComparison.OrdinalIgnoreCase) && SameSource(m.Source, volumePath));
    }

    internal static NativeMount[] ReadMounts()
    {
        using SafeFileHandle device = CreateFileW(@"\\.\VeraCrypt", 0, 3, IntPtr.Zero, 3, 0, IntPtr.Zero);
        if (device.IsInvalid)
        {
            int error = Marshal.GetLastWin32Error();
            if (error is 2 or 3) return [];
            throw new BrokerException($"Windows could not query the vault driver (error {error}).");
        }
        byte[] version = new byte[4];
        ReadDriver(device, 0x222004, version);
        if (BitConverter.ToInt32(version, 0) != 0x0126)
            throw new BrokerException("The loaded VeraCrypt driver is not the bundled 1.26 version.");
        byte[] mounts = new byte[MountListBytes];
        ReadDriver(device, 0x222018, mounts);
        uint letters = BitConverter.ToUInt32(mounts, 0);
        var result = new List<NativeMount>();
        for (int index = 0; index < 26; index++)
        {
            if ((letters & (1u << index)) == 0) continue;
            string source = Encoding.Unicode.GetString(mounts, 4 + index * 520, 520).TrimEnd('\0');
            result.Add(new NativeMount($"{(char)('A' + index)}:\\", source));
        }
        return result.ToArray();
    }

    internal static bool SameSource(string source, string volumePath)
    {
        if (source.StartsWith(@"\??\", StringComparison.Ordinal) || source.StartsWith(@"\\?\", StringComparison.Ordinal))
            source = source[4..];
        return source.Equals(volumePath, StringComparison.OrdinalIgnoreCase);
    }

    private static void VerifyDriveMapping(string drive)
    {
        var target = new StringBuilder(32768);
        if (QueryDosDeviceW(drive[..2], target, target.Capacity) == 0 ||
            !IsExpectedDeviceTarget(drive[0], target.ToString().Split('\0')[0]))
            throw new BrokerException("The vault drive letter is unavailable or resolves to another device in this Windows account. No folder was opened.");
    }

    // VeraCrypt 1.26 Apidrvr.h NT_MOUNT_PREFIX and Ntdriver.c TCGetNTNameFromNumber.
    internal static bool IsExpectedDeviceTarget(char letter, string target) =>
        target.Equals(@"\Device\VeraCryptVolume" + char.ToUpperInvariant(letter), StringComparison.OrdinalIgnoreCase);

    private static void ReadDriver(SafeFileHandle device, uint operation, byte[] output)
    {
        if (!DeviceIoControl(device, operation, IntPtr.Zero, 0, output, (uint)output.Length, out uint returned, IntPtr.Zero))
            throw new BrokerException($"Windows could not query the vault driver (error {Marshal.GetLastWin32Error()}).");
        if (returned != output.Length)
            throw new BrokerException("The vault driver returned an unsupported mount-list format.");
    }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
    private static extern SafeFileHandle CreateFileW(string path, uint access, uint share, IntPtr security, uint disposition, uint attributes, IntPtr template);
    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool DeviceIoControl(SafeFileHandle device, uint operation, IntPtr input, uint inputLength, [Out] byte[] output, uint outputLength, out uint returned, IntPtr overlapped);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetVolumeInformationW(string root, StringBuilder label, int labelSize, out uint serial, out uint maximumComponent, out uint flags, StringBuilder fileSystem, int fileSystemSize);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static extern bool GetDiskFreeSpaceExW(string path, out ulong freeAvailable, out ulong total, out ulong free);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
    private static extern uint QueryDosDeviceW(string device, StringBuilder target, int capacity);
}

internal sealed record NativeMount(string Drive, string Source);
