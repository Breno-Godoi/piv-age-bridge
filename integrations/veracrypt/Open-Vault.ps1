param(
    [ValidateSet('Unlock', 'Lock')]
    [string]$Operation = 'Unlock'
)

$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Windows.Forms
$title = 'PIV age bridge'
$root = [IO.Path]::GetFullPath($PSScriptRoot)
$configFile = Join-Path $root 'bridge.json'

function Resolve-PackageFile {
    param([string]$RelativePath)

    if ([string]::IsNullOrWhiteSpace($RelativePath) -or [IO.Path]::IsPathRooted($RelativePath)) {
        throw 'A required package path is missing or absolute.'
    }
    $file = [IO.Path]::GetFullPath((Join-Path $root $RelativePath))
    $prefix = $root.TrimEnd('\') + '\'
    if (-not $file.StartsWith($prefix, [StringComparison]::OrdinalIgnoreCase)) {
        throw 'A configured file is outside the portable package.'
    }
    $item = Get-Item -LiteralPath $file -Force
    if ($item.PSIsContainer) { throw 'A required package file is a directory.' }
    $currentPath = $file
    while ($currentPath -ne $root) {
        $current = Get-Item -LiteralPath $currentPath -Force
        if ($current.Attributes -band [IO.FileAttributes]::ReparsePoint) {
            throw 'A configured package path redirects outside its directory.'
        }
        $currentPath = Split-Path -Parent $currentPath
    }
    return $file
}

function Get-MountedDisk {
    param([string]$Letter)
    if ($Letter -notmatch '^[E-Z]$') { throw 'Invalid mounted drive letter.' }
    Get-CimInstance -ClassName Win32_LogicalDisk -Filter ("DeviceID = '{0}:'" -f $Letter)
}

function Initialize-MountReader {
    if ('PivAgeBridge.MountReader' -as [type]) { return }
    # Read-only VeraCrypt 1.26 driver API, from its packed MOUNT_LIST_STRUCT.
    Add-Type -TypeDefinition @'
using System;
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Text;
using Microsoft.Win32.SafeHandles;

namespace PivAgeBridge
{
    public static class MountReader
    {
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern SafeFileHandle CreateFile(
            string path, uint access, uint share, IntPtr security, uint disposition,
            uint attributes, IntPtr template);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool DeviceIoControl(
            SafeFileHandle device, uint operation, IntPtr input, uint inputLength,
            [Out] byte[] output, uint outputLength, out uint returned, IntPtr overlapped);

        public static string GetSource(char letter)
        {
            int drive = Char.ToUpperInvariant(letter) - 'A';
            if (drive < 4 || drive > 25)
                throw new ArgumentException("Invalid mounted drive letter.");

            using (SafeFileHandle device = CreateFile(
                @"\\.\VeraCrypt", 0, 3, IntPtr.Zero, 3, 0, IntPtr.Zero))
            {
                if (device.IsInvalid)
                {
                    int error = Marshal.GetLastWin32Error();
                    if (error == 2 || error == 3) return null;
                    throw new Win32Exception(error);
                }

                uint returned;
                byte[] version = new byte[4];
                if (!DeviceIoControl(device, 0x222004, IntPtr.Zero, 0,
                    version, 4, out returned, IntPtr.Zero))
                    throw new Win32Exception(Marshal.GetLastWin32Error());
                if (returned != 4 || BitConverter.ToInt32(version, 0) != 0x0126)
                    throw new InvalidOperationException(
                        "This launcher supports the bundled VeraCrypt 1.26 driver.");

                byte[] mounts = new byte[17424];
                if (!DeviceIoControl(device, 0x222018, IntPtr.Zero, 0,
                    mounts, (uint)mounts.Length, out returned, IntPtr.Zero))
                    throw new Win32Exception(Marshal.GetLastWin32Error());
                if (returned != mounts.Length)
                    throw new InvalidOperationException("Unexpected VeraCrypt mount-list format.");
                uint letters = BitConverter.ToUInt32(mounts, 0);
                if ((letters & (1u << drive)) == 0) return null;
                return Encoding.Unicode.GetString(mounts, 4 + drive * 520, 520).TrimEnd('\0');
            }
        }
    }
}
'@
}

function Test-OwnMountedVolume {
    param([string]$Letter, [string]$VolumePath)

    Initialize-MountReader
    $mountedSource = [PivAgeBridge.MountReader]::GetSource($Letter[0])
    if (-not $mountedSource) { return $false }
    if ($mountedSource.StartsWith('\??\') -or $mountedSource.StartsWith('\\?\')) {
        $mountedSource = $mountedSource.Substring(4)
    }
    return [string]::Equals($mountedSource, $VolumePath, [StringComparison]::OrdinalIgnoreCase)
}

function Wait-ForMountedVolume {
    param([string]$Letter, [string]$VolumePath, [bool]$ShouldExist)

    $deadline = [DateTime]::UtcNow.AddSeconds(30)
    do {
        $ownVolume = Test-OwnMountedVolume $Letter $VolumePath
        $disk = Get-MountedDisk $Letter
        if ($ShouldExist -and $ownVolume -and $disk -and $disk.VolumeSerialNumber) { return $disk }
        if (-not $ShouldExist -and -not $ownVolume) { return $true }
        Start-Sleep -Milliseconds 250
    } while ([DateTime]::UtcNow -lt $deadline)
    throw 'VeraCrypt did not finish the requested drive operation within 30 seconds.'
}

function Set-VaultAppearance {
    param([string]$Letter, [string]$Label, [string]$Icon)

    $warnings = New-Object 'Collections.Generic.List[string]'
    if (-not $Label -and -not $Icon) { return }
    try {
        if (-not (Test-OwnMountedVolume $Letter $volume)) {
            throw 'The mounted drive changed before its appearance could be updated.'
        }
        $driveRoot = $Letter + ':\'
        if ($Label) {
            try {
                $drive = New-Object IO.DriveInfo($driveRoot)
                # The mount-option label can mask the on-disk label, so write
                # the requested filesystem label even when the displayed one matches.
                $drive.VolumeLabel = $Label
            } catch {
                $warnings.Add('The vault opened, but its filesystem label could not be updated.')
            }
        }
        if ($Icon) {
            $autorun = Join-Path $driveRoot 'autorun.inf'
            $iconFile = Join-Path $driveRoot '.piv-age-bridge.ico'
            $marker = '; Managed by PIV age bridge'
            $existing = @()
            $managed = $false
            if (Test-Path -LiteralPath $autorun) {
                $item = Get-Item -LiteralPath $autorun -Force
                if ($item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
                    throw 'The existing autorun entry was preserved.'
                }
                $existing = @(Get-Content -LiteralPath $autorun)
                $managed = $existing -ccontains $marker
                if (-not $managed) { throw 'The existing autorun.inf was preserved.' }
            }
            $sourceHash = (Get-FileHash -LiteralPath $Icon -Algorithm SHA256).Hash
            $copyIcon = $true
            if (Test-Path -LiteralPath $iconFile) {
                $item = Get-Item -LiteralPath $iconFile -Force
                if ($item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
                    throw 'The existing icon entry was preserved.'
                }
                $currentHash = (Get-FileHash -LiteralPath $iconFile -Algorithm SHA256).Hash
                $previousHash = @($existing | Where-Object { $_ -match '^; Icon SHA256: [A-Fa-f0-9]{64}$' })
                if (-not $managed -or $previousHash.Count -ne 1 -or $currentHash -ine $previousHash[0].Substring(15)) {
                    throw 'The existing icon file was preserved.'
                }
                $copyIcon = $currentHash -ine $sourceHash
            }
            $desired = @('[autorun]', $marker, ('; Icon SHA256: ' + $sourceHash), 'icon=.piv-age-bridge.ico')
            $writeAutorun = ($existing -join "`n") -cne ($desired -join "`n")
            # Windows rejects replacement of existing hidden/system files. Only
            # update our owned files when needed, temporarily clearing those flags.
            try {
                $updates = @()
                if ($copyIcon) { $updates += $iconFile }
                if ($writeAutorun) { $updates += $autorun }
                foreach ($file in $updates) {
                    if (Test-Path -LiteralPath $file) {
                        $item = Get-Item -LiteralPath $file -Force
                        $item.Attributes = $item.Attributes -band (-bnot ([IO.FileAttributes]::Hidden -bor [IO.FileAttributes]::System))
                    }
                }
                if ($copyIcon) { Copy-Item -LiteralPath $Icon -Destination $iconFile -Force }
                if ($writeAutorun) { $desired | Set-Content -LiteralPath $autorun -Encoding ASCII -Force }
            } finally {
                foreach ($file in @($iconFile, $autorun)) {
                    if (Test-Path -LiteralPath $file) {
                        $item = Get-Item -LiteralPath $file -Force
                        $item.Attributes = $item.Attributes -bor [IO.FileAttributes]::Hidden -bor [IO.FileAttributes]::System
                    }
                }
            }
        }
        if (-not ('PivAgeBridge.ShellNotification' -as [type])) {
            Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
namespace PivAgeBridge {
    public static class ShellNotification {
        [DllImport("shell32.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
        private static extern void SHChangeNotify(int change, uint flags, string item, IntPtr unused);
        public static void RefreshDrive(string root) {
            SHChangeNotify(0x2000, 0x0005, root, IntPtr.Zero);
        }
    }
}
'@
        }
        [PivAgeBridge.ShellNotification]::RefreshDrive($driveRoot)
    } catch {
        $warnings.Add('The vault opened, but its custom icon could not be applied. ' + $_.Exception.Message)
    }
    return $warnings.ToArray()
}

function Show-VaultFolder {
    param([string]$Letter, [string[]]$Warnings)

    Start-Process -FilePath (Join-Path $env:SystemRoot 'explorer.exe') -ArgumentList ($Letter + ':\')
    if ($Warnings.Count) {
        [Windows.Forms.MessageBox]::Show(($Warnings -join [Environment]::NewLine), $title, 'OK', 'Warning') | Out-Null
    }
}

$stateFile = Join-Path $root '.mount-state.json'
$operationMutex = $null
$mutexOwned = $false
try {
    $config = Get-Content -LiteralPath $configFile -Raw | ConvertFrom-Json
    if ($config.schema_version -ne 1) { throw 'Unsupported bridge configuration version.' }
    $veracrypt = Resolve-PackageFile $config.veracrypt
    $volume = Resolve-PackageFile $config.volume
    $provider = Resolve-PackageFile 'bin\piv-age-pkcs11.dll'
    $null = Resolve-PackageFile 'bin\piv-age-helper.exe'
    $null = Resolve-PackageFile $config.key_envelope

    $principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        $powershell = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
        $arguments = '-NoLogo -NoProfile -STA -ExecutionPolicy Bypass -WindowStyle Hidden -File "{0}" -Operation {1}' -f $PSCommandPath, $Operation
        $elevated = Start-Process -FilePath $powershell -ArgumentList $arguments -Verb RunAs -WindowStyle Hidden -Wait -PassThru
        exit $elevated.ExitCode
    }

    $sha = [Security.Cryptography.SHA256]::Create()
    try { $id = [BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($configFile.ToLowerInvariant()))).Replace('-', '') }
    finally { $sha.Dispose() }
    $operationMutex = New-Object Threading.Mutex($false, ('Local\PivAgeBridge_' + $id))
    $mutexOwned = $operationMutex.WaitOne(0)
    if (-not $mutexOwned) { throw 'An unlock or lock operation for this vault is already running.' }

    $env:PIV_AGE_BRIDGE_CONFIG = $configFile
    if ($Operation -eq 'Lock') {
        if (-not (Test-Path -LiteralPath $stateFile -PathType Leaf)) { throw 'This launcher has no record of an open vault.' }
        $state = Get-Content -LiteralPath $stateFile -Raw | ConvertFrom-Json
        $disk = Get-MountedDisk $state.letter
        if ($state.volume -cne $volume -or -not $disk -or -not $state.serial -or $disk.VolumeSerialNumber -cne $state.serial -or
            -not (Test-OwnMountedVolume $state.letter $volume)) {
            throw 'The recorded drive no longer matches this vault. Open VeraCrypt to inspect mounted volumes.'
        }
        $unmount = Start-Process -FilePath $veracrypt -ArgumentList ('/u {0} /q' -f $state.letter) -WindowStyle Normal -Wait -PassThru
        if ($unmount.ExitCode -ne 0) {
            throw 'The vault is still open. Close its files and Explorer windows, then click Lock again.'
        }
        $null = Wait-ForMountedVolume $state.letter $volume $false
        Remove-Item -LiteralPath $stateFile
        if ($mutexOwned) {
            $operationMutex.ReleaseMutex()
            $mutexOwned = $false
        }
        [Windows.Forms.MessageBox]::Show('The vault is locked.', $title, 'OK', 'Information') | Out-Null
        exit 0
    }

    $volumeLabel = $null
    $volumeIcon = $null
    $appearanceWarnings = New-Object 'Collections.Generic.List[string]'
    if ($config.PSObject.Properties.Name -contains 'volume_label') {
        $candidate = [string]$config.volume_label
        if ($candidate -cmatch '^[A-Za-z0-9][A-Za-z0-9 _-]{0,10}$') {
            $volumeLabel = $candidate
        } else {
            $appearanceWarnings.Add('The volume label was skipped. Use 1 to 11 ASCII letters, digits, spaces, underscores or hyphens, starting with a letter or digit.')
        }
    }
    if ($config.PSObject.Properties.Name -contains 'volume_icon') {
        try {
            $volumeIcon = Resolve-PackageFile ([string]$config.volume_icon)
            if ([IO.Path]::GetExtension($volumeIcon) -ine '.ico') {
                throw 'The configured volume icon must be an .ico file.'
            }
        } catch {
            $volumeIcon = $null
            $appearanceWarnings.Add('The configured volume icon was skipped. ' + $_.Exception.Message)
        }
    }
    if (Test-Path -LiteralPath $stateFile -PathType Leaf) {
        $state = Get-Content -LiteralPath $stateFile -Raw | ConvertFrom-Json
        $disk = Get-MountedDisk $state.letter
        if ($state.volume -ceq $volume -and $disk -and $state.serial -and $disk.VolumeSerialNumber -ceq $state.serial -and
            (Test-OwnMountedVolume $state.letter $volume)) {
            $appearanceWarnings.AddRange([string[]]@(Set-VaultAppearance $state.letter $volumeLabel $volumeIcon))
            if ($mutexOwned) {
                $operationMutex.ReleaseMutex()
                $mutexOwned = $false
            }
            Show-VaultFolder $state.letter $appearanceWarnings.ToArray()
            exit 0
        }
    }
    $used = @(Get-CimInstance Win32_LogicalDisk | Select-Object -ExpandProperty DeviceID)
    $letter = @('X','Y','Z','W','V','U','T','S','R','Q','P','O','N','M','L','K','J','I','H','G','F','E') |
        Where-Object { ($_ + ':') -notin $used } | Select-Object -First 1
    if (-not $letter) { throw 'There is no available drive letter for the vault.' }
    $mountArguments = '/v "{0}" /l {2} /tokenlib "{1}" /k token://slot/1/file/vault-key /tryemptypass y /c n /h n /q' -f $volume, $provider, $letter
    if ($volumeLabel) { $mountArguments += ' /m "label=' + $volumeLabel + '"' }
    $mount = Start-Process -FilePath $veracrypt -ArgumentList $mountArguments -WorkingDirectory (Split-Path -Parent $veracrypt) -WindowStyle Normal -Wait -PassThru
    if ($mount.ExitCode -ne 0) {
        throw 'Unlocking was cancelled or failed. Check that one enrolled YubiKey is connected and try again when ready.'
    }
    $disk = Wait-ForMountedVolume $letter $volume $true
    @{ volume = $volume; letter = $letter; serial = $disk.VolumeSerialNumber } |
        ConvertTo-Json | Set-Content -LiteralPath $stateFile -Encoding UTF8
    $appearanceWarnings.AddRange([string[]]@(Set-VaultAppearance $letter $volumeLabel $volumeIcon))
    if ($mutexOwned) {
        $operationMutex.ReleaseMutex()
        $mutexOwned = $false
    }
    Show-VaultFolder $letter $appearanceWarnings.ToArray()
} catch {
    if ($mutexOwned) {
        $operationMutex.ReleaseMutex()
        $mutexOwned = $false
    }
    [Windows.Forms.MessageBox]::Show($_.Exception.Message, $title, 'OK', 'Error') | Out-Null
    exit 1
} finally {
    if ($mutexOwned) { $operationMutex.ReleaseMutex() }
    if ($operationMutex) { $operationMutex.Dispose() }
}
