using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;

namespace PivAgeBridge.Desktop.Broker;

/// <summary>Resolves only regular files inside the portable support directory.</summary>
public sealed class VaultPackage
{
    public string DirectoryPath { get; }
    public string ConfigurationPath { get; }
    public string VolumePath { get; }
    public string NewVolumePath => Resolve("vault.hc", mustExist: false);
    public string VeraCryptPath { get; }
    public string ProviderPath { get; }
    public string? VolumeLabel { get; }

    private VaultPackage(string directoryPath, PackageConfiguration configuration)
    {
        DirectoryPath = directoryPath;
        ConfigurationPath = Resolve("bridge.json");
        if (configuration.SchemaVersion != 1)
            throw new BrokerException("The portable vault configuration version is not supported.");
        VolumePath = Resolve(configuration.Volume, mustExist: false);
        if (VolumePath.Length >= 260)
            throw new BrokerException("Move the portable vault to a shorter folder path before opening it.");
        VeraCryptPath = Resolve(configuration.VeraCrypt);
        if (!Path.GetFileName(VeraCryptPath).Equals("VeraCrypt.exe", StringComparison.OrdinalIgnoreCase) &&
            !Path.GetFileName(VeraCryptPath).Equals("VeraCrypt-x64.exe", StringComparison.OrdinalIgnoreCase))
            throw new BrokerException("The portable VeraCrypt executable has an unexpected name.");
        ProviderPath = Resolve("bin/piv-age-pkcs11.dll");
        _ = Resolve("bin/piv-age-helper.exe");
        _ = Resolve(configuration.KeyEnvelope);
        string plugin = Resolve(configuration.Plugin);
        if (!Path.GetFileName(plugin).Equals("age-plugin-yubikey.exe", StringComparison.OrdinalIgnoreCase))
            throw new BrokerException("The portable YubiKey plugin has an unexpected name.");
        if (configuration.Identities is not { Length: >= 1 and <= 32 })
            throw new BrokerException("The portable vault needs between one and thirty-two identity files.");
        var identities = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (string identity in configuration.Identities)
            if (!identities.Add(Resolve(identity)))
                throw new BrokerException("The portable vault contains a duplicate identity file.");
        if (!string.IsNullOrEmpty(configuration.VolumeLabel))
        {
            if (!Regex.IsMatch(configuration.VolumeLabel, "^[A-Za-z0-9][A-Za-z0-9 _-]{0,10}$", RegexOptions.CultureInvariant))
                throw new BrokerException("The vault label must contain one to eleven simple letters, digits, spaces, underscores or hyphens.");
            VolumeLabel = configuration.VolumeLabel;
        }
        if (!string.IsNullOrEmpty(configuration.VolumeIcon)) _ = Resolve(configuration.VolumeIcon);
    }

    public static VaultPackage Load(string directoryPath)
    {
        if (!Path.IsPathFullyQualified(directoryPath) || directoryPath.StartsWith("\\\\", StringComparison.Ordinal))
            throw new BrokerException("The portable support directory must be on a local drive.");
        string root = Path.TrimEndingDirectorySeparator(Path.GetFullPath(directoryPath));
        EnsureNoRedirects(root, mustExist: true, expectDirectory: true);
        string configPath = Path.Combine(root, "bridge.json");
        EnsureNoRedirects(configPath, mustExist: true, expectDirectory: false);
        using var file = new FileStream(configPath, FileMode.Open, FileAccess.Read, FileShare.Read);
        if (file.Length > 32 * 1024) throw new BrokerException("The portable vault configuration is too large.");
        PackageConfiguration config;
        try
        {
            config = JsonSerializer.Deserialize<PackageConfiguration>(file, BrokerJson.Options)
                ?? throw new BrokerException("The portable vault configuration is empty.");
        }
        catch (JsonException)
        {
            throw new BrokerException("The portable vault configuration is invalid.");
        }
        return new VaultPackage(root, config);
    }

    public string Resolve(string relativePath, bool mustExist = true)
    {
        if (string.IsNullOrWhiteSpace(relativePath) || Path.IsPathRooted(relativePath) ||
            relativePath.IndexOfAny([':', '\0']) >= 0)
            throw new BrokerException("A required portable file path is invalid.");
        string path = Path.GetFullPath(Path.Combine(DirectoryPath, relativePath));
        if (!path.StartsWith(DirectoryPath + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase))
            throw new BrokerException("A configured file is outside the portable support directory.");
        EnsureNoRedirects(path, mustExist, expectDirectory: false);
        return path;
    }

    public string GetFormatterPath()
    {
        string relativeDirectory = Path.GetRelativePath(DirectoryPath, Path.GetDirectoryName(VeraCryptPath)!);
        string formatter = Path.GetFileName(VeraCryptPath).Equals("VeraCrypt-x64.exe", StringComparison.OrdinalIgnoreCase)
            ? "VeraCrypt Format-x64.exe" : "VeraCrypt Format.exe";
        return Resolve(Path.Combine(relativeDirectory, formatter));
    }

    internal static void EnsureNoRedirects(string path, bool mustExist, bool expectDirectory)
    {
        string? current = path;
        bool first = true;
        while (!string.IsNullOrEmpty(current))
        {
            FileAttributes attributes;
            try { attributes = File.GetAttributes(current); }
            catch (FileNotFoundException) when (first && !mustExist) { first = false; current = Path.GetDirectoryName(current); continue; }
            catch (DirectoryNotFoundException) when (first && !mustExist) { first = false; current = Path.GetDirectoryName(current); continue; }
            catch (IOException) { throw new BrokerException("A required portable file is missing or unavailable."); }
            if ((attributes & FileAttributes.ReparsePoint) != 0)
                throw new BrokerException("A portable path redirects outside its directory.");
            if (first && ((attributes & FileAttributes.Directory) != 0) != expectDirectory)
                throw new BrokerException("A portable file or directory has the wrong type.");
            first = false;
            current = Path.GetDirectoryName(current);
        }
    }

    private sealed record PackageConfiguration
    {
        [JsonPropertyName("schema_version")] public int SchemaVersion { get; init; }
        [JsonPropertyName("key_envelope")] public string KeyEnvelope { get; init; } = "";
        [JsonPropertyName("identities")] public string[] Identities { get; init; } = [];
        [JsonPropertyName("volume")] public string Volume { get; init; } = "";
        [JsonPropertyName("volume_label")] public string? VolumeLabel { get; init; }
        [JsonPropertyName("volume_icon")] public string? VolumeIcon { get; init; }
        [JsonPropertyName("veracrypt")] public string VeraCrypt { get; init; } = "";
        [JsonPropertyName("plugin")] public string Plugin { get; init; } = "tools/windows/age-plugin-yubikey.exe";
    }
}
