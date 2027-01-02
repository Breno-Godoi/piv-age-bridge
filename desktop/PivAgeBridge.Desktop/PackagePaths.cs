namespace PivAgeBridge.Desktop;

public sealed class PackagePaths
{
    public string LauncherDirectory { get; }
    public string ComponentDirectory { get; }
    public string ConfigurationPath => Path.Combine(ComponentDirectory, "bridge.json");

    public PackagePaths(string launcherDirectory, string componentDirectoryName = ".piv-age-bridge")
    {
        if (string.IsNullOrWhiteSpace(componentDirectoryName)
            || componentDirectoryName is "." or ".."
            || componentDirectoryName.IndexOfAny(['\\', '/', ':', '\0']) >= 0
            || Path.IsPathRooted(componentDirectoryName))
        {
            throw new ArgumentException("The component directory must be one relative folder name.",
                nameof(componentDirectoryName));
        }

        LauncherDirectory = Path.GetFullPath(launcherDirectory);
        ComponentDirectory = Path.Combine(LauncherDirectory, componentDirectoryName);
    }

    private PackagePaths(string launcherDirectory, string componentDirectory, bool resolved)
    {
        LauncherDirectory = Path.GetFullPath(launcherDirectory);
        ComponentDirectory = Path.GetFullPath(componentDirectory);
    }

    public static PackagePaths FromComponentDirectory(string componentDirectory)
    {
        if (!Path.IsPathFullyQualified(componentDirectory))
            throw new ArgumentException("The package directory must be an absolute path.", nameof(componentDirectory));
        string full = Path.TrimEndingDirectorySeparator(Path.GetFullPath(componentDirectory));
        return new PackagePaths(Path.GetDirectoryName(full) ?? full, full, true);
    }

    public static PackagePaths FromExecutable()
    {
        string app = Path.TrimEndingDirectorySeparator(AppContext.BaseDirectory);
        if (Path.GetFileName(app).Equals("app", StringComparison.OrdinalIgnoreCase))
            return FromComponentDirectory(Path.GetDirectoryName(app)!);
        return new PackagePaths(AppContext.BaseDirectory);
    }

    /// <summary>Only a verified drive root may be opened, never shell commands or URLs.</summary>
    public static bool IsMountedDriveRoot(string? path) => path is
        { Length: 3 } && char.IsAsciiLetter(path[0]) && path[1] == ':' && path[2] == '\\';
}
