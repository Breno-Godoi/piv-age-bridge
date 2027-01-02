namespace PivAgeBridge.Desktop;

internal static class Program
{
    [STAThread]
    private static int Main(string[] args)
    {
        if (args.Contains("--broker", StringComparer.Ordinal))
        {
            try { return Broker.BrokerMode.RunAsync(args).GetAwaiter().GetResult(); }
            catch { return 1; }
        }
        ApplicationConfiguration.Initialize();
        bool preview = false;
        string? packageDirectory = null;
        bool valid = true;
        for (int i = 0; i < args.Length; i++)
        {
            if (args[i] == "--ui-preview" && !preview) preview = true;
            else if (args[i] == "--package-dir" && packageDirectory is null && i + 1 < args.Length)
                packageDirectory = args[++i];
            else valid = false;
        }
        if (!valid)
        {
            MessageBox.Show("Open the vault from its root icon. Use --ui-preview to preview the interface.",
                "PIV age bridge", MessageBoxButtons.OK, MessageBoxIcon.Information);
            return 1;
        }

        try
        {
            PackagePaths paths = packageDirectory is null ? PackagePaths.FromExecutable()
                : PackagePaths.FromComponentDirectory(packageDirectory);
            using var instance = new SingleInstance(paths.ComponentDirectory, preview);
            if (!instance.IsFirstInstance)
            {
                instance.ActivateExisting();
                return 0;
            }

            IVaultBackend backend = preview ? new PreviewBackend() : CreateBackend(paths);
            using var window = new VaultWindow(backend);
            instance.RegisterActivation(window);
            Application.Run(window);
            return 0;
        }
        catch
        {
            MessageBox.Show("The vault window could not continue. Reopen it to check the vault status.",
                "PIV age bridge", MessageBoxButtons.OK, MessageBoxIcon.Error);
            return 1;
        }
    }

    // Replace only this integration point when a verified backend is available.
    internal static IVaultBackend CreateBackend(PackagePaths paths) => new Client.BridgeBackend(paths);
}
