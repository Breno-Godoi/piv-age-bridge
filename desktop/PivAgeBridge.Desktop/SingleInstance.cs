using System.Security.Cryptography;
using System.Text;

namespace PivAgeBridge.Desktop;

/// <summary>One window per package in this Windows session; activation carries no data.</summary>
internal sealed class SingleInstance : IDisposable
{
    private readonly Mutex _mutex;
    private readonly EventWaitHandle _activate;
    private RegisteredWaitHandle? _registration;
    private readonly bool _ownsMutex;

    public bool IsFirstInstance => _ownsMutex;

    public SingleInstance(string packagePath, bool preview)
    {
        string normalized = Path.TrimEndingDirectorySeparator(Path.GetFullPath(packagePath))
            .ToUpperInvariant();
        string hash = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(normalized)))[..24];
        string name = @"Local\PivAgeBridge.Desktop." + hash + (preview ? ".Preview" : "");
        _mutex = new Mutex(true, name + ".Mutex", out bool created);
        if (created) _ownsMutex = true;
        else
        {
            try { _ownsMutex = _mutex.WaitOne(0); }
            catch (AbandonedMutexException) { _ownsMutex = true; }
        }
        _activate = new EventWaitHandle(false, EventResetMode.AutoReset, name + ".Activate");
    }

    public void ActivateExisting() => _activate.Set();

    public void RegisterActivation(Form window)
    {
        _registration = ThreadPool.RegisterWaitForSingleObject(_activate, (_, _) =>
        {
            if (window.IsDisposed || !window.IsHandleCreated) return;
            try
            {
                window.BeginInvoke(() =>
                {
                    if (window.WindowState == FormWindowState.Minimized)
                        window.WindowState = FormWindowState.Normal;
                    window.Show();
                    window.Activate();
                });
            }
            catch (InvalidOperationException) { /* Window closed during activation. */ }
        }, null, Timeout.Infinite, false);
    }

    public void Dispose()
    {
        _registration?.Unregister(null);
        _activate.Dispose();
        if (_ownsMutex) _mutex.ReleaseMutex();
        _mutex.Dispose();
    }
}
