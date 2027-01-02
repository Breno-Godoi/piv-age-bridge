using System.Diagnostics;
using System.ComponentModel;
using System.Drawing.Drawing2D;
using System.Security.Principal;

namespace PivAgeBridge.Desktop;

internal sealed class VaultWindow : Form
{
    private static readonly Color Ink = Color.FromArgb(30, 47, 59);
    private static readonly Color Muted = Color.FromArgb(86, 103, 116);
    private static readonly Color Accent = Color.FromArgb(20, 103, 111);
    private readonly IVaultBackend _backend;
    private readonly Label _state = new();
    private readonly Label _detail = new();
    private readonly Label _description = new();
    private readonly Label _identity = new();
    private readonly TextBox _pin = new();
    private readonly TableLayoutPanel _pinPanel = new();
    private readonly Button _open = new();
    private readonly Button _lock = new();
    private readonly Button _cancel = new();
    private readonly LinkLabel _refresh = new();
    private readonly ProgressBar _progress = new();
    private readonly Label _footnote = new();
    private readonly LockGlyph _glyph = new();
    private readonly TableLayoutPanel _setup = new();
    private readonly NumericUpDown _capacity = new();
    private readonly Button _create = new();
    private VaultSnapshot _snapshot = new(VaultState.NotConfigured, "Checking the vault…");
    private CancellationTokenSource? _operation;
    private bool _busy;
    private bool _allowClose;
    private bool _checkingClose;
    private string _busyTitle = "Working…";
    private int _lastExtraSections = -1;

    public VaultWindow(IVaultBackend backend)
    {
        _backend = backend;
        Text = backend.IsPreview ? "PIV age bridge — UI preview" : "PIV age bridge";
        StartPosition = FormStartPosition.CenterScreen;
        ClientSize = new Size(600, 520);
        MinimumSize = new Size(570, 550);
        AutoScaleMode = AutoScaleMode.Dpi;
        AutoScroll = true;
        Font = new Font("Segoe UI", 10F);
        BackColor = Color.FromArgb(245, 248, 249);
        ForeColor = Ink;
        MaximizeBox = false;
        try { Icon = Icon.ExtractAssociatedIcon(Application.ExecutablePath); }
        catch (ArgumentException) { }

        var layout = new TableLayoutPanel
        {
            Dock = DockStyle.Top,
            AutoSize = true,
            AutoSizeMode = AutoSizeMode.GrowAndShrink,
            Padding = new Padding(30, 24, 30, 20),
            ColumnCount = 1,
            RowCount = 9,
        };
        layout.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        for (int i = 0; i < 8; i++) layout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        layout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        Controls.Add(layout);

        var heading = new Label
        {
            Text = "Your portable vault",
            AutoSize = true,
            Font = new Font(Font.FontFamily, 22F, FontStyle.Bold),
            Margin = new Padding(0, 0, 0, 3)
        };
        layout.Controls.Add(heading);
        var subtitle = MakeLabel("PIV age bridge", Muted);
        subtitle.Margin = new Padding(1, 0, 0, 20);
        layout.Controls.Add(subtitle);

        if (backend.IsPreview)
        {
            var banner = MakeLabel("UI PREVIEW · No key, authentication, or drive access", Color.FromArgb(113, 78, 10));
            banner.BackColor = Color.FromArgb(255, 242, 209);
            banner.Padding = new Padding(10, 8, 10, 8);
            banner.Margin = new Padding(0, 0, 0, 15);
            banner.Dock = DockStyle.Top;
            layout.Controls.Add(banner);
        }

        var card = new TableLayoutPanel
        {
            BackColor = Color.White,
            Dock = DockStyle.Top,
            AutoSize = true,
            Padding = new Padding(18),
            Margin = new Padding(0, 0, 0, 16),
            ColumnCount = 2,
            RowCount = 4,
            AccessibleName = "Vault status"
        };
        card.ColumnStyles.Add(new ColumnStyle(SizeType.Absolute, 66));
        card.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        _glyph.Size = new Size(48, 54);
        _glyph.Margin = new Padding(0, 3, 12, 0);
        card.Controls.Add(_glyph, 0, 0);
        card.SetRowSpan(_glyph, 4);
        _state.AutoSize = true;
        _state.Font = new Font(Font.FontFamily, 19F, FontStyle.Bold);
        _state.Margin = new Padding(0, 0, 0, 5);
        _state.AccessibleName = "Vault state";
        card.Controls.Add(_state, 1, 0);
        _detail.AutoSize = true;
        _detail.MaximumSize = new Size(385, 0);
        _detail.ForeColor = Muted;
        _detail.Margin = new Padding(0, 0, 0, 4);
        card.Controls.Add(_detail, 1, 1);
        _description.AutoSize = true;
        _description.ForeColor = Color.FromArgb(129, 86, 22);
        _description.Margin = new Padding(0, 4, 0, 0);
        card.Controls.Add(_description, 1, 2);
        _identity.AutoSize = true;
        _identity.ForeColor = Muted;
        _identity.Margin = new Padding(0, 4, 0, 0);
        card.Controls.Add(_identity, 1, 3);
        layout.Controls.Add(card);

        _pinPanel.ColumnCount = 1;
        _pinPanel.AutoSize = true;
        _pinPanel.Dock = DockStyle.Top;
        _pinPanel.Margin = new Padding(0, 0, 0, 16);
        _pinPanel.Controls.Add(MakeLabel("YubiKey PIV PIN", Ink));
        _pin.UseSystemPasswordChar = true;
        _pin.MaxLength = 64;
        _pin.Width = 270;
        _pin.Margin = new Padding(0, 6, 0, 0);
        _pin.AccessibleName = "YubiKey PIV PIN";
        _pin.AutoCompleteMode = AutoCompleteMode.None;
        _pin.ShortcutsEnabled = true;
        _pinPanel.Controls.Add(_pin);
        layout.Controls.Add(_pinPanel);

        _setup.AutoSize = true;
        _setup.Dock = DockStyle.Top;
        _setup.ColumnCount = 3;
        _setup.Margin = new Padding(0, 0, 0, 15);
        var capacityLabel = MakeLabel("New vault size (GiB)", Ink);
        capacityLabel.Margin = new Padding(0, 8, 10, 0);
        _setup.Controls.Add(capacityLabel);
        _capacity.Minimum = 1;
        _capacity.Maximum = 16384;
        _capacity.Value = 500;
        _capacity.Width = 85;
        _capacity.AccessibleName = "New vault capacity in GiB";
        _setup.Controls.Add(_capacity);
        StyleButton(_create, "Create vault", false);
        _create.Width = 125;
        _create.Margin = new Padding(10, 0, 0, 0);
        _create.Click += async (_, _) => await CreateAsync();
        _setup.Controls.Add(_create);
        layout.Controls.Add(_setup);

        var actions = new FlowLayoutPanel
        {
            AutoSize = true,
            Dock = DockStyle.Top,
            WrapContents = false,
            AccessibleName = "Vault actions",
            Margin = new Padding(0, 0, 0, 10)
        };
        StyleButton(_open, "Open vault", true);
        _open.Width = 175;
        _open.Click += async (_, _) => await OpenAsync();
        actions.Controls.Add(_open);
        StyleButton(_lock, "Lock vault", false);
        _lock.Width = 135;
        _lock.Click += async (_, _) => await LockAsync();
        actions.Controls.Add(_lock);
        StyleButton(_cancel, "Cancel", false);
        _cancel.Width = 95;
        _cancel.Click += (_, _) =>
        {
            _operation?.Cancel();
            _cancel.Enabled = false;
            _detail.Text = "Canceling… Waiting for the operation to finish safely.";
        };
        actions.Controls.Add(_cancel);
        layout.Controls.Add(actions);

        _progress.Dock = DockStyle.Top;
        _progress.Height = 4;
        _progress.Style = ProgressBarStyle.Marquee;
        _progress.MarqueeAnimationSpeed = 24;
        _progress.Margin = new Padding(0, 0, 0, 10);
        layout.Controls.Add(_progress);

        var footer = new FlowLayoutPanel
        {
            AutoSize = true,
            Dock = DockStyle.Top,
            FlowDirection = FlowDirection.TopDown,
            WrapContents = false,
            Margin = new Padding(0)
        };
        _footnote.AutoSize = true;
        _footnote.MaximumSize = new Size(520, 0);
        _footnote.ForeColor = Muted;
        _footnote.Margin = new Padding(0, 1, 0, 10);
        footer.Controls.Add(_footnote);
        _refresh.Text = "Refresh status";
        _refresh.AutoSize = true;
        _refresh.LinkColor = Accent;
        _refresh.ActiveLinkColor = Ink;
        _refresh.Margin = new Padding(0);
        _refresh.LinkClicked += async (_, _) => await RefreshAsync();
        footer.Controls.Add(_refresh);
        layout.Controls.Add(footer);

        AcceptButton = _open;
        Shown += async (_, _) => await RefreshAsync();
        FormClosing += OnClosing;
        Render();
    }

    private static Label MakeLabel(string text, Color color) => new()
    {
        Text = text, ForeColor = color, AutoSize = true, Margin = new Padding(0)
    };

    private static void StyleButton(Button button, string text, bool primary)
    {
        button.Text = text;
        button.Height = 43;
        button.FlatStyle = FlatStyle.Flat;
        button.FlatAppearance.BorderSize = primary ? 0 : 1;
        button.FlatAppearance.BorderColor = Color.FromArgb(205, 215, 221);
        button.BackColor = primary ? Accent : Color.White;
        button.ForeColor = primary ? Color.White : Ink;
        button.Font = new Font("Segoe UI", 10F, primary ? FontStyle.Bold : FontStyle.Regular);
        button.Margin = new Padding(0, 0, 10, 0);
        button.UseVisualStyleBackColor = false;
    }

    private bool HasMountedDrive => PackagePaths.IsMountedDriveRoot(_snapshot.MountedPath);

    private void Render()
    {
        _state.Text = _busy ? _busyTitle : _snapshot.State switch
        {
            VaultState.Locked => "Locked",
            VaultState.Unlocking => "Unlocking…",
            VaultState.Open => "Open",
            VaultState.Error => "Error",
            _ => "Not configured"
        };
        _state.AccessibleName = "Vault state: " + _state.Text;
        _detail.Text = _snapshot.Message;
        _detail.ForeColor = _snapshot.State == VaultState.Error ? Color.FromArgb(156, 47, 43) : Muted;
        _description.Text = _snapshot.VaultDescription ?? "";
        _description.Visible = !string.IsNullOrWhiteSpace(_description.Text);
        _identity.Text = string.IsNullOrWhiteSpace(_snapshot.IdentityLabel)
            ? "" : "Selected key: " + _snapshot.IdentityLabel;
        _identity.Visible = !string.IsNullOrWhiteSpace(_identity.Text);
        _glyph.Open = _snapshot.State == VaultState.Open || HasMountedDrive;
        _glyph.AccessibleName = _glyph.Open ? "Open vault" : "Locked vault";
        _glyph.Invalidate();
        _pinPanel.Visible = _snapshot.RequiresPin && !_backend.IsPreview
            && (_snapshot.State != VaultState.Open || _snapshot.CanCreateVault);
        _pin.Enabled = !_busy;
        _setup.Visible = _snapshot.CanCreateVault && !_backend.IsPreview;
        int extraSections = (_pinPanel.Visible ? 1 : 0) + (_setup.Visible ? 1 : 0);
        if (extraSections != _lastExtraSections)
        {
            _lastExtraSections = extraSections;
            int available = Screen.FromControl(this).WorkingArea.Height - 90;
            ClientSize = new Size(ClientSize.Width, Math.Min(520 + 78 * extraSections, available));
        }
        _capacity.Enabled = !_busy;
        _create.Enabled = !_busy;
        bool open = _snapshot.State == VaultState.Open || HasMountedDrive;
        _open.Text = open ? "Show files" : "Open vault";
        _open.Enabled = !_busy && (_snapshot.State == VaultState.Locked || open);
        _lock.Enabled = !_busy && open;
        _cancel.Visible = _busy;
        _cancel.Enabled = _busy;
        _progress.Visible = _busy;
        _refresh.Enabled = !_busy;
        _footnote.Text = _backend.IsPreview
            ? "Preview mode simulates the window only. Close it to leave the preview."
            : open ? "Lock the vault when you finish. Unplugging the YubiKey does not lock it."
            : "Keep your YubiKey connected. Touch it when it flashes.";
    }

    private async Task RefreshAsync() => await RunAsync(
        ct => _backend.GetStateAsync(ct), "Checking the vault…");

    private async Task OpenAsync()
    {
        if (_busy) return;
        if (_snapshot.State == VaultState.Open || HasMountedDrive)
        {
            await ShowFilesAsync();
            return;
        }
        if (_snapshot.RequiresPin && _pin.TextLength == 0)
        {
            _detail.Text = "Enter your YubiKey PIV PIN to continue.";
            _pin.Focus();
            return;
        }
        char[] pin = _pin.Text.ToCharArray();
        _pin.Clear();
        try
        {
            await RunAsync(ct => _backend.UnlockAsync(pin, Progress(), ct), "Unlocking the vault…");
            if (_snapshot.State == VaultState.Open && !_backend.IsPreview) await ShowFilesAsync();
        }
        finally { Array.Clear(pin); }
    }

    private async Task LockAsync() => await RunAsync(
        ct => _backend.LockAsync(ct), "Locking the vault…");

    private async Task CreateAsync()
    {
        if (_busy || !_snapshot.CanCreateVault) return;
        if (_snapshot.RequiresPin && _pin.TextLength == 0)
        {
            _detail.Text = "Enter your YubiKey PIV PIN before creating the vault.";
            _pin.Focus();
            return;
        }
        long capacity = (long)_capacity.Value;
        if (MessageBox.Show(this,
            $"Create a new {capacity:N0} GiB encrypted vault in this portable package?\n\nExisting files will not be copied or replaced.",
            "Create vault", MessageBoxButtons.OKCancel, MessageBoxIcon.Question,
            MessageBoxDefaultButton.Button2) != DialogResult.OK) return;
        char[] pin = _pin.Text.ToCharArray();
        _pin.Clear();
        try
        {
            await RunAsync(ct => _backend.SetupAsync(new CreateVaultOptions(capacity), pin, Progress(), ct),
                "Creating the vault…");
        }
        finally { Array.Clear(pin); }
    }

    private IProgress<VaultProgress> Progress() => new Progress<VaultProgress>(update =>
    {
        if (_busy && !IsDisposed) _detail.Text = update.Message;
    });

    private async Task RunAsync(Func<CancellationToken, Task<VaultSnapshot>> action, string message)
    {
        if (_busy) return;
        _busy = true;
        _busyTitle = message.StartsWith("Unlocking", StringComparison.Ordinal) ? "Unlocking…"
            : message.StartsWith("Locking", StringComparison.Ordinal) ? "Locking…"
            : message.StartsWith("Creating", StringComparison.Ordinal) ? "Creating…" : "Checking…";
        _operation = new CancellationTokenSource();
        Render();
        _detail.Text = message;
        try { _snapshot = await action(_operation.Token); }
        catch (OperationCanceledException)
        {
            try { _snapshot = await _backend.GetStateAsync(CancellationToken.None); }
            catch { SetError("The operation was canceled. Refresh status to check whether the vault is open."); }
        }
        catch (VaultNotConfiguredException error)
        {
            _snapshot = new(VaultState.NotConfigured, error.Message);
        }
        catch (VaultUserException error) { SetError(error.Message); }
        catch { SetError("The operation could not finish. Refresh status and try again."); }
        finally
        {
            _operation.Dispose();
            _operation = null;
            _busy = false;
            if (!IsDisposed) Render();
        }
    }

    private void SetError(string message) => _snapshot = _snapshot with
    {
        State = VaultState.Error, Message = message
    };

    private async Task ShowFilesAsync()
    {
        if (_backend.IsPreview)
        {
            _detail.Text = "Preview only. In the connected app, this opens the mounted vault in Explorer.";
            return;
        }
        // Cached paths are kept only for conservative close/lock warnings.
        // Never pass one to Explorer without a fresh package/driver/mapping check.
        await RunAsync(ct => _backend.GetStateAsync(ct), "Checking the vault…");
        if (_snapshot.State != VaultState.Open || !HasMountedDrive)
        {
            SetError("The backend did not return a verified mounted drive. Refresh status to continue.");
            Render();
            return;
        }
        using WindowsIdentity identity = WindowsIdentity.GetCurrent();
        if (new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator))
        {
            _detail.Text = $"Vault open at {_snapshot.MountedPath}. Open this app normally to launch Explorer.";
            return;
        }
        try
        {
            var start = new ProcessStartInfo(Path.Combine(Environment.GetFolderPath(
                Environment.SpecialFolder.Windows), "explorer.exe")) { UseShellExecute = false };
            start.ArgumentList.Add(_snapshot.MountedPath!);
            using Process? explorer = Process.Start(start);
        }
        catch
        {
            _detail.Text = $"Vault open at {_snapshot.MountedPath}. Explorer could not be opened automatically.";
        }
    }

    private async void OnClosing(object? sender, FormClosingEventArgs e)
    {
        if (_allowClose) return;
        if (_busy)
        {
            e.Cancel = true;
            _operation?.Cancel();
            _cancel.Enabled = false;
            _detail.Text = "Canceling… Waiting for the operation to finish safely.";
            return;
        }
        if (_snapshot.State != VaultState.Open && !HasMountedDrive) return;
        e.Cancel = true;
        if (_checkingClose) return;
        _checkingClose = true;
        DialogResult result = MessageBox.Show(this,
            "Lock the vault before closing?\n\nChoose No only if you want to leave the vault open.",
            "Vault is open", MessageBoxButtons.YesNoCancel, MessageBoxIcon.Question,
            MessageBoxDefaultButton.Button1);
        if (result == DialogResult.Yes)
        {
            await LockAsync();
            _allowClose = _snapshot.State == VaultState.Locked;
        }
        else _allowClose = result == DialogResult.No;
        _checkingClose = false;
        if (_allowClose) Close();
    }

    private sealed class LockGlyph : Control
    {
        [DesignerSerializationVisibility(DesignerSerializationVisibility.Hidden)]
        public bool Open { get; set; }

        public LockGlyph()
        {
            DoubleBuffered = true;
            AccessibleRole = AccessibleRole.Graphic;
            TabStop = false;
        }

        protected override void OnPaint(PaintEventArgs e)
        {
            base.OnPaint(e);
            e.Graphics.SmoothingMode = SmoothingMode.AntiAlias;
            using var background = new SolidBrush(Color.FromArgb(230, 243, 242));
            e.Graphics.FillEllipse(background, 0, 0, 46, 46);
            using var pen = new Pen(Accent, 2.5F) { StartCap = LineCap.Round, EndCap = LineCap.Round };
            e.Graphics.DrawArc(pen, Open ? 24 : 14, 10, 16, 19, 180, 180);
            e.Graphics.DrawRectangle(pen, 12, 24, 22, 15);
            e.Graphics.DrawLine(pen, 23, 29, 23, 33);
        }
    }
}
