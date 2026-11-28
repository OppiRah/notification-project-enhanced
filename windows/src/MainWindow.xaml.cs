using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Windows;
using System.Windows.Threading;
using NotificationBridge.Windows.Display;
using NotificationBridge.Windows.Notifications;
using NotificationBridge.Windows.Protocol;
using NotificationBridge.Windows.Security;
using NotificationBridge.Windows.Settings;
using NotificationBridge.Windows.Transport;
using NotificationBridge.Windows.UI;

namespace NotificationBridge.Windows;

public partial class MainWindow : Window
{
    private const int DefaultPort = 7787;
    private const int MaxLogEntries = 500;
    private readonly AppLaunchOptions _launch = AppLaunchOptions.Current;
    private readonly int Port;
    private readonly AppSettings _settings;
    private readonly PairingSession _pairingSession = new();
    private readonly TrustedDeviceStore _trustedDevices;
    private readonly System.Security.Cryptography.X509Certificates.X509Certificate2 _certificate;
    private readonly byte[] _fingerprint;
    private readonly LocalWebSocketReceiver _receiver;
    private readonly NotificationManager _notificationManager;
    private readonly OverlayWindow _overlay;
    private readonly DispatcherTimer _pairingStatusTimer;
    private bool _clientConnected;
    private PairingUiState _pairingState = PairingUiState.Idle;
    private DateTimeOffset _pairingExpiresAt;
    private string? _pairingDeviceName;
    private string? _pairingFailure;

    public MainWindow()
    {
        InitializeComponent();

        _settings = SettingsStore.Load(_launch.SettingsPath);
        _settings.StartWithWindows = StartupManager.IsEnabled();

        // Credentials at rest (Phase 3): DPAPI-protected device list and a non-exportable CNG key,
        // migrated from the pre-Phase-3 plaintext files on first start (which are kept, unused).
        var storageReport = new List<string>();
        var storage = new ProtectedStorage.Options(_launch.DataDir);
        _trustedDevices = ProtectedStorage.OpenTrustedDevices(storage, storageReport);

        _notificationManager = new NotificationManager(_settings);
        _overlay = new OverlayWindow(_settings);
        if (_launch.IsTestMode)
        {
            // Isolated smoke-test run (see AppLaunchOptions): loopback only, free port, and a synthetic
            // certificate whose temporary key is released on close (no CNG key is created).
            Title += " [TEST MODE: isolated data]";
            Port = FreeLoopbackPort();
            _certificate = CertificateStore.LoadOrCreate(_launch.CertificatePath,
                System.Security.Cryptography.X509Certificates.X509KeyStorageFlags.DefaultKeySet);
            _receiver = new LocalWebSocketReceiver(Port, _certificate, _pairingSession, _trustedDevices,
                bindAddress: IPAddress.Loopback);
        }
        else
        {
            Port = DefaultPort;
            try
            {
                _certificate = ProtectedStorage.OpenCertificate(storage, storageReport);
            }
            catch (CertificateUnavailableException ex)
            {
                // Never replace the certificate silently: every paired phone pins it. Explain and
                // stop before anything listens or writes; all files are left for recovery.
                MessageBox.Show(
                    $"Notification Bridge can't open its security certificate: {ex.Message}.\n\n" +
                    "No files were changed. Creating a new certificate would require every phone to pair again, " +
                    $"so it is not done automatically. The data folder is:\n{_launch.DataDir}",
                    "Notification Bridge", MessageBoxButton.OK, MessageBoxImage.Error);
                Environment.Exit(3);
                throw;
            }
            _receiver = new LocalWebSocketReceiver(Port, _certificate, _pairingSession, _trustedDevices);
        }
        ProtectedStorage.RecoverTemporaryFiles(storage, storageReport);
        foreach (var line in storageReport)
            LogList.Items.Add("[storage] " + line);
        _fingerprint = CertificateStore.Sha256FingerprintBytes(_certificate);

        _notificationManager.NotificationAdded += n => _overlay.Add(n);
        _notificationManager.NotificationRemoved += id => _overlay.Remove(id);
        _overlay.BubbleHoverChanged += (id, hovered) =>
        {
            if (hovered) _notificationManager.Pause(id);
            else _notificationManager.Resume(id);
        };
        _overlay.Show();

        _receiver.ClientConnectionChanged += OnClientConnectionChanged;
        _receiver.MessageReceived += OnMessageReceived;
        _receiver.AuthorizedNotification += OnAuthorizedNotification;
        _receiver.PairingProgressChanged += progress => Dispatcher.BeginInvoke(() => OnPairingProgress(progress));
        _receiver.TrustedDevicesChanged += () => Dispatcher.BeginInvoke(RefreshTrustedDevicesList);
        _receiver.Start();

        _pairingStatusTimer = new DispatcherTimer { Interval = TimeSpan.FromSeconds(1) };
        _pairingStatusTimer.Tick += (_, _) => RefreshPairingStatus();

        PopulateSettingsControls();
        RefreshTrustedDevicesList();
        UpdateStatusText(connected: false);
        ShowTrustedDeviceStoreFault();

        // Both events fire on background threads. Monitor unplug/rearrange must re-place the
        // overlay (GetWorkingArea falls back to the primary monitor if the chosen one is gone);
        // a Wi-Fi change or wake from sleep can change the PC's IP shown in the status text.
        Microsoft.Win32.SystemEvents.DisplaySettingsChanged += OnDisplaySettingsChanged;
        System.Net.NetworkInformation.NetworkChange.NetworkAddressChanged += OnNetworkAddressChanged;

        Closing += (_, _) =>
        {
            WarnAboutUnsavedUnpairs();
            Microsoft.Win32.SystemEvents.DisplaySettingsChanged -= OnDisplaySettingsChanged;
            System.Net.NetworkInformation.NetworkChange.NetworkAddressChanged -= OnNetworkAddressChanged;
            _receiver.Stop();
            _overlay.Close();
            // Test mode's key is temporary: disposing the certificate deletes it from the key store.
            if (_launch.IsTestMode)
                _certificate.Dispose();
        };
    }

    private static int FreeLoopbackPort()
    {
        var probe = new TcpListener(IPAddress.Loopback, 0);
        probe.Start();
        var port = ((IPEndPoint)probe.LocalEndpoint).Port;
        probe.Stop();
        return port;
    }

    private void OnDisplaySettingsChanged(object? sender, EventArgs e)
    {
        Dispatcher.BeginInvoke(() =>
        {
            RefreshMonitorList();
            _overlay.ApplySettings();
        });
    }

    private void OnNetworkAddressChanged(object? sender, EventArgs e)
    {
        Dispatcher.BeginInvoke(() => UpdateStatusText(_clientConnected));
    }

    private void RefreshMonitorList()
    {
        var monitors = DisplayManager.GetAllMonitors();
        MonitorCombo.ItemsSource = monitors;
        MonitorCombo.SelectedIndex = _settings.MonitorIndex >= 0 && _settings.MonitorIndex < monitors.Count
            ? _settings.MonitorIndex
            : 0;
    }

    private void PopulateSettingsControls()
    {
        RefreshMonitorList();

        CornerCombo.SelectedIndex = (int)_settings.Corner;

        DurationSlider.Value = _settings.BubbleDurationSeconds;
        DurationValueText.Text = $"{_settings.BubbleDurationSeconds}s";

        MaxBubblesSlider.Value = _settings.MaxVisibleBubbles;
        MaxBubblesValueText.Text = _settings.MaxVisibleBubbles.ToString();

        AnimationCheckBox.IsChecked = _settings.AnimationEnabled;
        StartupCheckBox.IsChecked = _settings.StartWithWindows;
    }

    private void ApplySettingsButton_Click(object sender, RoutedEventArgs e)
    {
        _settings.MonitorIndex = MonitorCombo.SelectedIndex >= 0 ? MonitorCombo.SelectedIndex : 0;
        _settings.Corner = (BubbleCorner)CornerCombo.SelectedIndex;
        _settings.BubbleDurationSeconds = (int)DurationSlider.Value;
        _settings.MaxVisibleBubbles = (int)MaxBubblesSlider.Value;
        _settings.AnimationEnabled = AnimationCheckBox.IsChecked == true;
        _settings.StartWithWindows = StartupCheckBox.IsChecked == true;

        SettingsStore.Save(_settings, _launch.SettingsPath);
        if (!_launch.IsTestMode)
            StartupManager.SetEnabled(_settings.StartWithWindows);
        _overlay.ApplySettings();
    }

    private void DurationSlider_ValueChanged(object sender, RoutedPropertyChangedEventArgs<double> e)
    {
        if (DurationValueText is not null)
            DurationValueText.Text = $"{(int)e.NewValue}s";
    }

    private void MaxBubblesSlider_ValueChanged(object sender, RoutedPropertyChangedEventArgs<double> e)
    {
        if (MaxBubblesValueText is not null)
            MaxBubblesValueText.Text = ((int)e.NewValue).ToString();
    }

    private void OnClientConnectionChanged(bool connected)
    {
        Dispatcher.Invoke(() => UpdateStatusText(connected));
    }

    private void UpdateStatusText(bool connected)
    {
        _clientConnected = connected;
        var ip = _launch.IsTestMode ? "127.0.0.1" : GetLocalIPv4() ?? "0.0.0.0";
        StatusText.Text = connected
            ? $"Listening on wss://{ip}:{Port}/ws/ (client connected)"
            : $"Listening on wss://{ip}:{Port}/ws/ (no client connected)";
    }

    private void OnMessageReceived(string rawJson)
    {
        var result = ProtocolDecoder.Decode(rawJson);

        Dispatcher.Invoke(() =>
        {
            if (result.Status == DecodeStatus.Ok && result.Message is { } msg)
            {
                // Metadata only: notification text is private and must not accumulate in the log
                // (SECURITY.md #4).
                var summary = msg.Notification is { } n
                    ? $"{msg.MessageType} package={n.PackageName}"
                    : msg.MessageType;
                LogList.Items.Add($"[OK] {summary}");
            }
            else
            {
                LogList.Items.Add($"[REJECTED:{result.Status}] {string.Join("; ", result.Errors)}");
            }

            // The Developer log would otherwise grow for as long as the app stays running.
            while (LogList.Items.Count > MaxLogEntries)
                LogList.Items.RemoveAt(0);

            if (LogList.Items.Count > 0)
                LogList.ScrollIntoView(LogList.Items[^1]);

            RefreshTrustedDevicesList();
        });
    }

    private void OnAuthorizedNotification(AuthorizedMessage authorized)
    {
        var result = ProtocolDecoder.Decode(authorized.RawJson);
        if (result.Status != DecodeStatus.Ok || result.Message is not { } msg)
            return;

        // Re-check on the UI thread, where unpairing also runs: a device revoked after the receiver
        // accepted this message but before it got here is dropped, so no bubble appears after Unpair.
        Dispatcher.Invoke(() =>
        {
            if (authorized.IsStillAuthorized())
                _notificationManager.HandleDecoded(msg);
        });
    }

    // Shown locally rather than sent over the socket: since Phase 5 only an authenticated (paired)
    // phone may deliver notifications, so a synthetic unauthenticated client would be rejected.
    private void SendValidButton_Click(object sender, RoutedEventArgs e)
    {
        var result = ProtocolDecoder.Decode(SyntheticMessages.ValidNotification());
        if (result.Message is { } msg)
            _notificationManager.HandleDecoded(msg);
    }

    private async void SendMalformedButton_Click(object sender, RoutedEventArgs e)
    {
        await SyntheticTestClient.SendAsync(Port, SyntheticMessages.MalformedNotification());
    }

    // Closing with an unsaved unpair would silently re-trust that device on the next start. Try the
    // save once more; if it still fails, say so. Closing is never blocked.
    private void WarnAboutUnsavedUnpairs()
    {
        if (_trustedDevices.PendingRemovals.Count == 0)
            return;

        try
        {
            _trustedDevices.RetryPendingRemovals();
        }
        catch (TrustedDeviceStoreException)
        {
        }

        if (TrustedDeviceListPresenter.ShutdownWarning(_trustedDevices) is { } warning)
            MessageBox.Show(this, warning, "Notification Bridge: unpair not saved", MessageBoxButton.OK, MessageBoxImage.Warning);
    }

    // A store that exists but can't be loaded trusts nobody and is never overwritten, so the user's
    // original file is kept for recovery. Pairing is disabled until it is fixed.
    private void ShowTrustedDeviceStoreFault()
    {
        if (!_trustedDevices.IsFaulted)
            return;

        PairButton.IsEnabled = false;
        UnpairButton.IsEnabled = false;
        PairingStatusText.Text = $"Paired devices could not be loaded ({_trustedDevices.LoadError}). No phone can connect. " +
                                 $"The file was left unchanged: {_trustedDevices.StorePath}";
    }

    // Shows a fresh QR code (protocol v2). Starting a new pairing cancels any previous code.
    private void PairButton_Click(object sender, RoutedEventArgs e)
    {
        var hosts = _launch.IsTestMode ? new[] { "127.0.0.1" } : PairingAddresses.Find();
        if (hosts.Count == 0)
        {
            _pairingSession.Stop();
            SetPairingState(PairingUiState.Failed, failure: "this PC has no usable network address (connect it to Wi-Fi or Ethernet)");
            return;
        }

        var ticket = _pairingSession.Start();
        _pairingExpiresAt = ticket.ExpiresAt;
        var payload = new PairingQrPayload(PcDisplayName(), hosts, Port, _fingerprint, ticket.SessionId, ticket.Token);
        QrImage.Source = RenderQr(payload.Build());
        FingerprintText.Text = PairingQrPayload.GroupedFingerprint(_fingerprint);
        SetPairingState(PairingUiState.WaitingForScan);
        _pairingStatusTimer.Start();
    }

    private string PcDisplayName()
    {
        var name = Environment.MachineName;
        return name.Length > PairingQrPayload.MaxNameLength ? name[..PairingQrPayload.MaxNameLength] : name;
    }

    // The payload holds the pairing token, so it is rendered straight to an image and never kept
    // in any text, log or automation property.
    private static System.Windows.Media.Imaging.BitmapImage RenderQr(string payload)
    {
        using var generator = new QRCoder.QRCodeGenerator();
        using var data = generator.CreateQrCode(payload, QRCoder.QRCodeGenerator.ECCLevel.M);
        var png = new QRCoder.PngByteQRCode(data).GetGraphic(8);

        var image = new System.Windows.Media.Imaging.BitmapImage();
        using var stream = new System.IO.MemoryStream(png);
        image.BeginInit();
        image.CacheOption = System.Windows.Media.Imaging.BitmapCacheOption.OnLoad;
        image.StreamSource = stream;
        image.EndInit();
        image.Freeze();
        return image;
    }

    private void OnPairingProgress(PairingProgress progress)
    {
        switch (progress.Kind)
        {
            case PairingProgressKind.InProgress:
                SetPairingState(PairingUiState.InProgress, progress.DeviceName);
                break;
            case PairingProgressKind.Succeeded:
                SetPairingState(PairingUiState.Succeeded, progress.DeviceName);
                break;
            case PairingProgressKind.Failed:
                SetPairingState(PairingUiState.Failed, progress.DeviceName, progress.Reason);
                break;
        }
        RefreshTrustedDevicesList();
    }

    private void SetPairingState(PairingUiState state, string? deviceName = null, string? failure = null)
    {
        _pairingState = state;
        _pairingDeviceName = deviceName;
        _pairingFailure = failure;
        if (!PairingStatusPresenter.ShowsQrCode(state))
        {
            // The token is single use and the code is no longer valid: take it off the screen.
            QrImage.Source = null;
            QrPanel.Visibility = Visibility.Collapsed;
            if (state != PairingUiState.InProgress)
                _pairingStatusTimer.Stop();
        }
        else
        {
            QrPanel.Visibility = Visibility.Visible;
        }
        RefreshPairingStatus();
    }

    private void UnpairButton_Click(object sender, RoutedEventArgs e)
    {
        if (TrustedDevicesCombo.SelectedItem is TrustedDeviceEntry { Device: var device })
        {
            // Removes the device and immediately cuts off any connection it has open. For an entry
            // whose earlier unpair was not saved, this retries the save.
            try
            {
                _receiver.RevokeDevice(device.DeviceId);
                PairingStatusText.Text = TrustedDeviceListPresenter.DescribeUnpairSucceeded(device);
            }
            catch (TrustedDeviceStoreException ex)
            {
                PairingStatusText.Text = TrustedDeviceListPresenter.DescribeUnpairNotSaved(device, ex.Message);
            }
            RefreshTrustedDevicesList();
        }
    }

    private void RefreshPairingStatus()
    {
        // Judged by the clock: an inactive session that hasn't timed out was consumed by a phone or
        // discarded after failed attempts, and the receiver reports those (in progress / failed).
        var remaining = _pairingExpiresAt - DateTimeOffset.UtcNow;
        if (_pairingState == PairingUiState.WaitingForScan && remaining <= TimeSpan.Zero)
        {
            _pairingSession.Stop();
            SetPairingState(PairingUiState.Expired);
            return;
        }

        PairingStatusText.Text = PairingStatusPresenter.Describe(_pairingState, _pairingDeviceName, _pairingFailure, remaining);
    }

    private void RefreshTrustedDevicesList()
    {
        var selected = (TrustedDevicesCombo.SelectedItem as TrustedDeviceEntry)?.Device.DeviceId;
        TrustedDevicesCombo.ItemsSource = null;
        var entries = TrustedDeviceListPresenter.Entries(_trustedDevices);
        TrustedDevicesCombo.ItemsSource = entries;
        TrustedDevicesCombo.DisplayMemberPath = nameof(TrustedDeviceEntry.Display);
        TrustedDevicesCombo.SelectedItem = entries.FirstOrDefault(e => e.Device.DeviceId == selected);

        var warning = TrustedDeviceListPresenter.StorageWarning(_trustedDevices);
        StorageWarningText.Text = warning ?? "";
        StorageWarningText.Visibility = warning is null ? Visibility.Collapsed : Visibility.Visible;
    }

    // Prefers an adapter with a real gateway configured (an actual network connection) over
    // virtual/isolated adapters like VirtualBox's host-only network, which has no gateway and
    // would otherwise get picked first by a naive "first non-loopback IPv4" scan.
    private static string? GetLocalIPv4()
    {
        var candidates = System.Net.NetworkInformation.NetworkInterface.GetAllNetworkInterfaces()
            .Where(nic => nic.OperationalStatus == System.Net.NetworkInformation.OperationalStatus.Up)
            .Where(nic => nic.NetworkInterfaceType is System.Net.NetworkInformation.NetworkInterfaceType.Ethernet
                or System.Net.NetworkInformation.NetworkInterfaceType.Wireless80211)
            .ToList();

        foreach (var nic in candidates.Where(nic => nic.GetIPProperties().GatewayAddresses.Count > 0))
        {
            var address = nic.GetIPProperties().UnicastAddresses
                .FirstOrDefault(a => a.Address.AddressFamily == AddressFamily.InterNetwork);
            if (address is not null)
                return address.Address.ToString();
        }

        foreach (var nic in candidates)
        {
            var address = nic.GetIPProperties().UnicastAddresses
                .FirstOrDefault(a => a.Address.AddressFamily == AddressFamily.InterNetwork);
            if (address is not null)
                return address.Address.ToString();
        }

        return null;
    }
}
