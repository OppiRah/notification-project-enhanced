namespace NotificationBridge.Windows.UI;

public enum PairingUiState { Idle, WaitingForScan, InProgress, Succeeded, Expired, Failed }

// Wording for the pairing area, kept free of WPF so it can be unit tested. Succeeded is only ever
// shown after the receiver reported that the device was activated and saved.
public static class PairingStatusPresenter
{
    public static string Describe(PairingUiState state, string? deviceName = null, string? reason = null, TimeSpan? remaining = null) =>
        state switch
        {
            PairingUiState.Idle => "",
            PairingUiState.WaitingForScan =>
                $"Waiting for scan: open Notification Bridge on the phone and scan this code (expires in {Format(remaining)}). " +
                "Anyone who can see this code can pair, so only show it to your own phone.",
            PairingUiState.InProgress => $"Pairing in progress with {deviceName ?? "a phone"}...",
            PairingUiState.Succeeded => $"Paired {deviceName}. The pairing was saved.",
            PairingUiState.Expired => "The pairing code expired. Click \"Pair new device\" to show a new one.",
            PairingUiState.Failed => $"Pairing failed: {reason ?? "unknown error"}. Click \"Pair new device\" to try again.",
            _ => "",
        };

    public static bool ShowsQrCode(PairingUiState state) => state == PairingUiState.WaitingForScan;

    private static string Format(TimeSpan? remaining)
    {
        var r = remaining is { } t && t > TimeSpan.Zero ? t : TimeSpan.Zero;
        return $"{(int)r.TotalMinutes}:{r.Seconds:00}";
    }
}
