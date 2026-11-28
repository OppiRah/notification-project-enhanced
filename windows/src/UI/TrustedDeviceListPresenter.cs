using NotificationBridge.Windows.Security;

namespace NotificationBridge.Windows.UI;

// One row in the Settings tab's trusted-device list. A device whose unpair was not saved stays in
// the list (marked) so the user can see it and select it to retry the removal.
public sealed record TrustedDeviceEntry(TrustedDevice Device, bool RemovalNotSaved)
{
    public string Display => RemovalNotSaved
        ? $"{Device.DeviceName}: blocked, unpair NOT saved (select and Unpair to retry)"
        : Device.RequiresRepairing
            ? $"{Device.DeviceName}: old pairing, cannot connect (pair this phone again)"
            : Device.DeviceName;

    // WPF uses ToString() as the item's UI Automation name (what screen readers announce and other
    // processes can read). The compiler-generated record ToString() would include the device's
    // shared secret, so it must be the display text.
    public override string ToString() => Display;
}

// The wording and list contents for unpairing, kept free of WPF so they can be unit tested. The
// rule: a removal is only ever described as done when it was written to disk.
public static class TrustedDeviceListPresenter
{
    public static IReadOnlyList<TrustedDeviceEntry> Entries(TrustedDeviceStore store) =>
        store.List().Select(d => new TrustedDeviceEntry(d, RemovalNotSaved: false))
            .Concat(store.PendingRemovals.Select(d => new TrustedDeviceEntry(d, RemovalNotSaved: true)))
            .ToList();

    public static string DescribeUnpairSucceeded(TrustedDevice device) =>
        $"Unpaired {device.DeviceName}. It was disconnected and the change was saved.";

    public static string DescribeUnpairNotSaved(TrustedDevice device, string error) =>
        $"Unpair of {device.DeviceName} was NOT saved ({error}). It has been disconnected and is blocked " +
        "until this app closes, but its pairing is still on disk and it will be trusted again when the app " +
        "next starts. Fix the problem (e.g. disk full, file read-only or locked), then select it and click " +
        "Unpair again.";

    // Shown persistently while any unpair is unsaved; null when there is nothing to warn about.
    public static string? StorageWarning(TrustedDeviceStore store)
    {
        var pending = store.PendingRemovals;
        if (pending.Count == 0)
            return null;

        return $"Not saved: unpair of {Names(pending)}. Blocked until this app closes, but trusted again " +
               $"after a restart unless Unpair is retried successfully. File: {store.StorePath}";
    }

    // Shown when the app closes with unsaved unpairs (after a last retry has failed).
    public static string? ShutdownWarning(TrustedDeviceStore store)
    {
        var pending = store.PendingRemovals;
        if (pending.Count == 0)
            return null;

        return $"The unpair of {Names(pending)} could not be saved.\n\n" +
               "Its pairing is still on disk, so it will be trusted again the next time Notification Bridge " +
               "starts. After fixing the problem with this file, start the app and unpair it again:\n\n" +
               store.StorePath;
    }

    private static string Names(IReadOnlyList<TrustedDevice> devices) =>
        string.Join(", ", devices.Select(d => d.DeviceName));
}
