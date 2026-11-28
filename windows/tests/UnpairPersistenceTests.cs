using System.IO;
using System.Net.WebSockets;
using NotificationBridge.Windows.Protocol;
using NotificationBridge.Windows.Security;
using NotificationBridge.Windows.Transport;
using NotificationBridge.Windows.UI;
using Xunit;

namespace NotificationBridge.Windows.Tests;

// When unpairing can't be written to disk: the device must be blocked now, the failure must be
// reported and visible, retrying must work once the problem is fixed, and a "restart" (a new store
// over the same file) honestly shows what would happen.
public class UnpairPersistenceStoreTests : IDisposable
{
    private readonly TempDirectory _tempDir = new();

    public void Dispose() => _tempDir.Dispose();

    private static TrustedDevice Device(string id) =>
        new(id, $"Phone {id}", Convert.ToBase64String(new byte[32]), DateTimeOffset.UnixEpoch);

    private (TrustedDeviceStore Store, string Path) StoreWith(params string[] ids)
    {
        var path = _tempDir.File("trusted-devices.json");
        var store = new TrustedDeviceStore(path, NotificationBridge.Windows.Security.UnprotectedForTesting.Instance);
        foreach (var id in ids)
            store.Add(Device(id));
        return (store, path);
    }

    [Fact]
    public void SuccessfulRemove_IsPersisted_AndLeavesNothingPending()
    {
        var (store, path) = StoreWith("a", "b");

        store.Remove("a");

        Assert.False(store.IsTrusted("a"));
        Assert.Empty(store.PendingRemovals);
        var restarted = new TrustedDeviceStore(path, NotificationBridge.Windows.Security.UnprotectedForTesting.Instance);
        Assert.False(restarted.IsTrusted("a"));
        Assert.True(restarted.IsTrusted("b"));
    }

    [Fact]
    public void FailedRemove_BlocksNow_IsReported_AndIsListedAsPending()
    {
        var (store, path) = StoreWith("a");
        File.SetAttributes(path, FileAttributes.ReadOnly);

        Assert.Throws<TrustedDeviceStoreException>(() => store.Remove("a"));

        Assert.False(store.IsTrusted("a"));
        Assert.Null(store.TryGetSecret("a"));
        Assert.Equal("a", Assert.Single(store.PendingRemovals).DeviceId);
        // Honest restart behavior: the old entry is still on disk.
        Assert.True(new TrustedDeviceStore(path, NotificationBridge.Windows.Security.UnprotectedForTesting.Instance).IsTrusted("a"));
    }

    [Fact]
    public void RetryingTheRemoveAfterFixingTheProblem_PersistsIt()
    {
        var (store, path) = StoreWith("a", "b");
        File.SetAttributes(path, FileAttributes.ReadOnly);
        Assert.Throws<TrustedDeviceStoreException>(() => store.Remove("a"));

        // Still failing: stays pending and blocked.
        Assert.Throws<TrustedDeviceStoreException>(() => store.Remove("a"));
        Assert.Single(store.PendingRemovals);
        Assert.False(store.IsTrusted("a"));

        File.SetAttributes(path, FileAttributes.Normal);
        store.Remove("a");

        Assert.Empty(store.PendingRemovals);
        var restarted = new TrustedDeviceStore(path, NotificationBridge.Windows.Security.UnprotectedForTesting.Instance);
        Assert.False(restarted.IsTrusted("a"));
        Assert.True(restarted.IsTrusted("b"));
    }

    [Fact]
    public void RetryPendingRemovals_PersistsOnceWritable_AndStaysPendingWhileNot()
    {
        var (store, path) = StoreWith("a");
        File.SetAttributes(path, FileAttributes.ReadOnly);
        Assert.Throws<TrustedDeviceStoreException>(() => store.Remove("a"));

        Assert.Throws<TrustedDeviceStoreException>(() => store.RetryPendingRemovals());
        Assert.Single(store.PendingRemovals);

        File.SetAttributes(path, FileAttributes.Normal);
        store.RetryPendingRemovals();

        Assert.Empty(store.PendingRemovals);
        Assert.False(new TrustedDeviceStore(path, NotificationBridge.Windows.Security.UnprotectedForTesting.Instance).IsTrusted("a"));
    }

    [Fact]
    public void AnyLaterSuccessfulSave_AlsoPersistsThePendingRemoval()
    {
        var (store, path) = StoreWith("a");
        File.SetAttributes(path, FileAttributes.ReadOnly);
        Assert.Throws<TrustedDeviceStoreException>(() => store.Remove("a"));
        File.SetAttributes(path, FileAttributes.Normal);

        store.Add(Device("b"));

        Assert.Empty(store.PendingRemovals);
        var restarted = new TrustedDeviceStore(path, NotificationBridge.Windows.Security.UnprotectedForTesting.Instance);
        Assert.False(restarted.IsTrusted("a"));
        Assert.True(restarted.IsTrusted("b"));
    }

    [Fact]
    public void RePairingAPendingDevice_TrustsItAgainWithTheNewEntry()
    {
        var (store, path) = StoreWith("a");
        File.SetAttributes(path, FileAttributes.ReadOnly);
        Assert.Throws<TrustedDeviceStoreException>(() => store.Remove("a"));
        File.SetAttributes(path, FileAttributes.Normal);

        var repaired = Device("a") with { SecretBase64 = Convert.ToBase64String(new byte[] { 1, 2, 3 }) };
        store.Add(repaired);

        Assert.Empty(store.PendingRemovals);
        Assert.Equal(new byte[] { 1, 2, 3 }, new TrustedDeviceStore(path, NotificationBridge.Windows.Security.UnprotectedForTesting.Instance).TryGetSecret("a"));
    }

    // The temp file is "<store name>.<32 hex>.tmp". With a 230-character store name the temp name
    // exceeds the 255-character file-name limit, so creating the temp file itself fails while the
    // store file remains perfectly valid: a failure before replacement is even attempted.
    [Fact]
    public void FailedTempFileWrite_PreservesTheFile_AndLeavesNoTempFile()
    {
        var path = _tempDir.File(new string('s', 225) + ".json");
        File.WriteAllText(path, System.Text.Json.JsonSerializer.Serialize(new[] { Device("a") }));
        var original = File.ReadAllBytes(path);
        var store = new TrustedDeviceStore(path, NotificationBridge.Windows.Security.UnprotectedForTesting.Instance);

        Assert.Throws<TrustedDeviceStoreException>(() => store.Remove("a"));

        Assert.Equal(original, File.ReadAllBytes(path));
        Assert.Single(Directory.GetFiles(_tempDir.Path));
        Assert.Single(store.PendingRemovals);
        Assert.True(new TrustedDeviceStore(path, NotificationBridge.Windows.Security.UnprotectedForTesting.Instance).IsTrusted("a"));
    }

    [Fact]
    public void FailedReplacementOfALockedFile_PreservesTheFile_AndLeavesNoTempFile()
    {
        var (store, path) = StoreWith("a");
        var original = File.ReadAllBytes(path);

        using (new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read))
            Assert.Throws<TrustedDeviceStoreException>(() => store.Remove("a"));

        Assert.Equal(original, File.ReadAllBytes(path));
        Assert.Single(Directory.GetFiles(_tempDir.Path));
        Assert.Single(store.PendingRemovals);

        store.Remove("a");
        Assert.Empty(store.PendingRemovals);
        Assert.False(new TrustedDeviceStore(path, NotificationBridge.Windows.Security.UnprotectedForTesting.Instance).IsTrusted("a"));
    }

    [Fact]
    public void ConcurrentRemovesAndAdds_LeaveAConsistentFile()
    {
        var (store, path) = StoreWith(Enumerable.Range(0, 20).Select(i => $"old-{i}").ToArray());

        Parallel.For(0, 20, i =>
        {
            store.Remove($"old-{i}");
            store.Add(Device($"new-{i}"));
        });

        var restarted = new TrustedDeviceStore(path, NotificationBridge.Windows.Security.UnprotectedForTesting.Instance);
        Assert.False(restarted.IsFaulted);
        Assert.Equal(Enumerable.Range(0, 20).Select(i => $"new-{i}").OrderBy(x => x),
            restarted.List().Select(d => d.DeviceId).OrderBy(x => x));
        Assert.Single(Directory.GetFiles(_tempDir.Path));
    }
}

public class UnpairPersistenceReceiverTests
{
    [Fact]
    public async Task SuccessfulUnpair_PersistsAndRevokesTheSession()
    {
        using var harness = new ReceiverHarness();
        using var cts = new CancellationTokenSource(ReceiverHarness.Timeout);
        var secret = harness.AddDevice("phone-a");
        using var client = await harness.ConnectAsync(cts.Token);
        Assert.True((await harness.AuthenticateAsync(client, "phone-a", secret, cts.Token)).Success);

        harness.Receiver.RevokeDevice("phone-a");

        Assert.Equal(LocalWebSocketReceiver.RevokedCloseReason, (await ReceiverHarness.ReceiveCloseAsync(client, cts.Token)).Reason);
        Assert.Empty(harness.Store.PendingRemovals);
        Assert.False(new TrustedDeviceStore(harness.StorePath, NotificationBridge.Windows.Security.UnprotectedForTesting.Instance).IsTrusted("phone-a"));
    }

    [Fact]
    public async Task UnpairThatCannotBeSaved_StillRevokesNow_ThenSucceedsOnRetry()
    {
        using var harness = new ReceiverHarness();
        using var cts = new CancellationTokenSource(ReceiverHarness.Timeout);
        var secret = harness.AddDevice("phone-a");
        using var client = await harness.ConnectAsync(cts.Token);
        Assert.True((await harness.AuthenticateAsync(client, "phone-a", secret, cts.Token)).Success);
        File.SetAttributes(harness.StorePath, FileAttributes.ReadOnly);

        // Reported as a failure...
        Assert.Throws<TrustedDeviceStoreException>(() => harness.Receiver.RevokeDevice("phone-a"));

        // ...but the live session is cut off and the old secret no longer works in this process.
        Assert.Equal(LocalWebSocketReceiver.RevokedCloseReason, (await ReceiverHarness.ReceiveCloseAsync(client, cts.Token)).Reason);
        using (var again = await harness.ConnectAsync(cts.Token))
        {
            var (success, error) = await harness.AuthenticateAsync(again, "phone-a", secret, cts.Token);
            Assert.False(success);
            Assert.Equal(ProtocolMessages.AuthErrors.UnknownDevice, error);
        }
        // A restart at this point would trust it again (the reason the UI warns).
        Assert.True(new TrustedDeviceStore(harness.StorePath, NotificationBridge.Windows.Security.UnprotectedForTesting.Instance).IsTrusted("phone-a"));

        File.SetAttributes(harness.StorePath, FileAttributes.Normal);
        harness.Receiver.RevokeDevice("phone-a");

        Assert.Empty(harness.Store.PendingRemovals);
        Assert.False(new TrustedDeviceStore(harness.StorePath, NotificationBridge.Windows.Security.UnprotectedForTesting.Instance).IsTrusted("phone-a"));
    }
}

public class TrustedDeviceListPresenterTests : IDisposable
{
    private readonly TempDirectory _tempDir = new();

    public void Dispose() => _tempDir.Dispose();

    private (TrustedDeviceStore Store, string Path) FailedUnpairOfA()
    {
        var path = _tempDir.File("trusted-devices.json");
        var store = new TrustedDeviceStore(path, NotificationBridge.Windows.Security.UnprotectedForTesting.Instance);
        store.Add(new TrustedDevice("a", "Pixel A", Convert.ToBase64String(new byte[32]), DateTimeOffset.UnixEpoch) { ProtocolVersion = 2 });
        store.Add(new TrustedDevice("b", "Pixel B", Convert.ToBase64String(new byte[32]), DateTimeOffset.UnixEpoch) { ProtocolVersion = 2 });
        File.SetAttributes(path, FileAttributes.ReadOnly);
        Assert.Throws<TrustedDeviceStoreException>(() => store.Remove("a"));
        return (store, path);
    }

    [Fact]
    public void AFailedUnpair_StaysInTheListMarkedAsNotSaved_SoItCanBeRetried()
    {
        var (store, _) = FailedUnpairOfA();

        var entries = TrustedDeviceListPresenter.Entries(store);

        var a = Assert.Single(entries, e => e.Device.DeviceId == "a");
        Assert.True(a.RemovalNotSaved);
        Assert.Contains("NOT saved", a.Display);
        var b = Assert.Single(entries, e => e.Device.DeviceId == "b");
        Assert.False(b.RemovalNotSaved);
        Assert.Equal("Pixel B", b.Display);
    }

    // WPF uses ToString() as each list item's UI Automation name; it must never expose the secret.
    [Fact]
    public void ListEntriesAndDevices_NeverPrintTheSecret()
    {
        const string secret = "c2VjcmV0LXNlY3JldC1zZWNyZXQ=";
        var device = new TrustedDevice("a", "Pixel A", secret, DateTimeOffset.UnixEpoch) { ProtocolVersion = 2 };

        Assert.Equal("Pixel A", new TrustedDeviceEntry(device, RemovalNotSaved: false).ToString());
        Assert.StartsWith("Pixel A: blocked", new TrustedDeviceEntry(device, RemovalNotSaved: true).ToString());
        Assert.DoesNotContain(secret, device.ToString());
        Assert.Contains("<redacted>", device.ToString());
    }

    [Fact]
    public void AFailedUnpair_IsNeverDescribedAsUnpaired()
    {
        var device = new TrustedDevice("a", "Pixel A", "AAAA", DateTimeOffset.UnixEpoch) { ProtocolVersion = 2 };

        var message = TrustedDeviceListPresenter.DescribeUnpairNotSaved(device, "disk full");

        Assert.Contains("NOT saved", message);
        Assert.Contains("trusted again", message);
        Assert.Contains("Unpair again", message);
        Assert.DoesNotContain("Unpaired", message);
        Assert.DoesNotContain("was saved", message);
        Assert.Contains("was saved", TrustedDeviceListPresenter.DescribeUnpairSucceeded(device));
    }

    [Fact]
    public void StorageAndShutdownWarnings_AppearOnlyWhileAnUnpairIsUnsaved()
    {
        var (store, path) = FailedUnpairOfA();

        var warning = TrustedDeviceListPresenter.StorageWarning(store);
        Assert.NotNull(warning);
        Assert.Contains("Pixel A", warning);
        Assert.Contains("after a restart", warning);
        Assert.Contains(path, warning);
        Assert.Contains("trusted again", TrustedDeviceListPresenter.ShutdownWarning(store));

        File.SetAttributes(path, FileAttributes.Normal);
        store.Remove("a");

        Assert.Null(TrustedDeviceListPresenter.StorageWarning(store));
        Assert.Null(TrustedDeviceListPresenter.ShutdownWarning(store));
        Assert.DoesNotContain(TrustedDeviceListPresenter.Entries(store), e => e.Device.DeviceId == "a");
    }
}
