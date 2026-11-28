using System.IO;
using System.Text.Json;
using NotificationBridge.Windows.Security;
using NotificationBridge.Windows.Transport;
using Xunit;

namespace NotificationBridge.Windows.Tests;

public class TrustedDeviceStoreTests : IDisposable
{
    private readonly TempDirectory _tempDir = new();

    public void Dispose() => _tempDir.Dispose();

    private string StorePath => _tempDir.File("trusted-devices.json");

    private static TrustedDevice Device(string id) =>
        new(id, id, Convert.ToBase64String(new byte[32]), DateTimeOffset.UnixEpoch);

    [Fact]
    public void MissingFile_IsAnEmptyWritableStore()
    {
        var store = new TrustedDeviceStore(StorePath, NotificationBridge.Windows.Security.UnprotectedForTesting.Instance);

        Assert.False(store.IsFaulted);
        Assert.Empty(store.List());
        store.Add(Device("phone-a"));
        Assert.True(new TrustedDeviceStore(StorePath, NotificationBridge.Windows.Security.UnprotectedForTesting.Instance).IsTrusted("phone-a"));
    }

    [Theory]
    [InlineData("{ not valid json")]
    [InlineData("")]
    [InlineData("null")]
    [InlineData("{\"DeviceId\":\"x\"}")]
    [InlineData("[{\"DeviceId\":\"\",\"DeviceName\":\"x\",\"SecretBase64\":\"AAAA\",\"PairedAtUtc\":\"2026-01-01T00:00:00Z\"}]")]
    [InlineData("[{\"DeviceId\":\"a\",\"DeviceName\":\"x\",\"SecretBase64\":\"not base64!\",\"PairedAtUtc\":\"2026-01-01T00:00:00Z\"}]")]
    [InlineData("[{\"DeviceId\":\"a\",\"DeviceName\":\"x\",\"SecretBase64\":\"AAAA\",\"PairedAtUtc\":\"2026-01-01T00:00:00Z\"}," +
                "{\"DeviceId\":\"a\",\"DeviceName\":\"y\",\"SecretBase64\":\"BBBB\",\"PairedAtUtc\":\"2026-01-01T00:00:00Z\"}]")]
    public void InvalidFile_FailsClosed_AndIsNeverOverwritten(string content)
    {
        File.WriteAllText(StorePath, content);

        var store = new TrustedDeviceStore(StorePath, NotificationBridge.Windows.Security.UnprotectedForTesting.Instance);

        Assert.True(store.IsFaulted);
        Assert.NotNull(store.LoadError);
        Assert.Empty(store.List());
        Assert.False(store.IsTrusted("a"));
        Assert.Null(store.TryGetSecret("a"));
        Assert.Throws<TrustedDeviceStoreException>(() => store.Add(Device("phone-a")));
        Assert.Throws<TrustedDeviceStoreException>(() => store.Remove("a"));
        Assert.Equal(content, File.ReadAllText(StorePath));
    }

    [Fact]
    public void FaultedStore_ErrorDoesNotContainSecrets()
    {
        File.WriteAllText(StorePath, "[{\"DeviceId\":\"a\",\"DeviceName\":\"x\",\"SecretBase64\":\"not base64 SECRET\",\"PairedAtUtc\":\"2026-01-01T00:00:00Z\"}]");

        var store = new TrustedDeviceStore(StorePath, NotificationBridge.Windows.Security.UnprotectedForTesting.Instance);

        Assert.DoesNotContain("SECRET", store.LoadError);
    }

    [Fact]
    public void UnreadableFile_FailsClosed_AndIsLeftIntact()
    {
        new TrustedDeviceStore(StorePath, NotificationBridge.Windows.Security.UnprotectedForTesting.Instance).Add(Device("phone-a"));
        var original = File.ReadAllBytes(StorePath);

        TrustedDeviceStore store;
        using (new FileStream(StorePath, FileMode.Open, FileAccess.Read, FileShare.None))
            store = new TrustedDeviceStore(StorePath, NotificationBridge.Windows.Security.UnprotectedForTesting.Instance);

        Assert.True(store.IsFaulted);
        Assert.False(store.IsTrusted("phone-a"));
        Assert.Equal(original, File.ReadAllBytes(StorePath));
        Assert.True(new TrustedDeviceStore(StorePath, NotificationBridge.Windows.Security.UnprotectedForTesting.Instance).IsTrusted("phone-a"));
    }

    [Fact]
    public void FailedSaveOnAdd_PreservesThePreviousFile_AndDoesNotTrustTheNewDevice()
    {
        var store = new TrustedDeviceStore(StorePath, NotificationBridge.Windows.Security.UnprotectedForTesting.Instance);
        store.Add(Device("phone-a"));
        var original = File.ReadAllBytes(StorePath);
        File.SetAttributes(StorePath, FileAttributes.ReadOnly);

        Assert.Throws<TrustedDeviceStoreException>(() => store.Add(Device("phone-b")));

        Assert.False(store.IsTrusted("phone-b"));
        Assert.True(store.IsTrusted("phone-a"));
        Assert.Equal(original, File.ReadAllBytes(StorePath));
        Assert.Single(Directory.GetFiles(_tempDir.Path));
    }

    [Fact]
    public void FailedSaveOnRemove_StillStopsTrustingTheDevice_AndPreservesTheFile()
    {
        var store = new TrustedDeviceStore(StorePath, NotificationBridge.Windows.Security.UnprotectedForTesting.Instance);
        store.Add(Device("phone-a"));
        var original = File.ReadAllBytes(StorePath);
        File.SetAttributes(StorePath, FileAttributes.ReadOnly);

        Assert.Throws<TrustedDeviceStoreException>(() => store.Remove("phone-a"));

        Assert.False(store.IsTrusted("phone-a"));
        Assert.Equal(original, File.ReadAllBytes(StorePath));
        Assert.Single(Directory.GetFiles(_tempDir.Path));
    }

    [Fact]
    public void ConcurrentWrites_LeaveACompleteValidFile()
    {
        var store = new TrustedDeviceStore(StorePath, NotificationBridge.Windows.Security.UnprotectedForTesting.Instance);

        Parallel.For(0, 50, i => store.Add(Device($"phone-{i}")));

        var onDisk = JsonSerializer.Deserialize<List<TrustedDevice>>(File.ReadAllText(StorePath));
        Assert.Equal(50, onDisk!.Count);
        Assert.Equal(50, new TrustedDeviceStore(StorePath, NotificationBridge.Windows.Security.UnprotectedForTesting.Instance).List().Count);
        Assert.Single(Directory.GetFiles(_tempDir.Path));
    }

    [Fact]
    public void LeftoverTempFileFromAnInterruptedSave_DoesNotAffectLoading()
    {
        new TrustedDeviceStore(StorePath, NotificationBridge.Windows.Security.UnprotectedForTesting.Instance).Add(Device("phone-a"));
        File.WriteAllText(StorePath + ".deadbeef.tmp", "{ partial");

        var store = new TrustedDeviceStore(StorePath, NotificationBridge.Windows.Security.UnprotectedForTesting.Instance);

        Assert.False(store.IsFaulted);
        Assert.True(store.IsTrusted("phone-a"));
    }
}

public class SessionRegistryTests : IDisposable
{
    private readonly TempDirectory _tempDir = new();
    private readonly TrustedDeviceStore _store;
    private readonly SessionRegistry _registry;

    public SessionRegistryTests()
    {
        _store = new TrustedDeviceStore(_tempDir.File("trusted-devices.json"), NotificationBridge.Windows.Security.UnprotectedForTesting.Instance);
        _store.Add(new TrustedDevice("phone-a", "a", Convert.ToBase64String(new byte[32]), DateTimeOffset.UnixEpoch));
        _store.Add(new TrustedDevice("phone-b", "b", Convert.ToBase64String(new byte[32]), DateTimeOffset.UnixEpoch));
        _registry = new SessionRegistry(_store);
    }

    public void Dispose() => _tempDir.Dispose();

    [Fact]
    public void NewSession_IsNotAuthorized()
    {
        var session = _registry.Register();

        Assert.False(session.IsAuthenticated);
        Assert.False(_registry.IsAuthorized(session));
    }

    [Fact]
    public void UntrustedDevice_CannotBeBound()
    {
        var session = _registry.Register();

        Assert.False(_registry.TryAuthenticate(session, "stranger"));
        Assert.False(_registry.IsAuthorized(session));
    }

    [Fact]
    public void Authorization_FollowsTheStoreAtCheckTime()
    {
        var session = _registry.Register();
        Assert.True(_registry.TryAuthenticate(session, "phone-a"));
        Assert.True(_registry.IsAuthorized(session));

        // Even without the session being revoked explicitly, a device no longer in the store is
        // not authorized: the authenticated flag alone is never trusted.
        _store.Remove("phone-a");

        Assert.False(_registry.IsAuthorized(session));
    }

    [Fact]
    public void BoundSession_CannotRebindToAnotherDevice()
    {
        var session = _registry.Register();
        Assert.True(_registry.TryAuthenticate(session, "phone-a"));

        Assert.False(_registry.TryAuthenticate(session, "phone-b"));
        Assert.Equal("phone-a", session.DeviceId);
    }

    [Fact]
    public void RevokeSessions_AffectsOnlyThatDevice_AndRespectsExcept()
    {
        var a1 = _registry.Register();
        var a2 = _registry.Register();
        var b = _registry.Register();
        _registry.TryAuthenticate(a1, "phone-a");
        _registry.TryAuthenticate(a2, "phone-a");
        _registry.TryAuthenticate(b, "phone-b");

        var revoked = _registry.RevokeSessions("phone-a", except: a2);

        Assert.Equal(new[] { a1 }, revoked);
        Assert.False(_registry.IsAuthorized(a1));
        Assert.True(_registry.IsAuthorized(a2));
        Assert.True(_registry.IsAuthorized(b));
        Assert.False(_registry.TryAuthenticate(a1, "phone-a"));
    }

    [Fact]
    public void UnregisteredSession_IsNotAuthorized()
    {
        var session = _registry.Register();
        _registry.TryAuthenticate(session, "phone-a");

        _registry.Unregister(session);

        Assert.False(_registry.IsAuthorized(session));
        Assert.Equal(0, _registry.Count);
    }
}
