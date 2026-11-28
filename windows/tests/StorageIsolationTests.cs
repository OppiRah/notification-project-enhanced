using System.IO;
using System.Security.Cryptography.X509Certificates;
using NotificationBridge.Windows.Security;
using Xunit;

namespace NotificationBridge.Windows.Tests;

// Proves the stores can be pointed at an isolated location, so security tests never need the user's
// real %LOCALAPPDATA%\NotificationBridge data.
public class StorageIsolationTests : IDisposable
{
    private readonly TempDirectory _tempDir = new();

    public void Dispose() => _tempDir.Dispose();

    [Fact]
    public void TempDirectory_IsNotUnderTheRealAppDataFolder()
    {
        var realDir = Path.GetDirectoryName(TrustedDeviceStore.DefaultStorePath)!;
        Assert.False(TempDirectory.IsUnder(_tempDir.Path, realDir));
        Assert.True(TempDirectory.IsUnder(_tempDir.Path, Path.GetTempPath()));
    }

    [Fact]
    public void TrustedDeviceStore_WithInjectedPath_StartsEmptyWhenFileIsMissing()
    {
        var store = new TrustedDeviceStore(_tempDir.File("trusted-devices.json"), NotificationBridge.Windows.Security.UnprotectedForTesting.Instance);

        Assert.Empty(store.List());
        Assert.False(File.Exists(_tempDir.File("trusted-devices.json")));
    }

    [Fact]
    public void TrustedDeviceStore_PersistsToAndReloadsFromTheInjectedPath()
    {
        var path = _tempDir.File("nested", "trusted-devices.json");
        var secret = Convert.ToBase64String(new byte[32]);

        new TrustedDeviceStore(path, NotificationBridge.Windows.Security.UnprotectedForTesting.Instance).Add(new TrustedDevice("device-1", "Test phone", secret, DateTimeOffset.UnixEpoch));

        Assert.True(File.Exists(path));
        var reloaded = new TrustedDeviceStore(path, NotificationBridge.Windows.Security.UnprotectedForTesting.Instance);
        Assert.Equal("device-1", Assert.Single(reloaded.List()).DeviceId);
        Assert.Equal(new byte[32], reloaded.TryGetSecret("device-1"));
    }

    [Fact]
    public void TrustedDeviceStore_RemoveIsPersistedToTheInjectedPath()
    {
        var path = _tempDir.File("trusted-devices.json");
        var store = new TrustedDeviceStore(path, NotificationBridge.Windows.Security.UnprotectedForTesting.Instance);
        store.Add(new TrustedDevice("device-1", "Test phone", Convert.ToBase64String(new byte[32]), DateTimeOffset.UnixEpoch));

        store.Remove("device-1");

        Assert.Empty(new TrustedDeviceStore(path, NotificationBridge.Windows.Security.UnprotectedForTesting.Instance).List());
    }

    [Fact]
    public void TrustedDeviceStores_WithDifferentPaths_AreIndependent()
    {
        var first = new TrustedDeviceStore(_tempDir.File("a.json"), NotificationBridge.Windows.Security.UnprotectedForTesting.Instance);
        var second = new TrustedDeviceStore(_tempDir.File("b.json"), NotificationBridge.Windows.Security.UnprotectedForTesting.Instance);

        first.Add(new TrustedDevice("device-1", "Test phone", Convert.ToBase64String(new byte[32]), DateTimeOffset.UnixEpoch));

        Assert.Single(first.List());
        Assert.Empty(second.List());
    }

    // EphemeralKeySet keeps the private key in memory, so this never touches the user's key store.
    [Fact]
    public void CertificateStore_WithInjectedPath_CreatesThenReloadsTheSameCertificate()
    {
        var path = _tempDir.File("server-cert.pfx");

        using var created = CertificateStore.LoadOrCreate(path, X509KeyStorageFlags.EphemeralKeySet);
        Assert.True(File.Exists(path));
        Assert.True(created.HasPrivateKey);

        using var reloaded = CertificateStore.LoadOrCreate(path, X509KeyStorageFlags.EphemeralKeySet);
        Assert.True(reloaded.HasPrivateKey);
        Assert.Equal(CertificateStore.Sha256Fingerprint(created), CertificateStore.Sha256Fingerprint(reloaded));
    }

    [Fact]
    public void DefaultPaths_AreUnchanged()
    {
        var appData = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "NotificationBridge");

        Assert.Equal(Path.Combine(appData, "trusted-devices.json"), TrustedDeviceStore.DefaultStorePath);
        Assert.Equal(Path.Combine(appData, "server-cert.pfx"), CertificateStore.DefaultCertPath);
    }
}
