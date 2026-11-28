using System.IO;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using NotificationBridge.Windows.Security;
using Xunit;

namespace NotificationBridge.Windows.Tests;

// Phase 3: DPAPI-protected device list, non-exportable CNG certificate key, crash-safe migration
// from the plaintext originals. Isolated temp folders and synthetic credentials only. CNG keys get a
// unique test prefix and are deleted on Dispose.
public class ProtectedStorageTests : IDisposable
{
    private readonly TempDirectory _dir = new();
    private readonly string _prefix = $"NotificationBridge-TEST-{Guid.NewGuid():N}-";
    private readonly List<string> _report = new();

    public void Dispose()
    {
        foreach (var name in KeyNamesUsed())
            CertificateVault.DeleteKeyIfExists(name);
        _dir.Dispose();
    }

    private IEnumerable<string> KeyNamesUsed()
    {
        var names = new HashSet<string>();
        try
        {
            if (StorageState.Load(Path(ProtectedStorage.StateFile)).Certificate.KeyName is { } n) names.Add(n);
        }
        catch (StorageStateException) { }
        return names;
    }

    private ProtectedStorage.Options Options(Action<string>? checkpoint = null) =>
        new(_dir.Path) { KeyNamePrefix = _prefix, Checkpoint = checkpoint };

    private string Path(string file) => _dir.File(file);

    private static TrustedDevice Device(string id, byte fill) =>
        new(id, id, Convert.ToBase64String(Enumerable.Repeat(fill, 32).ToArray()), DateTimeOffset.UnixEpoch) { ProtocolVersion = 2 };

    private byte[] WriteLegacyDevices(params TrustedDevice[] devices)
    {
        var bytes = TrustedDeviceStore.Serialize(devices);
        File.WriteAllBytes(Path(ProtectedStorage.LegacyDevicesFile), bytes);
        return bytes;
    }

    // --- DPAPI record protection -------------------------------------------------------------

    [Fact]
    public void Dpapi_RoundTrips_AndTheFileContainsNoPlaintext()
    {
        var secret = Encoding.UTF8.GetBytes("very-secret-pairing-key-material");
        var stored = DpapiRecordProtector.TrustedDevices.Protect(secret);

        Assert.Equal("NBP1", Encoding.ASCII.GetString(stored, 0, 4));
        Assert.Equal(-1, Encoding.Latin1.GetString(stored).IndexOf("very-secret", StringComparison.Ordinal));
        Assert.Equal(secret, DpapiRecordProtector.TrustedDevices.Unprotect(stored));
    }

    [Fact]
    public void Dpapi_RejectsTamperedTruncatedOrOtherPurposeRecords()
    {
        var stored = DpapiRecordProtector.TrustedDevices.Protect(new byte[] { 1, 2, 3 });
        var tampered = (byte[])stored.Clone();
        tampered[^5] ^= 0x55;

        Assert.Throws<RecordProtectionException>(() => DpapiRecordProtector.TrustedDevices.Unprotect(tampered));
        Assert.Throws<RecordProtectionException>(() => DpapiRecordProtector.TrustedDevices.Unprotect(stored[..(stored.Length / 2)]));
        Assert.Throws<RecordProtectionException>(() => DpapiRecordProtector.TrustedDevices.Unprotect("nope"u8.ToArray()));
        // Different entropy behaves like a different protection key (the closest testable stand-in
        // for "another Windows user").
        Assert.Throws<RecordProtectionException>(() => new DpapiRecordProtector("something-else").Unprotect(stored));
    }

    // --- Device list migration -------------------------------------------------------------

    [Fact]
    public void Migration_ProtectsTheDevices_VerifiesThem_AndKeepsThePlaintextOriginal()
    {
        var original = WriteLegacyDevices(Device("a", 1), Device("b", 2));

        var store = ProtectedStorage.OpenTrustedDevices(Options(), _report);

        Assert.False(store.IsFaulted);
        Assert.Equal(["a", "b"], store.List().Select(d => d.DeviceId));
        Assert.Equal(original, File.ReadAllBytes(Path(ProtectedStorage.LegacyDevicesFile)));
        var protectedBytes = File.ReadAllBytes(Path(ProtectedStorage.ProtectedDevicesFile));
        Assert.Equal(-1, Encoding.Latin1.GetString(protectedBytes).IndexOf(Device("a", 1).SecretBase64, StringComparison.Ordinal));
        Assert.Equal(MigrationStatus.Verified, StorageState.Load(Path(ProtectedStorage.StateFile)).TrustedDevices.Status);
    }

    [Fact]
    public void AfterMigration_ChangesGoOnlyToTheProtectedCopy_AndRestartDoesNotReMigrate()
    {
        var original = WriteLegacyDevices(Device("a", 1));
        ProtectedStorage.OpenTrustedDevices(Options(), _report).Add(Device("c", 3));

        var restarted = ProtectedStorage.OpenTrustedDevices(Options(), _report);

        Assert.Equal(["a", "c"], restarted.List().Select(d => d.DeviceId));
        Assert.Equal(original, File.ReadAllBytes(Path(ProtectedStorage.LegacyDevicesFile)));
    }

    [Theory]
    [InlineData("temp-written:storage-state.json")]
    [InlineData("devices:in-progress-recorded")]
    [InlineData("temp-written:trusted-devices.protected")]
    [InlineData("devices:protected-written")]
    [InlineData("devices:verified")]
    public void InterruptedMigration_ResumesToTheSameVerifiedResult(string crashAt)
    {
        var original = WriteLegacyDevices(Device("a", 1), Device("b", 2));
        var crashed = false;
        void Crash(string point)
        {
            if (point == crashAt && !crashed) { crashed = true; throw new IOException("simulated crash at " + point); }
        }

        var first = ProtectedStorage.OpenTrustedDevices(Options(Crash), _report);
        Assert.True(crashed);
        Assert.True(first.IsFaulted); // never half-trusted

        var resumed = ProtectedStorage.OpenTrustedDevices(Options(), _report);

        Assert.False(resumed.IsFaulted, resumed.LoadError);
        Assert.Equal(["a", "b"], resumed.List().Select(d => d.DeviceId));
        Assert.Equal(original, File.ReadAllBytes(Path(ProtectedStorage.LegacyDevicesFile)));
        Assert.Empty(AtomicFile.TempFilesOf(Path(ProtectedStorage.ProtectedDevicesFile)));
    }

    // The read-back check must compare contents: a protected copy that decrypts fine but holds
    // something else must keep the migration unverified (regression test from the self-review).
    [Fact]
    public void ReadBackThatDecryptsButDiffers_IsNotAccepted()
    {
        WriteLegacyDevices(Device("a", 1));
        void Forge(string point)
        {
            if (point == "devices:protected-written")
                File.WriteAllBytes(Path(ProtectedStorage.ProtectedDevicesFile),
                    DpapiRecordProtector.TrustedDevices.Protect(TrustedDeviceStore.Serialize([Device("evil", 9)])));
        }

        var store = ProtectedStorage.OpenTrustedDevices(Options(Forge), _report);

        Assert.True(store.IsFaulted);
        Assert.False(store.IsTrusted("evil"));
        Assert.NotEqual(MigrationStatus.Verified, StorageState.Load(Path(ProtectedStorage.StateFile)).TrustedDevices.Status);
    }

    [Fact]
    public void InterruptedMigration_WithAChangedOriginal_FailsClosed()
    {
        WriteLegacyDevices(Device("a", 1));
        ProtectedStorage.OpenTrustedDevices(Options(p => { if (p == "devices:protected-written") throw new IOException(); }), _report);
        WriteLegacyDevices(Device("x", 9));

        var store = ProtectedStorage.OpenTrustedDevices(Options(), _report);

        Assert.True(store.IsFaulted);
        Assert.Contains("changed", store.LoadError);
    }

    [Fact]
    public void VerifiedButMissingOrCorruptProtectedCopy_FailsClosed_WithoutPlaintextFallback()
    {
        WriteLegacyDevices(Device("a", 1));
        ProtectedStorage.OpenTrustedDevices(Options(), _report);

        var bytes = File.ReadAllBytes(Path(ProtectedStorage.ProtectedDevicesFile));
        bytes[^3] ^= 0x01;
        File.WriteAllBytes(Path(ProtectedStorage.ProtectedDevicesFile), bytes);
        var corrupt = ProtectedStorage.OpenTrustedDevices(Options(), _report);
        Assert.True(corrupt.IsFaulted);
        Assert.False(corrupt.IsTrusted("a"));

        File.Delete(Path(ProtectedStorage.ProtectedDevicesFile));
        var missing = ProtectedStorage.OpenTrustedDevices(Options(), _report);
        Assert.True(missing.IsFaulted);
        Assert.False(missing.IsTrusted("a"));
        Assert.True(File.Exists(Path(ProtectedStorage.LegacyDevicesFile)));
    }

    [Fact]
    public void CorruptOriginalOrStateFile_FailsClosed_AndChangesNothing()
    {
        File.WriteAllText(Path(ProtectedStorage.LegacyDevicesFile), "{ not json");
        Assert.True(ProtectedStorage.OpenTrustedDevices(Options(), _report).IsFaulted);
        Assert.False(File.Exists(Path(ProtectedStorage.ProtectedDevicesFile)));
        Assert.Equal("{ not json", File.ReadAllText(Path(ProtectedStorage.LegacyDevicesFile)));

        File.WriteAllText(Path(ProtectedStorage.StateFile), "garbage");
        Assert.True(ProtectedStorage.OpenTrustedDevices(Options(), _report).IsFaulted);
        Assert.Equal("garbage", File.ReadAllText(Path(ProtectedStorage.StateFile)));
    }

    [Fact]
    public void ProtectedCopyWithoutMigrationRecord_IsNotOverwritten()
    {
        WriteLegacyDevices(Device("a", 1));
        File.WriteAllBytes(Path(ProtectedStorage.ProtectedDevicesFile), [1, 2, 3]);

        Assert.True(ProtectedStorage.OpenTrustedDevices(Options(), _report).IsFaulted);
        Assert.Equal([1, 2, 3], File.ReadAllBytes(Path(ProtectedStorage.ProtectedDevicesFile)));
    }

    [Fact]
    public void FreshInstall_CreatesAnEmptyProtectedStore()
    {
        var store = ProtectedStorage.OpenTrustedDevices(Options(), _report);

        Assert.False(store.IsFaulted);
        Assert.Empty(store.List());
        Assert.True(File.Exists(Path(ProtectedStorage.ProtectedDevicesFile)));
    }

    // The receiver tests elsewhere use the unprotected test codec; this one runs the full v2 pairing
    // over real TLS against a receiver whose store is the real DPAPI one, then "restarts".
    [Fact]
    public async Task PairingOverTls_WithTheRealDpapiStore_SurvivesARestart()
    {
        using var harness = new ReceiverHarness(protector: DpapiRecordProtector.TrustedDevices);
        using var cts = new CancellationTokenSource(ReceiverHarness.Timeout);

        var secret = await harness.PairAsync(harness.Pairing.Start(), "phone-a", cts.Token);

        var onDisk = File.ReadAllBytes(harness.StorePath);
        Assert.Equal(-1, Encoding.Latin1.GetString(onDisk).IndexOf(Convert.ToBase64String(secret), StringComparison.Ordinal));
        var restarted = new TrustedDeviceStore(harness.StorePath, DpapiRecordProtector.TrustedDevices);
        Assert.Equal(secret, restarted.TryGetSecret("phone-a"));
        using var client = await harness.ConnectAsync(cts.Token);
        Assert.True((await harness.AuthenticateAsync(client, "phone-a", secret, cts.Token)).Success);
    }

    // --- Temporary files -------------------------------------------------------------------

    [Fact]
    public void StaleOwnTempFilesAreRemoved_RecentOnesAndPlaintextLegacyTempsAreKept()
    {
        ProtectedStorage.OpenTrustedDevices(Options(), _report);
        var stale = Path(ProtectedStorage.ProtectedDevicesFile) + "." + new string('a', 32) + ".tmp";
        var recent = Path(ProtectedStorage.ProtectedDevicesFile) + "." + new string('b', 32) + ".tmp";
        var legacy = Path(ProtectedStorage.LegacyDevicesFile) + "." + new string('c', 32) + ".tmp";
        foreach (var f in new[] { stale, recent, legacy }) File.WriteAllText(f, "x");
        File.SetLastWriteTimeUtc(stale, DateTime.UtcNow.AddHours(-1));
        File.SetLastWriteTimeUtc(legacy, DateTime.UtcNow.AddHours(-1));

        ProtectedStorage.RecoverTemporaryFiles(Options(), _report);

        Assert.False(File.Exists(stale));
        Assert.True(File.Exists(recent));
        Assert.True(File.Exists(legacy));
        Assert.Contains(_report, l => l.Contains("needs your approval") && l.Contains("plaintext"));
    }

    // --- Certificate -----------------------------------------------------------------------

    [Fact]
    public void NewCertificate_HasANonExportableKey_AndReopensWithTheSameFingerprint()
    {
        string fingerprint;
        using (var cert = ProtectedStorage.OpenCertificate(Options(), _report))
        {
            Assert.True(cert.HasPrivateKey);
            Assert.False(CertificateVault.IsExportable(cert));
            fingerprint = cert.Thumbprint;
        }

        using var restarted = ProtectedStorage.OpenCertificate(Options(), _report);

        Assert.Equal(fingerprint, restarted.Thumbprint);
        Assert.True(CertificateVault.KeyMatches(restarted));
        Assert.DoesNotContain("PRIVATE", File.ReadAllText(Path(ProtectedStorage.CertificateMetadataFile)));
    }

    [Fact]
    public void LegacyCertificate_IsMigratedWithTheSameIdentity_AndTheOriginalPfxIsKept()
    {
        using var rsa = RSA.Create(2048);
        using var legacy = new CertificateRequest("CN=NotificationBridge", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1)
            .CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddYears(1));
        var pfx = legacy.Export(X509ContentType.Pfx);
        File.WriteAllBytes(Path(ProtectedStorage.LegacyCertificateFile), pfx);

        using var migrated = ProtectedStorage.OpenCertificate(Options(), _report);

        Assert.Equal(legacy.RawData, migrated.RawData); // same certificate => phone pins still match
        Assert.False(CertificateVault.IsExportable(migrated));
        Assert.Equal(pfx, File.ReadAllBytes(Path(ProtectedStorage.LegacyCertificateFile)));
    }

    [Theory]
    [InlineData("cert:in-progress-recorded")]
    [InlineData("cert:key-created")]
    [InlineData("temp-written:server-cert.json")]
    [InlineData("cert:metadata-written")]
    [InlineData("cert:verified")]
    public void InterruptedCertificateMigration_ResumesWithTheSameIdentity(string crashAt)
    {
        using var rsa = RSA.Create(2048);
        using var legacy = new CertificateRequest("CN=NotificationBridge", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1)
            .CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddYears(1));
        File.WriteAllBytes(Path(ProtectedStorage.LegacyCertificateFile), legacy.Export(X509ContentType.Pfx));

        Assert.ThrowsAny<Exception>(() => ProtectedStorage.OpenCertificate(Options(p => { if (p == crashAt) throw new IOException("simulated crash"); }), _report));
        using var resumed = ProtectedStorage.OpenCertificate(Options(), _report);

        Assert.Equal(legacy.RawData, resumed.RawData);
        Assert.Equal(MigrationStatus.Verified, StorageState.Load(Path(ProtectedStorage.StateFile)).Certificate.Status);
    }

    // The certificate exactly as the app gets it (after a restart, all temporary key handles
    // disposed) must serve TLS through SChannel, and clients pinned to its fingerprint accept it.
    [Fact]
    public async Task ReopenedCertificate_ServesTls()
    {
        using (ProtectedStorage.OpenCertificate(Options(), _report)) { }
        using var cert = ProtectedStorage.OpenCertificate(Options(), _report);
        var fingerprint = SHA256.HashData(cert.RawData);

        var listener = new System.Net.Sockets.TcpListener(System.Net.IPAddress.Loopback, 0);
        listener.Start();
        var port = ((System.Net.IPEndPoint)listener.LocalEndpoint).Port;
        var server = Task.Run(async () =>
        {
            using var c = await listener.AcceptTcpClientAsync();
            using var s = new System.Net.Security.SslStream(c.GetStream());
            await s.AuthenticateAsServerAsync(new System.Net.Security.SslServerAuthenticationOptions
            {
                ServerCertificate = cert,
                EnabledSslProtocols = System.Security.Authentication.SslProtocols.Tls12 | System.Security.Authentication.SslProtocols.Tls13,
            });
        });
        using var tcp = new System.Net.Sockets.TcpClient();
        await tcp.ConnectAsync(System.Net.IPAddress.Loopback, port);
        using var client = new System.Net.Security.SslStream(tcp.GetStream(), false,
            (_, c, _, _) => c is not null && SHA256.HashData(c.GetRawCertData()).AsSpan().SequenceEqual(fingerprint));
        await client.AuthenticateAsClientAsync(new System.Net.Security.SslClientAuthenticationOptions { TargetHost = "127.0.0.1" });
        await server.WaitAsync(TimeSpan.FromSeconds(10));
        listener.Stop();

        Assert.True(client.IsAuthenticated);
    }

    [Fact]
    public void MissingCertificateKey_FailsClosed_WithoutCreatingANewIdentity()
    {
        using (ProtectedStorage.OpenCertificate(Options(), _report)) { }
        var metadataBefore = File.ReadAllBytes(Path(ProtectedStorage.CertificateMetadataFile));
        foreach (var name in KeyNamesUsed()) CertificateVault.DeleteKeyIfExists(name);

        Assert.Throws<CertificateUnavailableException>(() => ProtectedStorage.OpenCertificate(Options(), _report));
        Assert.Equal(metadataBefore, File.ReadAllBytes(Path(ProtectedStorage.CertificateMetadataFile)));
    }
}
