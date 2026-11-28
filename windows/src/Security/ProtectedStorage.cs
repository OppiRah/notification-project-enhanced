using System.IO;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace NotificationBridge.Windows.Security;

// Where and how the PC's credentials are stored (SECURITY.md "Credential storage"):
//
//   trusted-devices.protected  paired phones' shared secrets, DPAPI CurrentUser (RecordProtection)
//   server-cert.json           TLS certificate (public) + name of its non-exportable CNG key
//   storage-state.json         migration record for both (StorageState), no secrets
//   trusted-devices.json       pre-Phase-3 plaintext original: read once to migrate, never written
//   server-cert.pfx            pre-Phase-3 plaintext original: read once to migrate, never written
//
// The plaintext originals are never deleted here (that needs the user's explicit approval).
//
// Migration, for each store (crash-safe and resumable; every boundary has a test):
//   1. Read storage-state.json. Unreadable -> fail closed, nothing is touched.
//   2. Verified -> open the protected copy only. If it is missing or can't be opened -> fail closed
//      ("protected credential unavailable"); the plaintext original is NOT used as a fallback,
//      because after migration it is stale (later pairings/unpairings exist only in the protected
//      copy).
//   3. Not verified: hash the plaintext source (or "none").
//      - NotMigrated but a protected copy already exists -> fail closed (it may hold newer data).
//      - InProgress for a different source hash -> fail closed (the source changed mid-migration).
//   4. Validate the source; invalid -> fail closed, nothing written.
//   5. Record InProgress + source hash (atomic).
//   6. Write the protected copy (atomic). An earlier attempt's copy is overwritten only because it
//      was derived from this same, unchanged source and was never used.
//   7. Read it back through the normal decryption path and compare with the source.
//   8. Record Verified (atomic). Only now does the app use the protected copy.
// A crash at any point leaves either the previous state (redo from step 1) or Verified.
public static class ProtectedStorage
{
    public const string ProtectedDevicesFile = "trusted-devices.protected";
    public const string LegacyDevicesFile = "trusted-devices.json";
    public const string CertificateMetadataFile = "server-cert.json";
    public const string LegacyCertificateFile = "server-cert.pfx";
    public const string StateFile = "storage-state.json";
    public const string DefaultKeyNamePrefix = "NotificationBridge-TLS-";

    // Uncommitted temporary files younger than this may belong to a write in progress (e.g. a second
    // copy of the app) and are left alone.
    public static readonly TimeSpan DefaultStaleTempAge = TimeSpan.FromMinutes(10);

    public sealed record Options(string DataDir)
    {
        public string KeyNamePrefix { get; init; } = DefaultKeyNamePrefix;

        // Test hook: called at every migration boundary; tests throw from it to simulate a crash.
        public Action<string>? Checkpoint { get; init; }

        public TimeSpan StaleTempAge { get; init; } = DefaultStaleTempAge;

        public IRecordProtector DeviceProtector { get; init; } = DpapiRecordProtector.TrustedDevices;

        internal string PathOf(string file) => Path.Combine(DataDir, file);
    }

    // Opens (migrating first if needed) the protected trusted-device store. On any condition that
    // can't be resolved safely it returns a faulted store (trusts nobody, refuses changes, writes
    // nothing) whose LoadError explains why; every file is left as it was.
    public static TrustedDeviceStore OpenTrustedDevices(Options o, IList<string> report)
    {
        var protectedPath = o.PathOf(ProtectedDevicesFile);
        var legacyPath = o.PathOf(LegacyDevicesFile);
        var statePath = o.PathOf(StateFile);
        TrustedDeviceStore Fail(string reason)
        {
            report.Add($"Paired devices: {reason}. No file was changed.");
            return TrustedDeviceStore.Faulted(protectedPath, o.DeviceProtector, reason);
        }

        StorageState state;
        try
        {
            state = StorageState.Load(statePath);
        }
        catch (StorageStateException ex)
        {
            return Fail(ex.Message);
        }

        var record = state.TrustedDevices;
        if (record.Status == MigrationStatus.Verified)
        {
            if (!File.Exists(protectedPath))
                return Fail("the protected device list is missing (the old plaintext copy is out of date and is not used)");
            var store = new TrustedDeviceStore(protectedPath, o.DeviceProtector);
            if (store.IsFaulted)
                report.Add($"Paired devices: protected list unavailable ({store.LoadError}); the old plaintext copy is not used.");
            return store;
        }

        if (record.Status == MigrationStatus.NotMigrated && File.Exists(protectedPath))
            return Fail("a protected device list exists without a migration record, so it may be newer than the plaintext original");

        byte[]? source = null;
        try
        {
            if (File.Exists(legacyPath))
                source = File.ReadAllBytes(legacyPath);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return Fail($"the plaintext original could not be read ({ex.GetType().Name})");
        }
        var sourceHash = source is null ? null : Convert.ToHexString(SHA256.HashData(source));
        if (record.Status == MigrationStatus.InProgress && record.SourceSha256 != sourceHash)
            return Fail("an interrupted migration can't be resumed because the plaintext original changed since it started");

        var (devices, error) = source is null ? (new List<TrustedDevice>(), null) : TrustedDeviceStore.Parse(source);
        if (error is not null)
            return Fail($"the plaintext original is invalid ({error}), so it was not migrated");

        byte[]? plaintext = null;
        try
        {
            state.TrustedDevices = new MigrationRecord(MigrationStatus.InProgress, sourceHash);
            state.Save(statePath, o.Checkpoint);
            o.Checkpoint?.Invoke("devices:in-progress-recorded");

            plaintext = TrustedDeviceStore.Serialize(devices);
            AtomicFile.Write(protectedPath, o.DeviceProtector.Protect(plaintext), o.Checkpoint);
            o.Checkpoint?.Invoke("devices:protected-written");

            var readBack = new TrustedDeviceStore(protectedPath, o.DeviceProtector);
            if (readBack.IsFaulted || !readBack.List().SequenceEqual(devices))
                return Fail($"the protected copy did not verify ({readBack.LoadError ?? "contents differ"}); migration stays incomplete");
            o.Checkpoint?.Invoke("devices:verified");

            state.TrustedDevices = new MigrationRecord(MigrationStatus.Verified, sourceHash);
            state.Save(statePath, o.Checkpoint);
            report.Add(source is null
                ? "Paired devices: created protected (DPAPI) storage."
                : $"Paired devices: migrated {devices.Count} device(s) to protected (DPAPI) storage. The plaintext original {LegacyDevicesFile} was kept and is no longer used; deleting it needs your approval.");
            return readBack;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or RecordProtectionException or CryptographicException)
        {
            return Fail($"migration could not be completed ({ex.GetType().Name}); it will be retried on the next start");
        }
        finally
        {
            if (plaintext is not null)
                CryptographicOperations.ZeroMemory(plaintext);
        }
    }

    // Opens (migrating or creating first if needed) the TLS certificate. Throws
    // CertificateUnavailableException when it can't be opened safely; it never silently creates a
    // new certificate in place of an existing one (that would break every phone's pin).
    public static X509Certificate2 OpenCertificate(Options o, IList<string> report)
    {
        var metadataPath = o.PathOf(CertificateMetadataFile);
        var legacyPath = o.PathOf(LegacyCertificateFile);
        var statePath = o.PathOf(StateFile);
        CertificateUnavailableException Fail(string reason, Exception? inner = null)
        {
            report.Add($"Certificate: {reason}. No file was changed.");
            return new CertificateUnavailableException(reason, inner);
        }

        StorageState state;
        try
        {
            state = StorageState.Load(statePath);
        }
        catch (StorageStateException ex)
        {
            throw Fail(ex.Message, ex);
        }

        var record = state.Certificate;
        if (record.Status == MigrationStatus.Verified)
        {
            try
            {
                return CertificateVault.Open(CertificateVault.ReadMetadata(metadataPath));
            }
            catch (CertificateUnavailableException ex)
            {
                throw Fail($"{ex.Message} (the old plaintext certificate is not used)", ex);
            }
        }

        if (record.Status == MigrationStatus.NotMigrated && File.Exists(metadataPath))
            throw Fail("certificate metadata exists without a migration record");

        byte[]? pfx = null;
        try
        {
            if (File.Exists(legacyPath))
                pfx = File.ReadAllBytes(legacyPath);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            throw Fail($"the plaintext original certificate could not be read ({ex.GetType().Name})", ex);
        }
        var sourceHash = pfx is null ? null : Convert.ToHexString(SHA256.HashData(pfx));
        if (record.Status == MigrationStatus.InProgress && record.SourceSha256 != sourceHash)
            throw Fail("an interrupted migration can't be resumed because the original certificate changed since it started");

        // Reuse the name recorded by an interrupted attempt: that key is ours, unverified and never
        // used for TLS, so it can be replaced. Any other key is never touched.
        var keyName = record.Status == MigrationStatus.InProgress && record.KeyName is { } n && n.StartsWith(o.KeyNamePrefix, StringComparison.Ordinal)
            ? n
            : o.KeyNamePrefix + Guid.NewGuid().ToString("N");

        X509Certificate2? created = null;
        try
        {
            state.Certificate = new MigrationRecord(MigrationStatus.InProgress, sourceHash, keyName);
            state.Save(statePath, o.Checkpoint);
            o.Checkpoint?.Invoke("cert:in-progress-recorded");

            CertificateVault.DeleteKeyIfExists(keyName);
            created = pfx is null ? CertificateVault.CreateNew(keyName) : CertificateVault.ImportFromPfx(pfx, keyName);
            o.Checkpoint?.Invoke("cert:key-created");

            var metadata = CertificateVault.MetadataFor(created, keyName);
            CertificateVault.WriteMetadata(metadataPath, metadata, o.Checkpoint);
            o.Checkpoint?.Invoke("cert:metadata-written");

            var reopened = CertificateVault.Open(CertificateVault.ReadMetadata(metadataPath));
            var expectedFingerprint = pfx is null ? metadata.Fingerprint : LegacyFingerprint(pfx);
            if (!string.Equals(Convert.ToHexString(SHA256.HashData(reopened.RawData)), expectedFingerprint, StringComparison.OrdinalIgnoreCase))
            {
                reopened.Dispose();
                throw Fail("the protected certificate did not verify (fingerprint differs); migration stays incomplete");
            }
            o.Checkpoint?.Invoke("cert:verified");

            state.Certificate = new MigrationRecord(MigrationStatus.Verified, sourceHash, keyName);
            state.Save(statePath, o.Checkpoint);
            report.Add(pfx is null
                ? "Certificate: created a new certificate with a non-exportable key."
                : $"Certificate: moved the private key into a non-exportable key; the certificate (and every phone's pin) is unchanged. The plaintext original {LegacyCertificateFile} was kept and is no longer used; deleting it needs your approval.");
            return reopened;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or CryptographicException)
        {
            throw Fail($"the certificate could not be set up ({ex.GetType().Name}); it will be retried on the next start", ex);
        }
        finally
        {
            created?.Dispose();
        }
    }

    // Recovery policy for temporary files left by a crash (AtomicFile): they were never committed,
    // so no caller was ever told their contents were saved, and the committed file next to them is
    // authoritative. Ours are removed once they are old enough not to belong to a write in progress;
    // they hold DPAPI-encrypted data or no secrets at all. Plaintext temporary files written by
    // versions before Phase 3 may contain shared secrets: they are never deleted here (that needs the
    // user's approval), only reported.
    public static void RecoverTemporaryFiles(Options o, IList<string> report, DateTime? nowUtc = null)
    {
        var now = nowUtc ?? DateTime.UtcNow;
        foreach (var target in new[] { ProtectedDevicesFile, CertificateMetadataFile, StateFile })
        {
            foreach (var temp in AtomicFile.TempFilesOf(o.PathOf(target)))
            {
                var name = Path.GetFileName(temp);
                if (now - File.GetLastWriteTimeUtc(temp) < o.StaleTempAge)
                {
                    report.Add($"Storage: left {name} alone (recent; a save may be in progress).");
                    continue;
                }
                try
                {
                    File.Delete(temp);
                    report.Add($"Storage: removed {name}, an uncommitted temporary file from an interrupted save (no secrets in plaintext).");
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                {
                    report.Add($"Storage: could not remove {name} ({ex.GetType().Name}); left in place.");
                }
            }
        }

        var legacyTemps = AtomicFile.TempFilesOf(o.PathOf(LegacyDevicesFile));
        if (legacyTemps.Count > 0)
            report.Add($"Storage: {legacyTemps.Count} temporary file(s) from an older version were kept ({string.Join(", ", legacyTemps.Select(Path.GetFileName))}). They may contain plaintext pairing secrets; deleting them needs your approval.");
    }

    private static string LegacyFingerprint(byte[] pfx)
    {
        using var cert = X509CertificateLoader.LoadPkcs12(pfx, null, X509KeyStorageFlags.EphemeralKeySet);
        return Convert.ToHexString(SHA256.HashData(cert.RawData));
    }
}
