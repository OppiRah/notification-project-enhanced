using System.IO;
using System.Text.Json;

namespace NotificationBridge.Windows.Security;

public sealed record TrustedDevice(string DeviceId, string DeviceName, string SecretBase64, DateTimeOffset PairedAtUtc)
{
    // The pairing protocol that created this credential. Entries written before protocol v2 have
    // no such field and load as 1: they are kept (never deleted automatically) but can no longer
    // authenticate; the phone must pair again.
    public int ProtocolVersion { get; init; } = 1;

    public bool RequiresRepairing => ProtocolVersion < 2;

    // The generated record ToString() prints every property; never let it print the secret (it
    // surfaces in UI Automation names, logs and exception messages).
    private bool PrintMembers(System.Text.StringBuilder builder)
    {
        builder.Append($"DeviceId = {DeviceId}, DeviceName = {DeviceName}, SecretBase64 = <redacted>, PairedAtUtc = {PairedAtUtc:O}, ProtocolVersion = {ProtocolVersion}");
        return true;
    }
}

// Thrown when the store cannot be changed: it failed to load (and is therefore read-only and empty
// so authentication fails closed), or a save to disk failed.
public sealed class TrustedDeviceStoreException : Exception
{
    public TrustedDeviceStoreException(string message, Exception? inner = null) : base(message, inner) { }
}

// Persists trusted devices per SECURITY.md #2 ("pairing should create a persistent trust
// relationship; unpairing must revoke that relationship") so the user doesn't have to re-pair on
// every app restart, per PRODUCT.md section 5.
//
// Failure behavior:
// - A missing file is a normal first run: the store starts empty and writable.
// - A file that cannot be read or is not a valid device list puts the store in a faulted state:
//   no device is trusted (authentication fails closed), Add/Remove throw, and the file on disk is
//   never rewritten, so the user's original data is preserved for manual recovery.
// - Saves write a temporary file in the same folder and then atomically replace the store file, so a
//   failed or interrupted save leaves the previous file intact.
// - Bytes on disk go through an IRecordProtector: DPAPI (CurrentUser) in the app (see
//   ProtectedStorage); a record that can't be decrypted faults the store exactly like a corrupt one,
//   with no fallback to any plaintext copy.
public sealed class TrustedDeviceStore
{
    // The pre-Phase-3 plaintext store. The app now only reads it, once, to migrate it (it is never
    // written or deleted); the protected store lives next to it (ProtectedStorage).
    public static readonly string DefaultStorePath = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
        "NotificationBridge",
        "trusted-devices.json");

    private readonly object _lock = new();
    private readonly string _storePath;
    private readonly IRecordProtector _protector;
    private List<TrustedDevice> _devices;

    // Devices removed in memory whose removal could not be written to disk: they are not trusted in
    // this process, but their old entry (and secret) is still in the file, so they would be trusted
    // again after a restart. Cleared by any successful save, since a save writes the current list.
    private readonly Dictionary<string, TrustedDevice> _pendingRemovals = new();

    // The protector is always explicit: there is no default that could silently mean "plaintext".
    public TrustedDeviceStore(string storePath, IRecordProtector protector)
    {
        _storePath = storePath;
        _protector = protector;
        (_devices, LoadError) = Load(storePath, protector);
    }

    private TrustedDeviceStore(string storePath, IRecordProtector protector, string loadError)
    {
        _storePath = storePath;
        _protector = protector;
        _devices = new List<TrustedDevice>();
        LoadError = loadError;
    }

    // A store that trusts nobody and refuses changes, for when the protected storage can't be
    // opened safely (e.g. an interrupted migration that can't be resumed). Nothing is read or written.
    public static TrustedDeviceStore Faulted(string storePath, IRecordProtector protector, string reason) =>
        new(storePath, protector, reason);

    public string StorePath => _storePath;

    // Non-null when the store file exists but could not be loaded. Never contains secret values.
    public string? LoadError { get; }

    public bool IsFaulted => LoadError is not null;

    public IReadOnlyList<TrustedDevice> List()
    {
        lock (_lock) return _devices.ToList();
    }

    public IReadOnlyList<TrustedDevice> PendingRemovals
    {
        get { lock (_lock) return _pendingRemovals.Values.ToList(); }
    }

    public bool IsTrusted(string deviceId)
    {
        lock (_lock) return _devices.Any(d => d.DeviceId == deviceId);
    }

    public TrustedDevice? TryGetDevice(string deviceId)
    {
        lock (_lock) return _devices.FirstOrDefault(d => d.DeviceId == deviceId);
    }

    public byte[]? TryGetSecret(string deviceId)
    {
        lock (_lock)
        {
            var device = _devices.FirstOrDefault(d => d.DeviceId == deviceId);
            return device is null ? null : Convert.FromBase64String(device.SecretBase64);
        }
    }

    // The device is only trusted once it is safely on disk: if the save fails it is not added.
    public void Add(TrustedDevice device)
    {
        lock (_lock)
        {
            ThrowIfFaulted();
            var updated = _devices.Where(d => d.DeviceId != device.DeviceId).Append(device).ToList();
            Save(updated);
            _devices = updated;
            // The file now matches memory, so earlier unsaved removals are persisted too (a re-paired
            // device that was pending removal is trusted again with its new secret).
            _pendingRemovals.Clear();
        }
    }

    // Returns normally only when the removal is on disk. Fails closed: the device stops being
    // trusted in memory immediately, even if the save fails. In that case the old file is left
    // intact, the device is listed in PendingRemovals, and the TrustedDeviceStoreException tells the
    // caller the removal was NOT persisted. Calling Remove again for the same device retries the save.
    public void Remove(string deviceId)
    {
        lock (_lock)
        {
            ThrowIfFaulted();
            var removed = _devices.FirstOrDefault(d => d.DeviceId == deviceId) ??
                          _pendingRemovals.GetValueOrDefault(deviceId);
            var updated = _devices.Where(d => d.DeviceId != deviceId).ToList();
            _devices = updated;
            try
            {
                Save(updated);
            }
            catch (TrustedDeviceStoreException)
            {
                if (removed is not null)
                    _pendingRemovals[deviceId] = removed;
                throw;
            }
            _pendingRemovals.Clear();
        }
    }

    // Tries again to write every unsaved removal. No-op if there are none.
    public void RetryPendingRemovals()
    {
        lock (_lock)
        {
            ThrowIfFaulted();
            if (_pendingRemovals.Count == 0)
                return;
            Save(_devices);
            _pendingRemovals.Clear();
        }
    }

    private void ThrowIfFaulted()
    {
        if (LoadError is not null)
            throw new TrustedDeviceStoreException($"The trusted device store is unavailable: {LoadError}");
    }

    private static (List<TrustedDevice> Devices, string? Error) Load(string storePath, IRecordProtector protector)
    {
        if (!File.Exists(storePath))
            return (new List<TrustedDevice>(), null);

        byte[] stored;
        try
        {
            stored = File.ReadAllBytes(storePath);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return (new List<TrustedDevice>(), $"the file could not be read ({ex.GetType().Name})");
        }

        byte[] plaintext;
        try
        {
            plaintext = protector.Unprotect(stored);
        }
        catch (RecordProtectionException ex)
        {
            return (new List<TrustedDevice>(), ex.Message);
        }

        try
        {
            return Parse(plaintext);
        }
        finally
        {
            System.Security.Cryptography.CryptographicOperations.ZeroMemory(plaintext);
        }
    }

    // Parses and validates a device list (the JSON inside the store file, after unprotecting).
    public static (List<TrustedDevice> Devices, string? Error) Parse(byte[] json)
    {
        List<TrustedDevice>? devices;
        try
        {
            devices = JsonSerializer.Deserialize<List<TrustedDevice>>(json);
        }
        catch (JsonException)
        {
            return (new List<TrustedDevice>(), "the file is not valid JSON");
        }

        if (devices is null)
            return (new List<TrustedDevice>(), "the file does not contain a device list");

        foreach (var device in devices)
        {
            if (device is null || string.IsNullOrWhiteSpace(device.DeviceId) || !IsValidSecret(device.SecretBase64) ||
                device.ProtocolVersion is not (1 or 2))
                return (new List<TrustedDevice>(), "the file contains an invalid device entry");
        }

        if (devices.Select(d => d.DeviceId).Distinct().Count() != devices.Count)
            return (new List<TrustedDevice>(), "the file contains duplicate device entries");

        return (devices, null);
    }

    public static byte[] Serialize(IReadOnlyList<TrustedDevice> devices) => JsonSerializer.SerializeToUtf8Bytes(devices);

    private static bool IsValidSecret(string? secretBase64)
    {
        if (string.IsNullOrEmpty(secretBase64))
            return false;
        var buffer = new byte[secretBase64.Length];
        return Convert.TryFromBase64String(secretBase64, buffer, out var written) && written > 0;
    }

    private void Save(List<TrustedDevice> devices)
    {
        byte[]? plaintext = null;
        try
        {
            plaintext = Serialize(devices);
            AtomicFile.Write(_storePath, _protector.Protect(plaintext));
        }
        catch (Exception ex)
        {
            // Any failure (I/O, DPAPI, ...) leaves the previous file untouched (AtomicFile removes its
            // own temporary file) and surfaces as the one exception type callers handle.
            throw new TrustedDeviceStoreException($"The trusted device list could not be saved ({ex.GetType().Name}).", ex);
        }
        finally
        {
            if (plaintext is not null)
                System.Security.Cryptography.CryptographicOperations.ZeroMemory(plaintext);
        }
    }
}
