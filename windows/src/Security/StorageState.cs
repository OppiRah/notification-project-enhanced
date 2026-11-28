using System.IO;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace NotificationBridge.Windows.Security;

// NotMigrated: no migration record (also: a fresh install before its first start).
// InProgress:  migration started from the source whose SHA-256 is recorded; the protected copy is
//              not yet trusted and may be re-derived from that same, unchanged source.
// Verified:    the protected copy was read back, matched the source, and is now the only copy the
//              app reads or writes. The plaintext original is kept but never used again.
[JsonConverter(typeof(JsonStringEnumConverter<MigrationStatus>))]
public enum MigrationStatus { NotMigrated, InProgress, Verified }

// SourceSha256: hex SHA-256 of the plaintext source file's bytes, or null when there was no source
// (fresh install). KeyName: the CNG key a certificate migration created (certificate only).
public sealed record MigrationRecord(MigrationStatus Status, string? SourceSha256 = null, string? KeyName = null)
{
    public static readonly MigrationRecord None = new(MigrationStatus.NotMigrated);
}

public sealed class StorageStateException : Exception
{
    public StorageStateException(string message, Exception? inner = null) : base(message, inner) { }
}

// storage-state.json: the migration record for each protected store. It contains no secrets and is
// written with AtomicFile, so it is either the previous or the new state, never a partial one.
public sealed class StorageState
{
    public const int CurrentVersion = 1;

    public int Version { get; set; } = CurrentVersion;
    public MigrationRecord TrustedDevices { get; set; } = MigrationRecord.None;
    public MigrationRecord Certificate { get; set; } = MigrationRecord.None;

    // A missing file is NotMigrated for everything. An unreadable or unknown file throws: the caller
    // must fail closed, because guessing could re-derive protected data from a stale original.
    public static StorageState Load(string path)
    {
        if (!File.Exists(path))
            return new StorageState();
        try
        {
            var state = JsonSerializer.Deserialize<StorageState>(File.ReadAllBytes(path));
            if (state is null || state.Version != CurrentVersion || state.TrustedDevices is null || state.Certificate is null)
                throw new StorageStateException("the storage state file has an unknown format");
            return state;
        }
        catch (Exception ex) when (ex is JsonException or IOException or UnauthorizedAccessException or NotSupportedException)
        {
            throw new StorageStateException($"the storage state file could not be read ({ex.GetType().Name})", ex);
        }
    }

    public void Save(string path, Action<string>? checkpoint = null) =>
        AtomicFile.Write(path, JsonSerializer.SerializeToUtf8Bytes(this), checkpoint);
}
