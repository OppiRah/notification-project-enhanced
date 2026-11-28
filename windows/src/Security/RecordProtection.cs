using System.Security.Cryptography;
using System.Text;

namespace NotificationBridge.Windows.Security;

// Thrown when a protected record can't be opened: wrong format, tampered or truncated data, or a
// protection key that isn't available (another Windows user, a lost or reset user profile).
public sealed class RecordProtectionException : Exception
{
    public RecordProtectionException(string message, Exception? inner = null) : base(message, inner) { }
}

// How a credential file's bytes are protected at rest.
public interface IRecordProtector
{
    byte[] Protect(byte[] plaintext);

    // Throws RecordProtectionException; never returns unverified data.
    byte[] Unprotect(byte[] stored);
}

// Windows DPAPI, CurrentUser scope (never LocalMachine): only the same Windows user on the same
// machine (or a roaming profile of that user) can unprotect. DPAPI's output is authenticated, so
// tampering or truncation is detected. Each purpose uses its own entropy, so a record protected for
// one purpose can't be passed off as another. File layout: "NBP1" (4 ASCII bytes) + DPAPI blob.
public sealed class DpapiRecordProtector : IRecordProtector
{
    private static readonly byte[] Magic = "NBP1"u8.ToArray();
    private readonly byte[] _entropy;

    public DpapiRecordProtector(string purpose)
    {
        _entropy = Encoding.UTF8.GetBytes("NotificationBridge/" + purpose + "/v1");
    }

    public static readonly DpapiRecordProtector TrustedDevices = new("trusted-devices");

    public byte[] Protect(byte[] plaintext) =>
        [.. Magic, .. ProtectedData.Protect(plaintext, _entropy, DataProtectionScope.CurrentUser)];

    public byte[] Unprotect(byte[] stored)
    {
        if (stored.Length <= Magic.Length || !stored.AsSpan(0, Magic.Length).SequenceEqual(Magic))
            throw new RecordProtectionException("not a protected Notification Bridge record");
        try
        {
            return ProtectedData.Unprotect(stored[Magic.Length..], _entropy, DataProtectionScope.CurrentUser);
        }
        catch (CryptographicException ex)
        {
            throw new RecordProtectionException("the record could not be decrypted (tampered, truncated, or protected by another Windows user)", ex);
        }
    }
}

// No protection, for tests of format and validation logic only. Production code never uses it:
// it is not a fallback for DPAPI failures.
public sealed class UnprotectedForTesting : IRecordProtector
{
    public static readonly UnprotectedForTesting Instance = new();
    public byte[] Protect(byte[] plaintext) => (byte[])plaintext.Clone();
    public byte[] Unprotect(byte[] stored) => (byte[])stored.Clone();
}
