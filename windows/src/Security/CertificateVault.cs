using System.IO;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;

namespace NotificationBridge.Windows.Security;

public sealed class CertificateUnavailableException : Exception
{
    public CertificateUnavailableException(string message, Exception? inner = null) : base(message, inner) { }
}

// server-cert.json: the public part of the TLS certificate plus the name of the CNG key holding its
// private key. No secrets: the private key never leaves the key storage provider.
public sealed record CertificateMetadata(int Version, string KeyName, string CertificateDer, string Fingerprint);

// The PC's TLS identity, stored as:
// - a named, persisted, NON-EXPORTABLE RSA key in the current user's Microsoft Software Key Storage
//   Provider. Windows keeps such keys encrypted with the user's DPAPI master key (CurrentUser scope),
//   and the export policy is None, so the private key can be used for TLS but never read back out;
// - the certificate's public DER and that key's name in server-cert.json.
// The key is reopened by name on every start, so no new key container is created per launch (the
// old PersistKeySet approach left one orphaned container behind on every start). Windows' TLS
// stack (SChannel) serves with it directly.
public static class CertificateVault
{
    public const int MetadataVersion = 1;
    private static readonly CngProvider Provider = CngProvider.MicrosoftSoftwareKeyStorageProvider;

    // Generates a new key pair in a new named key and a self-signed certificate for it (first run).
    public static X509Certificate2 CreateNew(string keyName)
    {
        var parameters = NewKeyParameters();
        parameters.Parameters.Add(new CngProperty("Length", BitConverter.GetBytes(2048), CngPropertyOptions.None));
        using var key = CngKey.Create(CngAlgorithm.Rsa, keyName, parameters);
        using var rsa = new RSACng(key);
        var request = new CertificateRequest("CN=NotificationBridge", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        return request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddYears(10));
    }

    // Moves an existing certificate's private key (from a legacy, password-less PFX) into a new
    // named non-exportable key, keeping the very same certificate, so phones that pinned its
    // fingerprint keep working. The PFX is read without importing anything into a key store.
    public static X509Certificate2 ImportFromPfx(byte[] pfx, string keyName)
    {
        using var legacy = X509CertificateLoader.LoadPkcs12(pfx, null, X509KeyStorageFlags.EphemeralKeySet | X509KeyStorageFlags.Exportable);
        using var legacyKey = legacy.GetRSAPrivateKey() ?? throw new CryptographicException("the certificate has no RSA private key");
        var rsaParameters = legacyKey.ExportParameters(includePrivateParameters: true);
        byte[]? blob = null;
        try
        {
            using (var staging = new RSACng())
            {
                staging.ImportParameters(rsaParameters);
                blob = staging.Key.Export(new CngKeyBlobFormat("RSAPRIVATEBLOB"));
            }
            var parameters = NewKeyParameters();
            parameters.Parameters.Add(new CngProperty("RSAPRIVATEBLOB", blob, CngPropertyOptions.None));
            using (CngKey.Create(CngAlgorithm.Rsa, keyName, parameters))
            {
            }
        }
        finally
        {
            if (blob is not null)
                CryptographicOperations.ZeroMemory(blob);
            Zero(rsaParameters);
        }
        return Bind(legacy.RawData, keyName);
    }

    // Opens the stored identity, checking the metadata, the key, and that they belong together.
    public static X509Certificate2 Open(CertificateMetadata metadata)
    {
        if (metadata.Version != MetadataVersion)
            throw new CertificateUnavailableException("the certificate metadata has an unknown format");
        byte[] der;
        try
        {
            der = Convert.FromBase64String(metadata.CertificateDer);
        }
        catch (FormatException ex)
        {
            throw new CertificateUnavailableException("the certificate metadata is corrupt", ex);
        }
        if (!string.Equals(Convert.ToHexString(SHA256.HashData(der)), metadata.Fingerprint, StringComparison.OrdinalIgnoreCase))
            throw new CertificateUnavailableException("the certificate metadata is inconsistent (fingerprint mismatch)");
        if (!CngKey.Exists(metadata.KeyName, Provider))
            throw new CertificateUnavailableException("the certificate's private key is missing from this Windows user's key store");

        X509Certificate2 cert;
        try
        {
            cert = Bind(der, metadata.KeyName);
        }
        catch (CryptographicException ex)
        {
            throw new CertificateUnavailableException("the certificate's private key could not be opened", ex);
        }
        if (!KeyMatches(cert))
        {
            cert.Dispose();
            throw new CertificateUnavailableException("the stored private key does not belong to the certificate");
        }
        return cert;
    }

    public static CertificateMetadata MetadataFor(X509Certificate2 cert, string keyName) =>
        new(MetadataVersion, keyName, Convert.ToBase64String(cert.RawData), Convert.ToHexString(SHA256.HashData(cert.RawData)));

    public static CertificateMetadata ReadMetadata(string path)
    {
        try
        {
            return JsonSerializer.Deserialize<CertificateMetadata>(File.ReadAllBytes(path))
                   ?? throw new CertificateUnavailableException("the certificate metadata is empty");
        }
        catch (Exception ex) when (ex is JsonException or IOException or UnauthorizedAccessException or NotSupportedException)
        {
            throw new CertificateUnavailableException($"the certificate metadata could not be read ({ex.GetType().Name})", ex);
        }
    }

    public static void WriteMetadata(string path, CertificateMetadata metadata, Action<string>? checkpoint = null) =>
        AtomicFile.Write(path, JsonSerializer.SerializeToUtf8Bytes(metadata), checkpoint);

    public static bool KeyExists(string keyName) => CngKey.Exists(keyName, Provider);

    public static void DeleteKeyIfExists(string keyName)
    {
        if (!CngKey.Exists(keyName, Provider))
            return;
        using var key = CngKey.Open(keyName, Provider);
        key.Delete();
    }

    // The private key really is the certificate's: sign with it, verify with the certificate.
    public static bool KeyMatches(X509Certificate2 cert)
    {
        using var priv = cert.GetRSAPrivateKey();
        using var pub = cert.GetRSAPublicKey();
        if (priv is null || pub is null)
            return false;
        var challenge = RandomNumberGenerator.GetBytes(32);
        var signature = priv.SignData(challenge, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        return pub.VerifyData(challenge, signature, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
    }

    public static bool IsExportable(X509Certificate2 cert)
    {
        using var rsa = cert.GetRSAPrivateKey();
        try
        {
            rsa?.ExportParameters(true);
            return true;
        }
        catch (CryptographicException)
        {
            return false;
        }
    }

    private static X509Certificate2 Bind(byte[] der, string keyName)
    {
        using var key = CngKey.Open(keyName, Provider);
        using var rsa = new RSACng(key);
        using var publicOnly = X509CertificateLoader.LoadCertificate(der);
        return publicOnly.CopyWithPrivateKey(rsa);
    }

    // Persisted (named), current-user, non-exportable.
    private static CngKeyCreationParameters NewKeyParameters() => new()
    {
        Provider = Provider,
        ExportPolicy = CngExportPolicies.None,
        KeyCreationOptions = CngKeyCreationOptions.None,
    };

    private static void Zero(RSAParameters p)
    {
        foreach (var part in new[] { p.D, p.P, p.Q, p.DP, p.DQ, p.InverseQ })
        {
            if (part is not null)
                CryptographicOperations.ZeroMemory(part);
        }
    }
}
