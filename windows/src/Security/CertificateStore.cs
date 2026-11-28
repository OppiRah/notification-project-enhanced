using System.IO;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace NotificationBridge.Windows.Security;

// Generates and persists a self-signed TLS certificate for the local receiver. This is
// trust-on-first-use, not CA-validated: paired phones pin this certificate's fingerprint during
// pairing (ADR-009) rather than trusting a certificate authority. Uses only .NET's built-in
// certificate/crypto primitives per SECURITY.md #7 ("do not implement cryptographic primitives
// manually").
public static class CertificateStore
{
    public static readonly string DefaultCertPath = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
        "NotificationBridge",
        "server-cert.pfx");

    // Test mode and tests only: a synthetic certificate in an isolated .pfx (no password) loaded with
    // caller-chosen key-storage flags. The app's real certificate is NOT stored this way any more:
    // see CertificateVault / ProtectedStorage (non-exportable CNG key). DefaultCertPath remains the
    // location of the pre-Phase-3 plaintext original, which is only read to migrate it.
    public static X509Certificate2 LoadOrCreate(string certPath, X509KeyStorageFlags keyStorageFlags)
    {
        var dir = Path.GetDirectoryName(certPath)!;
        Directory.CreateDirectory(dir);

        if (File.Exists(certPath))
            return X509CertificateLoader.LoadPkcs12FromFile(certPath, null, keyStorageFlags);

        using var rsa = RSA.Create(2048);
        var request = new CertificateRequest("CN=NotificationBridge", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        using var cert = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddYears(10));

        var exported = cert.Export(X509ContentType.Pfx);
        File.WriteAllBytes(certPath, exported);
        return X509CertificateLoader.LoadPkcs12(exported, null, keyStorageFlags);
    }

    public static string Sha256Fingerprint(X509Certificate2 cert)
    {
        var hash = SHA256.HashData(cert.RawData);
        return Convert.ToHexString(hash);
    }

    // The raw 32-byte SHA-256 of the certificate's DER encoding: what the QR code carries and what
    // the v2 proofs bind to.
    public static byte[] Sha256FingerprintBytes(X509Certificate2 cert) => SHA256.HashData(cert.RawData);
}
