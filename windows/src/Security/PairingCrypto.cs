using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;

namespace NotificationBridge.Windows.Security;

// Protocol v2 proofs (PROTOCOL.md section 10). Every proof is HMAC-SHA256(key, input) where input
// is an unambiguous encoding of a domain-separation label followed by fields:
//
//   input = enc(label) || enc(field1) || enc(field2) || ...
//   enc(x) = uint32 big-endian length of x in bytes || x
//
// The label is ASCII. Binary fields (session id, fingerprint, nonces, secret) are their raw bytes;
// the fingerprint is the 32-byte SHA-256 of the PC certificate's DER encoding (not hex). Text
// fields (device id) are UTF-8. Length prefixes make the encoding injective: no two different
// field lists produce the same input, so a proof for one message can't be reinterpreted as another.
// Comparison is always constant-time (CryptographicOperations.FixedTimeEquals).
public static class PairingCrypto
{
    public const string PairRequestLabel = "NB2-PAIR-REQ";
    public const string PairResponseLabel = "NB2-PAIR-RESP";
    public const string PairConfirmLabel = "NB2-PAIR-OK";
    public const string AuthLabel = "NB2-AUTH";

    public const int SessionIdBytes = 16;
    public const int TokenBytes = 32;
    public const int SecretBytes = 32;
    public const int NonceBytes = 32;
    public const int FingerprintBytes = 32;
    public const int ProofBytes = 32;

    public static byte[] Encode(string label, params byte[][] fields)
    {
        var parts = new List<byte[]>(fields.Length + 1) { Encoding.ASCII.GetBytes(label) };
        parts.AddRange(fields);

        var output = new byte[parts.Sum(p => 4 + p.Length)];
        var offset = 0;
        foreach (var part in parts)
        {
            BinaryPrimitives.WriteUInt32BigEndian(output.AsSpan(offset, 4), (uint)part.Length);
            part.CopyTo(output, offset + 4);
            offset += 4 + part.Length;
        }
        return output;
    }

    public static byte[] Mac(byte[] key, string label, params byte[][] fields) =>
        HMACSHA256.HashData(key, Encode(label, fields));

    public static bool ProofMatches(byte[] expected, byte[]? actual) =>
        actual is not null && actual.Length == expected.Length && CryptographicOperations.FixedTimeEquals(expected, actual);

    // Phone -> PC: proves the phone holds token T from this pairing session's QR code.
    public static byte[] PairRequestProof(byte[] token, byte[] sessionId, string deviceId, byte[] fingerprint) =>
        Mac(token, PairRequestLabel, sessionId, Utf8(deviceId), fingerprint);

    // PC -> phone: proves the response (and secret K in it) came from the holder of T.
    public static byte[] PairResponseProof(byte[] token, byte[] sessionId, string deviceId, byte[] fingerprint, byte[] secret) =>
        Mac(token, PairResponseLabel, sessionId, Utf8(deviceId), fingerprint, secret);

    // Phone -> PC: proves the phone received K and saved it; the PC activates the device only then.
    public static byte[] PairConfirmProof(byte[] secret, string deviceId, byte[] sessionId) =>
        Mac(secret, PairConfirmLabel, Utf8(deviceId), sessionId);

    // Phone -> PC on every connection: answers this connection's fresh AUTH_CHALLENGE.
    public static byte[] AuthProof(byte[] secret, string deviceId, byte[] serverNonce, byte[] clientNonce, byte[] fingerprint) =>
        Mac(secret, AuthLabel, Utf8(deviceId), serverNonce, clientNonce, fingerprint);

    public static byte[] Utf8(string text) => Encoding.UTF8.GetBytes(text);
}
