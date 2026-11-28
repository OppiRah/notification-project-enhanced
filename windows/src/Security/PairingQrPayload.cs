using System.Net;
using System.Net.Sockets;

namespace NotificationBridge.Windows.Security;

// The text encoded in the pairing QR code (PROTOCOL.md section 10.1):
//
//   nbpair:?v=2&n=<name>&h=<ipv4>[,<ipv4>...]&p=<port>&fp=<b64url>&s=<b64url>&t=<b64url>
//
//   v   protocol version, exactly "2"
//   n   PC display name, percent-encoded UTF-8 (RFC 3986), 1..64 characters once decoded
//   h   1..4 IPv4 literals in dotted-decimal, comma-separated (no host names)
//   p   TCP port, decimal 1..65535
//   fp  SHA-256 of the PC certificate's DER encoding, 32 bytes, base64url without padding
//   s   pairing session id, 16 bytes, base64url without padding
//   t   single-use pairing token, 32 bytes, base64url without padding
//
// Parsing is strict: the prefix must match, each key must appear exactly once, unknown keys and
// any malformed value are rejected. The Android parser (PairingQr.kt) applies the same rules.
public sealed record PairingQrPayload(string PcName, IReadOnlyList<string> Hosts, int Port, byte[] Fingerprint, byte[] SessionId, byte[] Token)
{
    public const string Prefix = "nbpair:?";
    public const int ProtocolVersion = 2;
    public const int MaxNameLength = 64;
    public const int MaxHosts = 4;
    public const int MaxLength = 1024;

    private static readonly string[] Keys = ["v", "n", "h", "p", "fp", "s", "t"];

    public string Build()
    {
        Validate(this);
        return $"{Prefix}v={ProtocolVersion}&n={Uri.EscapeDataString(PcName)}&h={string.Join(",", Hosts)}&p={Port}" +
               $"&fp={Base64Url(Fingerprint)}&s={Base64Url(SessionId)}&t={Base64Url(Token)}";
    }

    // Returns null and a reason when the text is not a valid v2 pairing payload.
    public static PairingQrPayload? TryParse(string? text, out string error)
    {
        error = "";
        if (string.IsNullOrEmpty(text) || text.Length > MaxLength || !text.StartsWith(Prefix, StringComparison.Ordinal))
            return Fail("not a Notification Bridge pairing code", out error);

        var values = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (var pair in text[Prefix.Length..].Split('&'))
        {
            var eq = pair.IndexOf('=');
            if (eq <= 0)
                return Fail("malformed field", out error);
            var key = pair[..eq];
            if (!Keys.Contains(key))
                return Fail($"unknown field '{key}'", out error);
            if (!values.TryAdd(key, pair[(eq + 1)..]))
                return Fail($"duplicate field '{key}'", out error);
        }
        foreach (var key in Keys)
        {
            if (!values.ContainsKey(key))
                return Fail($"missing field '{key}'", out error);
        }

        if (values["v"] != ProtocolVersion.ToString())
            return Fail($"unsupported pairing version '{values["v"]}'", out error);

        string name;
        try
        {
            name = Uri.UnescapeDataString(values["n"]);
        }
        catch (UriFormatException)
        {
            return Fail("malformed PC name", out error);
        }

        var hosts = values["h"].Split(',');
        if (!int.TryParse(values["p"], System.Globalization.NumberStyles.None, null, out var port))
            return Fail("malformed port", out error);
        var fingerprint = FromBase64Url(values["fp"]);
        var sessionId = FromBase64Url(values["s"]);
        var token = FromBase64Url(values["t"]);
        if (fingerprint is null || sessionId is null || token is null)
            return Fail("malformed binary field", out error);

        var payload = new PairingQrPayload(name, hosts, port, fingerprint, sessionId, token);
        try
        {
            Validate(payload);
        }
        catch (ArgumentException ex)
        {
            return Fail(ex.Message, out error);
        }
        return payload;
    }

    private static void Validate(PairingQrPayload p)
    {
        if (string.IsNullOrWhiteSpace(p.PcName) || p.PcName.Length > MaxNameLength)
            throw new ArgumentException("PC name must be 1-64 characters");
        if (p.Hosts.Count is < 1 or > MaxHosts || p.Hosts.Any(h => !IsIpv4Literal(h)))
            throw new ArgumentException("hosts must be 1-4 IPv4 addresses");
        if (p.Port is < 1 or > 65535)
            throw new ArgumentException("port out of range");
        if (p.Fingerprint.Length != PairingCrypto.FingerprintBytes)
            throw new ArgumentException("fingerprint must be 32 bytes");
        if (p.SessionId.Length != PairingCrypto.SessionIdBytes)
            throw new ArgumentException("session id must be 16 bytes");
        if (p.Token.Length != PairingCrypto.TokenBytes)
            throw new ArgumentException("token must be 32 bytes");
    }

    // Dotted-decimal only: four 0-255 parts, no leading zeros, no host names or shorthand forms.
    private static bool IsIpv4Literal(string host)
    {
        var parts = host.Split('.');
        if (parts.Length != 4)
            return false;
        foreach (var part in parts)
        {
            if (part.Length is < 1 or > 3 || !part.All(char.IsAsciiDigit) || (part.Length > 1 && part[0] == '0'))
                return false;
            if (int.Parse(part) > 255)
                return false;
        }
        return IPAddress.TryParse(host, out var address) && address.AddressFamily == AddressFamily.InterNetwork;
    }

    public static string Base64Url(byte[] bytes) =>
        Convert.ToBase64String(bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    public static byte[]? FromBase64Url(string text)
    {
        if (text.Length == 0 || text.Any(c => !(char.IsAsciiLetterOrDigit(c) || c is '-' or '_')))
            return null;
        var padded = text.Replace('-', '+').Replace('_', '/');
        padded += (padded.Length % 4) switch { 2 => "==", 3 => "=", 0 => "", _ => "!" };
        try
        {
            return Convert.FromBase64String(padded);
        }
        catch (FormatException)
        {
            return null;
        }
    }

    // Groups of four hex digits, for comparing the fingerprint by eye with what the phone shows.
    public static string GroupedFingerprint(byte[] fingerprint) =>
        string.Join(" ", Convert.ToHexString(fingerprint).Chunk(4).Select(c => new string(c)));

    private static PairingQrPayload? Fail(string reason, out string error)
    {
        error = reason;
        return null;
    }
}
