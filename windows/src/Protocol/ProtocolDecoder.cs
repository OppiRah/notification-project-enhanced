using System.Buffers.Binary;
using System.Text.Json;
using NotificationBridge.Windows.Domain;
using NotificationBridge.Windows.Security;

namespace NotificationBridge.Windows.Protocol;

// UnsupportedVersion: a well-formed envelope from another protocol version (e.g. a phone still on
// protocol v1); DecodeResult.ProtocolVersion says which, so the receiver can tell it to re-pair.
public enum DecodeStatus { Ok, MalformedJson, ValidationFailed, UnsupportedVersion }

public sealed record PairRequestPayload(byte[] SessionId, string DeviceId, string? DeviceName, byte[] Proof);

public sealed record PairConfirmPayload(byte[] SessionId, string DeviceId, byte[] Proof);

public sealed record AuthenticatePayload(string DeviceId, byte[] ClientNonce, byte[] Proof);

public sealed record UnpairPayload(string DeviceId);

public sealed record DecodedMessage(
    int ProtocolVersion,
    string MessageType,
    string MessageId,
    DateTimeOffset Timestamp,
    NotificationPayload? Notification,
    string? RemovedNotificationId,
    PairRequestPayload? PairRequest,
    AuthenticatePayload? Authenticate,
    PairConfirmPayload? PairConfirm = null,
    UnpairPayload? Unpair = null
);

public sealed record DecodeResult(DecodeStatus Status, DecodedMessage? Message, IReadOnlyList<string> Errors, int? ProtocolVersion = null)
{
    public static DecodeResult Ok(DecodedMessage message) => new(DecodeStatus.Ok, message, Array.Empty<string>(), message.ProtocolVersion);
    public static DecodeResult Fail(DecodeStatus status, params string[] errors) => new(status, null, errors);
}

public static class ProtocolLimits
{
    public const int AppNameMax = 256;
    public const int TitleMax = 1024;
    public const int BodyMax = 8192;
    public const int ExpandedLinesMax = 100;
    public const int ExpandedLineMax = 4096;
    public const int IconBase64Max = 64 * 1024;
    public const int IconMaxDimension = 256;
    public const int DeviceIdMax = 128;
    public const int DeviceNameMax = 128;
}

public static class ProtocolDecoder
{
    public const int SupportedProtocolVersion = 2;

    private static readonly HashSet<string> KnownMessageTypes = new(StringComparer.Ordinal)
    {
        "AUTH_CHALLENGE", "AUTHENTICATE", "AUTH_RESULT",
        "PAIR_REQUEST", "PAIR_RESPONSE", "PAIR_CONFIRM", "PAIR_COMPLETE",
        "UNPAIR", "UNPAIR_RESULT",
        "NOTIFICATION", "NOTIFICATION_REMOVED",
    };

    public static DecodeResult Decode(string rawJson)
    {
        JsonDocument doc;
        try
        {
            doc = JsonDocument.Parse(rawJson);
        }
        catch (JsonException ex)
        {
            return DecodeResult.Fail(DecodeStatus.MalformedJson, $"Invalid JSON: {ex.Message}");
        }

        using (doc)
        {
            var root = doc.RootElement;
            if (root.ValueKind != JsonValueKind.Object)
                return DecodeResult.Fail(DecodeStatus.ValidationFailed, "Message is not a JSON object");

            var errors = new List<string>();

            if (!root.TryGetProperty("protocolVersion", out var versionEl) ||
                versionEl.ValueKind != JsonValueKind.Number || !versionEl.TryGetInt32(out var protocolVersion))
                return DecodeResult.Fail(DecodeStatus.ValidationFailed, "Missing or invalid protocolVersion");
            if (protocolVersion != SupportedProtocolVersion)
                return new DecodeResult(DecodeStatus.UnsupportedVersion, null,
                    [$"Unsupported protocolVersion: {protocolVersion}"], protocolVersion);

            var messageType = GetString(root, "messageType") ?? "";
            if (string.IsNullOrWhiteSpace(messageType))
                errors.Add("Missing or invalid messageType");
            else if (!KnownMessageTypes.Contains(messageType))
                errors.Add($"Unknown messageType: {messageType}");

            var messageId = GetString(root, "messageId") ?? "";
            if (string.IsNullOrWhiteSpace(messageId))
                errors.Add("Missing or invalid messageId");

            var timestampRaw = GetString(root, "timestamp");
            if (timestampRaw is null || !DateTimeOffset.TryParse(timestampRaw, out var timestamp))
            {
                errors.Add("Missing or invalid timestamp");
                timestamp = default;
            }

            NotificationPayload? notification = null;
            string? removedNotificationId = null;
            PairRequestPayload? pairRequest = null;
            AuthenticatePayload? authenticate = null;
            PairConfirmPayload? pairConfirm = null;
            UnpairPayload? unpair = null;

            JsonElement payloadEl = default;
            var needsPayload = messageType is "NOTIFICATION" or "NOTIFICATION_REMOVED" or "PAIR_REQUEST" or
                "PAIR_CONFIRM" or "AUTHENTICATE" or "UNPAIR";
            if (errors.Count == 0 && needsPayload &&
                (!root.TryGetProperty("payload", out payloadEl) || payloadEl.ValueKind != JsonValueKind.Object))
                errors.Add($"Missing payload for {messageType} message");

            if (errors.Count == 0)
            {
                switch (messageType)
                {
                    case "NOTIFICATION":
                    {
                        var (parsedPayload, payloadErrors) = DecodeNotificationPayload(payloadEl);
                        errors.AddRange(payloadErrors);
                        notification = parsedPayload;
                        break;
                    }
                    case "NOTIFICATION_REMOVED":
                        removedNotificationId = GetString(payloadEl, "notificationId");
                        if (string.IsNullOrWhiteSpace(removedNotificationId))
                            errors.Add("payload.notificationId is required for NOTIFICATION_REMOVED");
                        break;
                    case "PAIR_REQUEST":
                    {
                        var sessionId = GetBytes(payloadEl, "sessionId", PairingCrypto.SessionIdBytes, errors);
                        var deviceId = GetDeviceId(payloadEl, errors);
                        var deviceName = GetString(payloadEl, "deviceName");
                        if (deviceName is { Length: > ProtocolLimits.DeviceNameMax })
                            errors.Add($"payload.deviceName exceeds {ProtocolLimits.DeviceNameMax} characters");
                        var proof = GetBytes(payloadEl, "proof", PairingCrypto.ProofBytes, errors);
                        if (errors.Count == 0)
                            pairRequest = new PairRequestPayload(sessionId!, deviceId!, deviceName, proof!);
                        break;
                    }
                    case "PAIR_CONFIRM":
                    {
                        var sessionId = GetBytes(payloadEl, "sessionId", PairingCrypto.SessionIdBytes, errors);
                        var deviceId = GetDeviceId(payloadEl, errors);
                        var proof = GetBytes(payloadEl, "proof", PairingCrypto.ProofBytes, errors);
                        if (errors.Count == 0)
                            pairConfirm = new PairConfirmPayload(sessionId!, deviceId!, proof!);
                        break;
                    }
                    case "AUTHENTICATE":
                    {
                        var deviceId = GetDeviceId(payloadEl, errors);
                        var clientNonce = GetBytes(payloadEl, "clientNonce", PairingCrypto.NonceBytes, errors);
                        var proof = GetBytes(payloadEl, "proof", PairingCrypto.ProofBytes, errors);
                        if (errors.Count == 0)
                            authenticate = new AuthenticatePayload(deviceId!, clientNonce!, proof!);
                        break;
                    }
                    case "UNPAIR":
                    {
                        var deviceId = GetDeviceId(payloadEl, errors);
                        if (errors.Count == 0)
                            unpair = new UnpairPayload(deviceId!);
                        break;
                    }
                }
            }

            if (errors.Count > 0)
                return DecodeResult.Fail(DecodeStatus.ValidationFailed, errors.ToArray());

            var message = new DecodedMessage(
                protocolVersion, messageType, messageId, timestamp, notification, removedNotificationId,
                pairRequest, authenticate, pairConfirm, unpair);
            return DecodeResult.Ok(message);
        }
    }

    private static string? GetDeviceId(JsonElement payload, List<string> errors)
    {
        var deviceId = GetString(payload, "deviceId");
        if (string.IsNullOrWhiteSpace(deviceId) || deviceId.Length > ProtocolLimits.DeviceIdMax)
        {
            errors.Add($"payload.deviceId is required (1-{ProtocolLimits.DeviceIdMax} characters)");
            return null;
        }
        return deviceId;
    }

    // Binary fields travel as standard base64 and must decode to exactly `length` bytes.
    private static byte[]? GetBytes(JsonElement payload, string property, int length, List<string> errors)
    {
        var text = GetString(payload, property);
        var buffer = new byte[length + 3];
        if (text is null || !Convert.TryFromBase64String(text, buffer, out var written) || written != length)
        {
            errors.Add($"payload.{property} must be {length} bytes of base64");
            return null;
        }
        return buffer[..length];
    }


    private static (NotificationPayload? Payload, List<string> Errors) DecodeNotificationPayload(JsonElement payload)
    {
        var errors = new List<string>();

        var notificationId = GetString(payload, "notificationId") ?? "";
        if (string.IsNullOrWhiteSpace(notificationId))
            errors.Add("payload.notificationId is required");

        var packageName = GetString(payload, "packageName") ?? "";
        if (string.IsNullOrWhiteSpace(packageName))
            errors.Add("payload.packageName is required");

        var appName = GetString(payload, "appName");
        if (appName is { Length: > ProtocolLimits.AppNameMax })
            errors.Add($"payload.appName exceeds {ProtocolLimits.AppNameMax} characters");

        var title = GetString(payload, "title");
        if (title is { Length: > ProtocolLimits.TitleMax })
            errors.Add($"payload.title exceeds {ProtocolLimits.TitleMax} characters");

        var body = GetString(payload, "body");
        if (body is { Length: > ProtocolLimits.BodyMax })
            errors.Add($"payload.body exceeds {ProtocolLimits.BodyMax} characters");

        List<string>? expandedLines = null;
        if (payload.TryGetProperty("expandedLines", out var linesEl) && linesEl.ValueKind == JsonValueKind.Array)
        {
            if (linesEl.GetArrayLength() > ProtocolLimits.ExpandedLinesMax)
            {
                errors.Add($"payload.expandedLines exceeds {ProtocolLimits.ExpandedLinesMax} entries");
            }
            else
            {
                expandedLines = new List<string>();
                foreach (var lineEl in linesEl.EnumerateArray())
                {
                    var line = lineEl.GetString() ?? "";
                    if (line.Length > ProtocolLimits.ExpandedLineMax)
                        errors.Add($"payload.expandedLines entry exceeds {ProtocolLimits.ExpandedLineMax} characters");
                    expandedLines.Add(line);
                }
            }
        }

        if (errors.Count > 0)
            return (null, errors);

        var result = new NotificationPayload(
            notificationId,
            packageName,
            appName,
            title,
            body,
            expandedLines,
            GetString(payload, "summary"),
            GetString(payload, "timestamp"),
            GetString(payload, "category"),
            DecodeIcon(GetString(payload, "iconPng")));

        return (result, errors);
    }

    // Unlike over-limit text, an unusable icon never fails validation: the notification is still
    // shown, just without an icon. Only a small, PNG-signed image with sane dimensions is passed on,
    // so a malformed or decompression-bomb image never reaches the UI's image decoder.
    private static byte[]? DecodeIcon(string? base64)
    {
        if (string.IsNullOrEmpty(base64) || base64.Length > ProtocolLimits.IconBase64Max)
            return null;

        byte[] bytes;
        try
        {
            bytes = Convert.FromBase64String(base64);
        }
        catch (FormatException)
        {
            return null;
        }

        // 8-byte PNG signature, then the IHDR chunk: 4-byte length, "IHDR", width, height (big-endian).
        ReadOnlySpan<byte> pngSignature = [0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A];
        if (bytes.Length < 24 || !bytes.AsSpan(0, 8).SequenceEqual(pngSignature))
            return null;

        var width = BinaryPrimitives.ReadInt32BigEndian(bytes.AsSpan(16, 4));
        var height = BinaryPrimitives.ReadInt32BigEndian(bytes.AsSpan(20, 4));
        if (width < 1 || height < 1 || width > ProtocolLimits.IconMaxDimension || height > ProtocolLimits.IconMaxDimension)
            return null;

        return bytes;
    }

    private static string? GetString(JsonElement obj, string property) =>
        obj.TryGetProperty(property, out var el) && el.ValueKind == JsonValueKind.String ? el.GetString() : null;
}
