using System.Text.Json;

namespace NotificationBridge.Windows.Protocol;

// Builds the protocol v2 messages the PC sends to the phone (PROTOCOL.md section 10). Outgoing
// NOTIFICATION traffic doesn't exist on this side (Android is always the notification source).
// Binary values are standard base64.
public static class ProtocolMessages
{
    public const int ProtocolVersion = 2;

    // AUTH_RESULT `error` values. The phone treats UnknownDevice and RepairRequired as "pair
    // again" (it stops retrying); anything else as a rejection to retry later.
    public static class AuthErrors
    {
        public const string UnknownDevice = "unknown device";
        public const string RepairRequired = "re-pair required";
        public const string InvalidProof = "invalid proof";
        public const string NoChallenge = "no challenge";
        public const string StoreUnavailable = "trusted device store unavailable";
    }

    public static string AuthChallenge(byte[] serverNonce) =>
        Envelope("AUTH_CHALLENGE", new Dictionary<string, object?> { ["nonce"] = Convert.ToBase64String(serverNonce) });

    public static string AuthResult(bool success, string? error = null) =>
        Envelope("AUTH_RESULT", new Dictionary<string, object?> { ["success"] = success, ["error"] = error });

    public static string PairResponseSuccess(string deviceId, byte[] sharedSecret, string pcName, byte[] proof) =>
        Envelope("PAIR_RESPONSE", new Dictionary<string, object?>
        {
            ["success"] = true,
            ["deviceId"] = deviceId,
            ["sharedSecret"] = Convert.ToBase64String(sharedSecret),
            ["pcName"] = pcName,
            ["proof"] = Convert.ToBase64String(proof),
        });

    public static string PairResponseFailure(string error) =>
        Envelope("PAIR_RESPONSE", new Dictionary<string, object?> { ["success"] = false, ["error"] = error });

    // Sent after PAIR_CONFIRM: success only once the device is active and saved on the PC.
    public static string PairComplete(bool success, string? error = null) =>
        Envelope("PAIR_COMPLETE", new Dictionary<string, object?> { ["success"] = success, ["error"] = error });

    public static string UnpairResult(bool success, string? error = null) =>
        Envelope("UNPAIR_RESULT", new Dictionary<string, object?> { ["success"] = success, ["error"] = error });

    // Reply to a phone still speaking protocol v1, in the v1 envelope it understands, so it reports
    // an authentication failure instead of silently getting nothing.
    public static string V1UnsupportedAuthResult() =>
        JsonSerializer.Serialize(new Dictionary<string, object?>
        {
            ["protocolVersion"] = 1,
            ["messageType"] = "AUTH_RESULT",
            ["messageId"] = Guid.NewGuid().ToString(),
            ["timestamp"] = DateTimeOffset.UtcNow.ToString("O"),
            ["payload"] = new Dictionary<string, object?>
            {
                ["success"] = false,
                ["error"] = "protocol v1 is no longer supported: update the app and pair again",
            },
        });

    private static string Envelope(string messageType, Dictionary<string, object?> payload) =>
        JsonSerializer.Serialize(new Dictionary<string, object?>
        {
            ["protocolVersion"] = ProtocolVersion,
            ["messageType"] = messageType,
            ["messageId"] = Guid.NewGuid().ToString(),
            ["timestamp"] = DateTimeOffset.UtcNow.ToString("O"),
            ["payload"] = payload,
        });
}
