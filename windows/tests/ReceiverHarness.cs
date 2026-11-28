using System.Net;
using System.Net.Sockets;
using System.Net.WebSockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using NotificationBridge.Windows.Security;
using NotificationBridge.Windows.Transport;

namespace NotificationBridge.Windows.Tests;

// A real LocalWebSocketReceiver on a free localhost port, with its trusted-device store in an
// isolated temp folder and a test certificate whose temporary key is deleted on Dispose (see
// ReceiverResilienceTests for why DefaultKeySet is used). Clients connect over real TLS.
public sealed class ReceiverHarness : IDisposable
{
    public static readonly TimeSpan Timeout = TimeSpan.FromSeconds(10);

    private readonly TempDirectory _tempDir = new();
    private readonly X509Certificate2 _certificate;
    private readonly List<AuthorizedMessage> _delivered = new();

    public int Port { get; }
    public TrustedDeviceStore Store { get; }
    public NotificationBridge.Windows.Security.IRecordProtector Protector { get; }
    public PairingSession Pairing { get; } = new();
    public LocalWebSocketReceiver Receiver { get; }
    public string CertificateFingerprint { get; }
    public string StorePath => _tempDir.File("trusted-devices.json");

    // Runs on the receiver's thread for every authorized message, before it is recorded.
    public Action<AuthorizedMessage>? OnAuthorized { get; set; }

    public ReceiverHarness(ReceiverLimits? limits = null, Action<string>? prepareStoreFile = null,
        NotificationBridge.Windows.Security.IRecordProtector? protector = null)
    {
        try
        {
            prepareStoreFile?.Invoke(StorePath);
            Protector = protector ?? NotificationBridge.Windows.Security.UnprotectedForTesting.Instance;
            Store = new TrustedDeviceStore(StorePath, Protector);
            Port = GetFreePort();
            _certificate = CreateTemporaryKeyCertificate();
            CertificateFingerprint = CertificateStore.Sha256Fingerprint(_certificate);
            Receiver = new LocalWebSocketReceiver(Port, _certificate, Pairing, Store, limits);
            Receiver.AuthorizedNotification += message =>
            {
                OnAuthorized?.Invoke(message);
                lock (_delivered) _delivered.Add(message);
            };
            Receiver.Start();
        }
        catch
        {
            Receiver?.Stop();
            _certificate?.Dispose();
            _tempDir.Dispose();
            throw;
        }
    }

    public void Dispose()
    {
        Receiver.Stop();
        _certificate.Dispose();
        _tempDir.Dispose();
    }

    public IReadOnlyList<AuthorizedMessage> Delivered
    {
        get { lock (_delivered) return _delivered.ToList(); }
    }

    // A device as protocol v2 pairing creates it.
    public byte[] AddDevice(string deviceId)
    {
        var secret = RandomNumberGenerator.GetBytes(32);
        Store.Add(new TrustedDevice(deviceId, deviceId, Convert.ToBase64String(secret), DateTimeOffset.UtcNow) { ProtocolVersion = 2 });
        return secret;
    }

    // A device left over from protocol v1 pairing (no version marker).
    public byte[] AddV1Device(string deviceId)
    {
        var secret = RandomNumberGenerator.GetBytes(32);
        Store.Add(new TrustedDevice(deviceId, deviceId, Convert.ToBase64String(secret), DateTimeOffset.UtcNow));
        return secret;
    }

    // Each connection's AUTH_CHALLENGE nonce, captured on connect.
    private static readonly System.Runtime.CompilerServices.ConditionalWeakTable<ClientWebSocket, byte[]> Challenges = new();

    public static byte[] ServerNonce(ClientWebSocket client) =>
        Challenges.TryGetValue(client, out var nonce) ? nonce : throw new InvalidOperationException("no challenge captured");

    // Connects like the phone does: TLS is accepted only if the server certificate's SHA-256
    // fingerprint is exactly `pinnedFingerprint` (default: this harness's certificate). Then reads
    // the connection's AUTH_CHALLENGE, which the server sends first.
    public async Task<ClientWebSocket> ConnectAsync(CancellationToken token, byte[]? pinnedFingerprint = null)
    {
        var pin = pinnedFingerprint ?? FingerprintBytes;
        var client = new ClientWebSocket();
        client.Options.RemoteCertificateValidationCallback = (_, cert, _, _) =>
            cert is not null && SHA256.HashData(cert.GetRawCertData()).AsSpan().SequenceEqual(pin);
        await client.ConnectAsync(new Uri($"wss://127.0.0.1:{Port}/ws/"), token);

        var challenge = await ReceiveTextAsync(client, token) ?? throw new InvalidOperationException("closed before AUTH_CHALLENGE");
        using var doc = JsonDocument.Parse(challenge);
        if (doc.RootElement.GetProperty("messageType").GetString() != "AUTH_CHALLENGE")
            throw new InvalidOperationException("first message was not AUTH_CHALLENGE");
        Challenges.AddOrUpdate(client, Convert.FromBase64String(doc.RootElement.GetProperty("payload").GetProperty("nonce").GetString()!));
        return client;
    }

    public byte[] FingerprintBytes => Convert.FromHexString(CertificateFingerprint);

    public async Task<TcpClient> ConnectRawTcpAsync(CancellationToken token)
    {
        var tcp = new TcpClient();
        await tcp.ConnectAsync(IPAddress.Loopback, Port, token);
        return tcp;
    }

    // Answers this connection's AUTH_CHALLENGE exactly as the phone does and returns AUTH_RESULT's
    // (success, error). serverNonce overrides the captured challenge (to test replays).
    public async Task<(bool Success, string? Error)> AuthenticateAsync(
        ClientWebSocket client, string deviceId, byte[] secret, CancellationToken token, byte[]? serverNonce = null)
    {
        var clientNonce = RandomNumberGenerator.GetBytes(32);
        var proof = PairingCrypto.AuthProof(secret, deviceId, serverNonce ?? ServerNonce(client), clientNonce, FingerprintBytes);
        await SendAsync(client, Envelope("AUTHENTICATE", new
        {
            deviceId,
            clientNonce = Convert.ToBase64String(clientNonce),
            proof = Convert.ToBase64String(proof),
        }), token);

        var (_, payload) = await ReceiveJsonAsync(client, token) ?? throw new InvalidOperationException("connection closed before AUTH_RESULT");
        return (payload.GetProperty("success").GetBoolean(), OptionalString(payload, "error"));
    }

    // --- Protocol v2 pairing, phone side, one step at a time -------------------------------------

    public Task SendPairRequestAsync(ClientWebSocket client, PairingTicket ticket, string deviceId, CancellationToken token,
        byte[]? proofOverride = null, byte[]? sessionIdOverride = null, string deviceName = "Test phone")
    {
        var sessionId = sessionIdOverride ?? ticket.SessionId;
        var proof = proofOverride ?? PairingCrypto.PairRequestProof(ticket.Token, ticket.SessionId, deviceId, FingerprintBytes);
        return SendAsync(client, Envelope("PAIR_REQUEST", new
        {
            sessionId = Convert.ToBase64String(sessionId),
            deviceId,
            deviceName,
            proof = Convert.ToBase64String(proof),
        }), token);
    }

    public sealed record PairResponse(bool Success, string? Error, byte[]? Secret, string? PcName, bool ProofValid);

    // Reads PAIR_RESPONSE and checks its proof as the phone must.
    public async Task<PairResponse> ReadPairResponseAsync(ClientWebSocket client, PairingTicket ticket, string deviceId, CancellationToken token)
    {
        var (type, payload) = await ReceiveJsonAsync(client, token) ?? throw new InvalidOperationException("closed before PAIR_RESPONSE");
        if (type != "PAIR_RESPONSE")
            throw new InvalidOperationException($"expected PAIR_RESPONSE, got {type}");
        if (!payload.GetProperty("success").GetBoolean())
            return new PairResponse(false, OptionalString(payload, "error"), null, null, false);

        var secret = Convert.FromBase64String(payload.GetProperty("sharedSecret").GetString()!);
        var proof = Convert.FromBase64String(payload.GetProperty("proof").GetString()!);
        var expected = PairingCrypto.PairResponseProof(ticket.Token, ticket.SessionId, deviceId, FingerprintBytes, secret);
        return new PairResponse(true, null, secret, OptionalString(payload, "pcName"),
            PairingCrypto.ProofMatches(expected, proof) && payload.GetProperty("deviceId").GetString() == deviceId);
    }

    public static Task SendPairConfirmAsync(ClientWebSocket client, byte[] sessionId, string deviceId, byte[] secret,
        CancellationToken token, byte[]? proofOverride = null) =>
        SendAsync(client, Envelope("PAIR_CONFIRM", new
        {
            sessionId = Convert.ToBase64String(sessionId),
            deviceId,
            proof = Convert.ToBase64String(proofOverride ?? PairingCrypto.PairConfirmProof(secret, deviceId, sessionId)),
        }), token);

    // Reads PAIR_COMPLETE and returns (success, error).
    public static async Task<(bool Success, string? Error)> ReadPairCompleteAsync(ClientWebSocket client, CancellationToken token)
    {
        var (type, payload) = await ReceiveJsonAsync(client, token) ?? throw new InvalidOperationException("closed before PAIR_COMPLETE");
        if (type != "PAIR_COMPLETE")
            throw new InvalidOperationException($"expected PAIR_COMPLETE, got {type}");
        return (payload.GetProperty("success").GetBoolean(), OptionalString(payload, "error"));
    }

    // The whole exchange on a fresh connection; returns the new secret K once the PC confirmed.
    public async Task<byte[]> PairAsync(PairingTicket ticket, string deviceId, CancellationToken token)
    {
        using var client = await ConnectAsync(token);
        await SendPairRequestAsync(client, ticket, deviceId, token);
        var response = await ReadPairResponseAsync(client, ticket, deviceId, token);
        if (!response.Success || !response.ProofValid)
            throw new InvalidOperationException($"pairing rejected: {response.Error}");
        await SendPairConfirmAsync(client, ticket.SessionId, deviceId, response.Secret!, token);
        var (success, error) = await ReadPairCompleteAsync(client, token);
        if (!success)
            throw new InvalidOperationException($"pairing not completed: {error}");
        return response.Secret!;
    }

    public static async Task<(string Type, JsonElement Payload)?> ReceiveJsonAsync(ClientWebSocket client, CancellationToken token)
    {
        var text = await ReceiveTextAsync(client, token);
        if (text is null)
            return null;
        using var doc = JsonDocument.Parse(text);
        return (doc.RootElement.GetProperty("messageType").GetString()!, doc.RootElement.GetProperty("payload").Clone());
    }

    private static string? OptionalString(JsonElement payload, string name) =>
        payload.TryGetProperty(name, out var e) && e.ValueKind == JsonValueKind.String ? e.GetString() : null;

    public static Task SendNotificationAsync(ClientWebSocket client, string title, CancellationToken token) =>
        SendAsync(client, Envelope("NOTIFICATION", new
        {
            notificationId = "n-" + title,
            packageName = "com.example.test",
            appName = "Test",
            title,
            body = "body",
        }), token);

    public static async Task SendAsync(ClientWebSocket client, string json, CancellationToken token) =>
        await client.SendAsync(Encoding.UTF8.GetBytes(json), WebSocketMessageType.Text, true, token);

    // Returns the next text message, or null once the server has closed the connection.
    public static async Task<string?> ReceiveTextAsync(ClientWebSocket client, CancellationToken token)
    {
        var buffer = new byte[64 * 1024];
        using var stream = new MemoryStream();
        while (true)
        {
            var result = await client.ReceiveAsync(buffer, token);
            if (result.MessageType == WebSocketMessageType.Close)
                return null;
            stream.Write(buffer, 0, result.Count);
            if (result.EndOfMessage)
                return Encoding.UTF8.GetString(stream.ToArray());
        }
    }

    // Reads until the server's close frame and returns its status and reason. A connection the
    // server aborted without a close frame returns (null, null).
    public static async Task<(WebSocketCloseStatus? Status, string? Reason)> ReceiveCloseAsync(ClientWebSocket client, CancellationToken token)
    {
        var buffer = new byte[64 * 1024];
        try
        {
            while (true)
            {
                var result = await client.ReceiveAsync(buffer, token);
                if (result.MessageType == WebSocketMessageType.Close)
                    return (result.CloseStatus, result.CloseStatusDescription);
            }
        }
        catch (WebSocketException)
        {
            return (null, null);
        }
    }

    public static async Task WaitUntilAsync(Func<bool> condition, CancellationToken token)
    {
        while (!condition())
            await Task.Delay(20, token);
    }

    public static string Envelope(string messageType, object payload) => JsonSerializer.Serialize(new
    {
        protocolVersion = 2,
        messageType,
        messageId = Guid.NewGuid().ToString(),
        timestamp = DateTimeOffset.UtcNow.ToString("O"),
        payload,
    });

    private static X509Certificate2 CreateTemporaryKeyCertificate()
    {
        using var rsa = RSA.Create(2048);
        var request = new CertificateRequest("CN=test", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        using var cert = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1));
        return X509CertificateLoader.LoadPkcs12(cert.Export(X509ContentType.Pfx), null, X509KeyStorageFlags.DefaultKeySet);
    }

    private static int GetFreePort()
    {
        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;
        listener.Stop();
        return port;
    }
}
