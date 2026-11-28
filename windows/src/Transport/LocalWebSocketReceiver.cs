using System.Collections.Concurrent;
using System.IO;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Net.WebSockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using NotificationBridge.Windows.Protocol;
using NotificationBridge.Windows.Security;

namespace NotificationBridge.Windows.Transport;

// Resource bounds for connections that have not authenticated yet (pairing connections included).
// AuthenticationTimeout covers the whole pre-auth phase: TLS handshake, WebSocket upgrade and the
// AUTH_CHALLENGE/AUTHENTICATE exchange, which takes well under a second on a home LAN. A pairing
// connection whose PAIR_REQUEST was accepted instead gets PendingConfirmationTimeout to confirm.
public sealed record ReceiverLimits(TimeSpan AuthenticationTimeout, int MaxUnauthenticatedConnections,
    TimeSpan? PendingConfirmationTimeout = null)
{
    public static readonly ReceiverLimits Default = new(TimeSpan.FromSeconds(10), 8);

    public TimeSpan PendingTimeout => PendingConfirmationTimeout ?? TimeSpan.FromSeconds(30);
}

// A NOTIFICATION or NOTIFICATION_REMOVED from an authorized connection. IsStillAuthorized re-checks
// the session against current state; consumers that process the message later (e.g. after hopping
// to the UI thread) must call it at that point, so a device revoked in the meantime is dropped.
public sealed record AuthorizedMessage(string RawJson, string DeviceId, Func<bool> IsStillAuthorized);

public enum PairingProgressKind { InProgress, Succeeded, Failed }

// Pairing outcome for the UI. Succeeded is raised only after the device is active and saved.
public sealed record PairingProgress(PairingProgressKind Kind, string? DeviceName, string? Reason = null);

// TLS-secured local receiver (wss://). Built on TcpListener + SslStream + a hand-rolled RFC 6455
// upgrade handshake rather than HttpListener, because HttpListener's HTTPS support requires an
// admin-elevated `netsh http add sslcert` binding, which is unreasonable friction for a personal
// desktop app. The handshake itself (Sec-WebSocket-Accept via SHA-1 + a fixed magic GUID) is the
// exact RFC-mandated computation, not invented crypto; once upgraded, .NET's own
// WebSocket.CreateFromStream takes over framing, same as HttpListener would have provided.
//
// Protocol v2 (PROTOCOL.md section 10): every connection is sent a fresh AUTH_CHALLENGE; a device
// authenticates by answering it, or a new phone pairs with PAIR_REQUEST / PAIR_CONFIRM using the
// single-use token from the QR code. Protocol v1 messages are answered with "re-pair" and closed.
public sealed class LocalWebSocketReceiver
{
    private const string WebSocketMagicGuid = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

    // Close reasons the phone can tell apart (WebSocket close status 1008, policy violation).
    public const string RevokedCloseReason = "device revoked";
    public const string AuthFailedCloseReason = "authentication failed";
    public const string UnsupportedVersionCloseReason = "unsupported protocol version";
    public const string PairingEndedCloseReason = "pairing ended";

    // Pairing/auth messages are tiny, so unauthenticated peers get a small cap. Authenticated
    // messages are bounded by ProtocolLimits (worst case ~100 expanded lines x 4096 chars).
    private const int MaxPreAuthMessageBytes = 64 * 1024;
    private const int MaxAuthenticatedMessageBytes = 2 * 1024 * 1024;

    // Without a ping/pong timeout a phone that silently drops off Wi-Fi (or a PC that sleeps)
    // leaves a half-open socket that is never detected as dead.
    private static readonly TimeSpan KeepAliveInterval = TimeSpan.FromSeconds(15);
    private static readonly TimeSpan KeepAliveTimeout = TimeSpan.FromSeconds(15);

    private static readonly TimeSpan AcceptRetryDelay = TimeSpan.FromMilliseconds(250);

    // How long a revoked connection gets to complete the close handshake before it is aborted.
    private static readonly TimeSpan RevocationCloseGrace = TimeSpan.FromSeconds(2);

    private readonly int _port;
    private readonly X509Certificate2 _certificate;
    private readonly byte[] _fingerprint;
    private readonly PairingSession _pairingSession;
    private readonly TrustedDeviceStore _trustedDevices;
    private readonly ReceiverLimits _limits;
    private readonly IPAddress _bindAddress;
    private readonly SessionRegistry _sessions;
    private readonly ConcurrentDictionary<long, Connection> _connections = new();
    private readonly object _pairingLock = new();
    private PendingPairing? _pending;
    private TcpListener? _listener;
    private CancellationTokenSource? _cts;
    private int _activeConnections;
    private int _unauthenticatedConnections;

    public event Action<string>? MessageReceived;
    public event Action<bool>? ClientConnectionChanged;
    public event Action<AuthorizedMessage>? AuthorizedNotification;
    public event Action<PairingProgress>? PairingProgressChanged;

    // Raised after a phone unpaired itself (the UI refreshes its device list).
    public event Action? TrustedDevicesChanged;

    public LocalWebSocketReceiver(int port, X509Certificate2 certificate, PairingSession pairingSession,
        TrustedDeviceStore trustedDevices, ReceiverLimits? limits = null, IPAddress? bindAddress = null)
    {
        // The app listens on all interfaces (the phone must reach it); test mode passes loopback.
        _bindAddress = bindAddress ?? IPAddress.Any;
        _port = port;
        _certificate = certificate;
        _fingerprint = CertificateStore.Sha256FingerprintBytes(certificate);
        _pairingSession = pairingSession;
        _trustedDevices = trustedDevices;
        _limits = limits ?? ReceiverLimits.Default;
        _sessions = new SessionRegistry(trustedDevices);
    }

    public SessionRegistry Sessions => _sessions;

    public int UnauthenticatedConnectionCount => Volatile.Read(ref _unauthenticatedConnections);

    // The name sent to phones in PAIR_RESPONSE (and shown in the QR code).
    public string PcName { get; init; } = Environment.MachineName;

    // True while a phone has passed PAIR_REQUEST but not yet confirmed (diagnostics and tests).
    public bool HasPendingPairing
    {
        get { lock (_pairingLock) return _pending is not null; }
    }

    public void Start()
    {
        _cts = new CancellationTokenSource();
        _listener = new TcpListener(_bindAddress, _port);
        _listener.Start();
        _ = AcceptLoopAsync(_cts.Token);
    }

    public void Stop()
    {
        _cts?.Cancel();
        _listener?.Stop();
    }

    // Unpairs a device: it stops being trusted (in memory immediately, even if saving to disk then
    // fails, in which case this throws TrustedDeviceStoreException after revoking), every live
    // connection authenticated as it loses authorization at once, and those sockets are closed with
    // status 1008 "device revoked". Its old secret can no longer authenticate.
    public void RevokeDevice(string deviceId)
    {
        try
        {
            _trustedDevices.Remove(deviceId);
        }
        finally
        {
            CloseSessionsOf(deviceId);
        }
    }

    private void CloseSessionsOf(string deviceId, ReceiverSession? except = null)
    {
        foreach (var session in _sessions.RevokeSessions(deviceId, except))
        {
            if (_connections.TryGetValue(session.Id, out var connection))
                _ = CloseRevokedAsync(connection);
        }
    }

    private async Task AcceptLoopAsync(CancellationToken token)
    {
        while (!token.IsCancellationRequested)
        {
            TcpClient client;
            try
            {
                client = await _listener!.AcceptTcpClientAsync(token);
            }
            catch (Exception)
            {
                if (token.IsCancellationRequested) return;
                // Back off briefly so a persistently failing listener can't spin this loop at 100% CPU.
                await Task.Delay(AcceptRetryDelay, CancellationToken.None);
                continue;
            }

            // Reserve an unauthenticated slot before spending anything on TLS. Over the limit, the
            // TCP connection is simply closed.
            if (Interlocked.Increment(ref _unauthenticatedConnections) > _limits.MaxUnauthenticatedConnections)
            {
                Interlocked.Decrement(ref _unauthenticatedConnections);
                client.Dispose();
                continue;
            }

            _ = HandleClientAsync(client, token);
        }
    }

    private sealed class Connection
    {
        public required ReceiverSession Session { get; init; }
        public required CancellationTokenSource Cts { get; init; }
        public SemaphoreSlim SendLock { get; } = new(1, 1);
        public TaskCompletionSource Completed { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
        public WebSocket? Socket { get; set; }

        // This connection's AUTH_CHALLENGE nonce; cleared when an AUTHENTICATE uses it, so a
        // challenge can be answered at most once.
        public byte[]? ServerNonce { get; set; }

        // True while this connection holds one of the unauthenticated slots.
        public int HoldsUnauthenticatedSlot = 1;
    }

    // A phone that passed PAIR_REQUEST: its new secret is held here, NOT in the trusted-device
    // store, until a valid PAIR_CONFIRM arrives on the same connection. It can't authenticate and
    // nothing is persisted, so an interrupted pairing leaves nothing behind (also across restarts).
    private sealed class PendingPairing
    {
        public required Connection Connection { get; init; }
        public required byte[] SessionId { get; init; }
        public required string DeviceId { get; init; }
        public required string DeviceName { get; init; }
        public required byte[] Secret { get; init; }
        public CancellationTokenSource Expiry { get; } = new();

        // Set once when the pairing ends in any way (confirmed, failed, expired, abandoned).
        public int Ended;
    }

    // The caller has already reserved an unauthenticated slot for this connection.
    private async Task HandleClientAsync(TcpClient client, CancellationToken serverToken)
    {
        using var tcpClient = client;
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(serverToken);
        var connection = new Connection { Session = _sessions.Register(), Cts = cts };
        _connections[connection.Session.Id] = connection;
        var token = cts.Token;
        var announced = false;

        // Deadline for the whole pre-auth phase; disabled once the connection authenticates.
        cts.CancelAfter(_limits.AuthenticationTimeout);

        var sslStream = new SslStream(client.GetStream(), leaveInnerStreamOpen: false);
        try
        {
            await sslStream.AuthenticateAsServerAsync(new SslServerAuthenticationOptions
            {
                ServerCertificate = _certificate,
                EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13,
            }, token);

            var secWebSocketKey = await ReadWebSocketKeyAsync(sslStream, token);
            if (secWebSocketKey is null)
                return;

            await WriteUpgradeResponseAsync(sslStream, secWebSocketKey, token);

            var socket = WebSocket.CreateFromStream(sslStream, new WebSocketCreationOptions
            {
                IsServer = true,
                KeepAliveInterval = KeepAliveInterval,
                KeepAliveTimeout = KeepAliveTimeout,
            });
            connection.Socket = socket;
            ClientConnectionChanged?.Invoke(Interlocked.Increment(ref _activeConnections) > 0);
            announced = true;

            // A fresh, unpredictable challenge for this connection only.
            connection.ServerNonce = RandomNumberGenerator.GetBytes(PairingCrypto.NonceBytes);
            await SendJsonAsync(connection, ProtocolMessages.AuthChallenge(connection.ServerNonce), token);

            await ReceiveLoopAsync(connection, socket, token);
        }
        catch (Exception)
        {
            // TLS failure, deadline, revocation abort or the client dropping; clean up below.
        }
        finally
        {
            AbandonPendingPairing(connection, "the phone disconnected before pairing finished");
            ReleaseUnauthenticatedSlot(connection);
            _sessions.Unregister(connection.Session);
            _connections.TryRemove(connection.Session.Id, out _);
            if (announced)
                ClientConnectionChanged?.Invoke(Interlocked.Decrement(ref _activeConnections) > 0);
            connection.Socket?.Dispose();
            sslStream.Dispose();
            connection.Completed.TrySetResult();
        }
    }

    private async Task ReceiveLoopAsync(Connection connection, WebSocket socket, CancellationToken token)
    {
        var buffer = new byte[16 * 1024];
        while (socket.State == WebSocketState.Open && !token.IsCancellationRequested && !connection.Session.IsRevoked)
        {
            using var messageStream = new MemoryStream();
            var maxMessageBytes = connection.Session.IsAuthenticated ? MaxAuthenticatedMessageBytes : MaxPreAuthMessageBytes;
            WebSocketReceiveResult result;
            do
            {
                result = await socket.ReceiveAsync(new ArraySegment<byte>(buffer), token);
                if (result.MessageType == WebSocketMessageType.Close)
                {
                    await SendCloseAsync(connection, WebSocketCloseStatus.NormalClosure, "closing", token);
                    return;
                }
                if (messageStream.Length + result.Count > maxMessageBytes)
                {
                    // CloseOutputAsync (not CloseAsync): don't wait on a peer that is mid-flood.
                    await SendCloseAsync(connection, WebSocketCloseStatus.MessageTooBig, "message too large", token);
                    return;
                }
                messageStream.Write(buffer, 0, result.Count);
            } while (!result.EndOfMessage);

            var text = Encoding.UTF8.GetString(messageStream.ToArray());
            MessageReceived?.Invoke(text);

            if (!await RouteMessageAsync(connection, text, token))
                return;
        }
    }

    // Returns false when the connection must end. Before authentication only PAIR_REQUEST,
    // PAIR_CONFIRM and AUTHENTICATE do anything; NOTIFICATION, NOTIFICATION_REMOVED and UNPAIR are
    // acted on only while the session is authorized against current state (SECURITY.md #2/#6).
    private async Task<bool> RouteMessageAsync(Connection connection, string rawJson, CancellationToken token)
    {
        var result = ProtocolDecoder.Decode(rawJson);
        if (result.Status == DecodeStatus.UnsupportedVersion)
        {
            // No mixed-version operation: a v1 phone is told to re-pair and disconnected.
            if (result.ProtocolVersion == 1)
                await SendRawAsync(connection, ProtocolMessages.V1UnsupportedAuthResult(), token);
            await SendCloseAsync(connection, WebSocketCloseStatus.PolicyViolation, UnsupportedVersionCloseReason, token);
            return false;
        }
        if (result.Status != DecodeStatus.Ok || result.Message is not { } message)
            return true;

        var session = connection.Session;

        // Pairing happens only on a fresh, unauthenticated connection (the phone always opens one).
        // On an authenticated connection it would re-arm the pre-auth deadline and close the
        // session at the end; refuse it and leave the authenticated connection untouched.
        if (session.IsAuthenticated && message.MessageType is "PAIR_REQUEST" or "PAIR_CONFIRM")
        {
            await SendJsonAsync(connection, message.MessageType == "PAIR_REQUEST"
                ? ProtocolMessages.PairResponseFailure("pairing must use a new connection")
                : ProtocolMessages.PairComplete(false, "pairing must use a new connection"), token);
            return true;
        }

        switch (message.MessageType)
        {
            case "PAIR_REQUEST" when message.PairRequest is { } pairRequest:
                return await HandlePairRequestAsync(connection, pairRequest, token);

            case "PAIR_CONFIRM" when message.PairConfirm is { } pairConfirm:
                return await HandlePairConfirmAsync(connection, pairConfirm, token);

            case "AUTHENTICATE" when message.Authenticate is { } auth:
                return await HandleAuthenticateAsync(connection, auth, token);

            case "UNPAIR" when message.Unpair is { } unpair:
                return await HandleUnpairAsync(connection, unpair, token);

            case "NOTIFICATION" or "NOTIFICATION_REMOVED":
                if (session.DeviceId is { } deviceId && _sessions.IsAuthorized(session))
                    AuthorizedNotification?.Invoke(new AuthorizedMessage(rawJson, deviceId, () => _sessions.IsAuthorized(session)));
                return true;

            default:
                return true;
        }
    }

    private async Task<bool> HandlePairRequestAsync(Connection connection, PairRequestPayload request, CancellationToken token)
    {
        if (_trustedDevices.IsFaulted)
        {
            await SendJsonAsync(connection, ProtocolMessages.PairResponseFailure("pairing unavailable: the trusted device list could not be loaded"), token);
            return false;
        }

        // The phone computed its proof over the fingerprint it pinned for this TLS connection; the
        // PC checks it against its own certificate, and answers on this same connection.
        var verdict = _pairingSession.Verify(request.SessionId, request.DeviceId, request.Proof, _fingerprint, out var pairingToken);
        if (verdict != PairingVerdict.Accepted || pairingToken is null)
        {
            var reason = verdict switch
            {
                PairingVerdict.Expired => "the pairing code expired",
                PairingVerdict.LockedOut => "too many failed attempts: start pairing again on the PC",
                PairingVerdict.NoActiveSession => "no pairing in progress on the PC",
                _ => "invalid pairing code",
            };
            await SendJsonAsync(connection, ProtocolMessages.PairResponseFailure(reason), token);
            if (verdict is PairingVerdict.LockedOut or PairingVerdict.Expired)
                PairingProgressChanged?.Invoke(new PairingProgress(PairingProgressKind.Failed, null, reason));
            return false;
        }

        var deviceName = string.IsNullOrWhiteSpace(request.DeviceName) ? request.DeviceId : request.DeviceName;
        var pending = new PendingPairing
        {
            Connection = connection,
            SessionId = request.SessionId,
            DeviceId = request.DeviceId,
            DeviceName = deviceName,
            Secret = RandomNumberGenerator.GetBytes(PairingCrypto.SecretBytes),
        };
        PendingPairing? superseded;
        lock (_pairingLock)
        {
            superseded = _pending;
            _pending = pending;
        }
        if (superseded is not null)
            EndPendingPairing(superseded, "superseded by a newer pairing");

        // This connection now has PendingTimeout (not the short auth deadline) to confirm.
        try
        {
            connection.Cts.CancelAfter(_limits.PendingTimeout + TimeSpan.FromSeconds(5));
        }
        catch (ObjectDisposedException)
        {
        }
        _ = ExpirePendingAfterAsync(pending);

        var proof = PairingCrypto.PairResponseProof(pairingToken, request.SessionId, request.DeviceId, _fingerprint, pending.Secret);
        PairingProgressChanged?.Invoke(new PairingProgress(PairingProgressKind.InProgress, deviceName));
        await SendJsonAsync(connection, ProtocolMessages.PairResponseSuccess(request.DeviceId, pending.Secret, PcName, proof), token);
        return true;
    }

    private async Task<bool> HandlePairConfirmAsync(Connection connection, PairConfirmPayload confirm, CancellationToken token)
    {
        PendingPairing? pending;
        lock (_pairingLock)
        {
            pending = _pending is { } p && ReferenceEquals(p.Connection, connection) ? p : null;
            if (pending is not null)
                _pending = null;
        }
        // Claim it: if it already ended (expired at this instant), there is nothing to confirm.
        if (pending is not null && Interlocked.Exchange(ref pending.Ended, 1) == 1)
            pending = null;
        if (pending is null)
        {
            await SendJsonAsync(connection, ProtocolMessages.PairComplete(false, "no pairing in progress on this connection"), token);
            return false;
        }
        pending.Expiry.Cancel();

        var expected = PairingCrypto.PairConfirmProof(pending.Secret, pending.DeviceId, pending.SessionId);
        if (confirm.DeviceId != pending.DeviceId ||
            !PairingCrypto.ProofMatches(pending.SessionId, confirm.SessionId) ||
            !PairingCrypto.ProofMatches(expected, confirm.Proof))
        {
            const string reason = "the phone's confirmation was invalid";
            PairingProgressChanged?.Invoke(new PairingProgress(PairingProgressKind.Failed, pending.DeviceName, reason));
            await SendJsonAsync(connection, ProtocolMessages.PairComplete(false, reason), token);
            return false;
        }

        // Re-pairing an existing device id replaces its secret: connections that authenticated with
        // the old secret lose authorization first, so there is no moment where they stay authorized
        // after the new secret is active. (If saving then fails they simply reconnect with the old,
        // still valid, secret.)
        CloseSessionsOf(pending.DeviceId, except: connection.Session);
        try
        {
            _trustedDevices.Add(new TrustedDevice(pending.DeviceId, pending.DeviceName, Convert.ToBase64String(pending.Secret), DateTimeOffset.UtcNow)
            {
                ProtocolVersion = 2,
            });
        }
        catch (TrustedDeviceStoreException)
        {
            const string reason = "the PC could not save the new pairing";
            PairingProgressChanged?.Invoke(new PairingProgress(PairingProgressKind.Failed, pending.DeviceName, reason));
            await SendJsonAsync(connection, ProtocolMessages.PairComplete(false, reason), token);
            return false;
        }

        PairingProgressChanged?.Invoke(new PairingProgress(PairingProgressKind.Succeeded, pending.DeviceName));
        await SendJsonAsync(connection, ProtocolMessages.PairComplete(true), token);
        await SendCloseAsync(connection, WebSocketCloseStatus.NormalClosure, PairingEndedCloseReason, token);
        return false;
    }

    private async Task ExpirePendingAfterAsync(PendingPairing pending)
    {
        try
        {
            await Task.Delay(_limits.PendingTimeout, pending.Expiry.Token);
        }
        catch (OperationCanceledException)
        {
            return;
        }
        if (EndPendingPairing(pending, "the phone did not confirm in time"))
        {
            try
            {
                pending.Connection.Cts.Cancel();
            }
            catch (ObjectDisposedException)
            {
            }
        }
    }

    private void AbandonPendingPairing(Connection connection, string reason)
    {
        PendingPairing? pending;
        lock (_pairingLock)
            pending = _pending is { } p && ReferenceEquals(p.Connection, connection) ? p : null;
        if (pending is not null)
            EndPendingPairing(pending, reason);
    }

    // Drops a pending pairing as failed (its secret was never stored). Each pending pairing ends
    // exactly once; returns false if it had already ended (confirmed, expired or abandoned).
    private bool EndPendingPairing(PendingPairing pending, string reason)
    {
        lock (_pairingLock)
        {
            if (ReferenceEquals(_pending, pending))
                _pending = null;
        }
        if (Interlocked.Exchange(ref pending.Ended, 1) == 1)
            return false;
        pending.Expiry.Cancel();
        PairingProgressChanged?.Invoke(new PairingProgress(PairingProgressKind.Failed, pending.DeviceName, reason));
        return true;
    }

    private async Task<bool> HandleAuthenticateAsync(Connection connection, AuthenticatePayload auth, CancellationToken token)
    {
        // The challenge is single use: taken (and cleared) before anything else is checked.
        var serverNonce = connection.ServerNonce;
        connection.ServerNonce = null;

        string? error = null;
        if (serverNonce is null)
        {
            error = ProtocolMessages.AuthErrors.NoChallenge;
        }
        else if (_trustedDevices.IsFaulted)
        {
            error = ProtocolMessages.AuthErrors.StoreUnavailable;
        }
        else if (_trustedDevices.TryGetDevice(auth.DeviceId) is not { } device)
        {
            error = ProtocolMessages.AuthErrors.UnknownDevice;
        }
        else if (device.RequiresRepairing)
        {
            // A protocol v1 credential: kept on disk, but never accepted under v2.
            error = ProtocolMessages.AuthErrors.RepairRequired;
        }
        else
        {
            var secret = Convert.FromBase64String(device.SecretBase64);
            var expected = PairingCrypto.AuthProof(secret, auth.DeviceId, serverNonce, auth.ClientNonce, _fingerprint);
            if (!PairingCrypto.ProofMatches(expected, auth.Proof))
                error = ProtocolMessages.AuthErrors.InvalidProof;
            else if (!_sessions.TryAuthenticate(connection.Session, auth.DeviceId))
                // Revoked between the lookup and here, or this connection is already bound to
                // another device.
                error = ProtocolMessages.AuthErrors.UnknownDevice;
        }

        if (error is null)
        {
            ReleaseUnauthenticatedSlot(connection);
            await SendJsonAsync(connection, ProtocolMessages.AuthResult(true), token);
            return true;
        }

        // A failed AUTHENTICATE ends the connection (the phone reconnects on its own schedule).
        await SendJsonAsync(connection, ProtocolMessages.AuthResult(false, error), token);
        await SendCloseAsync(connection, WebSocketCloseStatus.PolicyViolation, AuthFailedCloseReason, token);
        return false;
    }

    // Phone-initiated unpair: allowed only on an authorized session, for its own device. The
    // result is sent before the session is closed, so the phone learns whether the PC saved it.
    private async Task<bool> HandleUnpairAsync(Connection connection, UnpairPayload unpair, CancellationToken token)
    {
        var session = connection.Session;
        if (session.DeviceId != unpair.DeviceId || !_sessions.IsAuthorized(session))
        {
            await SendJsonAsync(connection, ProtocolMessages.UnpairResult(false, "not authorized"), token);
            return true;
        }

        string? error = null;
        try
        {
            _trustedDevices.Remove(unpair.DeviceId);
        }
        catch (TrustedDeviceStoreException)
        {
            // Blocked in memory (Phase 1.1 pending removal) but still on disk: say so.
            error = "the PC could not save the removal; remove this phone on the PC";
        }

        await SendJsonAsync(connection, ProtocolMessages.UnpairResult(error is null, error), token);
        CloseSessionsOf(unpair.DeviceId);
        TrustedDevicesChanged?.Invoke();
        return true;
    }

    // Idempotent. Frees the unauthenticated slot and disables the pre-auth deadline.
    private void ReleaseUnauthenticatedSlot(Connection connection)
    {
        if (Interlocked.Exchange(ref connection.HoldsUnauthenticatedSlot, 0) == 0)
            return;
        Interlocked.Decrement(ref _unauthenticatedConnections);
        try
        {
            connection.Cts.CancelAfter(Timeout.InfiniteTimeSpan);
        }
        catch (ObjectDisposedException)
        {
        }
    }

    private async Task CloseRevokedAsync(Connection connection)
    {
        try
        {
            using var grace = new CancellationTokenSource(RevocationCloseGrace);
            await SendCloseAsync(connection, WebSocketCloseStatus.PolicyViolation, RevokedCloseReason, grace.Token);
            await connection.Completed.Task.WaitAsync(RevocationCloseGrace);
        }
        catch (Exception)
        {
            // Peer didn't finish the close handshake in time, or the socket was already gone.
        }
        finally
        {
            try
            {
                connection.Cts.Cancel();
            }
            catch (ObjectDisposedException)
            {
            }
        }
    }

    private static Task SendJsonAsync(Connection connection, string json, CancellationToken token) =>
        SendRawAsync(connection, json, token);

    private static async Task SendRawAsync(Connection connection, string json, CancellationToken token)
    {
        if (connection.Socket is not { } socket)
            return;
        var bytes = Encoding.UTF8.GetBytes(json);
        await connection.SendLock.WaitAsync(token);
        try
        {
            await socket.SendAsync(new ArraySegment<byte>(bytes), WebSocketMessageType.Text, true, token);
        }
        finally
        {
            connection.SendLock.Release();
        }
    }

    private static async Task SendCloseAsync(Connection connection, WebSocketCloseStatus status, string reason, CancellationToken token)
    {
        if (connection.Socket is not { } socket)
            return;
        await connection.SendLock.WaitAsync(token);
        try
        {
            if (socket.State is WebSocketState.Open or WebSocketState.CloseReceived)
                await socket.CloseOutputAsync(status, reason, token);
        }
        finally
        {
            connection.SendLock.Release();
        }
    }

    private static async Task<string?> ReadWebSocketKeyAsync(Stream stream, CancellationToken token)
    {
        var headerBytes = new List<byte>();
        var buffer = new byte[1];
        while (headerBytes.Count < 32 * 1024)
        {
            var read = await stream.ReadAsync(buffer.AsMemory(0, 1), token);
            if (read == 0) return null;
            headerBytes.Add(buffer[0]);

            if (headerBytes.Count >= 4 &&
                headerBytes[^4] == '\r' && headerBytes[^3] == '\n' &&
                headerBytes[^2] == '\r' && headerBytes[^1] == '\n')
                break;
        }

        var headerText = Encoding.ASCII.GetString(headerBytes.ToArray());
        foreach (var line in headerText.Split("\r\n"))
        {
            var separatorIndex = line.IndexOf(':');
            if (separatorIndex < 0) continue;

            var name = line[..separatorIndex].Trim();
            if (string.Equals(name, "Sec-WebSocket-Key", StringComparison.OrdinalIgnoreCase))
                return line[(separatorIndex + 1)..].Trim();
        }

        return null;
    }

    private static async Task WriteUpgradeResponseAsync(Stream stream, string secWebSocketKey, CancellationToken token)
    {
        var acceptSource = secWebSocketKey + WebSocketMagicGuid;
        var acceptHash = SHA1.HashData(Encoding.ASCII.GetBytes(acceptSource));
        var acceptKey = Convert.ToBase64String(acceptHash);

        var response =
            "HTTP/1.1 101 Switching Protocols\r\n" +
            "Upgrade: websocket\r\n" +
            "Connection: Upgrade\r\n" +
            $"Sec-WebSocket-Accept: {acceptKey}\r\n\r\n";

        var responseBytes = Encoding.ASCII.GetBytes(response);
        await stream.WriteAsync(responseBytes, token);
    }
}
