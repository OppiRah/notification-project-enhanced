using System.Net.WebSockets;
using NotificationBridge.Windows.Protocol;
using NotificationBridge.Windows.Transport;
using Xunit;

namespace NotificationBridge.Windows.Tests;

// End-to-end session security over real TLS against a real receiver: authentication is per
// connection, every protected message is authorized against current state, and revocation reaches
// live connections.
public class ReceiverSessionTests : IDisposable
{
    private readonly ReceiverHarness _harness = new();
    private readonly CancellationTokenSource _cts = new(ReceiverHarness.Timeout);

    public void Dispose()
    {
        _cts.Dispose();
        _harness.Dispose();
    }

    private CancellationToken Token => _cts.Token;

    [Fact]
    public async Task NewConnection_StartsUnauthenticated_AndCannotSubmitNotifications()
    {
        var secret = _harness.AddDevice("phone-a");
        using var client = await _harness.ConnectAsync(Token);
        await ReceiverHarness.WaitUntilAsync(() => _harness.Receiver.Sessions.Count == 1, Token);
        Assert.Equal(1, _harness.Receiver.UnauthenticatedConnectionCount);
        Assert.Equal(0, _harness.Receiver.Sessions.AuthenticatedCount("phone-a"));

        // Sent before AUTHENTICATE on the same connection: must be dropped. Messages on one
        // connection are processed in order, so once "after" arrives, "before" was already handled.
        await ReceiverHarness.SendNotificationAsync(client, "before", Token);
        Assert.True((await _harness.AuthenticateAsync(client, "phone-a", secret, Token)).Success);
        await ReceiverHarness.SendNotificationAsync(client, "after", Token);

        await ReceiverHarness.WaitUntilAsync(() => _harness.Delivered.Count >= 1, Token);
        var delivered = Assert.Single(_harness.Delivered);
        Assert.Contains("\"after\"", delivered.RawJson);
        Assert.Equal("phone-a", delivered.DeviceId);
    }

    [Fact]
    public async Task ValidDevice_Authenticates_AndReleasesItsUnauthenticatedSlot()
    {
        var secret = _harness.AddDevice("phone-a");
        using var client = await _harness.ConnectAsync(Token);

        var (success, error) = await _harness.AuthenticateAsync(client, "phone-a", secret, Token);

        Assert.True(success);
        Assert.Null(error);
        Assert.Equal(1, _harness.Receiver.Sessions.AuthenticatedCount("phone-a"));
        Assert.Equal(0, _harness.Receiver.UnauthenticatedConnectionCount);
    }

    [Fact]
    public async Task UnknownDevice_CannotAuthenticate_AndIsDisconnected()
    {
        using var client = await _harness.ConnectAsync(Token);

        var (success, error) = await _harness.AuthenticateAsync(client, "never-paired", new byte[32], Token);

        Assert.False(success);
        Assert.Equal(ProtocolMessages.AuthErrors.UnknownDevice, error);
        var (status, reason) = await ReceiverHarness.ReceiveCloseAsync(client, Token);
        Assert.Equal(WebSocketCloseStatus.PolicyViolation, status);
        Assert.Equal(LocalWebSocketReceiver.AuthFailedCloseReason, reason);
    }

    [Fact]
    public async Task WrongSecret_IsRejectedAsInvalidProof()
    {
        _harness.AddDevice("phone-a");
        using var client = await _harness.ConnectAsync(Token);

        var (success, error) = await _harness.AuthenticateAsync(client, "phone-a", new byte[32], Token);

        Assert.False(success);
        Assert.Equal(ProtocolMessages.AuthErrors.InvalidProof, error);
    }

    // A valid answer to one connection's challenge is useless on another connection: each
    // connection gets its own nonce, so a captured AUTHENTICATE can't be replayed.
    [Fact]
    public async Task AnswerToAnotherConnectionsChallenge_IsRejected()
    {
        var secret = _harness.AddDevice("phone-a");
        using var first = await _harness.ConnectAsync(Token);
        using var second = await _harness.ConnectAsync(Token);
        Assert.NotEqual(ReceiverHarness.ServerNonce(first), ReceiverHarness.ServerNonce(second));

        var (success, error) = await _harness.AuthenticateAsync(second, "phone-a", secret, Token,
            serverNonce: ReceiverHarness.ServerNonce(first));

        Assert.False(success);
        Assert.Equal(ProtocolMessages.AuthErrors.InvalidProof, error);
        Assert.Equal(0, _harness.Receiver.Sessions.AuthenticatedCount("phone-a"));
    }

    // The challenge is single use: a second AUTHENTICATE on the same connection fails even with a
    // correct proof for the original nonce.
    [Fact]
    public async Task AChallengeCannotBeAnsweredTwice()
    {
        var secret = _harness.AddDevice("phone-a");
        var other = _harness.AddDevice("phone-b");
        using var client = await _harness.ConnectAsync(Token);
        Assert.False((await _harness.AuthenticateAsync(client, "phone-b", new byte[32], Token)).Success);

        // The server closed this connection after the failure; reconnecting gets a new challenge,
        // and reusing the old one is rejected.
        var oldNonce = ReceiverHarness.ServerNonce(client);
        using var again = await _harness.ConnectAsync(Token);
        var (success, error) = await _harness.AuthenticateAsync(again, "phone-a", secret, Token, serverNonce: oldNonce);

        Assert.False(success);
        Assert.Equal(ProtocolMessages.AuthErrors.InvalidProof, error);
    }

    [Fact]
    public async Task SecondAuthenticateOnAnAuthenticatedConnection_HasNoChallenge()
    {
        var secret = _harness.AddDevice("phone-a");
        using var client = await _harness.ConnectAsync(Token);
        Assert.True((await _harness.AuthenticateAsync(client, "phone-a", secret, Token)).Success);

        var (success, error) = await _harness.AuthenticateAsync(client, "phone-a", secret, Token);

        Assert.False(success);
        Assert.Equal(ProtocolMessages.AuthErrors.NoChallenge, error);
    }

    // Protocol v1 credentials are kept on disk but never accepted under v2, even with a correct
    // v2 proof computed from the old secret.
    [Fact]
    public async Task V1Credential_CannotAuthenticateUnderV2()
    {
        var oldSecret = _harness.AddV1Device("phone-v1");
        using var client = await _harness.ConnectAsync(Token);

        var (success, error) = await _harness.AuthenticateAsync(client, "phone-v1", oldSecret, Token);

        Assert.False(success);
        Assert.Equal(ProtocolMessages.AuthErrors.RepairRequired, error);
        Assert.True(new NotificationBridge.Windows.Security.TrustedDeviceStore(_harness.StorePath, NotificationBridge.Windows.Security.UnprotectedForTesting.Instance).IsTrusted("phone-v1"));
    }

    // A phone still speaking protocol v1 gets a v1-format failure telling it to re-pair, then a
    // 1008 close; nothing it sends is processed.
    [Fact]
    public async Task V1Message_IsAnsweredWithRepair_AndClosed()
    {
        _harness.AddV1Device("phone-v1");
        using var client = await _harness.ConnectAsync(Token);
        var v1Authenticate = System.Text.Json.JsonSerializer.Serialize(new
        {
            protocolVersion = 1,
            messageType = "AUTHENTICATE",
            messageId = "m1",
            timestamp = DateTimeOffset.UtcNow.ToString("O"),
            payload = new { deviceId = "phone-v1", nonce = "n", timestamp = DateTimeOffset.UtcNow.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'"), proof = "AAAA" },
        });

        await ReceiverHarness.SendAsync(client, v1Authenticate, Token);

        var reply = await ReceiverHarness.ReceiveTextAsync(client, Token);
        Assert.Contains("\"protocolVersion\":1", reply);
        Assert.Contains("\"success\":false", reply);
        var (status, reason) = await ReceiverHarness.ReceiveCloseAsync(client, Token);
        Assert.Equal(WebSocketCloseStatus.PolicyViolation, status);
        Assert.Equal(LocalWebSocketReceiver.UnsupportedVersionCloseReason, reason);
        Assert.Equal(0, _harness.Receiver.Sessions.AuthenticatedCount("phone-v1"));
    }

    [Fact]
    public async Task RevokingADevice_ClosesItsActiveSession_AndStopsDelivery()
    {
        var secret = _harness.AddDevice("phone-a");
        using var client = await _harness.ConnectAsync(Token);
        Assert.True((await _harness.AuthenticateAsync(client, "phone-a", secret, Token)).Success);
        await ReceiverHarness.SendNotificationAsync(client, "first", Token);
        await ReceiverHarness.WaitUntilAsync(() => _harness.Delivered.Count == 1, Token);
        var earlier = _harness.Delivered[0];
        Assert.True(earlier.IsStillAuthorized());

        _harness.Receiver.RevokeDevice("phone-a");

        // Effective immediately, before the socket is even closed.
        Assert.False(earlier.IsStillAuthorized());
        Assert.False(_harness.Store.IsTrusted("phone-a"));
        Assert.Equal(0, _harness.Receiver.Sessions.AuthenticatedCount("phone-a"));

        var (status, reason) = await ReceiverHarness.ReceiveCloseAsync(client, Token);
        Assert.Equal(WebSocketCloseStatus.PolicyViolation, status);
        Assert.Equal(LocalWebSocketReceiver.RevokedCloseReason, reason);
        await ReceiverHarness.WaitUntilAsync(() => _harness.Receiver.Sessions.Count == 0, Token);
        Assert.Single(_harness.Delivered);
    }

    [Fact]
    public async Task RevokedDevice_CannotReconnectWithItsOldSecret()
    {
        var secret = _harness.AddDevice("phone-a");
        _harness.Receiver.RevokeDevice("phone-a");

        using var client = await _harness.ConnectAsync(Token);
        var (success, error) = await _harness.AuthenticateAsync(client, "phone-a", secret, Token);

        Assert.False(success);
        Assert.Equal(ProtocolMessages.AuthErrors.UnknownDevice, error);
        Assert.False(new NotificationBridge.Windows.Security.TrustedDeviceStore(_harness.StorePath, NotificationBridge.Windows.Security.UnprotectedForTesting.Instance).IsTrusted("phone-a"));
    }

    // A message the receiver has already accepted while revocation happens must not be processable
    // afterwards: the consumer's IsStillAuthorized() check (done by MainWindow on the UI thread)
    // must return false for every check made after RevokeDevice returned.
    [Fact]
    public async Task MessagesRacingWithRevocation_CannotBeProcessedAfterRevocation()
    {
        var secret = _harness.AddDevice("phone-a");
        var revokeReturned = 0;
        var violations = 0;
        var firstHandled = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var releaseFirst = new ManualResetEventSlim(false);
        _harness.OnAuthorized = message =>
        {
            if (firstHandled.TrySetResult())
                releaseFirst.Wait(ReceiverHarness.Timeout); // processing still in progress during revoke
            var revokedBeforeCheck = Volatile.Read(ref revokeReturned) == 1;
            if (message.IsStillAuthorized() && revokedBeforeCheck)
                Interlocked.Increment(ref violations);
        };

        using var client = await _harness.ConnectAsync(Token);
        Assert.True((await _harness.AuthenticateAsync(client, "phone-a", secret, Token)).Success);
        var sender = Task.Run(async () =>
        {
            try
            {
                for (var i = 0; i < 200; i++)
                    await ReceiverHarness.SendNotificationAsync(client, $"m{i}", Token);
            }
            catch (Exception)
            {
                // The server closes the connection once revoked.
            }
        });

        await firstHandled.Task.WaitAsync(Token);
        _harness.Receiver.RevokeDevice("phone-a");
        Volatile.Write(ref revokeReturned, 1);
        releaseFirst.Set();
        await sender;
        await ReceiverHarness.WaitUntilAsync(() => _harness.Receiver.Sessions.Count == 0, Token);

        Assert.Equal(0, violations);
        Assert.All(_harness.Delivered, m => Assert.False(m.IsStillAuthorized()));
    }

    [Fact]
    public async Task Devices_DoNotShareAuthorization()
    {
        var secretA = _harness.AddDevice("phone-a");
        var secretB = _harness.AddDevice("phone-b");
        using var a = await _harness.ConnectAsync(Token);
        using var b = await _harness.ConnectAsync(Token);
        Assert.True((await _harness.AuthenticateAsync(a, "phone-a", secretA, Token)).Success);
        Assert.True((await _harness.AuthenticateAsync(b, "phone-b", secretB, Token)).Success);

        _harness.Receiver.RevokeDevice("phone-a");
        await ReceiverHarness.ReceiveCloseAsync(a, Token);
        await ReceiverHarness.SendNotificationAsync(b, "from-b", Token);

        await ReceiverHarness.WaitUntilAsync(() => _harness.Delivered.Count == 1, Token);
        Assert.Equal("phone-b", _harness.Delivered[0].DeviceId);
        Assert.True(_harness.Delivered[0].IsStillAuthorized());
        Assert.Equal(1, _harness.Receiver.Sessions.AuthenticatedCount("phone-b"));
    }

    [Fact]
    public async Task AnAuthenticatedConnection_CannotSwitchToAnotherDevice()
    {
        var secretA = _harness.AddDevice("phone-a");
        var secretB = _harness.AddDevice("phone-b");
        using var client = await _harness.ConnectAsync(Token);
        Assert.True((await _harness.AuthenticateAsync(client, "phone-a", secretA, Token)).Success);

        var (success, _) = await _harness.AuthenticateAsync(client, "phone-b", secretB, Token);

        Assert.False(success);
        var (status, _) = await ReceiverHarness.ReceiveCloseAsync(client, Token);
        Assert.Equal(WebSocketCloseStatus.PolicyViolation, status);
        Assert.Equal(0, _harness.Receiver.Sessions.AuthenticatedCount("phone-b"));
    }

    [Fact]
    public async Task MultipleConnectionsOfOneDevice_AreAllRevoked()
    {
        var secret = _harness.AddDevice("phone-a");
        using var first = await _harness.ConnectAsync(Token);
        using var second = await _harness.ConnectAsync(Token);
        Assert.True((await _harness.AuthenticateAsync(first, "phone-a", secret, Token)).Success);
        Assert.True((await _harness.AuthenticateAsync(second, "phone-a", secret, Token)).Success);
        Assert.Equal(2, _harness.Receiver.Sessions.AuthenticatedCount("phone-a"));

        _harness.Receiver.RevokeDevice("phone-a");

        Assert.Equal(LocalWebSocketReceiver.RevokedCloseReason, (await ReceiverHarness.ReceiveCloseAsync(first, Token)).Reason);
        Assert.Equal(LocalWebSocketReceiver.RevokedCloseReason, (await ReceiverHarness.ReceiveCloseAsync(second, Token)).Reason);
    }

    [Fact]
    public async Task RePairingADeviceId_RevokesSessionsUsingItsOldSecret()
    {
        var oldSecret = _harness.AddDevice("phone-a");
        using var oldConnection = await _harness.ConnectAsync(Token);
        Assert.True((await _harness.AuthenticateAsync(oldConnection, "phone-a", oldSecret, Token)).Success);

        var newSecret = await _harness.PairAsync(_harness.Pairing.Start(), "phone-a", Token);

        Assert.Equal(LocalWebSocketReceiver.RevokedCloseReason, (await ReceiverHarness.ReceiveCloseAsync(oldConnection, Token)).Reason);
        using var stale = await _harness.ConnectAsync(Token);
        Assert.Equal(ProtocolMessages.AuthErrors.InvalidProof, (await _harness.AuthenticateAsync(stale, "phone-a", oldSecret, Token)).Error);
        using var fresh = await _harness.ConnectAsync(Token);
        Assert.True((await _harness.AuthenticateAsync(fresh, "phone-a", newSecret, Token)).Success);
    }

    [Fact]
    public async Task Disconnect_RemovesTheSessionRegistration()
    {
        var secret = _harness.AddDevice("phone-a");
        var client = await _harness.ConnectAsync(Token);
        Assert.True((await _harness.AuthenticateAsync(client, "phone-a", secret, Token)).Success);

        await client.CloseAsync(WebSocketCloseStatus.NormalClosure, "bye", Token);
        client.Dispose();

        await ReceiverHarness.WaitUntilAsync(() => _harness.Receiver.Sessions.Count == 0, Token);
        Assert.Equal(0, _harness.Receiver.Sessions.AuthenticatedCount("phone-a"));
        Assert.Equal(0, _harness.Receiver.UnauthenticatedConnectionCount);
    }
}

public class ReceiverStoreFaultTests
{
    [Fact]
    public async Task CorruptStore_FailsAuthenticationClosed_AndIsLeftUnchanged()
    {
        const string corrupt = "{ not valid json";
        using var harness = new ReceiverHarness(prepareStoreFile: path => File.WriteAllText(path, corrupt));
        using var cts = new CancellationTokenSource(ReceiverHarness.Timeout);
        using var client = await harness.ConnectAsync(cts.Token);

        var (success, error) = await harness.AuthenticateAsync(client, "phone-a", new byte[32], cts.Token);

        Assert.False(success);
        Assert.Equal(ProtocolMessages.AuthErrors.StoreUnavailable, error);
        Assert.Equal(corrupt, File.ReadAllText(harness.StorePath));
    }

    [Fact]
    public async Task CorruptStore_RefusesPairing_AndIsLeftUnchanged()
    {
        const string corrupt = "{ not valid json";
        using var harness = new ReceiverHarness(prepareStoreFile: path => File.WriteAllText(path, corrupt));
        using var cts = new CancellationTokenSource(ReceiverHarness.Timeout);
        var ticket = harness.Pairing.Start();
        using var client = await harness.ConnectAsync(cts.Token);

        await harness.SendPairRequestAsync(client, ticket, "phone-a", cts.Token);

        Assert.False((await harness.ReadPairResponseAsync(client, ticket, "phone-a", cts.Token)).Success);
        Assert.Equal(corrupt, File.ReadAllText(harness.StorePath));
        Assert.True(harness.Pairing.IsActive, "a refused request must not consume the pairing session");
    }
}

public class ReceiverLimitTests
{
    [Fact]
    public async Task UnauthenticatedConnection_IsClosedAfterTheTimeout()
    {
        using var harness = new ReceiverHarness(new ReceiverLimits(TimeSpan.FromMilliseconds(500), 8));
        using var cts = new CancellationTokenSource(ReceiverHarness.Timeout);
        using var client = await harness.ConnectAsync(cts.Token);

        // The server aborts the connection; the client sees it end (no reply ever arrives).
        await ReceiverHarness.ReceiveCloseAsync(client, cts.Token);

        Assert.False(cts.IsCancellationRequested);
        await ReceiverHarness.WaitUntilAsync(() => harness.Receiver.Sessions.Count == 0, cts.Token);
        Assert.Equal(0, harness.Receiver.UnauthenticatedConnectionCount);
    }

    [Fact]
    public async Task ConnectionThatNeverStartsTls_IsClosedAfterTheTimeout()
    {
        using var harness = new ReceiverHarness(new ReceiverLimits(TimeSpan.FromMilliseconds(500), 8));
        using var cts = new CancellationTokenSource(ReceiverHarness.Timeout);
        using var tcp = await harness.ConnectRawTcpAsync(cts.Token);

        var read = await tcp.GetStream().ReadAsync(new byte[1], cts.Token);

        Assert.Equal(0, read);
        await ReceiverHarness.WaitUntilAsync(() => harness.Receiver.UnauthenticatedConnectionCount == 0, cts.Token);
    }

    [Fact]
    public async Task AuthenticatedConnection_OutlivesTheTimeout()
    {
        using var harness = new ReceiverHarness(new ReceiverLimits(TimeSpan.FromMilliseconds(500), 8));
        using var cts = new CancellationTokenSource(ReceiverHarness.Timeout);
        var secret = harness.AddDevice("phone-a");
        using var client = await harness.ConnectAsync(cts.Token);
        Assert.True((await harness.AuthenticateAsync(client, "phone-a", secret, cts.Token)).Success);

        await Task.Delay(TimeSpan.FromMilliseconds(1500), cts.Token);
        await ReceiverHarness.SendNotificationAsync(client, "still-here", cts.Token);

        await ReceiverHarness.WaitUntilAsync(() => harness.Delivered.Count == 1, cts.Token);
        Assert.Equal(WebSocketState.Open, client.State);
    }

    [Fact]
    public async Task UnauthenticatedConnectionsOverTheLimit_AreRefused()
    {
        using var harness = new ReceiverHarness(new ReceiverLimits(TimeSpan.FromSeconds(30), 2));
        using var cts = new CancellationTokenSource(ReceiverHarness.Timeout);
        using var first = await harness.ConnectRawTcpAsync(cts.Token);
        using var second = await harness.ConnectRawTcpAsync(cts.Token);
        await ReceiverHarness.WaitUntilAsync(() => harness.Receiver.UnauthenticatedConnectionCount == 2, cts.Token);

        using var third = await harness.ConnectRawTcpAsync(cts.Token);
        Assert.Equal(0, await third.GetStream().ReadAsync(new byte[1], cts.Token));
        Assert.Equal(2, harness.Receiver.UnauthenticatedConnectionCount);

        // Closing one frees its slot for a new connection.
        first.Dispose();
        await ReceiverHarness.WaitUntilAsync(() => harness.Receiver.UnauthenticatedConnectionCount == 1, cts.Token);
        using var fourth = await harness.ConnectRawTcpAsync(cts.Token);
        await ReceiverHarness.WaitUntilAsync(() => harness.Receiver.UnauthenticatedConnectionCount == 2, cts.Token);
    }

    [Fact]
    public async Task AuthenticatedConnections_DoNotCountAgainstTheLimit()
    {
        using var harness = new ReceiverHarness(new ReceiverLimits(TimeSpan.FromSeconds(30), 1));
        using var cts = new CancellationTokenSource(ReceiverHarness.Timeout);
        var secret = harness.AddDevice("phone-a");
        using var authenticated = await harness.ConnectAsync(cts.Token);
        Assert.True((await harness.AuthenticateAsync(authenticated, "phone-a", secret, cts.Token)).Success);

        using var next = await harness.ConnectAsync(cts.Token);
        Assert.True((await harness.AuthenticateAsync(next, "phone-a", secret, cts.Token)).Success);
    }
}
