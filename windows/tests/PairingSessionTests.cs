using System.Security.Cryptography;
using NotificationBridge.Windows.Security;
using Xunit;

namespace NotificationBridge.Windows.Tests;

public class PairingSessionTests
{
    private static readonly byte[] Fingerprint = SHA256.HashData("pc-certificate"u8.ToArray());
    private const string DeviceId = "device-1";

    private static byte[] Proof(PairingTicket ticket, string deviceId = DeviceId, byte[]? fingerprint = null) =>
        PairingCrypto.PairRequestProof(ticket.Token, ticket.SessionId, deviceId, fingerprint ?? Fingerprint);

    private static PairingVerdict Verify(PairingSession session, PairingTicket ticket, byte[]? proof = null, byte[]? sessionId = null) =>
        session.Verify(sessionId ?? ticket.SessionId, DeviceId, proof ?? Proof(ticket), Fingerprint, out _);

    [Fact]
    public void Start_CreatesARandom16ByteSessionIdAnd32ByteToken()
    {
        var session = new PairingSession();
        var a = session.Start();
        var b = session.Start();

        Assert.Equal(16, a.SessionId.Length);
        Assert.Equal(32, a.Token.Length);
        Assert.NotEqual(a.SessionId, b.SessionId);
        Assert.NotEqual(a.Token, b.Token);
    }

    [Fact]
    public void ValidProof_IsAccepted_AndReturnsTheToken()
    {
        var session = new PairingSession();
        var ticket = session.Start();

        var verdict = session.Verify(ticket.SessionId, DeviceId, Proof(ticket), Fingerprint, out var token);

        Assert.Equal(PairingVerdict.Accepted, verdict);
        Assert.Equal(ticket.Token, token);
    }

    [Fact]
    public void ProofWithTheWrongToken_IsRejected()
    {
        var session = new PairingSession();
        var ticket = session.Start();
        var forged = PairingCrypto.PairRequestProof(new byte[32], ticket.SessionId, DeviceId, Fingerprint);

        Assert.Equal(PairingVerdict.InvalidProof, Verify(session, ticket, forged));
        Assert.True(session.IsActive);
    }

    // A phone that pinned a different certificate (e.g. a man in the middle's) computed its proof
    // over that certificate's fingerprint, which the PC's own fingerprint won't match.
    [Fact]
    public void ProofOverAnotherCertificatesFingerprint_IsRejected()
    {
        var session = new PairingSession();
        var ticket = session.Start();
        var proofForOtherCert = Proof(ticket, fingerprint: SHA256.HashData("attacker-cert"u8.ToArray()));

        Assert.Equal(PairingVerdict.InvalidProof, Verify(session, ticket, proofForOtherCert));
    }

    [Fact]
    public void ProofForAnotherDeviceId_IsRejected()
    {
        var session = new PairingSession();
        var ticket = session.Start();

        Assert.Equal(PairingVerdict.InvalidProof, Verify(session, ticket, Proof(ticket, deviceId: "someone-else")));
    }

    [Fact]
    public void WrongSessionId_IsRejected()
    {
        var session = new PairingSession();
        var ticket = session.Start();

        Assert.Equal(PairingVerdict.WrongSession, Verify(session, ticket, sessionId: new byte[16]));
        Assert.Equal(PairingVerdict.WrongSession, Verify(session, ticket, sessionId: new byte[3]));
    }

    [Fact]
    public void Token_IsSingleUse()
    {
        var session = new PairingSession();
        var ticket = session.Start();

        Assert.Equal(PairingVerdict.Accepted, Verify(session, ticket));

        Assert.False(session.IsActive);
        Assert.Equal(PairingVerdict.NoActiveSession, Verify(session, ticket));
    }

    [Fact]
    public void FailedAttempts_DoNotConsumeTheSession()
    {
        var session = new PairingSession();
        var ticket = session.Start();

        for (var i = 0; i < PairingSession.MaxFailedAttempts - 1; i++)
            Assert.NotEqual(PairingVerdict.Accepted, Verify(session, ticket, new byte[32]));

        Assert.Equal(PairingVerdict.Accepted, Verify(session, ticket));
    }

    [Fact]
    public void FiveFailedAttempts_DiscardTheSession()
    {
        var session = new PairingSession();
        var ticket = session.Start();

        for (var i = 0; i < 4; i++)
            Assert.Equal(PairingVerdict.InvalidProof, Verify(session, ticket, new byte[32]));
        Assert.Equal(PairingVerdict.LockedOut, Verify(session, ticket, new byte[32]));

        // Even the right proof no longer works: an attacker cannot keep guessing within one window.
        Assert.False(session.IsActive);
        Assert.Equal(PairingVerdict.NoActiveSession, Verify(session, ticket));
    }

    [Fact]
    public void WrongSessionIds_CountTowardsTheLimit()
    {
        var session = new PairingSession();
        var ticket = session.Start();

        for (var i = 0; i < 4; i++)
            Verify(session, ticket, sessionId: new byte[16]);

        Assert.Equal(PairingVerdict.LockedOut, Verify(session, ticket, sessionId: new byte[16]));
        Assert.False(session.IsActive);
    }

    [Fact]
    public void StartingANewSession_InvalidatesThePreviousOne()
    {
        var session = new PairingSession();
        var first = session.Start();
        var second = session.Start();

        Assert.Equal(PairingVerdict.WrongSession, Verify(session, first));
        Assert.Equal(PairingVerdict.Accepted, Verify(session, second));
    }

    [Fact]
    public void Start_ResetsTheFailedAttemptCount()
    {
        var session = new PairingSession();
        var old = session.Start();
        for (var i = 0; i < 5; i++)
            Verify(session, old, new byte[32]);

        var fresh = session.Start();

        Assert.Equal(PairingVerdict.Accepted, Verify(session, fresh));
    }

    [Fact]
    public void Stop_InvalidatesTheSession()
    {
        var session = new PairingSession();
        var ticket = session.Start();

        session.Stop();

        Assert.Equal(PairingVerdict.NoActiveSession, Verify(session, ticket));
    }

    [Fact]
    public void Session_IsStillValidJustBeforeTheWindowEnds()
    {
        var clock = new ManualTimeProvider(DateTimeOffset.UnixEpoch);
        var session = new PairingSession(clock);
        var ticket = session.Start();

        clock.Advance(PairingSession.PairingWindow - TimeSpan.FromMilliseconds(1));

        Assert.True(session.IsActive);
        Assert.Equal(PairingVerdict.Accepted, Verify(session, ticket));
    }

    [Fact]
    public void Session_IsRejectedOnceTheWindowEnds()
    {
        var clock = new ManualTimeProvider(DateTimeOffset.UnixEpoch);
        var session = new PairingSession(clock);
        var ticket = session.Start();

        clock.Advance(PairingSession.PairingWindow);

        Assert.False(session.IsActive);
        Assert.Equal(PairingVerdict.Expired, Verify(session, ticket));
        Assert.Equal(PairingVerdict.NoActiveSession, Verify(session, ticket));
    }

    [Fact]
    public void ExpiresAt_IsTheStartTimePlusTwoMinutes()
    {
        var start = new DateTimeOffset(2026, 1, 1, 12, 0, 0, TimeSpan.Zero);
        var session = new PairingSession(new ManualTimeProvider(start));

        var ticket = session.Start();

        Assert.Equal(start + TimeSpan.FromSeconds(120), ticket.ExpiresAt);
        Assert.Equal(ticket.ExpiresAt, session.ExpiresAt);
    }
}
