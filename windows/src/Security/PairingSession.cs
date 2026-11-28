using System.Security.Cryptography;

namespace NotificationBridge.Windows.Security;

// What the PC shows in its QR code for one pairing attempt. The token is authorization material:
// anyone who obtains the QR code while it is valid can attempt to pair.
public sealed record PairingTicket(byte[] SessionId, byte[] Token, DateTimeOffset ExpiresAt);

public enum PairingVerdict { Accepted, NoActiveSession, Expired, WrongSession, InvalidProof, LockedOut }

// Protocol v2 pairing window (ADR-012): a fresh 16-byte session id and 32-byte single-use token,
// valid for 2 minutes, carried to the phone by QR code. Only one session exists at a time: Start()
// replaces any previous one. The session is consumed only by a proof that verifies; after
// MaxFailedAttempts failures (wrong session id or wrong proof) it is discarded.
public sealed class PairingSession
{
    public static readonly TimeSpan PairingWindow = TimeSpan.FromMinutes(2);
    public const int MaxFailedAttempts = 5;

    // Verify runs on network threads while Start/Stop/IsActive are called from the UI thread.
    private readonly object _lock = new();
    private readonly TimeProvider _time;
    private PairingTicket? _ticket;
    private int _failedAttempts;

    public PairingSession() : this(TimeProvider.System)
    {
    }

    // Lets tests control the clock so window expiry can be checked deterministically.
    public PairingSession(TimeProvider time)
    {
        _time = time;
    }

    public bool IsActive
    {
        get { lock (_lock) return IsActiveLocked(); }
    }

    public DateTimeOffset? ExpiresAt
    {
        get { lock (_lock) return _ticket?.ExpiresAt; }
    }

    public PairingTicket Start()
    {
        lock (_lock)
        {
            _ticket = new PairingTicket(
                RandomNumberGenerator.GetBytes(PairingCrypto.SessionIdBytes),
                RandomNumberGenerator.GetBytes(PairingCrypto.TokenBytes),
                _time.GetUtcNow().Add(PairingWindow));
            _failedAttempts = 0;
            return Copy(_ticket);
        }
    }

    public void Stop()
    {
        lock (_lock) _ticket = null;
    }

    // Checks a PAIR_REQUEST. On Accepted the session is consumed (single use) and the token is
    // returned so the caller can prove its response; on any other verdict token is null.
    public PairingVerdict Verify(byte[] sessionId, string deviceId, byte[] proof, byte[] fingerprint, out byte[]? token)
    {
        token = null;
        lock (_lock)
        {
            if (_ticket is null)
                return PairingVerdict.NoActiveSession;
            if (_time.GetUtcNow() >= _ticket.ExpiresAt)
            {
                _ticket = null;
                return PairingVerdict.Expired;
            }

            if (!PairingCrypto.ProofMatches(_ticket.SessionId, sessionId))
                return CountFailure(PairingVerdict.WrongSession);

            var expected = PairingCrypto.PairRequestProof(_ticket.Token, _ticket.SessionId, deviceId, fingerprint);
            if (!PairingCrypto.ProofMatches(expected, proof))
                return CountFailure(PairingVerdict.InvalidProof);

            token = (byte[])_ticket.Token.Clone();
            _ticket = null;
            return PairingVerdict.Accepted;
        }
    }

    private bool IsActiveLocked() => _ticket is not null && _time.GetUtcNow() < _ticket.ExpiresAt;

    private PairingVerdict CountFailure(PairingVerdict verdict)
    {
        if (++_failedAttempts < MaxFailedAttempts)
            return verdict;
        _ticket = null;
        return PairingVerdict.LockedOut;
    }

    private static PairingTicket Copy(PairingTicket t) =>
        new((byte[])t.SessionId.Clone(), (byte[])t.Token.Clone(), t.ExpiresAt);
}
