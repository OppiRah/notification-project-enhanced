using NotificationBridge.Windows.Security;

namespace NotificationBridge.Windows.Transport;

// One per accepted connection. Starts unauthenticated; DeviceId is set only by
// SessionRegistry.TryAuthenticate. All state changes happen under the registry's lock.
public sealed class ReceiverSession
{
    internal ReceiverSession(long id) => Id = id;

    public long Id { get; }

    // The device this connection authenticated as, or null if it has not authenticated.
    public string? DeviceId { get; internal set; }

    public bool IsRevoked { get; internal set; }

    public bool IsClosed { get; internal set; }

    public bool IsAuthenticated => DeviceId is not null;
}

// Tracks which device each live connection authenticated as, so that authorization can be checked
// against current state for every protected message and revoking a device reaches its connections.
//
// Authorization for a session = registered, not closed, not revoked, authenticated as a device, and
// that device is still in the trusted-device store. Revocation (RevokeDevice in the receiver)
// removes the device from the store first and then marks its sessions revoked under this lock, and
// TryAuthenticate re-checks the store under the same lock, so a connection that is authenticating
// while its device is revoked can never end up authorized.
//
// Lock order: this registry's lock, then the store's lock. The store never calls back into here.
public sealed class SessionRegistry
{
    private readonly object _lock = new();
    private readonly TrustedDeviceStore _trustedDevices;
    private readonly Dictionary<long, ReceiverSession> _sessions = new();
    private long _nextId;

    public SessionRegistry(TrustedDeviceStore trustedDevices)
    {
        _trustedDevices = trustedDevices;
    }

    public ReceiverSession Register()
    {
        lock (_lock)
        {
            var session = new ReceiverSession(++_nextId);
            _sessions.Add(session.Id, session);
            return session;
        }
    }

    public void Unregister(ReceiverSession session)
    {
        lock (_lock)
        {
            session.IsClosed = true;
            _sessions.Remove(session.Id);
        }
    }

    // Binds the session to deviceId. The caller must already have verified the device's proof.
    // Fails if the session is closed or revoked, is already bound to a different device, or the
    // device is no longer trusted.
    public bool TryAuthenticate(ReceiverSession session, string deviceId)
    {
        lock (_lock)
        {
            if (session.IsClosed || session.IsRevoked)
                return false;
            if (session.DeviceId is not null && session.DeviceId != deviceId)
                return false;
            if (!_trustedDevices.IsTrusted(deviceId))
                return false;

            session.DeviceId = deviceId;
            return true;
        }
    }

    public bool IsAuthorized(ReceiverSession session)
    {
        lock (_lock)
        {
            return !session.IsClosed && !session.IsRevoked && session.DeviceId is { } deviceId &&
                   _sessions.ContainsKey(session.Id) && _trustedDevices.IsTrusted(deviceId);
        }
    }

    // Marks every live session authenticated as deviceId (optionally except one) as revoked and
    // returns them so the caller can close their sockets. After this returns, IsAuthorized is false
    // for all of them.
    public IReadOnlyList<ReceiverSession> RevokeSessions(string deviceId, ReceiverSession? except = null)
    {
        lock (_lock)
        {
            var revoked = _sessions.Values
                .Where(s => s.DeviceId == deviceId && !ReferenceEquals(s, except) && !s.IsRevoked)
                .ToList();
            foreach (var session in revoked)
                session.IsRevoked = true;
            return revoked;
        }
    }

    public int Count
    {
        get { lock (_lock) return _sessions.Count; }
    }

    public int AuthenticatedCount(string deviceId)
    {
        lock (_lock) return _sessions.Values.Count(s => s.DeviceId == deviceId && !s.IsRevoked);
    }
}
