using System.IO;
using System.Net.Security;
using System.Net.WebSockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using NotificationBridge.Windows.Protocol;
using NotificationBridge.Windows.Security;
using NotificationBridge.Windows.Transport;
using NotificationBridge.Windows.UI;
using Xunit;

namespace NotificationBridge.Windows.Tests;

// Exact byte encoding of the v2 proofs. The expected values were computed independently (a
// separate PowerShell implementation of the documented encoding) and the same vectors are checked
// by the Android tests (ProtocolV2CryptoTest), so both sides provably agree.
public class PairingCryptoTests
{
    private static byte[] Fill(int length, int start) => Enumerable.Range(0, length).Select(i => (byte)((start + i) % 256)).ToArray();

    private static readonly byte[] Token = Fill(32, 1);
    private static readonly byte[] SessionId = Fill(16, 101);
    private static readonly byte[] Fingerprint = Fill(32, 201);
    private static readonly byte[] Secret = Fill(32, 51);
    private static readonly byte[] ServerNonce = Fill(32, 150);
    private static readonly byte[] ClientNonce = Fill(32, 180);

    [Fact]
    public void Encoding_IsLengthPrefixedBigEndian()
    {
        Assert.Equal("0000000241420000000201020000000103",
            Convert.ToHexString(PairingCrypto.Encode("AB", [1, 2], [3])).ToLowerInvariant());
    }

    [Fact]
    public void Encoding_IsUnambiguous()
    {
        Assert.NotEqual(PairingCrypto.Encode("L", [1, 2], [3]), PairingCrypto.Encode("L", [1], [2, 3]));
        Assert.NotEqual(PairingCrypto.Encode("L", [1]), PairingCrypto.Encode("L1"));
    }

    [Fact]
    public void Proofs_MatchTheCrossPlatformVectors()
    {
        static string Hex(byte[] b) => Convert.ToHexString(b).ToLowerInvariant();

        Assert.Equal("2ab6b4e093ecdcd92e0d5bde8d335e3d660a53131e232d57ba4e1928ceedcc52",
            Hex(PairingCrypto.PairRequestProof(Token, SessionId, "device-1", Fingerprint)));
        Assert.Equal("ad36deab6e333afd0bd14e73f550ac7a88d4861acab6e31525184b533aac759f",
            Hex(PairingCrypto.PairResponseProof(Token, SessionId, "device-1", Fingerprint, Secret)));
        Assert.Equal("1ec8e9e9007961459b8f22e876935f6606d818706fee535e5bdb650305314f12",
            Hex(PairingCrypto.PairConfirmProof(Secret, "device-1", SessionId)));
        Assert.Equal("c674d70803e27ebedc44dd30d177aaaf95cc4ca448c58afb29dcfe567907f4e6",
            Hex(PairingCrypto.AuthProof(Secret, "device-1", ServerNonce, ClientNonce, Fingerprint)));
    }

    [Fact]
    public void ProofMatches_RejectsNullAndWrongLengths()
    {
        var proof = PairingCrypto.PairConfirmProof(Secret, "d", SessionId);

        Assert.True(PairingCrypto.ProofMatches(proof, (byte[])proof.Clone()));
        Assert.False(PairingCrypto.ProofMatches(proof, null));
        Assert.False(PairingCrypto.ProofMatches(proof, proof[..31]));
        Assert.False(PairingCrypto.ProofMatches(proof, [.. proof, 0]));
    }
}

public class PairingQrPayloadTests
{
    private static PairingQrPayload Sample(string name = "DESKTOP-1", string[]? hosts = null, int port = 7787) =>
        new(name, hosts ?? ["192.168.1.20", "10.0.0.5"], port, RandomNumberGenerator.GetBytes(32),
            RandomNumberGenerator.GetBytes(16), RandomNumberGenerator.GetBytes(32));

    [Fact]
    public void BuildThenParse_RoundTrips()
    {
        var original = Sample(name: "Jo's PC & Laptop");

        var text = original.Build();
        var parsed = PairingQrPayload.TryParse(text, out var error);

        Assert.StartsWith("nbpair:?v=2&", text);
        Assert.NotNull(parsed);
        Assert.Equal("", error);
        Assert.Equal(original.PcName, parsed.PcName);
        Assert.Equal(original.Hosts, parsed.Hosts);
        Assert.Equal(7787, parsed.Port);
        Assert.Equal(original.Fingerprint, parsed.Fingerprint);
        Assert.Equal(original.SessionId, parsed.SessionId);
        Assert.Equal(original.Token, parsed.Token);
    }

    [Fact]
    public void BinaryFields_AreUnpaddedBase64Url()
    {
        var fields = Sample().Build().Split('?')[1].Split('&').ToDictionary(p => p[..p.IndexOf('=')], p => p[(p.IndexOf('=') + 1)..]);

        foreach (var key in new[] { "fp", "s", "t" })
            Assert.Matches("^[A-Za-z0-9_-]+$", fields[key]);
        Assert.Equal(43, fields["fp"].Length);
        Assert.Equal(22, fields["s"].Length);
        Assert.Equal(43, fields["t"].Length);
    }

    public static IEnumerable<object[]> Invalid()
    {
        var good = Sample().Build();
        string Replace(string key, string value) =>
            string.Join("&", good.Split('&').Select(p => p.StartsWith(key + "=") || p.StartsWith("nbpair:?" + key + "=")
                ? (p.StartsWith("nbpair:?") ? "nbpair:?" : "") + key + "=" + value : p));
        yield return ["", "not a Notification Bridge"];
        yield return ["https://example.com/?v=2", "not a Notification Bridge"];
        yield return [good.Replace("nbpair:?v=2", "nbpair:?v=1"), "unsupported"];
        yield return [good.Replace("nbpair:?v=2", "nbpair:?v=3"), "unsupported"];
        yield return [good + "&x=1", "unknown field"];
        yield return [good + "&p=1", "duplicate field"];
        yield return [string.Join("&", good.Split('&').Where(p => !p.StartsWith("t="))), "missing field"];
        yield return [Replace("fp", PairingQrPayload.Base64Url(new byte[31])), "fingerprint"];
        yield return [Replace("s", PairingQrPayload.Base64Url(new byte[15])), "session id"];
        yield return [Replace("t", PairingQrPayload.Base64Url(new byte[16])), "token"];
        yield return [Replace("t", "not*base64"), "malformed binary"];
        yield return [Replace("h", "pc.local"), "IPv4"];
        yield return [Replace("h", "256.1.1.1"), "IPv4"];
        yield return [Replace("h", "192.168.01.2"), "IPv4"];
        yield return [Replace("h", "1.1.1.1,2.2.2.2,3.3.3.3,4.4.4.4,5.5.5.5"), "IPv4"];
        yield return [Replace("p", "0"), "port"];
        yield return [Replace("p", "70000"), "port"];
        yield return [Replace("p", "+80"), "port"];
        yield return [Replace("n", ""), "PC name"];
        yield return [Replace("n", new string('a', 65)), "PC name"];
        yield return [good + new string('x', 1100), "not a Notification Bridge"];
    }

    [Theory]
    [MemberData(nameof(Invalid))]
    public void MalformedOrUnsupportedPayloads_AreRejected(string text, string expectedReason)
    {
        Assert.Null(PairingQrPayload.TryParse(text, out var error));
        Assert.Contains(expectedReason, error, StringComparison.OrdinalIgnoreCase);
    }

    // The Android tests decode a QR image of android/app/src/test/resources/pc-pairing-qr.txt with
    // ZXing; this checks the PC builder produces exactly that text for the same inputs.
    [Fact]
    public void Build_MatchesTheFixtureThePhoneTestsDecode()
    {
        var fixture = Path.GetFullPath(Path.Combine(SourceDir(), "..", "..", "android", "app", "src", "test", "resources", "pc-pairing-qr.txt"));
        var payload = new PairingQrPayload("Test PC", ["192.168.1.20", "10.0.0.5"], 7787,
            Enumerable.Range(0, 32).Select(i => (byte)((200 + i) % 256)).ToArray(),
            Enumerable.Range(0, 16).Select(i => (byte)(100 + i)).ToArray(),
            Enumerable.Range(0, 32).Select(i => (byte)i).ToArray());

        Assert.Equal(File.ReadAllText(fixture), payload.Build());
    }

    private static string SourceDir([System.Runtime.CompilerServices.CallerFilePath] string path = "") => Path.GetDirectoryName(path)!;

    [Fact]
    public void GroupedFingerprint_IsSixteenGroupsOfFourHexDigits()
    {
        var groups = PairingQrPayload.GroupedFingerprint(Enumerable.Range(0, 32).Select(i => (byte)i).ToArray()).Split(' ');

        Assert.Equal(16, groups.Length);
        Assert.Equal("0001", groups[0]);
        Assert.Equal("1E1F", groups[^1]);
    }
}

public class PairingPresenterTests
{
    [Fact]
    public void OnlySucceeded_ClaimsSuccess_AndOnlyWaitingShowsTheQrCode()
    {
        foreach (var state in Enum.GetValues<PairingUiState>())
        {
            var text = PairingStatusPresenter.Describe(state, "Pixel", "reason", TimeSpan.FromSeconds(75));
            Assert.Equal(state == PairingUiState.Succeeded, text.Contains("Paired Pixel"));
            Assert.Equal(state == PairingUiState.WaitingForScan, PairingStatusPresenter.ShowsQrCode(state));
        }
        Assert.Contains("1:15", PairingStatusPresenter.Describe(PairingUiState.WaitingForScan, remaining: TimeSpan.FromSeconds(75)));
        Assert.Contains("expired", PairingStatusPresenter.Describe(PairingUiState.Expired));
        Assert.Contains("boom", PairingStatusPresenter.Describe(PairingUiState.Failed, reason: "boom"));
        Assert.Contains("in progress", PairingStatusPresenter.Describe(PairingUiState.InProgress, "Pixel"));
    }

    [Fact]
    public void V1Devices_AreShownAsNeedingRepair()
    {
        var v1 = new TrustedDevice("a", "Old Phone", "AAAA", DateTimeOffset.UnixEpoch);
        var v2 = v1 with { ProtocolVersion = 2 };

        Assert.Contains("pair this phone again", new TrustedDeviceEntry(v1, false).Display);
        Assert.Equal("Old Phone", new TrustedDeviceEntry(v2, false).Display);
    }
}

public class TrustedDeviceVersionTests : IDisposable
{
    private readonly TempDirectory _tempDir = new();

    public void Dispose() => _tempDir.Dispose();

    [Fact]
    public void ProtocolVersion_IsPersisted_AndLegacyEntriesLoadAsV1()
    {
        var path = _tempDir.File("trusted-devices.json");
        File.WriteAllText(path, """[{"DeviceId":"old","DeviceName":"Old","SecretBase64":"AAAA","PairedAtUtc":"2026-01-01T00:00:00Z"}]""");
        var store = new TrustedDeviceStore(path, NotificationBridge.Windows.Security.UnprotectedForTesting.Instance);
        Assert.True(store.TryGetDevice("old")!.RequiresRepairing);

        store.Add(new TrustedDevice("new", "New", "AAAA", DateTimeOffset.UnixEpoch) { ProtocolVersion = 2 });

        var reloaded = new TrustedDeviceStore(path, NotificationBridge.Windows.Security.UnprotectedForTesting.Instance);
        Assert.Equal(1, reloaded.TryGetDevice("old")!.ProtocolVersion);
        Assert.Equal(2, reloaded.TryGetDevice("new")!.ProtocolVersion);
    }

    [Fact]
    public void UnknownProtocolVersion_MakesTheStoreFailClosed()
    {
        var path = _tempDir.File("trusted-devices.json");
        File.WriteAllText(path, """[{"DeviceId":"x","DeviceName":"X","SecretBase64":"AAAA","PairedAtUtc":"2026-01-01T00:00:00Z","ProtocolVersion":3}]""");

        Assert.True(new TrustedDeviceStore(path, NotificationBridge.Windows.Security.UnprotectedForTesting.Instance).IsFaulted);
    }
}

// The complete v2 pairing exchange over real local TLS sockets, against the real receiver, with a
// generated certificate and isolated storage. The harness plays the phone, pinning the PC
// certificate's fingerprint exactly as the QR code tells the phone to.
public class PairingExchangeTests : IDisposable
{
    private readonly ReceiverHarness _harness;
    private readonly CancellationTokenSource _cts = new(ReceiverHarness.Timeout);
    private readonly List<PairingProgress> _progress = new();

    public PairingExchangeTests() : this(null) { }

    private PairingExchangeTests(ReceiverLimits? limits)
    {
        _harness = new ReceiverHarness(limits);
        _harness.Receiver.PairingProgressChanged += p => { lock (_progress) _progress.Add(p); };
    }

    public void Dispose()
    {
        _cts.Dispose();
        _harness.Dispose();
    }

    private CancellationToken Token => _cts.Token;

    private IReadOnlyList<PairingProgress> Progress
    {
        get { lock (_progress) return _progress.ToList(); }
    }

    private bool Trusted(string deviceId) => new TrustedDeviceStore(_harness.StorePath, NotificationBridge.Windows.Security.UnprotectedForTesting.Instance).IsTrusted(deviceId);

    [Fact]
    public async Task FullPairing_ActivatesAndSavesTheDevice_ThenItAuthenticatesAndDelivers()
    {
        var ticket = _harness.Pairing.Start();

        var secret = await _harness.PairAsync(ticket, "phone-a", Token);

        Assert.Equal(32, secret.Length);
        Assert.False(_harness.Pairing.IsActive, "the token is single use");
        var saved = new TrustedDeviceStore(_harness.StorePath, NotificationBridge.Windows.Security.UnprotectedForTesting.Instance).TryGetDevice("phone-a");
        Assert.NotNull(saved);
        Assert.Equal(2, saved.ProtocolVersion);
        Assert.Equal("Test phone", saved.DeviceName);
        await ReceiverHarness.WaitUntilAsync(() => Progress.Any(p => p.Kind == PairingProgressKind.Succeeded), Token);
        Assert.Equal([PairingProgressKind.InProgress, PairingProgressKind.Succeeded], Progress.Select(p => p.Kind));

        using var client = await _harness.ConnectAsync(Token);
        Assert.True((await _harness.AuthenticateAsync(client, "phone-a", secret, Token)).Success);
        await ReceiverHarness.SendNotificationAsync(client, "hello", Token);
        await ReceiverHarness.WaitUntilAsync(() => _harness.Delivered.Count == 1, Token);
    }

    [Fact]
    public async Task PairResponse_CarriesAValidProofAndThePcName()
    {
        var ticket = _harness.Pairing.Start();
        using var client = await _harness.ConnectAsync(Token);

        await _harness.SendPairRequestAsync(client, ticket, "phone-a", Token);
        var response = await _harness.ReadPairResponseAsync(client, ticket, "phone-a", Token);

        Assert.True(response.Success);
        Assert.True(response.ProofValid);
        Assert.Equal(_harness.Receiver.PcName, response.PcName);
    }

    // What the QR code says the fingerprint is (SHA-256 of the certificate DER) is exactly what a
    // client sees in the TLS handshake.
    [Fact]
    public async Task QrFingerprint_MatchesTheCertificatePresentedInTheTlsHandshake()
    {
        byte[]? seen = null;
        using var tcp = await _harness.ConnectRawTcpAsync(Token);
        using var tls = new SslStream(tcp.GetStream(), false, (_, cert, _, _) =>
        {
            seen = SHA256.HashData(cert!.GetRawCertData());
            return true;
        });
        await tls.AuthenticateAsClientAsync(new SslClientAuthenticationOptions
        {
            TargetHost = "127.0.0.1",
            EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13,
        }, Token);

        var ticket = _harness.Pairing.Start();
        var qr = new PairingQrPayload("PC", ["127.0.0.1"], _harness.Port, _harness.FingerprintBytes, ticket.SessionId, ticket.Token);
        Assert.Equal(PairingQrPayload.TryParse(qr.Build(), out _)!.Fingerprint, seen);
    }

    // A phone pinned to the fingerprint from the QR code refuses a server presenting any other
    // certificate during the TLS handshake, before it can send anything.
    [Fact]
    public async Task PhonePinnedToAnotherFingerprint_CannotConnect_AndSendsNothing()
    {
        _harness.Pairing.Start();
        var otherFingerprint = SHA256.HashData("someone else's certificate"u8.ToArray());

        await Assert.ThrowsAnyAsync<WebSocketException>(() => _harness.ConnectAsync(Token, pinnedFingerprint: otherFingerprint));

        Assert.True(_harness.Pairing.IsActive);
        Assert.False(_harness.Receiver.HasPendingPairing);
    }

    [Fact]
    public async Task InvalidTokenProof_IsRefused_WithoutConsumingTheSession()
    {
        var ticket = _harness.Pairing.Start();
        using var client = await _harness.ConnectAsync(Token);
        var forged = PairingCrypto.PairRequestProof(new byte[32], ticket.SessionId, "phone-a", _harness.FingerprintBytes);

        await _harness.SendPairRequestAsync(client, ticket, "phone-a", Token, proofOverride: forged);
        var response = await _harness.ReadPairResponseAsync(client, ticket, "phone-a", Token);

        Assert.False(response.Success);
        Assert.Null(response.Secret);
        Assert.True(_harness.Pairing.IsActive);
        Assert.False(_harness.Receiver.HasPendingPairing);
    }

    // A proof made over a different certificate's fingerprint (what a phone talking to a
    // man-in-the-middle would produce) does not verify at the real PC.
    [Fact]
    public async Task ProofOverAnotherFingerprint_IsRefused()
    {
        var ticket = _harness.Pairing.Start();
        using var client = await _harness.ConnectAsync(Token);
        var proof = PairingCrypto.PairRequestProof(ticket.Token, ticket.SessionId, "phone-a", SHA256.HashData("mitm"u8.ToArray()));

        await _harness.SendPairRequestAsync(client, ticket, "phone-a", Token, proofOverride: proof);

        Assert.False((await _harness.ReadPairResponseAsync(client, ticket, "phone-a", Token)).Success);
    }

    [Fact]
    public async Task WrongSessionId_IsRefused()
    {
        var ticket = _harness.Pairing.Start();
        using var client = await _harness.ConnectAsync(Token);

        await _harness.SendPairRequestAsync(client, ticket, "phone-a", Token, sessionIdOverride: new byte[16]);

        Assert.False((await _harness.ReadPairResponseAsync(client, ticket, "phone-a", Token)).Success);
    }

    [Fact]
    public async Task TheSameQrCode_CannotPairTwice()
    {
        var ticket = _harness.Pairing.Start();
        await _harness.PairAsync(ticket, "phone-a", Token);

        using var client = await _harness.ConnectAsync(Token);
        await _harness.SendPairRequestAsync(client, ticket, "phone-b", Token);

        var response = await _harness.ReadPairResponseAsync(client, ticket, "phone-b", Token);
        Assert.False(response.Success);
        Assert.Contains("no pairing in progress", response.Error);
        Assert.False(Trusted("phone-b"));
    }

    [Fact]
    public async Task FiveFailedRequests_EndTheSession_EvenForTheRightProof()
    {
        var ticket = _harness.Pairing.Start();
        for (var i = 0; i < PairingSession.MaxFailedAttempts; i++)
        {
            using var bad = await _harness.ConnectAsync(Token);
            await _harness.SendPairRequestAsync(bad, ticket, "phone-a", Token, proofOverride: new byte[32]);
            Assert.False((await _harness.ReadPairResponseAsync(bad, ticket, "phone-a", Token)).Success);
        }

        using var good = await _harness.ConnectAsync(Token);
        await _harness.SendPairRequestAsync(good, ticket, "phone-a", Token);

        Assert.False((await _harness.ReadPairResponseAsync(good, ticket, "phone-a", Token)).Success);
        Assert.Contains(Progress, p => p.Kind == PairingProgressKind.Failed && p.Reason!.Contains("too many"));
    }

    [Fact]
    public async Task NewSession_InvalidatesTheOldQrCode()
    {
        var old = _harness.Pairing.Start();
        var current = _harness.Pairing.Start();
        using var client = await _harness.ConnectAsync(Token);

        await _harness.SendPairRequestAsync(client, old, "phone-a", Token);
        Assert.False((await _harness.ReadPairResponseAsync(client, old, "phone-a", Token)).Success);

        await _harness.PairAsync(current, "phone-a", Token);
        Assert.True(Trusted("phone-a"));
    }

    // Between PAIR_RESPONSE and a valid PAIR_CONFIRM the device exists only as a pending entry:
    // not in the store, not on disk, unable to authenticate or deliver notifications.
    [Fact]
    public async Task PendingDevice_IsNotAuthorizedForAnything()
    {
        var ticket = _harness.Pairing.Start();
        using var pairing = await _harness.ConnectAsync(Token);
        await _harness.SendPairRequestAsync(pairing, ticket, "phone-a", Token);
        var response = await _harness.ReadPairResponseAsync(pairing, ticket, "phone-a", Token);
        Assert.True(response.Success);

        Assert.True(_harness.Receiver.HasPendingPairing);
        Assert.False(_harness.Store.IsTrusted("phone-a"));
        Assert.False(Trusted("phone-a"));

        await ReceiverHarness.SendNotificationAsync(pairing, "sneaky", Token);
        using var other = await _harness.ConnectAsync(Token);
        var (success, error) = await _harness.AuthenticateAsync(other, "phone-a", response.Secret!, Token);
        Assert.False(success);
        Assert.Equal(ProtocolMessages.AuthErrors.UnknownDevice, error);

        // Confirming afterwards still works, and nothing sent while pending was delivered.
        await ReceiverHarness.SendPairConfirmAsync(pairing, ticket.SessionId, "phone-a", response.Secret!, Token);
        Assert.True((await ReceiverHarness.ReadPairCompleteAsync(pairing, Token)).Success);
        Assert.Empty(_harness.Delivered);
    }

    [Fact]
    public async Task InvalidConfirmation_LeavesNoCredential()
    {
        var ticket = _harness.Pairing.Start();
        using var client = await _harness.ConnectAsync(Token);
        await _harness.SendPairRequestAsync(client, ticket, "phone-a", Token);
        var response = await _harness.ReadPairResponseAsync(client, ticket, "phone-a", Token);

        await ReceiverHarness.SendPairConfirmAsync(client, ticket.SessionId, "phone-a", response.Secret!, Token, proofOverride: new byte[32]);

        Assert.False((await ReceiverHarness.ReadPairCompleteAsync(client, Token)).Success);
        Assert.False(_harness.Receiver.HasPendingPairing);
        Assert.False(Trusted("phone-a"));
        await ReceiverHarness.WaitUntilAsync(() => Progress.Any(p => p.Kind == PairingProgressKind.Failed), Token);
    }

    [Fact]
    public async Task ConfirmationForAnotherDeviceId_IsRejected()
    {
        var ticket = _harness.Pairing.Start();
        using var client = await _harness.ConnectAsync(Token);
        await _harness.SendPairRequestAsync(client, ticket, "phone-a", Token);
        var response = await _harness.ReadPairResponseAsync(client, ticket, "phone-a", Token);

        await ReceiverHarness.SendPairConfirmAsync(client, ticket.SessionId, "phone-b", response.Secret!, Token);

        Assert.False((await ReceiverHarness.ReadPairCompleteAsync(client, Token)).Success);
        Assert.False(Trusted("phone-a"));
        Assert.False(Trusted("phone-b"));
    }

    // The pending credential is bound to the connection that made the request.
    [Fact]
    public async Task ConfirmationOnAnotherConnection_IsRejected()
    {
        var ticket = _harness.Pairing.Start();
        using var pairing = await _harness.ConnectAsync(Token);
        await _harness.SendPairRequestAsync(pairing, ticket, "phone-a", Token);
        var response = await _harness.ReadPairResponseAsync(pairing, ticket, "phone-a", Token);

        using var other = await _harness.ConnectAsync(Token);
        await ReceiverHarness.SendPairConfirmAsync(other, ticket.SessionId, "phone-a", response.Secret!, Token);

        Assert.False((await ReceiverHarness.ReadPairCompleteAsync(other, Token)).Success);
        Assert.False(Trusted("phone-a"));
    }

    [Fact]
    public async Task InterruptedPairing_RemovesThePendingCredential()
    {
        var ticket = _harness.Pairing.Start();
        var client = await _harness.ConnectAsync(Token);
        await _harness.SendPairRequestAsync(client, ticket, "phone-a", Token);
        var response = await _harness.ReadPairResponseAsync(client, ticket, "phone-a", Token);
        Assert.True(_harness.Receiver.HasPendingPairing);

        client.Abort();
        client.Dispose();

        await ReceiverHarness.WaitUntilAsync(() => !_harness.Receiver.HasPendingPairing, Token);
        Assert.False(Trusted("phone-a"));
        Assert.Contains(Progress, p => p.Kind == PairingProgressKind.Failed && p.Reason!.Contains("disconnected"));
        using var later = await _harness.ConnectAsync(Token);
        Assert.False((await _harness.AuthenticateAsync(later, "phone-a", response.Secret!, Token)).Success);
    }

    // "Restart" = a new store over the same file: an unconfirmed pairing never reached the disk.
    [Fact]
    public async Task RestartDuringPendingPairing_FindsNoCredential()
    {
        var ticket = _harness.Pairing.Start();
        using var client = await _harness.ConnectAsync(Token);
        await _harness.SendPairRequestAsync(client, ticket, "phone-a", Token);
        Assert.True((await _harness.ReadPairResponseAsync(client, ticket, "phone-a", Token)).Success);

        var afterRestart = new TrustedDeviceStore(_harness.StorePath, NotificationBridge.Windows.Security.UnprotectedForTesting.Instance);

        Assert.False(afterRestart.IsTrusted("phone-a"));
        Assert.Empty(afterRestart.List());
    }

    [Fact]
    public async Task SaveFailureAtConfirmation_ReportsFailure_AndTrustsNothing()
    {
        _harness.AddDevice("existing");
        File.SetAttributes(_harness.StorePath, FileAttributes.ReadOnly);
        var ticket = _harness.Pairing.Start();
        using var client = await _harness.ConnectAsync(Token);
        await _harness.SendPairRequestAsync(client, ticket, "phone-a", Token);
        var response = await _harness.ReadPairResponseAsync(client, ticket, "phone-a", Token);

        await ReceiverHarness.SendPairConfirmAsync(client, ticket.SessionId, "phone-a", response.Secret!, Token);

        var (success, error) = await ReceiverHarness.ReadPairCompleteAsync(client, Token);
        Assert.False(success);
        Assert.Contains("could not save", error);
        Assert.False(_harness.Store.IsTrusted("phone-a"));
        File.SetAttributes(_harness.StorePath, FileAttributes.Normal);
        Assert.False(Trusted("phone-a"));
        Assert.Contains(Progress, p => p.Kind == PairingProgressKind.Failed && p.Reason!.Contains("could not save"));
        Assert.DoesNotContain(Progress, p => p.Kind == PairingProgressKind.Succeeded);
    }

    // An authenticated connection can't be used to pair (and isn't disturbed by trying): the
    // session stays authorized, the QR code stays valid, and no device is added.
    [Fact]
    public async Task PairRequestOnAnAuthenticatedConnection_IsRefused_AndTheSessionIsUntouched()
    {
        var secret = _harness.AddDevice("phone-a");
        var ticket = _harness.Pairing.Start();
        using var client = await _harness.ConnectAsync(Token);
        Assert.True((await _harness.AuthenticateAsync(client, "phone-a", secret, Token)).Success);

        await _harness.SendPairRequestAsync(client, ticket, "phone-b", Token);
        var response = await _harness.ReadPairResponseAsync(client, ticket, "phone-b", Token);

        Assert.False(response.Success);
        Assert.Contains("new connection", response.Error);
        Assert.True(_harness.Pairing.IsActive);
        Assert.False(_harness.Receiver.HasPendingPairing);
        Assert.False(Trusted("phone-b"));
        await ReceiverHarness.SendNotificationAsync(client, "still-authorized", Token);
        await ReceiverHarness.WaitUntilAsync(() => _harness.Delivered.Count == 1, Token);
        Assert.Equal(WebSocketState.Open, client.State);
    }

    [Fact]
    public async Task ConcurrentRequestsWithOneQrCode_OnlyOneSucceeds()
    {
        var ticket = _harness.Pairing.Start();
        using var a = await _harness.ConnectAsync(Token);
        using var b = await _harness.ConnectAsync(Token);

        await Task.WhenAll(
            _harness.SendPairRequestAsync(a, ticket, "phone-a", Token),
            _harness.SendPairRequestAsync(b, ticket, "phone-b", Token));
        var responses = await Task.WhenAll(
            _harness.ReadPairResponseAsync(a, ticket, "phone-a", Token),
            _harness.ReadPairResponseAsync(b, ticket, "phone-b", Token));

        Assert.Single(responses, r => r.Success);
    }

    [Fact]
    public async Task RePairingAV1Device_ReplacesItWithAWorkingV2Credential()
    {
        _harness.AddV1Device("phone-a");

        var secret = await _harness.PairAsync(_harness.Pairing.Start(), "phone-a", Token);

        Assert.Equal(2, new TrustedDeviceStore(_harness.StorePath, NotificationBridge.Windows.Security.UnprotectedForTesting.Instance).TryGetDevice("phone-a")!.ProtocolVersion);
        using var client = await _harness.ConnectAsync(Token);
        Assert.True((await _harness.AuthenticateAsync(client, "phone-a", secret, Token)).Success);
    }

    [Fact]
    public async Task PhoneUnpair_RemovesTheDevice_AndClosesItsSession()
    {
        var secret = await _harness.PairAsync(_harness.Pairing.Start(), "phone-a", Token);
        var changed = 0;
        _harness.Receiver.TrustedDevicesChanged += () => Interlocked.Increment(ref changed);
        using var client = await _harness.ConnectAsync(Token);
        Assert.True((await _harness.AuthenticateAsync(client, "phone-a", secret, Token)).Success);

        await ReceiverHarness.SendAsync(client, ReceiverHarness.Envelope("UNPAIR", new { deviceId = "phone-a" }), Token);

        var (type, payload) = (await ReceiverHarness.ReceiveJsonAsync(client, Token))!.Value;
        Assert.Equal("UNPAIR_RESULT", type);
        Assert.True(payload.GetProperty("success").GetBoolean());
        Assert.Equal(LocalWebSocketReceiver.RevokedCloseReason, (await ReceiverHarness.ReceiveCloseAsync(client, Token)).Reason);
        Assert.False(Trusted("phone-a"));
        Assert.Equal(1, Volatile.Read(ref changed));
    }

    [Fact]
    public async Task UnpairFromAnUnauthenticatedConnection_IsRefused()
    {
        await _harness.PairAsync(_harness.Pairing.Start(), "phone-a", Token);
        using var client = await _harness.ConnectAsync(Token);

        await ReceiverHarness.SendAsync(client, ReceiverHarness.Envelope("UNPAIR", new { deviceId = "phone-a" }), Token);

        var (_, payload) = (await ReceiverHarness.ReceiveJsonAsync(client, Token))!.Value;
        Assert.False(payload.GetProperty("success").GetBoolean());
        Assert.True(Trusted("phone-a"));
    }

    [Fact]
    public async Task UnpairOfAnotherDevice_IsRefused()
    {
        var secretA = await _harness.PairAsync(_harness.Pairing.Start(), "phone-a", Token);
        await _harness.PairAsync(_harness.Pairing.Start(), "phone-b", Token);
        using var client = await _harness.ConnectAsync(Token);
        Assert.True((await _harness.AuthenticateAsync(client, "phone-a", secretA, Token)).Success);

        await ReceiverHarness.SendAsync(client, ReceiverHarness.Envelope("UNPAIR", new { deviceId = "phone-b" }), Token);

        var (_, payload) = (await ReceiverHarness.ReceiveJsonAsync(client, Token))!.Value;
        Assert.False(payload.GetProperty("success").GetBoolean());
        Assert.True(Trusted("phone-b"));
    }

    [Fact]
    public async Task PhoneUnpairThatCannotBeSaved_IsReportedAsNotSaved()
    {
        var secret = await _harness.PairAsync(_harness.Pairing.Start(), "phone-a", Token);
        using var client = await _harness.ConnectAsync(Token);
        Assert.True((await _harness.AuthenticateAsync(client, "phone-a", secret, Token)).Success);
        File.SetAttributes(_harness.StorePath, FileAttributes.ReadOnly);

        await ReceiverHarness.SendAsync(client, ReceiverHarness.Envelope("UNPAIR", new { deviceId = "phone-a" }), Token);

        var (_, payload) = (await ReceiverHarness.ReceiveJsonAsync(client, Token))!.Value;
        Assert.False(payload.GetProperty("success").GetBoolean());
        Assert.Contains("could not save", payload.GetProperty("error").GetString());
        Assert.False(_harness.Store.IsTrusted("phone-a"));
        Assert.Single(_harness.Store.PendingRemovals);
        File.SetAttributes(_harness.StorePath, FileAttributes.Normal);
    }

    // The new secret K is sent to the phone but must never appear in what the PC exposes.
    [Fact]
    public async Task SecretsDoNotAppearInStoreToString()
    {
        var secret = await _harness.PairAsync(_harness.Pairing.Start(), "phone-a", Token);
        var device = _harness.Store.TryGetDevice("phone-a")!;

        Assert.DoesNotContain(Convert.ToBase64String(secret), device.ToString());
        Assert.DoesNotContain(Convert.ToBase64String(secret), new TrustedDeviceEntry(device, false).ToString());
    }
}

public class PairingTimeoutTests
{
    [Fact]
    public async Task UnconfirmedPairing_ExpiresAndIsClosed()
    {
        using var harness = new ReceiverHarness(new ReceiverLimits(TimeSpan.FromSeconds(10), 8, PendingConfirmationTimeout: TimeSpan.FromMilliseconds(500)));
        var progress = new List<PairingProgress>();
        harness.Receiver.PairingProgressChanged += p => { lock (progress) progress.Add(p); };
        using var cts = new CancellationTokenSource(ReceiverHarness.Timeout);
        var ticket = harness.Pairing.Start();
        using var client = await harness.ConnectAsync(cts.Token);
        await harness.SendPairRequestAsync(client, ticket, "phone-a", cts.Token);
        var response = await harness.ReadPairResponseAsync(client, ticket, "phone-a", cts.Token);
        Assert.True(response.Success);

        await ReceiverHarness.ReceiveCloseAsync(client, cts.Token);

        Assert.False(harness.Receiver.HasPendingPairing);
        Assert.False(new TrustedDeviceStore(harness.StorePath, NotificationBridge.Windows.Security.UnprotectedForTesting.Instance).IsTrusted("phone-a"));
        lock (progress)
            Assert.Contains(progress, p => p.Kind == PairingProgressKind.Failed && p.Reason!.Contains("did not confirm"));
    }

    // A pairing connection is not cut off by the short pre-auth deadline while it is pending.
    [Fact]
    public async Task PendingPairing_OutlivesTheAuthenticationDeadline()
    {
        using var harness = new ReceiverHarness(new ReceiverLimits(TimeSpan.FromMilliseconds(300), 8, PendingConfirmationTimeout: TimeSpan.FromSeconds(5)));
        using var cts = new CancellationTokenSource(ReceiverHarness.Timeout);
        var ticket = harness.Pairing.Start();
        using var client = await harness.ConnectAsync(cts.Token);
        await harness.SendPairRequestAsync(client, ticket, "phone-a", cts.Token);
        var response = await harness.ReadPairResponseAsync(client, ticket, "phone-a", cts.Token);

        await Task.Delay(800, cts.Token);
        await ReceiverHarness.SendPairConfirmAsync(client, ticket.SessionId, "phone-a", response.Secret!, cts.Token);

        Assert.True((await ReceiverHarness.ReadPairCompleteAsync(client, cts.Token)).Success);
    }
}
