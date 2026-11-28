using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;

namespace NotificationBridge.Windows.Transport;

// The PC addresses put in the pairing QR code. Only IPv4 addresses of adapters that are up, are
// Ethernet or Wi-Fi, and have a default gateway (i.e. a real network, not a VirtualBox/Hyper-V
// host-only adapter) are included, at most PairingQrPayload.MaxHosts of them. If no adapter has a
// gateway (e.g. a phone hotspot without internet), the first usable adapter address is used, the
// same choice the status line has always shown. The phone tries them in order; the certificate
// pin means trying a wrong address can't connect to anything else.
public static class PairingAddresses
{
    public static IReadOnlyList<string> Find(int max = 4)
    {
        var candidates = NetworkInterface.GetAllNetworkInterfaces()
            .Where(nic => nic.OperationalStatus == OperationalStatus.Up)
            .Where(nic => nic.NetworkInterfaceType is NetworkInterfaceType.Ethernet or NetworkInterfaceType.Wireless80211)
            .ToList();

        static IEnumerable<string> Usable(NetworkInterface nic) => nic.GetIPProperties().UnicastAddresses
            .Select(a => a.Address)
            .Where(a => a.AddressFamily == AddressFamily.InterNetwork && !IPAddress.IsLoopback(a) && !IsLinkLocal(a))
            .Select(a => a.ToString());

        var withGateway = candidates
            .Where(nic => nic.GetIPProperties().GatewayAddresses.Any(g => g.Address.AddressFamily == AddressFamily.InterNetwork))
            .SelectMany(Usable)
            .Distinct()
            .Take(max)
            .ToList();
        if (withGateway.Count > 0)
            return withGateway;

        return candidates.SelectMany(Usable).Take(1).ToList();
    }

    private static bool IsLinkLocal(IPAddress address)
    {
        var bytes = address.GetAddressBytes();
        return bytes[0] == 169 && bytes[1] == 254;
    }
}
