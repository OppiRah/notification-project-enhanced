using System.IO;
using NotificationBridge.Windows.Security;

namespace NotificationBridge.Windows.Settings;

// Command-line options. The only one is a test switch, `--test-data-dir <folder>`, for running the
// real app against isolated data (smoke tests). When it is given:
// - trusted devices, the TLS certificate and settings live in that folder, never in the real
//   %LOCALAPPDATA%\NotificationBridge (a folder inside it is refused);
// - the certificate's private key is temporary (released when the app closes) instead of being
//   persisted in the user's key store;
// - the receiver listens on 127.0.0.1 on a free port, so nothing on the LAN can reach it and no
//   firewall prompt appears;
// - "Start with Windows" never writes the registry.
// Without the switch, the app behaves exactly as before.
public sealed class AppLaunchOptions
{
    public const string TestDataDirSwitch = "--test-data-dir";

    public static AppLaunchOptions Current { get; set; } = new();

    public string? TestDataDir { get; private init; }

    public bool IsTestMode => TestDataDir is not null;

    // The folder holding all app data (protected stores, migration state, plaintext originals).
    public string DataDir => TestDataDir ?? Path.GetDirectoryName(TrustedDeviceStore.DefaultStorePath)!;

    public string TrustedDevicesPath => DataPath("trusted-devices.json", TrustedDeviceStore.DefaultStorePath);
    public string CertificatePath => DataPath("server-cert.pfx", CertificateStore.DefaultCertPath);
    public string SettingsPath => DataPath("settings.json", SettingsStore.DefaultSettingsPath);

    private string DataPath(string fileName, string defaultPath) =>
        TestDataDir is null ? defaultPath : Path.Combine(TestDataDir, fileName);

    public static AppLaunchOptions Parse(IReadOnlyList<string> args)
    {
        for (var i = 0; i < args.Count; i++)
        {
            if (!string.Equals(args[i], TestDataDirSwitch, StringComparison.OrdinalIgnoreCase))
                continue;
            if (i + 1 >= args.Count || string.IsNullOrWhiteSpace(args[i + 1]))
                throw new ArgumentException($"{TestDataDirSwitch} needs a folder path.");

            var dir = Path.GetFullPath(args[i + 1]);
            var realDataDir = Path.GetFullPath(Path.GetDirectoryName(TrustedDeviceStore.DefaultStorePath)!);
            if (IsSameOrUnder(dir, realDataDir))
                throw new ArgumentException($"{TestDataDirSwitch} must not point at the real data folder ({realDataDir}).");

            return new AppLaunchOptions { TestDataDir = dir };
        }

        return new AppLaunchOptions();
    }

    private static bool IsSameOrUnder(string path, string directory)
    {
        static string Normalize(string p) => p.TrimEnd(Path.DirectorySeparatorChar) + Path.DirectorySeparatorChar;
        return Normalize(path).StartsWith(Normalize(directory), StringComparison.OrdinalIgnoreCase);
    }
}
