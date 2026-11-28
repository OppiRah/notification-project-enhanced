using System.IO;
using NotificationBridge.Windows.Security;
using NotificationBridge.Windows.Settings;
using Xunit;

namespace NotificationBridge.Windows.Tests;

public class AppLaunchOptionsTests
{
    private static readonly string RealDataDir = Path.GetDirectoryName(TrustedDeviceStore.DefaultStorePath)!;

    [Fact]
    public void NoArguments_UsesTheRealDefaultPaths()
    {
        var options = AppLaunchOptions.Parse([]);

        Assert.False(options.IsTestMode);
        Assert.Equal(TrustedDeviceStore.DefaultStorePath, options.TrustedDevicesPath);
        Assert.Equal(CertificateStore.DefaultCertPath, options.CertificatePath);
        Assert.Equal(SettingsStore.DefaultSettingsPath, options.SettingsPath);
    }

    [Fact]
    public void TestDataDir_RedirectsEveryStoreIntoThatFolder()
    {
        var dir = Path.Combine(Path.GetTempPath(), "nb-smoke");

        var options = AppLaunchOptions.Parse(["--test-data-dir", dir]);

        Assert.True(options.IsTestMode);
        Assert.Equal(Path.Combine(dir, "trusted-devices.json"), options.TrustedDevicesPath);
        Assert.Equal(Path.Combine(dir, "server-cert.pfx"), options.CertificatePath);
        Assert.Equal(Path.Combine(dir, "settings.json"), options.SettingsPath);
    }

    [Theory]
    [InlineData("")]
    [InlineData("sub")]
    public void TestDataDir_InsideTheRealDataFolder_IsRefused(string relative)
    {
        var dir = Path.Combine(RealDataDir, relative);

        Assert.Throws<ArgumentException>(() => AppLaunchOptions.Parse(["--test-data-dir", dir]));
    }

    [Fact]
    public void TestDataDir_WithoutAValue_IsRefused()
    {
        Assert.Throws<ArgumentException>(() => AppLaunchOptions.Parse(["--test-data-dir"]));
    }
}
