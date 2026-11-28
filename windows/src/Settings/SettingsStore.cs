using System.IO;
using System.Text.Json;

namespace NotificationBridge.Windows.Settings;

// User settings are explicitly allowed persistence per ARCHITECTURE.md section 13, unlike
// notification content.
public static class SettingsStore
{
    public static readonly string DefaultSettingsPath = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
        "NotificationBridge",
        "settings.json");

    public static AppSettings Load() => Load(DefaultSettingsPath);

    public static AppSettings Load(string settingsPath)
    {
        if (!File.Exists(settingsPath))
            return new AppSettings();

        try
        {
            var json = File.ReadAllText(settingsPath);
            return JsonSerializer.Deserialize<AppSettings>(json) ?? new AppSettings();
        }
        catch (Exception)
        {
            return new AppSettings();
        }
    }

    public static void Save(AppSettings settings) => Save(settings, DefaultSettingsPath);

    public static void Save(AppSettings settings, string settingsPath)
    {
        var dir = Path.GetDirectoryName(settingsPath)!;
        Directory.CreateDirectory(dir);
        File.WriteAllText(settingsPath, JsonSerializer.Serialize(settings));
    }
}
