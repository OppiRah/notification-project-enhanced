using System.IO;

namespace NotificationBridge.Windows.Tests;

// A unique directory under the system temp folder, deleted on Dispose. xUnit disposes test classes
// even when a test fails, so a class that owns one of these cleans up after failures too. It refuses
// to be created anywhere under the app's real data folder (%LOCALAPPDATA%\NotificationBridge).
public sealed class TempDirectory : IDisposable
{
    private static readonly string RealAppDataDir = System.IO.Path.GetFullPath(System.IO.Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
        "NotificationBridge"));

    public string Path { get; }

    public TempDirectory()
    {
        Path = System.IO.Path.GetFullPath(System.IO.Path.Combine(
            System.IO.Path.GetTempPath(), "NotificationBridge.Tests", Guid.NewGuid().ToString("N")));

        if (IsUnder(Path, RealAppDataDir))
            throw new InvalidOperationException($"Refusing to use the real app data folder for tests: {Path}");

        Directory.CreateDirectory(Path);
    }

    public string File(params string[] parts) => System.IO.Path.Combine([Path, .. parts]);

    public static bool IsUnder(string path, string directory)
    {
        var full = System.IO.Path.GetFullPath(path).TrimEnd(System.IO.Path.DirectorySeparatorChar) + System.IO.Path.DirectorySeparatorChar;
        var dir = System.IO.Path.GetFullPath(directory).TrimEnd(System.IO.Path.DirectorySeparatorChar) + System.IO.Path.DirectorySeparatorChar;
        return full.StartsWith(dir, StringComparison.OrdinalIgnoreCase);
    }

    public void Dispose()
    {
        // A file can stay briefly locked (e.g. by antivirus scanning a fresh .pfx); retry a few times.
        for (var attempt = 0; attempt < 5; attempt++)
        {
            try
            {
                if (Directory.Exists(Path))
                {
                    // Tests may leave read-only files behind (to simulate failed writes).
                    foreach (var file in Directory.EnumerateFiles(Path, "*", SearchOption.AllDirectories))
                        System.IO.File.SetAttributes(file, FileAttributes.Normal);
                    Directory.Delete(Path, recursive: true);
                }
                return;
            }
            catch (IOException) { Thread.Sleep(50); }
            catch (UnauthorizedAccessException) { Thread.Sleep(50); }
        }
    }
}

// A clock that only moves when the test says so, for deterministic expiry tests.
public sealed class ManualTimeProvider : TimeProvider
{
    private DateTimeOffset _now;

    public ManualTimeProvider(DateTimeOffset start) => _now = start;

    public override DateTimeOffset GetUtcNow() => _now;

    public void Advance(TimeSpan by) => _now = _now.Add(by);
}
