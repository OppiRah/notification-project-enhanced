using System.IO;

namespace NotificationBridge.Windows.Security;

// Crash-safe file replacement: write a temporary file next to the target, flush it to disk, then
// rename it over the target. The rename is the commit point: until it happens the previous file
// is untouched and authoritative; after it, the new one is. A temporary file left behind by a crash
// was therefore never committed, and no caller was ever told its write succeeded.
//
// Temporary files are named "<target file name>.<32 hex digits>.tmp".
public static class AtomicFile
{
    // Called with a checkpoint name just before the commit rename. Tests use it to simulate a crash
    // there (by throwing); production passes null.
    public static void Write(string path, byte[] contents, Action<string>? checkpoint = null)
    {
        var dir = Path.GetDirectoryName(path)!;
        var tempPath = Path.Combine(dir, $"{Path.GetFileName(path)}.{Guid.NewGuid():N}.tmp");
        var committed = false;
        try
        {
            Directory.CreateDirectory(dir);
            using (var stream = new FileStream(tempPath, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            {
                stream.Write(contents);
                stream.Flush(flushToDisk: true);
            }
            checkpoint?.Invoke($"temp-written:{Path.GetFileName(path)}");

            // Same-folder rename with overwrite: on NTFS this replaces the file in one step, so
            // readers see either the old or the new contents, never a mix.
            File.Move(tempPath, path, overwrite: true);
            committed = true;
        }
        finally
        {
            if (!committed)
                TryDelete(tempPath);
        }
    }

    // Uncommitted temporary files of `path` (see the class comment for why they are never newer
    // acknowledged data).
    public static IReadOnlyList<string> TempFilesOf(string path)
    {
        var dir = Path.GetDirectoryName(path)!;
        if (!Directory.Exists(dir))
            return [];
        var prefix = Path.GetFileName(path) + ".";
        return Directory.EnumerateFiles(dir, Path.GetFileName(path) + ".*.tmp")
            .Where(f =>
            {
                var name = Path.GetFileName(f);
                var middle = name[prefix.Length..^".tmp".Length];
                return middle.Length == 32 && middle.All(Uri.IsHexDigit);
            })
            .ToList();
    }

    private static void TryDelete(string path)
    {
        try
        {
            if (File.Exists(path))
                File.Delete(path);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
        }
    }
}
