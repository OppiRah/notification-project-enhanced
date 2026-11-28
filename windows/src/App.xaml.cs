using System.Diagnostics;
using System.IO;
using System.Windows;
using NotificationBridge.Windows.Settings;

namespace NotificationBridge.Windows;

public partial class App : Application
{
    protected override void OnStartup(StartupEventArgs e)
    {
        try
        {
            AppLaunchOptions.Current = AppLaunchOptions.Parse(e.Args);
        }
        catch (ArgumentException ex)
        {
            MessageBox.Show(ex.Message, "Notification Bridge");
            Environment.Exit(2);
        }

        if (AppLaunchOptions.Current.TestDataDir is { } testDir)
            EnableTestDiagnostics(testDir);

        base.OnStartup(e);
    }

    // Test mode only: record WPF binding errors and unhandled exceptions in the test folder, so a
    // smoke test can check for them without a debugger attached. Nothing is swallowed.
    private void EnableTestDiagnostics(string testDir)
    {
        Directory.CreateDirectory(testDir);
        var logPath = Path.Combine(testDir, "diagnostics.log");
        var listener = new FileLineTraceListener(logPath);

        PresentationTraceSources.DataBindingSource.Listeners.Add(listener);
        PresentationTraceSources.DataBindingSource.Switch.Level = SourceLevels.Warning;

        DispatcherUnhandledException += (_, args) => listener.WriteLine($"UNHANDLED (dispatcher): {args.Exception}");
        AppDomain.CurrentDomain.UnhandledException += (_, args) => listener.WriteLine($"UNHANDLED (domain): {args.ExceptionObject}");
        listener.WriteLine($"started in test mode, data folder {testDir}");
    }

    private sealed class FileLineTraceListener(string path) : TraceListener
    {
        private readonly object _lock = new();

        public override void Write(string? message) => Append(message);

        public override void WriteLine(string? message) => Append(message + Environment.NewLine);

        private void Append(string? text)
        {
            lock (_lock) File.AppendAllText(path, text);
        }
    }
}
