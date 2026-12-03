using System.Diagnostics;
using System.Text.Json;
using AwesomeAssertions;

namespace IncidentManager.UnitTests;

/// <summary>
/// Runs a deploy-script helper's pure functions in real PowerShell: pwsh where it's installed (the CI runners), else, on
/// Windows, powershell.exe (5.1, what the scheduled tasks run). The script ends by writing one JSON value, which comes back
/// parsed. <c>$deploy</c> is the deploy folder; nothing is dot-sourced for the script, so it loads the helpers it tests.
/// </summary>
public partial class DeployScriptTests
{
    private static string DeployDir => Path.Combine(RepoRoot(), "deploy");

    private static JsonElement Run(string script, string? shell = null)
    {
        var file = Path.Combine(Path.GetTempPath(), "casebook-deploy-test-" + Guid.NewGuid().ToString("N") + ".ps1");
        File.WriteAllText(file, "$ErrorActionPreference = 'Stop'\n$deploy = '" + DeployDir.Replace("'", "''") + "'\n" + script);
        try
        {
            var psi = new ProcessStartInfo(shell ?? Shell(), ["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", file])
            {
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                UseShellExecute = false,
            };
            using var p = Process.Start(psi)!;
            var stderr = p.StandardError.ReadToEndAsync();
            var stdout = p.StandardOutput.ReadToEnd();
            p.WaitForExit(120_000).Should().BeTrue("PowerShell finishes");
            p.ExitCode.Should().Be(0, "the script ran: {0}", stderr.Result);
            return JsonDocument.Parse(stdout).RootElement.Clone();
        }
        finally { File.Delete(file); }
    }

    private static string? _shell;

    private static string Shell() => _shell ??= Shells().FirstOrDefault()
        ?? throw new InvalidOperationException("These tests need PowerShell: pwsh (PowerShell 7) or, on Windows, powershell.exe.");

    /// <summary>Every PowerShell here: pwsh, and on Windows also powershell.exe (5.1), which the scheduled tasks run.</summary>
    private static IEnumerable<string> Shells()
    {
        var dirs = (Environment.GetEnvironmentVariable("PATH") ?? "").Split(Path.PathSeparator, StringSplitOptions.RemoveEmptyEntries);
        foreach (var name in OperatingSystem.IsWindows() ? new[] { "pwsh.exe", "powershell.exe" } : ["pwsh"])
        {
            var hit = dirs.Select(d => Path.Combine(d, name)).FirstOrDefault(File.Exists);
            if (hit is not null) yield return hit;
        }
    }
}
