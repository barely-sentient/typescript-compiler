using System.Diagnostics;
using System.Text;
using Specman.Testing;

namespace TypeScriptRuntime.CodeGeneration.Tests;

/// <summary>Multi-file modules and the compiler CLI (TR-047): relative named,
/// default and namespace imports plus circular references link and execute
/// through the driver, and the CLI compiles an entry file to a runnable
/// executable.</summary>
public class ModuleLinkingTests
{
    private static string TempDir(string label)
    {
        string dir = Path.Combine(Path.GetTempPath(), $"tsrt-{label}-{Guid.NewGuid():N}");
        Directory.CreateDirectory(dir);
        return dir.Replace('\\', '/');
    }

    private static void TryDeleteDir(string root)
    {
        try { if (Directory.Exists(root)) Directory.Delete(root, recursive: true); }
        catch (IOException) { /* temp cleanup best-effort */ }
    }

    [Fact]
    [SpecificationTest("TR-047-A")]
    public void RelativeNamedImportExecutesExporterImplementation()
    {
        string dir = TempDir("mod-named");
        try
        {
            File.WriteAllText(dir + "/lib.ts", "export function greet() { return \"hello-from-lib\"; }\n");
            File.WriteAllText(dir + "/main.ts", "import { greet } from './lib';\nconsole.log(greet());\n");

            byte[] pe = new CompilerDriver().EmitExecutableFromEntry(dir + "/main.ts");
            string stdout = RunExecutableCapturingStdout(pe);
            Assert.Contains("hello-from-lib", stdout);
        }
        finally { TryDeleteDir(dir); }
    }

    [Fact]
    [SpecificationTest("TR-047-A")]
    public void DefaultAndNamespaceImportsResolve()
    {
        string dir = TempDir("mod-default");
        try
        {
            File.WriteAllText(dir + "/lib.ts",
                "export default function greet() { return \"dflt\"; }\n" +
                "export function extra() { return \"X\"; }\n");
            File.WriteAllText(dir + "/main.ts",
                "import greet from './lib';\n" +
                "import * as lib from './lib';\n" +
                "console.log(greet());\n" +
                "console.log(lib.extra());\n");

            byte[] pe = new CompilerDriver().EmitExecutableFromEntry(dir + "/main.ts");
            string stdout = RunExecutableCapturingStdout(pe);
            Assert.Contains("dflt", stdout);
            Assert.Contains("X", stdout);
        }
        finally { TryDeleteDir(dir); }
    }

    [Fact]
    [SpecificationTest("TR-047-A")]
    public void CircularImportsLinkAndExecute()
    {
        string dir = TempDir("mod-circular");
        try
        {
            File.WriteAllText(dir + "/b.ts",
                "import { fa } from './a';\n" +
                "export function fb() { return 2; }\n");
            File.WriteAllText(dir + "/a.ts",
                "import { fb } from './b';\n" +
                "export function fa() { return 1; }\n" +
                "console.log(fb() + fa());\n");

            byte[] pe = new CompilerDriver().EmitExecutableFromEntry(dir + "/a.ts");
            string stdout = RunExecutableCapturingStdout(pe);
            Assert.Contains("3", stdout);
        }
        finally { TryDeleteDir(dir); }
    }

    [Fact]
    [SpecificationTest("TR-047-A")]
    public void ReExportChainResolvesThroughMiddleModule()
    {
        string dir = TempDir("mod-reexport");
        try
        {
            File.WriteAllText(dir + "/lib.ts", "export function greet() { return \"via-lib\"; }\n");
            File.WriteAllText(dir + "/mid.ts", "export { greet } from './lib';\n");
            File.WriteAllText(dir + "/main.ts",
                "import { greet } from './mid';\n" +
                "console.log(greet());\n");

            byte[] pe = new CompilerDriver().EmitExecutableFromEntry(dir + "/main.ts");
            string stdout = RunExecutableCapturingStdout(pe);
            Assert.Contains("via-lib", stdout);
        }
        finally { TryDeleteDir(dir); }
    }

    [Fact]
    [SpecificationTest("TR-047-B")]
    public void CliCompilesEntryFileToRunnableExecutable()
    {
        string dir = TempDir("cli");
        try
        {
            string entry = dir + "/main.ts";
            string output = dir + "/app.exe";
            File.WriteAllText(entry, "console.log(\"cli-ok\");\n");

            string repoRoot = FindRepoRoot();
            var startInfo = new ProcessStartInfo("dotnet")
            {
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
            };
            // Prefer exec'ing the prebuilt CLI dll: a nested `dotnet run`
            // spawns MSBuild server grandchildren that can hold the
            // redirected pipes open after exit (CI stall). Fall back to
            // `dotnet run` only when the CLI has not been built yet.
            string cliDll = Path.Combine(repoRoot, "TypeScriptRuntime.Cli", "bin", "Debug", "net10.0", "TypeScriptRuntime.Cli.dll");
            if (File.Exists(cliDll))
            {
                startInfo.ArgumentList.Add("exec");
                startInfo.ArgumentList.Add(cliDll);
            }
            else
            {
                startInfo.ArgumentList.Add("run");
                startInfo.ArgumentList.Add("--project");
                startInfo.ArgumentList.Add(Path.Combine(repoRoot, "TypeScriptRuntime.Cli", "TypeScriptRuntime.Cli.csproj"));
                startInfo.ArgumentList.Add("--");
            }
            startInfo.ArgumentList.Add(entry);
            startInfo.ArgumentList.Add("-o");
            startInfo.ArgumentList.Add(output);
            using (var process = Process.Start(startInfo))
            {
                Assert.NotNull(process);
                // Async reads + bounded wait first: a hung CLI must fail
                // this test, not block the suite forever (ReadToEnd before
                // WaitForExit would never reach the timeout).
                Task<string> stdoutTask = process.StandardOutput.ReadToEndAsync();
                Task<string> stderrTask = process.StandardError.ReadToEndAsync();
                bool exited = process.WaitForExit(180000);
                if (!exited)
                {
                    try { process.Kill(entireProcessTree: true); } catch (InvalidOperationException) { /* raced exit */ }
                }
                // Best-effort drain: MSBuild grandchildren spawned by
                // `dotnet run` can hold the pipes open past exit.
                stdoutTask.Wait(5000);
                stderrTask.Wait(5000);
                string stdout = stdoutTask.IsCompleted ? stdoutTask.Result : "";
                string stderr = stderrTask.IsCompleted ? stderrTask.Result : "";
                Assert.True(exited, $"CLI did not finish: {stderr}");
                Assert.True(process.ExitCode == 0, $"CLI failed ({process.ExitCode}): {stdout} {stderr}");
            }
            Assert.True(File.Exists(output), "CLI did not produce the output executable");

            string exeStdout = RunExecutableCapturingStdout(File.ReadAllBytes(output));
            Assert.Contains("cli-ok", exeStdout);
        }
        finally { TryDeleteDir(dir); }
    }

    [Fact]
    [SpecificationTest("TR-049-I")]
    public void CliTargetLinuxEmitsElfExecutable()
    {
        string dir = TempDir("cli-linux");
        try
        {
            string entry = dir + "/main.ts";
            string output = dir + "/app";
            File.WriteAllText(entry, "console.log(\"cli-linux\");\n");

            string repoRoot = FindRepoRoot();
            var startInfo = new ProcessStartInfo("dotnet")
            {
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
            };
            string cliDll = Path.Combine(repoRoot, "TypeScriptRuntime.Cli", "bin", "Debug", "net10.0", "TypeScriptRuntime.Cli.dll");
            if (File.Exists(cliDll))
            {
                startInfo.ArgumentList.Add("exec");
                startInfo.ArgumentList.Add(cliDll);
            }
            else
            {
                startInfo.ArgumentList.Add("run");
                startInfo.ArgumentList.Add("--project");
                startInfo.ArgumentList.Add(Path.Combine(repoRoot, "TypeScriptRuntime.Cli", "TypeScriptRuntime.Cli.csproj"));
                startInfo.ArgumentList.Add("--");
            }
            startInfo.ArgumentList.Add(entry);
            startInfo.ArgumentList.Add("--target");
            startInfo.ArgumentList.Add("linux");
            startInfo.ArgumentList.Add("-o");
            startInfo.ArgumentList.Add(output);
            using (var process = Process.Start(startInfo))
            {
                Assert.NotNull(process);
                Task<string> stdoutTask = process.StandardOutput.ReadToEndAsync();
                Task<string> stderrTask = process.StandardError.ReadToEndAsync();
                bool exited = process.WaitForExit(180000);
                if (!exited)
                {
                    try { process.Kill(entireProcessTree: true); } catch (InvalidOperationException) { /* raced exit */ }
                }
                stdoutTask.Wait(5000);
                stderrTask.Wait(5000);
                string stdout = stdoutTask.IsCompleted ? stdoutTask.Result : "";
                string stderr = stderrTask.IsCompleted ? stderrTask.Result : "";
                Assert.True(exited, $"CLI did not finish: {stderr}");
                Assert.True(process.ExitCode == 0, $"CLI failed ({process.ExitCode}): {stdout} {stderr}");
            }
            Assert.True(File.Exists(output), "CLI did not produce the output executable");
            byte[] elf = File.ReadAllBytes(output);
            Assert.Equal(new byte[] { 0x7F, (byte)'E', (byte)'L', (byte)'F' }, elf.AsSpan(0, 4).ToArray());
        }
        finally { TryDeleteDir(dir); }
    }

    [Fact]
    [SpecificationTest("TR-047-A")]
    public void NamespaceCallsPassAnnotatedNumberArguments()
    {
        string dir = TempDir("mod-ns-args");
        try
        {
            File.WriteAllText(dir + "/lib.ts",
                "export function f(a: number, b: number) { return a * 1000 + b; }\n");
            File.WriteAllText(dir + "/main.ts",
                "import * as ns from './lib';\n" +
                "const g = ns.f;\n" +
                "console.log(`${ns.f(5, 6)},${g(5, 6)}`);\n");

            byte[] pe = new CompilerDriver().EmitExecutableFromEntry(dir + "/main.ts");
            string stdout = RunExecutableCapturingStdout(pe);
            Assert.Contains("5006,5006", stdout);
        }
        finally { TryDeleteDir(dir); }
    }

    [Fact]
    [SpecificationTest("TR-047-A")]
    public void ChainedImportedClassConstructionAndMethodCallWorks()
    {
        string dir = TempDir("mod-class-chained");
        try
        {
            File.WriteAllText(dir + "/lib.ts",
                "export class Greeter { name: string; constructor(name: string) { this.name = name; } hello(): string { return `hi ${this.name}`; } }\n");
            File.WriteAllText(dir + "/main.ts",
                "import { Greeter } from './lib';\n" +
                "console.log(new Greeter(\"native\").hello());\n");

            byte[] pe = new CompilerDriver().EmitExecutableFromEntry(dir + "/main.ts");
            string stdout = RunExecutableCapturingStdout(pe);
            Assert.Contains("hi native", stdout);
        }
        finally { TryDeleteDir(dir); }
    }

    [Fact]
    [SpecificationTest("TR-047-A")]
    public void ImportedConstValuesResolveAndStayLive()
    {
        string dir = TempDir("mod-consts");
        try
        {
            File.WriteAllText(dir + "/lib.ts",
                "export const x = 42;\n" +
                "export let counter = 100;\n" +
                "export function bump() { counter += 1; }\n" +
                "export const s = \"hello\";\n");
            File.WriteAllText(dir + "/main.ts",
                "import { x, s, counter, bump } from './lib';\n" +
                "bump(); bump();\n" +
                "console.log(`${x},${counter},${s}`);\n");

            byte[] pe = new CompilerDriver().EmitExecutableFromEntry(dir + "/main.ts");
            string stdout = RunExecutableCapturingStdout(pe);
            Assert.Contains("42,102,hello", stdout);
        }
        finally { TryDeleteDir(dir); }
    }

    [Fact]
    [SpecificationTest("TR-047-A")]
    public void ImportedClassConstructsAndDispatchesMethods()
    {
        string dir = TempDir("mod-class");
        try
        {
            File.WriteAllText(dir + "/lib.ts",
                "export class C { constructor() { this.v = 7; } get() { return this.v * 1000 + 3; } }\n");
            File.WriteAllText(dir + "/main.ts",
                "import { C } from './lib';\n" +
                "const c = new C();\n" +
                "console.log(`${c.get()},${c instanceof C ? 77 : 99}`);\n");

            byte[] pe = new CompilerDriver().EmitExecutableFromEntry(dir + "/main.ts");
            string stdout = RunExecutableCapturingStdout(pe);
            Assert.Contains("7003,77", stdout);
        }
        finally { TryDeleteDir(dir); }
    }

    [Fact]
    [SpecificationTest("TR-047-A")]
    public void DefaultConstAndReExportedConstResolve()
    {
        string dir = TempDir("mod-const-default");
        try
        {
            File.WriteAllText(dir + "/lib.ts", "const y = 33;\nexport default y;\n");
            File.WriteAllText(dir + "/mid.ts", "export const z = 8;\n");
            File.WriteAllText(dir + "/re.ts", "export { z } from './mid';\n");
            File.WriteAllText(dir + "/main.ts",
                "import y from './lib';\n" +
                "import { z } from './re';\n" +
                "console.log(`${y},${z}`);\n");

            byte[] pe = new CompilerDriver().EmitExecutableFromEntry(dir + "/main.ts");
            string stdout = RunExecutableCapturingStdout(pe);
            Assert.Contains("33,8", stdout);
        }
        finally { TryDeleteDir(dir); }
    }

    [Fact]
    [SpecificationTest("TR-047-A")]
    public void SameNamedConstExportsFromTwoModulesDoNotCollide()
    {
        string dir = TempDir("mod-collide");
        try
        {
            File.WriteAllText(dir + "/a.ts", "export const x = 1;\n");
            File.WriteAllText(dir + "/b.ts", "export const x = 2;\n");
            File.WriteAllText(dir + "/main.ts",
                "import { x as xa } from './a';\n" +
                "import { x as xb } from './b';\n" +
                "console.log(`${xa},${xb}`);\n");

            byte[] pe = new CompilerDriver().EmitExecutableFromEntry(dir + "/main.ts");
            string stdout = RunExecutableCapturingStdout(pe);
            Assert.Contains("1,2", stdout);
        }
        finally { TryDeleteDir(dir); }
    }

    private static string FindRepoRoot()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null && !File.Exists(Path.Combine(dir.FullName, "TypeScriptRuntime.slnx")))
            dir = dir.Parent;
        Assert.NotNull(dir);
        return dir!.FullName;
    }

    private static string RunExecutableCapturingStdout(byte[] bytes)
    {
        Assert.True(OperatingSystem.IsWindows());
        string path = Path.Combine(Path.GetTempPath(), $"tsrt-{Guid.NewGuid():N}.exe");
        File.WriteAllBytes(path, bytes);
        try
        {
            using var process = Process.Start(new ProcessStartInfo(path)
            {
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
            });
            Assert.NotNull(process);
            // Async reads + bounded wait first (see RunExecutableCapturingBoth).
            using var stream = new MemoryStream();
            Task outTask = process.StandardOutput.BaseStream.CopyToAsync(stream);
            bool exited = process.WaitForExit(10000);
            if (!exited)
            {
                try { process.Kill(entireProcessTree: true); } catch (InvalidOperationException) { /* raced exit */ }
            }
            Assert.True(exited, "executable did not exit within 10 seconds");
            // Best-effort drain: grandchildren can hold pipes open past exit.
            outTask.Wait(5000);
            Assert.Equal(0, process.ExitCode);
            return Encoding.UTF8.GetString(stream.ToArray());
        }
        finally
        {
            try { File.Delete(path); } catch (IOException) { /* temp cleanup best-effort */ }
        }
    }
}
