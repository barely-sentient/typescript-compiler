using Specman.Testing;
using TypeScriptRuntime.CodeGeneration;
using TypeScriptRuntime.IntermediateRepresentation;

namespace TypeScriptRuntime.CodeGeneration.Tests;

/// <summary>os module (TR-066): stdlib/os.ts over os-primitives. Programs
/// execute via $main with results written to files.</summary>
public class OsTests
{
    private static MachineCodeImage Compile(string source) =>
        new WindowsX64CodeGenerator().Compile(
            new CompilerDriver().CompileModuleFromText(source));

    private static string TempDir(string label) =>
        Path.Combine(Path.GetTempPath(), $"tsrt-{label}-{Guid.NewGuid():N}").Replace('\\', '/');

    private static string RunMain(string label, string programBody)
    {
        string? result = null;
        Exception? failure = null;
        var thread = new Thread(() =>
        {
            string dir = TempDir(label);
            Directory.CreateDirectory(dir);
            try
            {
                string outFile = dir + "/out.txt";
                var image = Compile(
                    "import * as fs from 'fs';\n" +
                    programBody.Replace("OUTFILE", outFile));
                NativeExecution.Execute<Int64Func, long>(image, "$main", f => f());
                result = File.ReadAllText(outFile);
            }
            catch (Exception e) { failure = e; }
            finally
            {
                try { Directory.Delete(dir, recursive: true); } catch { }
            }
        }, 16_000_000);
        thread.Start();
        thread.Join();
        if (failure is not null) throw failure;
        return result!;
    }

    [Fact]
    [SpecificationTest("TR-066-A")]
    public void HomedirAndTmpdirReturnEnvironmentPaths()
    {
        // Bare `os` (no import) also exercises the ambient injection.
        string text = RunMain("osenv",
            "fs.writeFileSync('OUTFILE', os.homedir() + '|' + os.tmpdir());\n");
        string expectedHome = Environment.GetEnvironmentVariable("USERPROFILE") ?? "";
        string expectedTemp = Environment.GetEnvironmentVariable("TEMP") ?? "";
        Assert.Equal(expectedHome + "|" + expectedTemp, text);
    }

    [Fact]
    [SpecificationTest("TR-066-B")]
    public void CpusAndMemoryReturnSystemValues()
    {
        string text = RunMain("osmem",
            "import * as os from 'os';\n" +
            "const list = os.cpus();\n" +
            "const flags = (list.length >= 1 ? 'y' : 'n') + (list[0].model.length > 0 ? 'y' : 'n') +\n" +
            "  (os.totalmem() > 0 ? 'y' : 'n') + ((os.freemem() > 0 && os.freemem() <= os.totalmem()) ? 'y' : 'n') +\n" +
            "  (os.release().length > 0 ? 'y' : 'n') + (os.hostname().length > 0 ? 'y' : 'n');\n" +
            "fs.writeFileSync('OUTFILE', flags + '|' + os.platform() + '|' + os.arch() + '|' + list.length);\n");
        Assert.StartsWith("yyyyyy|win32|x64|", text);
    }

    [Fact]
    [SpecificationTest("TR-066-C")]
    public void UptimeReturnsNonNegativeNumber()
    {
        string text = RunMain("osup",
            "import * as os from 'os';\n" +
            "const up = os.uptime();\n" +
            "const ok = typeof up === 'number' && up >= 0 && up < 100000000 ? 'y' : 'n';\n" +
            "fs.writeFileSync('OUTFILE', ok + '|' + os.loadavg()[0] + ',' + os.loadavg()[1] + ',' + os.loadavg()[2]);\n");
        Assert.Equal("y|0,0,0", text);
    }

    [Fact]
    [SpecificationTest("TR-066-B")]
    public void LinuxOsThunksEmitted()
    {
        var module = new CompilerDriver().CompileModuleFromText(
            "import * as os from 'os';\n" +
            "os.cpus(); os.totalmem(); os.uptime(); os.hostname(); os.release();\n");
        var image = new LinuxX64Backend().Compile(module);
        Assert.Contains("$thunk$GetSystemInfo", image.FunctionOffsets.Keys);
        Assert.Contains("$thunk$GlobalMemoryStatusEx", image.FunctionOffsets.Keys);
        Assert.Contains("$thunk$GetComputerNameW", image.FunctionOffsets.Keys);
        Assert.Contains("$thunk$RtlGetVersion", image.FunctionOffsets.Keys);
        Assert.Contains("$thunk$RegOpenKeyExW", image.FunctionOffsets.Keys);
    }
}
