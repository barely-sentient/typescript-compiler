using Specman.Testing;
using TypeScriptRuntime.CodeGeneration;
using TypeScriptRuntime.IntermediateRepresentation;

namespace TypeScriptRuntime.CodeGeneration.Tests;

/// <summary>Process signals (TR-063): process.on/kill/removeListener over the
/// SetConsoleCtrlHandler + pending-mask prims. Handlers are stored in a
/// heap registry (blob+152), pending bits at blob+144, and dispatched by
/// the shared event-loop drain. Programs execute via $main with results
/// written to files (linked-module direct entry is not a supported harness
/// shape — see FsMinimisationTests).</summary>
public class SignalTests
{
    private static MachineCodeImage Compile(string source) =>
        new WindowsX64CodeGenerator().Compile(
            new CompilerDriver().CompileModuleFromText(source));

    private static string TempDir(string label) =>
        Path.Combine(Path.GetTempPath(), $"tsrt-{label}-{Guid.NewGuid():N}").Replace('\\', '/');

    private static string RunMain(string label, string programBody)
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
            return File.ReadAllText(outFile);
        }
        finally
        {
            try { Directory.Delete(dir, recursive: true); } catch { }
        }
    }

    [Fact]
    [SpecificationTest("TR-063-A")]
    public void SigintHandlerFiresOnSelfKill()
    {
        string text = RunMain("sigint",
            "process.on('SIGINT', () => { fs.writeFileSync('OUTFILE', 'fired'); });\n" +
            "process.kill(process.pid, 'SIGINT');\n" +
            "fs.appendFileSync('OUTFILE', '-done');\n");
        // Main-turn append runs first; the handler's writeFileSync at drain
        // time overwrites it. 'fired' alone proves the handler ran.
        Assert.Equal("fired", text);
    }

    [Fact]
    [SpecificationTest("TR-063-A")]
    public void HandlersFireInRegistrationOrderAndOffRemoves()
    {
        string text = RunMain("order",
            "const h1 = () => { fs.appendFileSync('OUTFILE', 'h1|'); };\n" +
            "const h2 = () => { fs.appendFileSync('OUTFILE', 'h2|'); };\n" +
            "const h3 = () => { fs.appendFileSync('OUTFILE', 'h3|'); };\n" +
            "process.on('SIGTERM', h1);\n" +
            "process.on('SIGTERM', h2);\n" +
            "process.on('SIGTERM', h3);\n" +
            "process.removeListener('SIGTERM', h2);\n" +
            "process.kill(process.pid, 'SIGTERM');\n");
        Assert.Equal("h1|h3|", text);
    }

    [Fact]
    [SpecificationTest("TR-063-A")]
    public void LinuxSignalThunksEmitted()
    {
        var module = new CompilerDriver().CompileModuleFromText(
            "process.on('SIGINT', () => {});\n" +
            "process.kill(process.pid, 'SIGINT');\n");
        var image = new LinuxX64Backend().Compile(module);
        Assert.Contains("$thunk$SetConsoleCtrlHandler", image.FunctionOffsets.Keys);
        Assert.Contains("$thunk$OpenProcess", image.FunctionOffsets.Keys);
        Assert.Contains("$thunk$TerminateProcess", image.FunctionOffsets.Keys);
        int offset = image.FunctionOffsets["$thunk$TerminateProcess"];
        ReadOnlySpan<byte> thunk = image.Bytes.AsSpan(offset, 64);
        // kill syscall number 62 = mov eax, 62 (B8 3E 00 00 00).
        Assert.True(thunk.IndexOf(new byte[] { 0xB8, 0x3E, 0x00, 0x00, 0x00 }) >= 0,
            "kill nr");
    }

    [Fact]
    [SpecificationTest("TR-063-B")]
    public void UnsupportedSignalThrowsNamingIt()
    {
        string text = RunMain("unsup",
            "let seen = 'no-throw';\n" +
            "try { process.on('SIGFOO', () => {}); }\n" +
            "catch (e) { seen = e.code + '|' + e.message; }\n" +
            "fs.writeFileSync('OUTFILE', seen);\n");
        Assert.Equal("ERR_UNKNOWN_SIGNAL|Unknown signal: SIGFOO", text);
    }

    [Fact]
    [SpecificationTest("TR-063-B")]
    public void UnsupportedKillSignalThrowsNamingIt()
    {
        string text = RunMain("unsupkill",
            "let seen = 'no-throw';\n" +
            "try { process.kill(process.pid, 'SIGBAR'); }\n" +
            "catch (e) { seen = e.code + '|' + e.message; }\n" +
            "fs.writeFileSync('OUTFILE', seen);\n");
        Assert.Equal("ERR_UNKNOWN_SIGNAL|Unknown signal: SIGBAR", text);
    }
}
