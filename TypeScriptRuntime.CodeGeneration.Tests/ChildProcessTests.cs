using Specman.Testing;
using TypeScriptRuntime.CodeGeneration;
using TypeScriptRuntime.IntermediateRepresentation;

namespace TypeScriptRuntime.CodeGeneration.Tests;

/// <summary>child_process (TR-062): spawn/exec/execFile over CreateProcessW +
/// anonymous pipes, polled by the drain-loop child step. Programs execute
/// via $main with results written to files; children are real processes
/// (cmd.exe / ping.exe).</summary>
public class ChildProcessTests
{
    private static MachineCodeImage Compile(string source) =>
        new WindowsX64CodeGenerator().Compile(
            new CompilerDriver().CompileModuleFromText(source));

    private static string TempDir(string label) =>
        Path.Combine(Path.GetTempPath(), $"tsrt-{label}-{Guid.NewGuid():N}").Replace('\\', '/');

    private static string RunMain(string label, string programBody)
    {
        // Big-stack thread: compiling+executing the linked fs+child_process
        // image overflows the default xUnit thread stack in the compiler
        // (and the generated drain call chains are deep).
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
    [SpecificationTest("TR-062-A")]
    public void SpawnDeliversStdoutAndExitZero()
    {
        string text = RunMain("spawn",
            "import * as cp from 'child_process';\n" +
            "const c = cp.spawn('cmd.exe', ['/c', 'echo hello-child']);\n" +
            "c.stdout.setEncoding('utf8');\n" +
            "c.stdout.on('data', (d) => { fs.appendFileSync('OUTFILE', 'data:' + d.trim() + '|'); });\n" +
            "c.on('exit', (code) => { fs.appendFileSync('OUTFILE', 'exit:' + code + '|'); });\n" +
            "c.on('close', (code) => { fs.appendFileSync('OUTFILE', 'close:' + code); });\n");
        Assert.Equal("data:hello-child|exit:0|close:0", text);
    }

    [Fact]
    [SpecificationTest("TR-062-A")]
    public void LinuxChildThunksEmitted()
    {
        var module = new CompilerDriver().CompileModuleFromText(
            "import * as cp from 'child_process';\n" +
            "const c = cp.spawn('echo', ['hi']);\n");
        var image = new LinuxX64Backend().Compile(module);
        Assert.Contains("$thunk$CreateProcessW", image.FunctionOffsets.Keys);
        Assert.Contains("$thunk$WaitForSingleObject", image.FunctionOffsets.Keys);
        Assert.Contains("$thunk$PeekNamedPipe", image.FunctionOffsets.Keys);
        Assert.Contains("$thunk$GetExitCodeProcess", image.FunctionOffsets.Keys);
        int offset = image.FunctionOffsets["$thunk$CreateProcessW"];
        ReadOnlySpan<byte> thunk = image.Bytes.AsSpan(offset, 4096);
        // fork syscall number 57 = mov eax, 57 (B8 39 00 00 00).
        Assert.True(thunk.IndexOf(new byte[] { 0xB8, 0x39, 0x00, 0x00, 0x00 }) >= 0,
            "fork nr");
    }

    [Fact]
    [SpecificationTest("TR-062-B")]
    public void ExecDeliversOutputAndFailsOnNonzeroExit()
    {
        string text = RunMain("exec",
            "import * as cp from 'child_process';\n" +
            "cp.exec('echo exec-out', (e, stdout, stderr) => {\n" +
            "  fs.writeFileSync('OUTFILE', 'ok:' + (e === null ? 'null' : 'err') + ':' + stdout.trim());\n" +
            "});\n" +
            "cp.exec('exit 3', (e2, stdout2, stderr2) => {\n" +
            "  fs.appendFileSync('OUTFILE', '|fail:' + (e2 === null ? 'null' : e2.code));\n" +
            "});\n");
        Assert.Equal("ok:null:exec-out|fail:3", text);
    }

    [Fact]
    [SpecificationTest("TR-062-C")]
    public void KillTerminatesChildAndInheritExitsZero()
    {
        string text = RunMain("kill",
            "import * as cp from 'child_process';\n" +
            "const c = cp.spawn('cmd.exe', ['/c', 'echo inherit-hi'], { stdio: 'inherit' });\n" +
            "c.on('exit', (code) => { fs.appendFileSync('OUTFILE', 'inherit-exit:' + code + '|'); });\n" +
            "const p = cp.spawn('ping.exe', ['-n', '10', '127.0.0.1']);\n" +
            "p.on('exit', (code2) => { fs.appendFileSync('OUTFILE', 'killed-exit'); });\n" +
            "setTimeout(() => { p.kill(); }, 100);\n");
        Assert.Contains("inherit-exit:0|", text);
        Assert.Contains("killed-exit", text);
    }

    [Fact]
    [SpecificationTest("TR-062-D")]
    public void MissingExecutableSurfacesErrorEventWithoutCrashing()
    {
        string text = RunMain("missing",
            "import * as cp from 'child_process';\n" +
            "const c = cp.spawn('definitely-missing-exe-xyz-123');\n" +
            "c.on('error', (e) => { fs.appendFileSync('OUTFILE', 'error:' + e.code + '|'); });\n" +
            "cp.exec('definitely-missing-exe-xyz-123', (e2) => {\n" +
            "  fs.appendFileSync('OUTFILE', 'exec-error:' + (e2 === null ? 'null' : e2.code) + '|');\n" +
            "});\n" +
            "fs.appendFileSync('OUTFILE', 'alive|');\n");
        Assert.Contains("alive", text);
        Assert.Contains("error:ENOENT", text);
        // exec goes through cmd.exe, which itself exits 1 for a missing command.
        Assert.Contains("exec-error:1", text);
    }
}
