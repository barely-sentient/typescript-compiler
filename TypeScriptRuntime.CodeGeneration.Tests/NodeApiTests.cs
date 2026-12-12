using System.Diagnostics;
using System.Text;
using Specman.Testing;
using TypeScriptRuntime.IntermediateRepresentation;
using TypeScriptRuntime.Parsing;

namespace TypeScriptRuntime.CodeGeneration.Tests;

public class NodeApiTests
{
    private static MachineCodeImage Compile(string source) =>
        new WindowsX64CodeGenerator().Compile(
            new IrLoweringPipeline().Lower(AstParser.Parse(source)));

    [Fact]
    [SpecificationTest("TR-022-B")]
    public void ProcessPidReturnsExecutingProcessId()
    {
        var image = Compile("function f() { return process.pid; }");

        long pid = NativeExecution.Execute<Int64Func, long>(image, "f", f => f());
        Assert.Equal(Environment.ProcessId, pid);
    }

    [Fact]
    [SpecificationTest("TR-022-B")]
    public void OsPlatformReturnsWin32()
    {
        var image = Compile("function f() { return os.platform().length; }");

        long length = NativeExecution.Execute<Int64Func, long>(image, "f", f => f());
        Assert.Equal(5, length); // "win32"
    }

    [Fact]
    [SpecificationTest("TR-022-C")]
    public void ConsoleLogWritesStringAndNewlineToStdout()
    {
        byte[] pe = new CompilerDriver().EmitExecutable(
            new IrLoweringPipeline().Lower(AstParser.Parse("""console.log("hello-from-node");""")),
            "windows");

        string stdout = RunExecutableCapturingStdout(pe);
        Assert.Contains("hello-from-node", stdout);
    }

    private static string RunExecutableCapturingStdout(byte[] bytes)
    {
        Assert.True(OperatingSystem.IsWindows());
        string path = Path.Combine(Path.GetTempPath(), $"tsrt-{Guid.NewGuid():N}.exe");
        File.WriteAllBytes(path, bytes);
        try
        {
            var startInfo = new ProcessStartInfo(path)
            {
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
            };
            using var process = Process.Start(startInfo);
            Assert.NotNull(process);
            using var stream = new MemoryStream();
            process.StandardOutput.BaseStream.CopyTo(stream);
            Assert.True(process.WaitForExit(10000), "executable did not exit within 10 seconds");
            Assert.Equal(0, process.ExitCode);
            byte[] captured = stream.ToArray();
            string utf16 = Encoding.Unicode.GetString(captured);
            string utf8 = Encoding.UTF8.GetString(captured);
            return utf16.Contains("hello-from-node", StringComparison.Ordinal) ? utf16 : utf8;
        }
        finally
        {
            try { File.Delete(path); } catch (IOException) { /* temp cleanup best-effort */ }
        }
    }
}
