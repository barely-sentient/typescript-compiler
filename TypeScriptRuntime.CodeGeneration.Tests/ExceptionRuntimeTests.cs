using System.Diagnostics;
using Specman.Testing;
using TypeScriptRuntime.IntermediateRepresentation;
using TypeScriptRuntime.Parsing;

namespace TypeScriptRuntime.CodeGeneration.Tests;

public class ExceptionRuntimeTests
{
    private static MachineCodeImage Compile(string source) =>
        new WindowsX64CodeGenerator().Compile(
            new IrLoweringPipeline().Lower(AstParser.Parse(source)));

    private static IrModule Lower(string source) =>
        new IrLoweringPipeline().Lower(AstParser.Parse(source));

    [Fact]
    [SpecificationTest("TR-021-A")]
    public void ThrowInCalleeIsCaughtByCallersCatchBlock()
    {
        var image = Compile("""
            function callee() { throw 41; }
            function f() {
              try { callee(); return 0; } catch (e) { return e + 1; }
            }
            """);

        long result = NativeExecution.Execute<Int64Func, long>(image, "f", f => f());
        Assert.Equal(42, result);
    }

    [Fact]
    [SpecificationTest("TR-021-B")]
    public void FinallyOnExceptionPathAcrossFramesExecutes()
    {
        var image = Compile("""
            function callee() { throw 7; }
            function f() {
              const o = { n: 0 };
              try { callee(); } catch (e) { o.n = e; } finally { o.n += 1; }
              return o.n;
            }
            """);

        long result = NativeExecution.Execute<Int64Func, long>(image, "f", f => f());
        Assert.Equal(8, result); // catch assigned 7, finally incremented to 8
    }

    [Fact]
    [SpecificationTest("TR-021-C")]
    public void UnhandledThrowInExecutableTerminatesExecution()
    {
        byte[] pe = new CompilerDriver().EmitExecutable(Lower("throw 5;"), "windows");

        int exitCode = RunExecutable(pe);
        Assert.NotEqual(0, exitCode); // terminated by the unhandled-throw trap, not a clean exit
    }

    private static int RunExecutable(byte[] bytes)
    {
        Assert.True(OperatingSystem.IsWindows());
        string path = Path.Combine(Path.GetTempPath(), $"tsrt-{Guid.NewGuid():N}.exe");
        File.WriteAllBytes(path, bytes);
        try
        {
            var startInfo = new ProcessStartInfo(path) { UseShellExecute = false, CreateNoWindow = true };
            using var process = Process.Start(startInfo);
            Assert.NotNull(process);
            Assert.True(process.WaitForExit(10000), "executable did not exit within 10 seconds");
            return process.ExitCode;
        }
        finally
        {
            try { File.Delete(path); } catch (IOException) { /* temp cleanup best-effort */ }
        }
    }
}
