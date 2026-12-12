using System.Diagnostics;
using Specman.Testing;
using TypeScriptRuntime.IntermediateRepresentation;
using TypeScriptRuntime.Parsing;

namespace TypeScriptRuntime.CodeGeneration.Tests;

public class ClosureRuntimeTests
{
    private static MachineCodeImage Compile(string source) =>
        new WindowsX64CodeGenerator().Compile(
            new IrLoweringPipeline().Lower(AstParser.Parse(source)));

    [Fact]
    [SpecificationTest("TR-036-A")]
    public void NestedFunctionMutatesCapturedVariable()
    {
        var image = Compile("""
            function makeCounter() {
                let count = 0;
                return function () { count += 1; return count; };
            }
            function run() {
                const inc = makeCounter();
                inc();
                inc();
                return inc();
            }
            """);

        long result = NativeExecution.Execute<Int64Func, long>(image, "run", f => f());
        Assert.Equal(3, result);
    }

    [Fact]
    [SpecificationTest("TR-036-B")]
    public void GlobalWrittenInOneFunctionReadsBackInAnother()
    {
        string output = Path.Combine(Path.GetTempPath(), $"tsrt-{Guid.NewGuid():N}.txt").Replace('\\', '/');
        try
        {
            byte[] pe = new CompilerDriver().EmitExecutable(
                new IrLoweringPipeline().Lower(AstParser.Parse(
                    "let shared = 10;\n" +
                    "function bump() { shared += 5; }\n" +
                    "function read() { return shared; }\n" +
                    "bump();\n" +
                    "fs.writeFileSync(\"" + output + "\", read() === 15 ? \"fifteen\" : \"other\");\n")),
                "windows");

            RunExecutable(pe);
            Assert.Equal("fifteen", File.ReadAllText(output));
        }
        finally
        {
            try { File.Delete(output); } catch (IOException) { /* temp cleanup best-effort */ }
        }
    }

    [Fact]
    [SpecificationTest("TR-036-C")]
    public void ClosuresCreatedInLoopRetainIndependentCapturedParameters()
    {
        var image = Compile("""
            function make(start) {
                return function () { start += 1; return start; };
            }
            function run() {
                const fns = [];
                for (let i = 0; i < 2; i++) { fns[i] = make(i * 10); }
                fns[0]();
                fns[0]();
                fns[1]();
                return fns[0]() * 100 + fns[1]();
            }
            """);

        long result = NativeExecution.Execute<Int64Func, long>(image, "run", f => f());
        // f0 starts at 0, called 3 times -> 3; f1 starts at 10, called 2 times -> 12.
        Assert.Equal(312, result);
    }

    private static void RunExecutable(byte[] bytes)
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
            Assert.True(process.WaitForExit(10000), "executable did not exit within 10 seconds");
            Assert.Equal(0, process.ExitCode);
        }
        finally
        {
            try { File.Delete(path); } catch (IOException) { /* temp cleanup best-effort */ }
        }
    }
}
