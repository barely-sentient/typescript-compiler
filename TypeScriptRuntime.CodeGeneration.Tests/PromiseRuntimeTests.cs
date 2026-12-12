using System.Diagnostics;
using Specman.Testing;
using TypeScriptRuntime.IntermediateRepresentation;
using TypeScriptRuntime.Parsing;

namespace TypeScriptRuntime.CodeGeneration.Tests;

public class PromiseRuntimeTests
{
    private static MachineCodeImage Compile(string source) =>
        new WindowsX64CodeGenerator().Compile(
            new IrLoweringPipeline().Lower(AstParser.Parse(source)));

    private static string TempPath(string label) =>
        Path.Combine(Path.GetTempPath(), $"tsrt-{label}-{Guid.NewGuid():N}.txt").Replace('\\', '/');

    private static void TryDelete(string path)
    {
        try { File.Delete(path); } catch (IOException) { /* temp cleanup best-effort */ }
    }

    [Fact]
    [SpecificationTest("TR-033-A")]
    public void ThenCallbackRunsAfterSynchronousCode()
    {
        string output = TempPath("promise-order");
        try
        {
            var image = Compile(
                "function cb(data: string) { fs.writeFileSync(\"" + output + "\", data); }\n" +
                "function f() {\n" +
                "    Promise.resolve(\"data\").then(cb);\n" +
                "    fs.writeFileSync(\"" + output + "\", \"sync\");\n" +
                "    return 1;\n" +
                "}\n");

            long ran = NativeExecution.Execute<Int64Func, long>(image, "f", f => f());
            Assert.Equal(1, ran);
            // Node order: sync write first, microtask callback overwrites at drain.
            Assert.Equal("data", File.ReadAllText(output));
        }
        finally { TryDelete(output); }
    }

    [Fact]
    [SpecificationTest("TR-033-A")]
    public void ThenCallbackRunsBeforeExecutableExits()
    {
        string output = TempPath("promise-pe");
        try
        {
            byte[] pe = new CompilerDriver().EmitExecutable(
                new IrLoweringPipeline().Lower(AstParser.Parse(
                    "function cb(d: string) { fs.writeFileSync(\"" + output + "\", d); }\n" +
                    "Promise.resolve(\"pe-data\").then(cb);\n")),
                "windows");

            RunExecutable(pe);
            Assert.Equal("pe-data", File.ReadAllText(output));
        }
        finally { TryDelete(output); }
    }

    [Fact]
    [SpecificationTest("TR-033-B")]
    public void ChainedThenTransformsAndAdoptsValues()
    {
        string output = TempPath("promise-chain");
        try
        {
            var image = Compile(
                "function step1(x: string) { return x + \"b\"; }\n" +
                "function step2(x: string) { return Promise.resolve(x + \"c\"); }\n" +
                "function done(x: string) { fs.writeFileSync(\"" + output + "\", x); }\n" +
                "function f() { Promise.resolve(\"a\").then(step1).then(step2).then(done); return 1; }\n");

            long ran = NativeExecution.Execute<Int64Func, long>(image, "f", f => f());
            Assert.Equal(1, ran);
            Assert.Equal("abc", File.ReadAllText(output));
        }
        finally { TryDelete(output); }
    }

    [Fact]
    [SpecificationTest("TR-033-C")]
    public void RejectionSkipsOnFulfilledAndReachesCatch()
    {
        string output = TempPath("promise-reject");
        try
        {
            var image = Compile(
                "function onF(x: string) { fs.writeFileSync(\"" + output + "\", \"wrong-\" + x); }\n" +
                "function onR(r: string) { fs.writeFileSync(\"" + output + "\", r); }\n" +
                "function f() { Promise.reject(\"boom\").then(onF).catch(onR); return 1; }\n");

            long ran = NativeExecution.Execute<Int64Func, long>(image, "f", f => f());
            Assert.Equal(1, ran);
            Assert.Equal("boom", File.ReadAllText(output));
        }
        finally { TryDelete(output); }
    }

    [Fact]
    [SpecificationTest("TR-033-D")]
    public void FinallyRunsAndOriginalValuePropagates()
    {
        string output = TempPath("promise-finally-out");
        string finOutput = TempPath("promise-finally-ran");
        try
        {
            var image = Compile(
                "function fin() { fs.writeFileSync(\"" + finOutput + "\", \"ran\"); }\n" +
                "function done(v: string) { fs.writeFileSync(\"" + output + "\", v); }\n" +
                "function f() { Promise.resolve(\"kept\").finally(fin).then(done); return 1; }\n");

            long ran = NativeExecution.Execute<Int64Func, long>(image, "f", f => f());
            Assert.Equal(1, ran);
            Assert.Equal("ran", File.ReadAllText(finOutput));
            Assert.Equal("kept", File.ReadAllText(output));
        }
        finally { TryDelete(output); TryDelete(finOutput); }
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
