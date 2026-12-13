using System.Diagnostics;
using System.Text;
using Specman.Testing;
using TypeScriptRuntime.IntermediateRepresentation;
using TypeScriptRuntime.Parsing;

namespace TypeScriptRuntime.CodeGeneration.Tests;

/// <summary>Timers, process.nextTick and event-loop ordering (TR-045):
/// setTimeout expiry order after synchronous code, clearTimeout/setInterval,
/// callback arguments, nextTick priority, and awaiting a timer promise,
/// executed in-process with file side effects as the oracle.</summary>
public class TimerRuntimeTests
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
    [SpecificationTest("TR-045-A")]
    public void SetTimeoutCallbacksFireAfterSynchronousCodeInExpiryOrder()
    {
        string output = TempPath("timer-order");
        try
        {
            var image = Compile(
                "function run() {\n" +
                $"    setTimeout(() => {{ fs.appendFileSync(\"{output}\", \"1\"); }}, 10);\n" +
                $"    setTimeout(() => {{ fs.appendFileSync(\"{output}\", \"2\"); }}, 0);\n" +
                $"    setTimeout(() => {{ fs.appendFileSync(\"{output}\", \"3\"); }}, 5);\n" +
                $"    fs.writeFileSync(\"{output}\", \"S\");\n" +
                "    return 1;\n" +
                "}\n");

            long ran = NativeExecution.Execute<Int64Func, long>(image, "run", f => f());
            Assert.Equal(1, ran);
            Assert.Equal("S231", File.ReadAllText(output));
        }
        finally { TryDelete(output); }
    }

    [Fact]
    [SpecificationTest("TR-045-A")]
    public void ClearTimeoutPreventsFiring()
    {
        string output = TempPath("timer-clear");
        try
        {
            var image = Compile(
                "function run() {\n" +
                $"    const id = setTimeout(() => {{ fs.writeFileSync(\"{output}\", \"X\"); }}, 5);\n" +
                "    clearTimeout(id);\n" +
                $"    fs.writeFileSync(\"{output}\", \"done\");\n" +
                "    return 1;\n" +
                "}\n");

            long ran = NativeExecution.Execute<Int64Func, long>(image, "run", f => f());
            Assert.Equal(1, ran);
            Assert.Equal("done", File.ReadAllText(output));
        }
        finally { TryDelete(output); }
    }

    [Fact]
    [SpecificationTest("TR-045-A")]
    public void SetIntervalRepeatsUntilCleared()
    {
        string output = TempPath("timer-interval");
        try
        {
            var image = Compile(
                "function run() {\n" +
                "    let n = 0;\n" +
                $"    const id = setInterval(() => {{ n++; fs.writeFileSync(\"{output}\", `${{n}}`); if (n >= 3) clearInterval(id); }}, 5);\n" +
                "    return 1;\n" +
                "}\n");

            long ran = NativeExecution.Execute<Int64Func, long>(image, "run", f => f());
            Assert.Equal(1, ran);
            Assert.Equal("3", File.ReadAllText(output));
        }
        finally { TryDelete(output); }
    }

    [Fact]
    [SpecificationTest("TR-045-A")]
    public void AwaitingTimerPromiseResumesAfterExpiry()
    {
        string output = TempPath("timer-await");
        try
        {
            var image = Compile(
                "function run() {\n" +
                $"    (async () => {{ await new Promise((res, rej) => setTimeout(res, 5)); fs.writeFileSync(\"{output}\", \"ok\"); }})();\n" +
                "    return 1;\n" +
                "}\n");

            long ran = NativeExecution.Execute<Int64Func, long>(image, "run", f => f());
            Assert.Equal(1, ran);
            Assert.Equal("ok", File.ReadAllText(output));
        }
        finally { TryDelete(output); }
    }

    [Fact]
    [SpecificationTest("TR-045-A")]
    public void InlineAwaitOnTimerPromiseInsideConditionalResumes()
    {
        string output = TempPath("timer-await-inline");
        try
        {
            var image = Compile(
                "function run() {\n" +
                $"    (async () => {{ if (true) {{ await new Promise((res, rej) => setTimeout(res, 5)); }} fs.writeFileSync(\"{output}\", \"ok\"); }})();\n" +
                "    return 1;\n" +
                "}\n");

            long ran = NativeExecution.Execute<Int64Func, long>(image, "run", f => f());
            Assert.Equal(1, ran);
            Assert.Equal("ok", File.ReadAllText(output));
        }
        finally { TryDelete(output); }
    }

    [Fact]
    [SpecificationTest("TR-045-A")]
    public void UncaughtTimerExceptionReportsAndExitsNonzeroInExecutable()
    {
        byte[] pe = new CompilerDriver().EmitExecutable(
            new IrLoweringPipeline().Lower(AstParser.Parse("setTimeout(() => { throw \"timer-boom\"; }, 1);")),
            "windows");

        var (stdout, stderr, exitCode) = RunExecutableCapturingBoth(pe);
        Assert.Contains("timer-boom", stderr);
        Assert.Equal("", stdout);
        Assert.NotEqual(0, exitCode);
    }

    private static (string Stdout, string Stderr, int ExitCode) RunExecutableCapturingBoth(byte[] bytes)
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
            // Async reads + bounded wait first: a hung child must fail this
            // test in 10s, not block the suite forever (CopyTo before
            // WaitForExit would never reach the timeout).
            using var outStream = new MemoryStream();
            using var errStream = new MemoryStream();
            Task outTask = process.StandardOutput.BaseStream.CopyToAsync(outStream);
            Task errTask = process.StandardError.BaseStream.CopyToAsync(errStream);
            bool exited = process.WaitForExit(10000);
            if (!exited)
            {
                try { process.Kill(entireProcessTree: true); } catch (InvalidOperationException) { /* raced exit */ }
            }
            Assert.True(exited, "executable did not exit within 10 seconds");
            // Best-effort drain: grandchildren can hold pipes open past exit.
            outTask.Wait(5000);
            errTask.Wait(5000);
            return (Encoding.UTF8.GetString(outStream.ToArray()), Encoding.UTF8.GetString(errStream.ToArray()), process.ExitCode);
        }
        finally
        {
            try { File.Delete(path); } catch (IOException) { /* temp cleanup best-effort */ }
        }
    }

    [Fact]
    [SpecificationTest("TR-045-B")]
    public void NextTickRunsBeforeTimersWithArguments()
    {
        string output = TempPath("nexttick-order");
        try
        {
            var image = Compile(
                "function run() {\n" +
                $"    fs.writeFileSync(\"{output}\", \"S\");\n" +
                $"    setTimeout((x) => {{ fs.appendFileSync(\"{output}\", `${{x}}`); }}, 5, 42);\n" +
                $"    process.nextTick((y) => {{ fs.appendFileSync(\"{output}\", `${{y}}`); }}, 7);\n" +
                "    return 1;\n" +
                "}\n");

            long ran = NativeExecution.Execute<Int64Func, long>(image, "run", f => f());
            Assert.Equal(1, ran);
            Assert.Equal("S742", File.ReadAllText(output));
        }
        finally { TryDelete(output); }
    }

    [Fact]
    [SpecificationTest("TR-045-A")]
    public void SetTimeoutPassesMoreThanFourArguments()
    {
        string output = TempPath("timer-many-args");
        try
        {
            var image = Compile(
                "function run() {\n" +
                $"    setTimeout((a, b, c, d, e, f, g, h) => {{ fs.writeFileSync(\"{output}\", `${{a}},${{b}},${{c}},${{d}},${{e}},${{f}},${{g}},${{h}}`); }}, 1, 1, 2, 3, 4, 5, 6, 7, 8);\n" +
                "    return 1;\n" +
                "}\n");

            long ran = NativeExecution.Execute<Int64Func, long>(image, "run", f => f());
            Assert.Equal(1, ran);
            Assert.Equal("1,2,3,4,5,6,7,8", File.ReadAllText(output));
        }
        finally { TryDelete(output); }
    }

    [Fact]
    [SpecificationTest("TR-045-B")]
    public void NextTickPassesMoreThanFourArguments()
    {
        string output = TempPath("nexttick-many-args");
        try
        {
            var image = Compile(
                "function run() {\n" +
                $"    process.nextTick((a, b, c, d, e, f) => {{ fs.writeFileSync(\"{output}\", `${{a}},${{b}},${{c}},${{d}},${{e}},${{f}}`); }}, 1, 2, 3, 4, 5, 6);\n" +
                "    return 1;\n" +
                "}\n");

            long ran = NativeExecution.Execute<Int64Func, long>(image, "run", f => f());
            Assert.Equal(1, ran);
            Assert.Equal("1,2,3,4,5,6", File.ReadAllText(output));
        }
        finally { TryDelete(output); }
    }
}
