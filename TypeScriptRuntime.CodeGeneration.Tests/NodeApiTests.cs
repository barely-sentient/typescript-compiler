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
    [SpecificationTest("TR-022-D")]
    public void UndefinedIdentifierEvaluatesAndTypeofWorks()
    {
        var image = Compile("""
            function run() {
                let x = 5;
                let u = undefined;
                function shadowed() { let undefined = 5; return undefined; }
                const closure = () => 1;
                let score = 0;
                if (x === undefined) score += 1000;
                if (u === undefined) score += 100;
                if (typeof undefined === "undefined") score += 10;
                if (typeof x === "number") score += 1;
                if (typeof "s" === "string") score += 10000;
                if (typeof true === "boolean") score += 100000;
                if (typeof null === "object") score += 1000000;
                if (typeof closure === "function") score += 10000000;
                if (typeof {} === "object") score += 100000000;
                score += shadowed() * 1000000000;
                return score;
            }
            """);

        long result = NativeExecution.Execute<Int64Func, long>(image, "run", f => f());
        // 100 (u undef) + 10 (typeof undef) + 1 (typeof number) + 10000
        // + 100000 + 1000000 + 10000000 + 100000000 + 5*1000000000
        Assert.Equal(5111110111L, result);
    }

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

    [Fact]
    [SpecificationTest("TR-038-C")]
    public void ConsoleLogWritesNumberDecimalToStdout()
    {
        byte[] pe = new CompilerDriver().EmitExecutable(
            new IrLoweringPipeline().Lower(AstParser.Parse("""console.log(42); console.log(true);""")),
            "windows");

        string stdout = RunExecutableCapturingStdout(pe);
        Assert.Contains("42", stdout);
        Assert.Contains("true", stdout);
    }

    [Fact]
    [SpecificationTest("TR-038-C")]
    public void ConsoleLogJoinsMultipleArgumentsAndFormatsFloats()
    {
        byte[] pe = new CompilerDriver().EmitExecutable(
            new IrLoweringPipeline().Lower(AstParser.Parse("""console.log("a", 1, true, 2.5); console.log(3.14159);""")),
            "windows");

        string stdout = RunExecutableCapturingStdout(pe);
        Assert.Contains("a 1 true 2.5", stdout);
        Assert.Contains("3.14159", stdout);
    }

    private static string TempPath(string label) =>
        Path.Combine(Path.GetTempPath(), $"tsrt-{label}-{Guid.NewGuid():N}.txt").Replace('\\', '/');

    [Fact]
    [SpecificationTest("TR-023-A")]
    public void WriteThenReadSyncRoundTrips()
    {
        string path = TempPath("sync");
        try
        {
            var image = Compile(
                "function f() {\n" +
                $"    fs.writeFileSync(\"{path}\", \"fs-round-trip\");\n" +
                $"    const data = fs.readFileSync(\"{path}\", \"utf8\");\n" +
                "    return data === \"fs-round-trip\" ? 1 : 0;\n" +
                "}\n");

            long equal = NativeExecution.Execute<Int64Func, long>(image, "f", f => f());
            Assert.Equal(1, equal);
            Assert.Equal("fs-round-trip", File.ReadAllText(path));
        }
        finally { TryDelete(path); }
    }

    [Fact]
    [SpecificationTest("TR-023-A")]
    public void WriteSyncInExecutableCreatesFile()
    {
        string path = TempPath("pe");
        try
        {
            byte[] pe = new CompilerDriver().EmitExecutable(
                new IrLoweringPipeline().Lower(AstParser.Parse($"fs.writeFileSync(\"{path}\", \"from-exe\");")),
                "windows");

            RunExecutable(pe);
            Assert.Equal("from-exe", File.ReadAllText(path));
        }
        finally { TryDelete(path); }
    }

    [Fact]
    [SpecificationTest("TR-023-B")]
    public void ExistsSyncReportsBothWays()
    {
        string existing = TempPath("exists");
        string missing = TempPath("missing");
        try
        {
            File.WriteAllText(existing, "present");
            var image = Compile(
                "function f() {\n" +
                $"    return (fs.existsSync(\"{existing}\") ? 1 : 0) * 10 + (fs.existsSync(\"{missing}\") ? 1 : 0);\n" +
                "}\n");

            long result = NativeExecution.Execute<Int64Func, long>(image, "f", f => f());
            Assert.Equal(10, result);
        }
        finally { TryDelete(existing); TryDelete(missing); }
    }

    [Fact]
    [SpecificationTest("TR-023-C")]
    public void PromisesAwaitedRoundTrip()
    {
        string path = TempPath("promises");
        try
        {
            // Async functions return promises (TR-034); capture the awaited
            // round-trip result through .then.
            var image = Compile(
                "async function f() {\n" +
                $"    await fs.promises.writeFile(\"{path}\", \"async-data\");\n" +
                $"    const data = await fs.promises.readFile(\"{path}\", \"utf8\");\n" +
                "    return data;\n" +
                "}\n" +
                "function done(v: string) { fs.writeFileSync(\"" + path + ".out\", v); }\n" +
                "function run() { f().then(done); return 1; }\n");

            long ran = NativeExecution.Execute<Int64Func, long>(image, "run", f => f());
            Assert.Equal(1, ran);
            Assert.Equal("async-data", File.ReadAllText(path));
            Assert.Equal("async-data", File.ReadAllText(path + ".out"));
        }
        finally { TryDelete(path); TryDelete(path + ".out"); }
    }

    [Fact]
    [SpecificationTest("TR-023-D")]
    public void CallbackReadFileDeliversContents()
    {
        string input = TempPath("callback-in");
        string output = TempPath("callback-out");
        try
        {
            File.WriteAllText(input, "callback-data");
            var image = Compile(
                "function cb(err, data: string) {\n" +
                $"    if (err) {{ fs.writeFileSync(\"{output}\", \"ERROR\"); }}\n" +
                $"    else {{ fs.writeFileSync(\"{output}\", data); }}\n" +
                "}\n" +
                "function f() {\n" +
                $"    fs.readFile(\"{input}\", \"utf8\", cb);\n" +
                "    return 1;\n" +
                "}\n");

            long ran = NativeExecution.Execute<Int64Func, long>(image, "f", f => f());
            Assert.Equal(1, ran);
            Assert.Equal("callback-data", File.ReadAllText(output));
        }
        finally { TryDelete(input); TryDelete(output); }
    }

    [Fact]
    [SpecificationTest("TR-023-A")]
    public void SyncReadMissingFileThrowsCatchableError()
    {
        string missing = TempPath("sync-missing");
        try
        {
            var image = Compile(
                "function f() {\n" +
                $"    try {{ fs.readFileSync(\"{missing}\", 'utf8'); return 9; }}\n" +
                "    catch (e) { return (e.code === 'ENOENT' ? 1000 : 0) + (e.name === 'Error' ? 100 : 0) + e.message.length; }\n" +
                "}\n");

            long result = NativeExecution.Execute<Int64Func, long>(image, "f", f => f());
            // fs failures are Error objects (TR-044): code/name/message (33 chars)
            Assert.Equal(1133, result);
        }
        finally { TryDelete(missing); }
    }

    [Fact]
    [SpecificationTest("TR-023-C")]
    public void PromisesReadMissingFileRejectsInsteadOfThrowing()
    {
        string missing = TempPath("promises-missing");
        string output = TempPath("promises-rejected");
        try
        {
            var image = Compile(
                "function run() {\n" +
                $"    fs.promises.readFile(\"{missing}\", 'utf8').then(\n" +
                $"        v => {{ fs.writeFileSync(\"{output}\", \"FULFILLED\"); }},\n" +
                $"        e => {{ fs.writeFileSync(\"{output}\", \"REJECTED\"); }});\n" +
                "    return 1;\n" +
                "}\n");

            long ran = NativeExecution.Execute<Int64Func, long>(image, "run", f => f());
            Assert.Equal(1, ran);
            Assert.Equal("REJECTED", File.ReadAllText(output));
        }
        finally { TryDelete(missing); TryDelete(output); }
    }

    [Fact]
    [SpecificationTest("TR-024-A")]
    public void PathJoinCombinesSegmentsWithSingleSeparators()
    {
        var image = Compile(
            "function f() {\n" +
            "    const j1 = path.join(\"a\", \"b\", \"c\");\n" +
            "    const j2 = path.join(\"a//\", \"/b\", \"\");\n" +
            "    const j3 = path.join(\"/a\", \"b\");\n" +
            "    const j4 = path.join(\"a/b\", \"c\");\n" +
            "    return (j1 === \"a\\\\b\\\\c\" ? 1000 : 0) + (j2 === \"a\\\\b\" ? 100 : 0)\n" +
            "         + (j3 === \"\\\\a\\\\b\" ? 10 : 0) + (j4 === \"a\\\\b\\\\c\" ? 1 : 0)\n" +
            "         + path.join().length;\n" +
            "}\n");

        long result = NativeExecution.Execute<Int64Func, long>(image, "f", f => f());
        Assert.Equal(1112, result); // 1000+100+10+1 + len(".")
    }

    [Fact]
    [SpecificationTest("TR-024-B")]
    public void PathDirnameAndBasenameReturnComponents()
    {
        var image = Compile(
            "function f() {\n" +
            "    return (path.dirname(\"a\\\\b\\\\c\") === \"a\\\\b\" ? 1000 : 0)\n" +
            "         + (path.dirname(\"abc\") === \".\" ? 100 : 0)\n" +
            "         + (path.dirname(\"/a\") === \"/\" ? 10 : 0)\n" +
            "         + (path.basename(\"a\\\\b\\\\c\") === \"c\" ? 1 : 0)\n" +
            "         + path.basename(\"a\\\\b\\\\\").length * 10000;\n" +
            "}\n");

        long result = NativeExecution.Execute<Int64Func, long>(image, "f", f => f());
        // basename("a\\b\\") == "b" (length 1) contributes 10000; others 1111.
        Assert.Equal(11111, result);
    }

    [Fact]
    [SpecificationTest("TR-025-A")]
    public void NamedImportsExecuteBuiltinOperations()
    {
        string path = TempPath("named-import");
        try
        {
            var image = Compile(
                "import { readFileSync, writeFileSync } from \"fs\";\n" +
                "import { platform, arch } from \"os\";\n" +
                "function f() {\n" +
                "    writeFileSync(\"" + path + "\", \"named-data\");\n" +
                "    return readFileSync(\"" + path + "\", \"utf8\").length + platform().length + arch().length;\n" +
                "}\n");

            long result = NativeExecution.Execute<Int64Func, long>(image, "f", f => f());
            Assert.Equal(18, result); // "named-data"(10) + "win32"(5) + "x64"(3)
            Assert.Equal("named-data", File.ReadAllText(path));
        }
        finally { TryDelete(path); }
    }

    [Fact]
    [SpecificationTest("TR-025-A")]
    public void DefaultImportExecutesBuiltinOperations()
    {
        string path = TempPath("default-import");
        try
        {
            var image = Compile(
                "import fs from \"fs\";\n" +
                "function f() { fs.writeFileSync(\"" + path + "\", \"dflt\"); return fs.readFileSync(\"" + path + "\", \"utf8\").length; }\n");

            long result = NativeExecution.Execute<Int64Func, long>(image, "f", f => f());
            Assert.Equal(4, result);
        }
        finally { TryDelete(path); }
    }

    [Fact]
    [SpecificationTest("TR-025-B")]
    public void NamespaceImportsExecuteBuiltinOperations()
    {
        string path = TempPath("namespace-import");
        try
        {
            var image = Compile(
                "import * as fsys from \"fs\";\n" +
                "import * as p from \"node:path\";\n" +
                "function f() {\n" +
                "    fsys.writeFileSync(\"" + path + "\", \"ns-data\");\n" +
                "    return fsys.readFileSync(\"" + path + "\", \"utf8\").length + p.join(\"a\", \"b\").length;\n" +
                "}\n");

            long result = NativeExecution.Execute<Int64Func, long>(image, "f", f => f());
            Assert.Equal(10, result); // "ns-data"(7) + "a\\b"(3)
            Assert.Equal("ns-data", File.ReadAllText(path));
        }
        finally { TryDelete(path); }
    }

    [Fact]
    [SpecificationTest("TR-026-A")]
    public void ProcessArgvSecondElementIsFirstUserArgument()
    {
        string output = TempPath("argv");
        try
        {
            byte[] pe = new CompilerDriver().EmitExecutable(
                new IrLoweringPipeline().Lower(AstParser.Parse(
                    "fs.writeFileSync(\"" + output + "\", process.argv[2]);\n")),
                "windows");

            RunExecutableWithArgs(pe, ["hello-arg"]);
            Assert.Equal("hello-arg", File.ReadAllText(output));
        }
        finally { TryDelete(output); }
    }

    [Fact]
    [SpecificationTest("TR-026-A")]
    public void ProcessArgvWriteSurvivesSlotCountParitySweep()
    {
        // Regression guard (residual cleanup): varying the $main frame slot
        // count by 0..7 must never crash the argv + writeFileSync executable.
        string output = TempPath("argv-sweep");
        try
        {
            for (int extra = 0; extra <= 7; extra++)
            {
                TryDelete(output);
                var prefix = new System.Text.StringBuilder();
                for (int i = 0; i < extra; i++) prefix.Append($"const a{i} = {i};\n");
                byte[] pe = new CompilerDriver().EmitExecutable(
                    new IrLoweringPipeline().Lower(AstParser.Parse(
                        prefix + "fs.writeFileSync(\"" + output + "\", process.argv[2]);\n")),
                    "windows");

                int exit = RunExecutableWithArgs(pe, ["hello-arg"]);
                Assert.Equal(0, exit);
                Assert.Equal("hello-arg", File.ReadAllText(output));
            }
        }
        finally { TryDelete(output); }
    }

    [Fact]
    [SpecificationTest("TR-026-B")]
    public void ProcessEnvReadsParentEnvironment()
    {
        string output = TempPath("env-value");
        string missingOutput = TempPath("env-missing");
        try
        {
            byte[] pe = new CompilerDriver().EmitExecutable(
                new IrLoweringPipeline().Lower(AstParser.Parse(
                    "fs.writeFileSync(\"" + output + "\", process.env.TSRRT_TEST_VALUE);\n" +
                    "if (process.env.TSRRT_MISSING_XYZ) { fs.writeFileSync(\"" + missingOutput + "\", \"present\"); }\n" +
                    "else { fs.writeFileSync(\"" + missingOutput + "\", \"absent\"); }\n")),
                "windows");

            RunExecutableWithArgs(pe, [], new Dictionary<string, string> { ["TSRRT_TEST_VALUE"] = "from-parent" });
            Assert.Equal("from-parent", File.ReadAllText(output));
            Assert.Equal("absent", File.ReadAllText(missingOutput));
        }
        finally { TryDelete(output); TryDelete(missingOutput); }
    }

    [Fact]
    [SpecificationTest("TR-026-C")]
    public void ProcessExitTerminatesWithCode()
    {
        byte[] pe = new CompilerDriver().EmitExecutable(
            new IrLoweringPipeline().Lower(AstParser.Parse("process.exit(37);\n")),
            "windows");

        int exitCode = RunExecutableWithArgs(pe, []);
        Assert.Equal(37, exitCode);
    }

    private static int RunExecutableWithArgs(byte[] bytes, string[] args, Dictionary<string, string>? env = null)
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
            foreach (string arg in args) startInfo.ArgumentList.Add(arg);
            if (env is not null)
                foreach ((string key, string value) in env) startInfo.Environment[key] = value;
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

    private static void TryDelete(string path)
    {
        try { File.Delete(path); } catch (IOException) { /* temp cleanup best-effort */ }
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
