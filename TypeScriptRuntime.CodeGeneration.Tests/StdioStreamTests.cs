using System.Diagnostics;
using System.Text;
using Specman.Testing;
using TypeScriptRuntime.IntermediateRepresentation;
using TypeScriptRuntime.Parsing;

namespace TypeScriptRuntime.CodeGeneration.Tests;

/// <summary>Process stdio (TR-046): process.stdout/stderr.write emit exact
/// strings with no added newline, and console.error goes to stderr while
/// console.log goes to stdout, in the standalone executable.</summary>
public class StdioStreamTests
{
    private static byte[] EmitPe(string source) =>
        new CompilerDriver().EmitExecutable(
            new IrLoweringPipeline().Lower(AstParser.Parse(source)),
            "windows");

    [Fact]
    [SpecificationTest("TR-046-A")]
    public void ProcessStdoutWriteEmitsExactStringWithoutNewline()
    {
        byte[] pe = EmitPe("""process.stdout.write("exact-no-newline");""");

        var (stdout, stderr) = RunExecutableCapturingBoth(pe);
        Assert.Equal("exact-no-newline", stdout);
        Assert.Equal("", stderr);
    }

    [Fact]
    [SpecificationTest("TR-046-A")]
    public void ProcessStderrWriteEmitsExactStringWithoutNewline()
    {
        byte[] pe = EmitPe("""process.stderr.write("err-exact");""");

        var (stdout, stderr) = RunExecutableCapturingBoth(pe);
        Assert.Equal("", stdout);
        Assert.Equal("err-exact", stderr);
    }

    [Fact]
    [SpecificationTest("TR-046-B")]
    public void ConsoleErrorWritesToStderrWhileLogWritesToStdout()
    {
        byte[] pe = EmitPe("""console.log("to-stdout"); console.error("to-stderr");""");

        var (stdout, stderr) = RunExecutableCapturingBoth(pe);
        Assert.Equal("to-stdout\n", stdout);
        Assert.Equal("to-stderr\n", stderr);
    }

    // createReadStream is part of the TR-046 description without its own
    // criterion; these tests guard the basic stream behavior regardless.
    [Fact]
    public void CreateReadStreamDeliversDataAndEnd()
    {
        string data = Path.Combine(Path.GetTempPath(), $"tsrt-stream-{Guid.NewGuid():N}.txt").Replace('\\', '/');
        string output = data + ".out";
        try
        {
            File.WriteAllText(data, "stream-content-123");
            var image = new WindowsX64CodeGenerator().Compile(
                new IrLoweringPipeline().Lower(AstParser.Parse(
                    "function run() {\n" +
                    $"    fs.createReadStream(\"{data}\")\n" +
                    $"        .on('data', (chunk) => {{ fs.appendFileSync(\"{output}\", chunk.toString()); }})\n" +
                    $"        .on('end', () => {{ fs.appendFileSync(\"{output}\", \"|END\"); }});\n" +
                    "    return 1;\n" +
                    "}\n")));

            long ran = NativeExecution.Execute<Int64Func, long>(image, "run", f => f());
            Assert.Equal(1, ran);
            Assert.Equal("stream-content-123|END", File.ReadAllText(output));
        }
        finally
        {
            try { File.Delete(data); } catch (IOException) { /* temp cleanup best-effort */ }
            try { File.Delete(output); } catch (IOException) { /* temp cleanup best-effort */ }
        }
    }

    [Fact]
    public void CreateReadStreamDeliversErrorToErrorHandler()
    {
        string missing = Path.Combine(Path.GetTempPath(), $"tsrt-stream-missing-{Guid.NewGuid():N}.txt").Replace('\\', '/');
        string output = missing + ".out";
        try
        {
            var image = new WindowsX64CodeGenerator().Compile(
                new IrLoweringPipeline().Lower(AstParser.Parse(
                    "function run() {\n" +
                    $"    const s = fs.createReadStream(\"{missing}\");\n" +
                    $"    s.on('data', (chunk: string) => {{ fs.writeFileSync(\"{output}\", \"DATA\"); }});\n" +
                    $"    s.on('error', (e) => {{ fs.writeFileSync(\"{output}\", `${{e.code}},${{e.name}}`); }});\n" +
                    "    return 1;\n" +
                    "}\n")));

            long ran = NativeExecution.Execute<Int64Func, long>(image, "run", f => f());
            Assert.Equal(1, ran);
            Assert.Equal("ENOENT,Error", File.ReadAllText(output));
        }
        finally
        {
            try { File.Delete(output); } catch (IOException) { /* temp cleanup best-effort */ }
        }
    }

    [Fact]
    public void CreateReadStreamDeliversBoundedChunksForLargeFiles()
    {
        string data = Path.Combine(Path.GetTempPath(), $"tsrt-stream-big-{Guid.NewGuid():N}.txt").Replace('\\', '/');
        string output = data + ".out";
        try
        {
            string content = string.Concat(Enumerable.Range(0, 10000).Select(_ => "0123456789"));
            File.WriteAllText(data, content);
            var image = new WindowsX64CodeGenerator().Compile(
                new IrLoweringPipeline().Lower(AstParser.Parse(
                    "function run() {\n" +
                    $"    fs.createReadStream(\"{data}\")\n" +
                    $"        .on('data', (chunk) => {{ fs.appendFileSync(\"{output}\", `${{chunk.length}};`); fs.appendFileSync(\"{output}\", chunk.toString()); }})\n" +
                    $"        .on('end', () => {{ fs.appendFileSync(\"{output}\", \"|END\"); }});\n" +
                    "    return 1;\n" +
                    "}\n")));

            long ran = NativeExecution.Execute<Int64Func, long>(image, "run", f => f());
            Assert.Equal(1, ran);
            // Default mode delivers 64 KiB Buffer chunks (Node semantics).
            string expected =
                "65536;" + content[..65536] +
                "34464;" + content[65536..] + "|END";
            Assert.Equal(expected, File.ReadAllText(output));
        }
        finally
        {
            try { File.Delete(data); } catch (IOException) { /* temp cleanup best-effort */ }
            try { File.Delete(output); } catch (IOException) { /* temp cleanup best-effort */ }
        }
    }

    [Fact]
    public void CreateReadStreamEmptyFileFiresEndWithoutData()
    {
        string data = Path.Combine(Path.GetTempPath(), $"tsrt-stream-empty-{Guid.NewGuid():N}.txt").Replace('\\', '/');
        string output = data + ".out";
        try
        {
            File.WriteAllText(data, "");
            var image = new WindowsX64CodeGenerator().Compile(
                new IrLoweringPipeline().Lower(AstParser.Parse(
                    "function run() {\n" +
                    $"    fs.createReadStream(\"{data}\")\n" +
                    $"        .on('data', (chunk: string) => {{ fs.appendFileSync(\"{output}\", \"DATA\"); }})\n" +
                    $"        .on('end', () => {{ fs.appendFileSync(\"{output}\", \"|END\"); }});\n" +
                    "    return 1;\n" +
                    "}\n")));

            long ran = NativeExecution.Execute<Int64Func, long>(image, "run", f => f());
            Assert.Equal(1, ran);
            Assert.Equal("|END", File.ReadAllText(output));
        }
        finally
        {
            try { File.Delete(data); } catch (IOException) { /* temp cleanup best-effort */ }
            try { File.Delete(output); } catch (IOException) { /* temp cleanup best-effort */ }
        }
    }

    [Fact]
    public void CreateReadStreamWithUtf8EncodingDeliversStringChunks()
    {
        string data = Path.Combine(Path.GetTempPath(), $"tsrt-stream-utf8-{Guid.NewGuid():N}.txt").Replace('\\', '/');
        string output = data + ".out";
        try
        {
            File.WriteAllText(data, "stream-content-123");
            var image = new WindowsX64CodeGenerator().Compile(
                new IrLoweringPipeline().Lower(AstParser.Parse(
                    "function run() {\n" +
                    $"    fs.createReadStream(\"{data}\", {{ encoding: 'utf8' }})\n" +
                    $"        .on('data', (chunk: string) => {{ fs.appendFileSync(\"{output}\", chunk); }})\n" +
                    $"        .on('end', () => {{ fs.appendFileSync(\"{output}\", \"|END\"); }});\n" +
                    "    return 1;\n" +
                    "}\n")));

            long ran = NativeExecution.Execute<Int64Func, long>(image, "run", f => f());
            Assert.Equal(1, ran);
            Assert.Equal("stream-content-123|END", File.ReadAllText(output));
        }
        finally
        {
            try { File.Delete(data); } catch (IOException) { /* temp cleanup best-effort */ }
            try { File.Delete(output); } catch (IOException) { /* temp cleanup best-effort */ }
        }
    }

    [Fact]
    public void PipeToGenericDestinationWritesChunksAndEnds()
    {
        string data = Path.Combine(Path.GetTempPath(), $"tsrt-stream-pipe-{Guid.NewGuid():N}.txt").Replace('\\', '/');
        string output = data + ".out";
        try
        {
            File.WriteAllText(data, "pipe-content-456");
            var image = new WindowsX64CodeGenerator().Compile(
                new IrLoweringPipeline().Lower(AstParser.Parse(
                    "function run() {\n" +
                    "    const dest: any = { data: \"\" };\n" +
                    $"    dest.write = function (c: any) {{ this.data += c.toString(); }};\n" +
                    $"    dest.end = function () {{ fs.writeFileSync(\"{output}\", this.data + \"|ENDED\"); }};\n" +
                    $"    fs.createReadStream(\"{data}\").pipe(dest);\n" +
                    "    return 1;\n" +
                    "}\n")));

            long ran = NativeExecution.Execute<Int64Func, long>(image, "run", f => f());
            Assert.Equal(1, ran);
            Assert.Equal("pipe-content-456|ENDED", File.ReadAllText(output));
        }
        finally
        {
            try { File.Delete(data); } catch (IOException) { /* temp cleanup best-effort */ }
            try { File.Delete(output); } catch (IOException) { /* temp cleanup best-effort */ }
        }
    }

    [Fact]
    public void PipeToStdoutWritesFileContent()
    {
        string data = Path.Combine(Path.GetTempPath(), $"tsrt-stream-pipe-std-{Guid.NewGuid():N}.txt").Replace('\\', '/');
        try
        {
            File.WriteAllText(data, "piped-to-stdout");
            byte[] pe = EmitPe($"fs.createReadStream(\"{data}\", {{ encoding: 'utf8' }}).pipe(process.stdout);");

            var (stdout, stderr) = RunExecutableCapturingBoth(pe);
            Assert.Equal("piped-to-stdout", stdout);
            Assert.Equal("", stderr);
        }
        finally
        {
            try { File.Delete(data); } catch (IOException) { /* temp cleanup best-effort */ }
        }
    }

    [Fact]
    [SpecificationTest("TR-046-A")]
    public void CreateWriteStreamBuffersWritesAndFlushesOnEnd()
    {
        string output = Path.Combine(Path.GetTempPath(), $"tsrt-wstream-{Guid.NewGuid():N}.txt").Replace('\\', '/');
        try
        {
            var image = new WindowsX64CodeGenerator().Compile(
                new IrLoweringPipeline().Lower(AstParser.Parse(
                    "function run() {\n" +
                    $"    const w = fs.createWriteStream(\"{output}\");\n" +
                    "    const r1 = w.write(\"hello \");\n" +
                    "    w.write(\"world\");\n" +
                    "    w.write(Buffer.from(\"!\"));\n" +
                    "    w.end();\n" +
                    "    w.end();\n" +
                    "    return r1;\n" +
                    "}\n")));

            long ran = NativeExecution.Execute<Int64Func, long>(image, "run", f => f());
            Assert.Equal(1, ran);
            Assert.Equal("hello world!", File.ReadAllText(output));
        }
        finally
        {
            try { File.Delete(output); } catch (IOException) { /* temp cleanup best-effort */ }
        }
    }

    [Fact]
    [SpecificationTest("TR-046-A")]
    public void ReadStreamPipesIntoWriteStream()
    {
        string data = Path.Combine(Path.GetTempPath(), $"tsrt-wstream-src-{Guid.NewGuid():N}.txt").Replace('\\', '/');
        string output = data + ".out";
        try
        {
            File.WriteAllText(data, "piped-file-data-456");
            var image = new WindowsX64CodeGenerator().Compile(
                new IrLoweringPipeline().Lower(AstParser.Parse(
                    "function run() {\n" +
                    $"    fs.createReadStream(\"{data}\").pipe(fs.createWriteStream(\"{output}\"));\n" +
                    "    return 7;\n" +
                    "}\n")));

            long ran = NativeExecution.Execute<Int64Func, long>(image, "run", f => f());
            Assert.Equal(7, ran);
            Assert.Equal("piped-file-data-456", File.ReadAllText(output));
        }
        finally
        {
            try { File.Delete(data); } catch (IOException) { /* temp cleanup best-effort */ }
            try { File.Delete(output); } catch (IOException) { /* temp cleanup best-effort */ }
        }
    }

    [Fact]
    [SpecificationTest("TR-018-A")]
    public void TopLevelArrowThisIsUndefined()
    {
        byte[] pe = EmitPe("""
            const f = () => this;
            const g = () => this.x;
            console.log(f() === f());
            console.log(g());
            """);

        var (stdout, stderr) = RunExecutableCapturingBoth(pe);
        Assert.Equal("true\n0\n", stdout);
        Assert.Equal("", stderr);
    }

    private static (string Stdout, string Stderr) RunExecutableCapturingBoth(byte[] bytes)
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
            Assert.Equal(0, process.ExitCode);
            return (Encoding.UTF8.GetString(outStream.ToArray()), Encoding.UTF8.GetString(errStream.ToArray()));
        }
        finally
        {
            try { File.Delete(path); } catch (IOException) { /* temp cleanup best-effort */ }
        }
    }
}
