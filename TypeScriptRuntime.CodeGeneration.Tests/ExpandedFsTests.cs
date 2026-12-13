using Specman.Testing;
using TypeScriptRuntime.IntermediateRepresentation;
using TypeScriptRuntime.Parsing;

namespace TypeScriptRuntime.CodeGeneration.Tests;

/// <summary>Expanded fs API (TR-044): statSync/readdirSync reporting,
/// mkdir/append/rm lifecycle, and Error-valued failures in promises and
/// callback forms, executed in-process against temp directories.</summary>
public class ExpandedFsTests
{
    private static MachineCodeImage Compile(string source) =>
        new WindowsX64CodeGenerator().Compile(
            new IrLoweringPipeline().Lower(AstParser.Parse(source)));

    private static string TempDir(string label) =>
        Path.Combine(Path.GetTempPath(), $"tsrt-{label}-{Guid.NewGuid():N}").Replace('\\', '/');

    private static void TryDeleteDir(string root)
    {
        try { if (Directory.Exists(root)) Directory.Delete(root, recursive: true); }
        catch (IOException) { /* temp cleanup best-effort */ }
    }

    private static void TryDelete(string path)
    {
        try { File.Delete(path); } catch (IOException) { /* temp cleanup best-effort */ }
    }

    [Fact]
    [SpecificationTest("TR-044-A")]
    public void StatSyncReportsSizeAndType()
    {
        string root = TempDir("stat");
        try
        {
            Directory.CreateDirectory(root + "/sub");
            File.WriteAllText(root + "/a.txt", "hello");
            var image = Compile(
                "function run() {\n" +
                $"    const f = fs.statSync(\"{root}/a.txt\");\n" +
                $"    const d = fs.statSync(\"{root}/sub\");\n" +
                "    return f.size * 10000 + (f.isFile() ? 1000 : 0) + (f.isDirectory() ? 100 : 0)\n" +
                "        + (d.isDirectory() ? 10 : 0) + (d.isFile() ? 1 : 0);\n" +
                "}\n");

            long result = NativeExecution.Execute<Int64Func, long>(image, "run", f => f());
            Assert.Equal(51010, result);
        }
        finally { TryDeleteDir(root); }
    }

    [Fact]
    [SpecificationTest("TR-044-A")]
    public void ReaddirSyncListsCreatedEntries()
    {
        string root = TempDir("readdir");
        try
        {
            Directory.CreateDirectory(root + "/sub");
            File.WriteAllText(root + "/a.txt", "hello");
            var image = Compile(
                "function run() {\n" +
                $"    const names = fs.readdirSync(\"{root}\");\n" +
                "    return names.length * 1000 + (names.includes('a.txt') ? 100 : 0) + (names.includes('sub') ? 10 : 0);\n" +
                "}\n");

            long result = NativeExecution.Execute<Int64Func, long>(image, "run", f => f());
            Assert.Equal(2110, result);
        }
        finally { TryDeleteDir(root); }
    }

    [Fact]
    [SpecificationTest("TR-044-A")]
    public void MkdirAppendAndRmLifecycle()
    {
        string root = TempDir("lifecycle");
        try
        {
            Directory.CreateDirectory(root + "/sub");
            File.WriteAllText(root + "/a.txt", "hello");
            File.WriteAllText(root + "/sub/b.txt", "world!");
            var image = Compile(
                "function run() {\n" +
                $"    fs.mkdirSync(\"{root}/x/y\", {{ recursive: true }});\n" +
                $"    fs.appendFileSync(\"{root}/a.txt\", \"!!\");\n" +
                $"    const len = fs.readFileSync(\"{root}/a.txt\", 'utf8').length;\n" +
                $"    fs.rmSync(\"{root}/sub\", {{ recursive: true }});\n" +
                $"    fs.rmSync(\"{root}/x\", {{ recursive: true }});\n" +
                $"    return (fs.existsSync(\"{root}/x/y\") ? 1000 : 0) + len * 100\n" +
                $"        + (fs.existsSync(\"{root}/sub\") ? 10 : 0);\n" +
                "}\n");

            long result = NativeExecution.Execute<Int64Func, long>(image, "run", f => f());
            Assert.Equal(700, result);
            Assert.False(Directory.Exists(root + "/sub"));
            Assert.False(Directory.Exists(root + "/x"));
            Assert.Equal("hello!!", File.ReadAllText(root + "/a.txt"));
        }
        finally { TryDeleteDir(root); }
    }

    [Fact]
    [SpecificationTest("TR-044-B")]
    public void PromisesReadMissingFileRejectsWithErrorObject()
    {
        string root = TempDir("prom-miss");
        string output = root + "-out.txt";
        try
        {
            Directory.CreateDirectory(root);
            var image = Compile(
                "function run() {\n" +
                $"    fs.promises.readFile(\"{root}/nope.txt\", 'utf8').then(\n" +
                $"        () => {{ fs.writeFileSync(\"{output}\", \"FULFILLED\"); }},\n" +
                $"        e => {{ fs.writeFileSync(\"{output}\", `${{e.code}},${{e.name}},${{e.message.length}}`); }});\n" +
                "    return 1;\n" +
                "}\n");

            long ran = NativeExecution.Execute<Int64Func, long>(image, "run", f => f());
            Assert.Equal(1, ran);
            Assert.Equal("ENOENT,Error,33", File.ReadAllText(output));
        }
        finally { TryDeleteDir(root); TryDelete(output); }
    }

    [Fact]
    [SpecificationTest("TR-044-B")]
    public void CallbackReadMissingFileDeliversErrorFirst()
    {
        string root = TempDir("cb-miss");
        string output = root + "-out.txt";
        try
        {
            Directory.CreateDirectory(root);
            var image = Compile(
                "function run() {\n" +
                $"    fs.readFile(\"{root}/nope.txt\", 'utf8', (e, d) => {{\n" +
                $"        fs.writeFileSync(\"{output}\", `${{e.code}},${{e.name}},${{d ? 1 : 0}}`);\n" +
                "    });\n" +
                "    return 1;\n" +
                "}\n");

            long ran = NativeExecution.Execute<Int64Func, long>(image, "run", f => f());
            Assert.Equal(1, ran);
            Assert.Equal("ENOENT,Error,0", File.ReadAllText(output));
        }
        finally { TryDeleteDir(root); TryDelete(output); }
    }
}
