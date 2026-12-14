using Specman.Testing;
using TypeScriptRuntime.CodeGeneration;
using TypeScriptRuntime.IntermediateRepresentation;

namespace TypeScriptRuntime.CodeGeneration.Tests;

/// <summary>path module in TypeScript (TR-067-E, migrated from TR-024 codegen).
/// Programs execute via $main with results written to files.</summary>
public class PathTests
{
    private static MachineCodeImage Compile(string source) =>
        new WindowsX64CodeGenerator().Compile(
            new CompilerDriver().CompileModuleFromText(source));

    private static string TempDir(string label) =>
        Path.Combine(Path.GetTempPath(), $"tsrt-{label}-{Guid.NewGuid():N}").Replace('\\', '/');

    private static string RunMain(string label, string programBody)
    {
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
    [SpecificationTest("TR-067-E")]
    public void PathOperationsMatchNodeResults()
    {
        string text = RunMain("pathops",
            "import * as path from 'path';\n" +
            "const lines = [\n" +
            "  path.join('a', 'b', 'c'),\n" +
            "  path.join('/a', 'b'),\n" +
            "  path.join(),\n" +
            "  path.join('a', '..', 'b'),\n" +
            "  path.dirname('a\\\\b\\\\c'),\n" +
            "  path.dirname('/a'),\n" +
            "  path.dirname('abc'),\n" +
            "  path.dirname('C:\\\\a'),\n" +
            "  path.basename('a\\\\b\\\\c'),\n" +
            "  path.basename('a\\\\b\\\\'),\n" +
            "  path.basename('/a/b.txt', '.txt'),\n" +
            "  path.isAbsolute('/a') ? 'abs' : 'rel',\n" +
            "  path.isAbsolute('C:\\\\a') ? 'abs' : 'rel',\n" +
            "  path.isAbsolute('C:a') ? 'abs' : 'rel',\n" +
            "  path.isAbsolute('a') ? 'abs' : 'rel',\n" +
            "  path.extname('a/b.txt'),\n" +
            "  path.relative('C:\\\\a\\\\b', 'C:\\\\a\\\\c'),\n" +
            "  path.resolve('x', 'C:\\\\abs'),\n" +
            "  path.posix.join('a', 'b/c'),\n" +
            "  path.posix.dirname('/a/b/c'),\n" +
            "  path.sep,\n" +
            "];\n" +
            "let out = '';\n" +
            "for (let i = 0; i < lines.length; i++) { if (i > 0) out = out + '|'; out = out + lines[i]; }\n" +
            "fs.writeFileSync('OUTFILE', out);\n");
        Assert.Equal(
            "a\\b\\c|\\a\\b|.|b|a\\b|/|.|C:\\|c|b|b|abs|abs|rel|rel|.txt|..\\c|C:\\abs|a/b/c|/a/b|\\",
            text);
    }

    [Fact]
    [SpecificationTest("TR-067-E")]
    public void PathResolveAnchorsAtProcessCwd()
    {
        string text = RunMain("pathcwd",
            "import * as path from 'path';\n" +
            "const r = path.resolve('x');\n" +
            "const ok = path.isAbsolute(r) && r.length > 2 && r.charAt(r.length - 2) === '\\\\' && r.charAt(r.length - 1) === 'x';\n" +
            "fs.writeFileSync('OUTFILE', ok ? 'yes' : 'no');\n");
        Assert.Equal("yes", text);
    }

    [Fact]
    [SpecificationTest("TR-067-E")]
    public void LinuxPathHasNoWin32Prims()
    {
        // Structural: the TS path module needs no path-specific thunks; the
        // image still compiles for Linux (process.cwd thunk present).
        var module = new CompilerDriver().CompileModuleFromText(
            "import * as path from 'path';\n" +
            "path.join('a', 'b'); path.resolve('x');\n");
        var image = new LinuxX64Backend().Compile(module);
        Assert.Contains("$thunk$GetCurrentDirectoryW", image.FunctionOffsets.Keys);
    }
}
