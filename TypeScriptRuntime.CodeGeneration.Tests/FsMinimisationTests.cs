using Specman.Testing;
using TypeScriptRuntime.CodeGeneration;
using TypeScriptRuntime.IntermediateRepresentation;

namespace TypeScriptRuntime.CodeGeneration.Tests;

/// <summary>fs minimisation (TR-060): the fs surface lives in
/// stdlib/fs.ts over the fs-primitives provider; per-variant codegen
/// emitters and LowerFs* lowerer special-casing are gone. Structural
/// source scans pin the deletion, executed cases pin the Node error/stat
/// shapes, and a Linux compile pins the provider thunk set.</summary>
public class FsMinimisationTests
{
    private static string RepoFile(params string[] parts)
    {
        string dir = AppContext.BaseDirectory;
        while (dir is not null)
        {
            string candidate = Path.Combine(new[] { dir }.Concat(parts).ToArray());
            if (File.Exists(candidate)) return candidate;
            dir = Directory.GetParent(dir)?.FullName;
        }
        throw new InvalidOperationException("repo file not found: " + string.Join("/", parts));
    }

    private static MachineCodeImage Compile(string source) =>
        new WindowsX64CodeGenerator().Compile(
            new CompilerDriver().CompileModuleFromText(source));

    private static string TempDir(string label) =>
        Path.Combine(Path.GetTempPath(), $"tsrt-{label}-{Guid.NewGuid():N}").Replace('\\', '/');

    [Fact]
    [SpecificationTest("TR-060-A")]
    public void NoPerVariantFsSpecialsRemain()
    {
        // The 24 per-variant $nodeFs* targets and the LowerFs* lowerer
        // special-cases are deleted; only the $nodeFsp* prims remain.
        string lowerer = File.ReadAllText(RepoFile(
            "TypeScriptRuntime.IntermediateRepresentation", "AstLowerer.cs"));
        string fsStreams = File.ReadAllText(RepoFile(
            "TypeScriptRuntime.CodeGeneration", "Compiler",
            "WindowsX64CodeGenerator.FunctionCompiler.FsStreams.cs"));
        string calls = File.ReadAllText(RepoFile(
            "TypeScriptRuntime.CodeGeneration", "Compiler",
            "WindowsX64CodeGenerator.FunctionCompiler.Calls.cs"));

        foreach (string gone in new[]
                 {
                     "LowerFsCall", "LowerFsPromisesCall", "LowerFsWrite", "LowerFsReadSync",
                     "EmitFsReadUtf8", "EmitFsWrite(", "EmitFsStat(", "EmitFsRmRecursive",
                     "$nodeFsReadCb", "$nodeFsWritePromise", "$nodeFsStatCb", "$nodeFsExists\"",
                 })
        {
            Assert.DoesNotContain(gone, lowerer + fsStreams + calls);
        }
        Assert.Contains("$nodeFspOpen", fsStreams);
        Assert.Contains("FsPrimMethods", lowerer);
        Assert.Contains("EmitFsPrimCall", calls);
        Assert.True(File.Exists(RepoFile("stdlib", "fs.ts")), "stdlib/fs.ts must exist");
    }

    [Fact]
    [SpecificationTest("TR-060-B")]
    public void FsSurfaceRoundTripsThroughTsLayer()
    {
        // Compat spot-check of the whole surface through stdlib/fs.ts:
        // sync write/read/append, promises, callback form, stat, readdir,
        // recursive mkdir/rm — one executed program, encoded result.
        string root = TempDir("surface");
        try
        {
            Directory.CreateDirectory(root);
            // Top-level program executed via $main (the production entry
            // path): linked-module direct entry into user functions is
            // not a supported harness shape (module init lives in $main).
            var image = Compile(
                $"const f = \"{root}/a.txt\";\n" +
                "fs.writeFileSync(f, 'hello');\n" +
                "fs.appendFileSync(f, '!!');\n" +
                "const viaSync = fs.readFileSync(f, 'utf8');\n" +
                "const viaBuf = fs.readFileSync(f);\n" +
                "const st = fs.statSync(f);\n" +
                "fs.mkdirSync(\"" + root + "/x/y\", { recursive: true });\n" +
                "const names = fs.readdirSync(\"" + root + "\");\n" +
                "fs.promises.readFile(f, 'utf8').then(() => {});\n" +
                "fs.readFile(f, 'utf8', () => {});\n" +
                "fs.rmSync(\"" + root + "/x\", { recursive: true });\n" +
                "const code = (viaSync === 'hello!!' ? 10000 : 0) + (viaBuf.length === 7 ? 1000 : 0)\n" +
                "    + (st.size === 7 ? 100 : 0) + (names.includes('x') ? 10 : 0)\n" +
                "    + (fs.existsSync(\"" + root + "/x\") ? 1 : 0);\n" +
                $"fs.writeFileSync(\"{root}/result.txt\", '' + code);\n");
            NativeExecution.Execute<Int64Func, long>(image, "$main", f => f());
            Assert.Equal("11110", File.ReadAllText(root + "/result.txt"));
        }
        finally
        {
            try { Directory.Delete(root, recursive: true); } catch { }
        }
    }

    [Fact]
    [SpecificationTest("TR-060-C")]
    public void ErrorsCarryCodePathSyscallAndStatExposesLinkCheck()
    {
        string root = TempDir("errfields");
        try
        {
            Directory.CreateDirectory(root);
            File.WriteAllText(root + "/a.txt", "hello");
            string outFile = root + "/out.txt";
            var image = Compile(
                "function run() {\n" +
                $"    let code = ''; let syscall = ''; let hasPath = 0;\n" +
                $"    try {{ fs.readFileSync(\"{root}/nope.txt\", 'utf8'); }} catch (e) {{ code = e.code; syscall = e.syscall; hasPath = e.path ? 1 : 0; }}\n" +
                $"    const st = fs.statSync(\"{root}/a.txt\");\n" +
                $"    fs.writeFileSync(\"{outFile}\", code + '|' + syscall + '|' + hasPath + '|' + st.size + '|' + (st.isSymbolicLink() ? 1 : 0) + '|' + (st.isFile() ? 1 : 0));\n" +
                "    return 1;\n" +
                "}\n");
            long ran = NativeExecution.Execute<Int64Func, long>(image, "run", f => f());
            Assert.Equal(1, ran);
            Assert.Equal($"ENOENT|open|1|5|0|1", File.ReadAllText(outFile));
        }
        finally
        {
            try { Directory.Delete(root, recursive: true); } catch { }
        }
    }

    [Fact]
    [SpecificationTest("TR-060-D")]
    public void LinuxFsProgramEmitsProviderThunks()
    {
        var module = new CompilerDriver().CompileModuleFromText(
            "console.log(fs.readFileSync(\"/tmp/x.txt\", \"utf8\"));\n" +
            "fs.writeFileSync(\"/tmp/x.txt\", \"data\");\n" +
            "console.log(fs.statSync(\"/tmp/x.txt\").size);\n" +
            "console.log(fs.readdirSync(\"/tmp\").length);\n" +
            "fs.mkdirSync(\"/tmp/a\");\n" +
            "fs.rmSync(\"/tmp/x.txt\");\n" +
            "console.log(fs.existsSync(\"/tmp/x.txt\"));\n");
        var image = new LinuxX64Backend().Compile(module);
        foreach (string thunk in new[]
                 {
                     "$thunk$CreateFileW", "$thunk$ReadFile", "$thunk$WriteFile",
                     "$thunk$CloseHandle", "$thunk$GetFileAttributesExW",
                     "$thunk$GetFileAttributesW", "$thunk$FindFirstFileW",
                     "$thunk$FindNextFileW", "$thunk$FindClose",
                     "$thunk$CreateDirectoryW", "$thunk$DeleteFileW",
                     "$thunk$RemoveDirectoryW", "$thunk$GetLastError",
                 })
        {
            Assert.Contains(thunk, image.FunctionOffsets.Keys);
        }
    }
}
