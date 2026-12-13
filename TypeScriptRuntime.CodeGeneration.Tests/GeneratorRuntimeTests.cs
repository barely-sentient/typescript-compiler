using Specman.Testing;
using TypeScriptRuntime.IntermediateRepresentation;
using TypeScriptRuntime.Parsing;

namespace TypeScriptRuntime.CodeGeneration.Tests;

/// <summary>Generator and async-generator runtime (TR-041): lazy yield
/// sequences through next(), iterator completion, for-of consumption and
/// awaited async-generator yields, executed in-process.</summary>
public class GeneratorRuntimeTests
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
    [SpecificationTest("TR-041-A")]
    public void GeneratorYieldsSequenceAndCompletesWithReturnValue()
    {
        var image = Compile("""
            function* g() { yield 1; yield 2; return 3; }
            function run() {
                const it = g();
                const a = it.next();
                const b = it.next();
                const c = it.next();
                const d = it.next();
                return a.value * 100000 + b.value * 10000 + c.value * 1000
                    + (c.done ? 100 : 0) + (a.done ? 10 : 0) + (d.done ? 1 : 0);
            }
            """);

        long result = NativeExecution.Execute<Int64Func, long>(image, "run", f => f());
        Assert.Equal(123101, result);
    }

    [Fact]
    [SpecificationTest("TR-041-A")]
    public void GeneratorIsLazyAndReceivesSentValues()
    {
        var image = Compile("""
            function run() {
                let counter = 0;
                function* g() { counter += 1; const x = yield 10; const y = yield x + 1; yield y * 2; }
                const it = g();
                const before = counter;
                const a = it.next();
                const b = it.next(41);
                const c = it.next(5);
                return before * 100000 + counter * 10000 + a.value * 1000 + b.value * 10 + c.value;
            }
            """);

        long result = NativeExecution.Execute<Int64Func, long>(image, "run", f => f());
        // before=0 (body not started at creation), counter=1 after first next,
        // a=10, b=41+1=42 (sent value), c=5*2=10 (second sent value)
        Assert.Equal(10000 + 10000 + 42 * 10 + 10, result);
    }

    [Fact]
    [SpecificationTest("TR-041-A")]
    public void GeneratorMethodYieldsThroughInstance()
    {
        var image = Compile("""
            class C { *m() { yield 8; yield 9; } }
            function run() {
                const c = new C();
                const it = c.m();
                return it.next().value * 10 + it.next().value;
            }
            """);

        long result = NativeExecution.Execute<Int64Func, long>(image, "run", f => f());
        Assert.Equal(89, result);
    }

    [Fact]
    [SpecificationTest("TR-041-A")]
    public void GeneratorYieldsInsideIfStatement()
    {
        var image = Compile("""
            function* g() { if (true) { yield 1; } yield 2; }
            function run() {
                const it = g();
                const a = it.next();
                const b = it.next();
                const c = it.next();
                return a.value * 10000 + b.value * 1000 + (c.done ? 100 : 0) + (b.done ? 10 : 0);
            }
            """);

        long result = NativeExecution.Execute<Int64Func, long>(image, "run", f => f());
        Assert.Equal(12100, result);
    }

    [Fact]
    [SpecificationTest("TR-041-A")]
    public void GeneratorYieldsInsideWhileAndForLoops()
    {
        var image = Compile("""
            function* g() { let i = 3; while (i > 0) { yield i; i--; } return 99; }
            function* k() { for (let i = 0; i < 3; i++) { yield i * 2; } }
            function run() {
                const it = g();
                const a = it.next();
                const b = it.next();
                const c = it.next();
                const d = it.next();
                const it2 = k();
                const x = it2.next();
                const y = it2.next();
                const z = it2.next();
                return a.value * 100000 + b.value * 10000 + c.value * 1000 + d.value * 10 + (d.done ? 1 : 0)
                    + x.value * 10000000 + y.value * 1000000 + z.value * 100000;
            }
            """);

        long result = NativeExecution.Execute<Int64Func, long>(image, "run", f => f());
        // while: 3,2,1,return 99 done -> 321991; for: 0,2,4 -> +2400000... x=0 first
        Assert.Equal(321991 + 2400000, result);
    }

    [Fact]
    [SpecificationTest("TR-041-C")]
    public void AsyncGeneratorYieldsInsideConditionalAfterAwait()
    {
        string output = TempPath("async-gen-if");
        try
        {
            var image = Compile(
                "function run() {\n" +
                "    async function* ag() { if (true) { yield await Promise.resolve(7); } yield 8; }\n" +
                "    const g = ag();\n" +
                $"    g.next().then(a => {{ fs.appendFileSync(\"{output}\", `${{a.value}}`); g.next().then(b => {{ fs.appendFileSync(\"{output}\", `,${{b.value}}`); }}); }});\n" +
                "    return 1;\n" +
                "}\n");

            long ran = NativeExecution.Execute<Int64Func, long>(image, "run", f => f());
            Assert.Equal(1, ran);
            Assert.Equal("7,8", File.ReadAllText(output));
        }
        finally { TryDelete(output); }
    }

    [Fact]
    [SpecificationTest("TR-041-B")]
    public void ForOfConsumesGeneratorValues()
    {
        var image = Compile("""
            function* g() { yield 3; yield 4; yield 5; }
            function run() {
                let s = 0;
                for (const v of g()) { s += v; }
                const it = g();
                for (const v of it) { s += v * 10; }
                return s;
            }
            """);

        long result = NativeExecution.Execute<Int64Func, long>(image, "run", f => f());
        Assert.Equal(132, result);
    }

    [Fact]
    [SpecificationTest("TR-041-C")]
    public void AsyncGeneratorYieldsAwaitedValuesInOrder()
    {
        string output = TempPath("async-gen");
        try
        {
            var image = Compile(
                "function run() {\n" +
                "    async function* ag() { yield await Promise.resolve(3); yield await Promise.resolve(4); return 9; }\n" +
                "    const g = ag();\n" +
                "    g.next().then(a => { g.next().then(b => { g.next().then(c => {\n" +
                $"        fs.writeFileSync(\"{output}\", `${{a.value * 10000 + b.value * 1000 + c.value * 100 + (c.done ? 10 : 0) + (a.done ? 1 : 0)}}`);\n" +
                "    }); }); });\n" +
                "    return 1;\n" +
                "}\n");

            long ran = NativeExecution.Execute<Int64Func, long>(image, "run", f => f());
            Assert.Equal(1, ran);
            Assert.Equal("34910", File.ReadAllText(output));
        }
        finally { TryDelete(output); }
    }

    [Fact]
    [SpecificationTest("TR-041-C")]
    public void ForAwaitConsumesAsyncGenerator()
    {
        string output = TempPath("for-await-gen");
        try
        {
            var image = Compile(
                "function run() {\n" +
                "    async function* ag() { yield 5; yield 6; }\n" +
                $"    (async () => {{ let s = 0; for await (const v of ag()) {{ s += v; }} fs.writeFileSync(\"{output}\", `${{s}}`); }})();\n" +
                "    return 1;\n" +
                "}\n");

            long ran = NativeExecution.Execute<Int64Func, long>(image, "run", f => f());
            Assert.Equal(1, ran);
            Assert.Equal("11", File.ReadAllText(output));
        }
        finally { TryDelete(output); }
    }
}
