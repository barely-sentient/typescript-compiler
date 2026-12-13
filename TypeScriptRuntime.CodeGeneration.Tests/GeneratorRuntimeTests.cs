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
    [SpecificationTest("TR-041-A")]
    public void GeneratorBreakAndContinueAcrossSegments()
    {
        var image = Compile("""
            function* g() { let i = 0; while (true) { i++; yield i; if (i >= 3) { break; } } return 50; }
            function* k() { for (let i = 0; i < 5; i++) { if (i === 2) { continue; } yield i; } }
            function run() {
                const it = g();
                const a = it.next();
                const b = it.next();
                const c = it.next();
                const d = it.next();
                const it2 = k();
                const w = it2.next();
                const x = it2.next();
                const y = it2.next();
                const z = it2.next();
                return a.value * 10000000 + b.value * 1000000 + c.value * 100000 + d.value * 1000 + (d.done ? 100 : 0)
                    + w.value * 10000 + x.value * 1000 + y.value * 100 + z.value * 10 + (z.done ? 1 : 0);
            }
            """);

        long result = NativeExecution.Execute<Int64Func, long>(image, "run", f => f());
        // g: 1,2,3,return 50 done -> 12350100... scaled: 1*10^7+2*10^6+3*10^5+50*10^3+100
        // k: 0,1,3,4 done -> 0*10^4+1*10^3+3*100+4*10+1 = 1341; total below
        Assert.Equal(12351440, result);
    }

    [Fact]
    [SpecificationTest("TR-041-A")]
    public void GeneratorYieldsInsideForOfOverArray()
    {
        var image = Compile("""
            function* g() { let s = 0; for (const v of [5, 6, 7]) { yield v * 2; s += v; } yield s; }
            function* inner() { yield 3; yield 4; }
            function* outer() { for (const v of inner()) { yield v + 10; } }
            function run() {
                const it = g();
                const a = it.next();
                const b = it.next();
                const c = it.next();
                const d = it.next();
                const it2 = outer();
                const p = it2.next();
                const q = it2.next();
                return a.value * 10000000 + b.value * 1000000 + c.value * 100000 + d.value * 100
                    + p.value * 10000 + q.value;
            }
            """);

        long result = NativeExecution.Execute<Int64Func, long>(image, "run", f => f());
        // g: 10,12,14,18 -> 113401800; outer: 13,14 -> 130014; total:
        Assert.Equal(113401800 + 130014, result);
    }

    [Fact]
    [SpecificationTest("TR-041-A")]
    public void GeneratorYieldsKeysInsideForIn()
    {
        string output = TempPath("gen-forin");
        try
        {
            var image = Compile(
                "function* g() { const o = { a: 1, b: 2 }; for (const k in o) { yield k; } }\n" +
                "function run() {\n" +
                "    const it = g();\n" +
                "    const a = it.next();\n" +
                "    const b = it.next();\n" +
                $"    fs.writeFileSync(\"{output}\", `${{a.value}},${{b.value}}`);\n" +
                "    return 1;\n" +
                "}\n");

            long ran = NativeExecution.Execute<Int64Func, long>(image, "run", f => f());
            Assert.Equal(1, ran);
            Assert.Equal("a,b", File.ReadAllText(output));
        }
        finally { TryDelete(output); }
    }

    [Fact]
    [SpecificationTest("TR-041-A")]
    public void GeneratorYieldInsideSwitchCaseTest()
    {
        var image = Compile("""
            function* g() { switch (2) { case (yield 99): yield 10; break; case 2: yield 20; break; default: yield 77; } yield 3; }
            function run() {
                const it = g();
                const a = it.next();
                const b = it.next(2);
                const c = it.next();
                return a.value * 100000 + b.value * 1000 + c.value;
            }
            """);

        long result = NativeExecution.Execute<Int64Func, long>(image, "run", f => f());
        // Sent 2 matches the discriminant, so the first case body runs.
        Assert.Equal(9910003, result);
    }

    [Fact]
    [SpecificationTest("TR-041-A")]
    public void GeneratorNestedTryCatchAndRethrowAcrossSegments()
    {
        var image = Compile("""
            function* g() {
                try {
                    try { yield 1; throw 5; } catch (e) { yield e + 10; throw e + 100; }
                } catch (e2) { yield e2; }
                yield 3;
            }
            function run() {
                const it = g();
                const a = it.next();
                const b = it.next();
                const c = it.next();
                const d = it.next();
                return a.value * 1000000 + b.value * 10000 + c.value * 100 + d.value;
            }
            """);

        long result = NativeExecution.Execute<Int64Func, long>(image, "run", f => f());
        Assert.Equal(1160503, result);
    }

    [Fact]
    [SpecificationTest("TR-041-A")]
    public void GeneratorReturnInsideTryAndCatchRunsFinally()
    {
        var image = Compile("""
            function* g() { try { yield 1; return 42; } catch (e) { yield 9; } yield 3; }
            function* h() { try { yield 1; throw 5; } catch (e) { return e + 1; } finally { yield 77; } yield 3; }
            function run() {
                const it = g();
                const a = it.next();
                const b = it.next();
                const it2 = h();
                const p = it2.next();
                const q = it2.next();
                const r = it2.next();
                return a.value * 1000000 + b.value * 10000 + (b.done ? 1000 : 0)
                    + p.value * 100000 + q.value * 1000 + r.value * 10 + (r.done ? 1 : 0);
            }
            """);

        long result = NativeExecution.Execute<Int64Func, long>(image, "run", f => f());
        // g: yield 1, return 42 done. h: yield 1, finally yields 77, return 6 done.
        Assert.Equal(1L * 1000000 + 42L * 10000 + 1000 + 1L * 100000 + 77L * 1000 + 6L * 10 + 1, result);
    }

    [Fact]
    [SpecificationTest("TR-041-A")]
    public void GeneratorThrowThroughFinallyRethrowsAfterFinallyYields()
    {
        string output = TempPath("gen-finally-rethrow");
        try
        {
            var image = Compile(
                "function* g() { try { yield 1; throw 41; } finally { yield 77; } yield 3; }\n" +
                "function run() {\n" +
                "    let s = \"\";\n" +
                "    const it = g();\n" +
                "    try {\n" +
                "        const a = it.next(); s += `${a.value}`;\n" +
                "        const b = it.next(); s += `,${b.value}`;\n" +
                "        const c = it.next(); s += `,${c.value}`;\n" +
                "    } catch (e) { s += `,CAUGHT${e}`; }\n" +
                $"    fs.writeFileSync(\"{output}\", s);\n" +
                "    return 1;\n" +
                "}\n");

            long ran = NativeExecution.Execute<Int64Func, long>(image, "run", f => f());
            Assert.Equal(1, ran);
            Assert.Equal("1,77,CAUGHT41", File.ReadAllText(output));
        }
        finally { TryDelete(output); }
    }

    [Fact]
    [SpecificationTest("TR-041-A")]
    public void GeneratorParametersSeedSegmentEnvironments()
    {
        var image = Compile("""
            function* g(x) { yield x; yield x + 1; }
            function run() {
                const it = g(42);
                const a = it.next();
                const b = it.next();
                return a.value * 1000 + b.value;
            }
            """);

        long result = NativeExecution.Execute<Int64Func, long>(image, "run", f => f());
        Assert.Equal(42043, result);
    }

    [Fact]
    [SpecificationTest("TR-041-A")]
    public void GeneratorYieldsInsideSwitchWithFallthroughAndDefault()
    {
        var image = Compile("""
            function* g(x) { switch (x) { case 1: yield 10; case 2: yield 20; break; default: yield 99; } yield 3; }
            function* h(x) { switch (x) { case 1: yield 10; break; case 2: yield 20; break; default: yield 99; } yield 3; }
            function run() {
                const it = g(1);
                const a = it.next();
                const b = it.next();
                const c = it.next();
                const it2 = h(7);
                const p = it2.next();
                const q = it2.next();
                return a.value * 10000000 + b.value * 100000 + c.value * 1000 + p.value * 100 + q.value;
            }
            """);

        long result = NativeExecution.Execute<Int64Func, long>(image, "run", f => f());
        // g(1): fallthrough 10,20,3 ; h(7): default 99,3
        Assert.Equal(10L * 10000000 + 20L * 100000 + 3L * 1000 + 99L * 100 + 3, result);
    }

    [Fact]
    [SpecificationTest("TR-041-A")]
    public void GeneratorSuspensionInsideFinallyOnBothExits()
    {
        var image = Compile("""
            function* g() { try { yield 1; throw 5; } catch (e) { yield e; } finally { yield 77; } yield 3; }
            function* h() { try { yield 1; } catch (e) { yield 9; } finally { yield 7; } yield 3; }
            function run() {
                const it = g();
                const a = it.next();
                const b = it.next();
                const c = it.next();
                const d = it.next();
                const it2 = h();
                const p = it2.next();
                const q = it2.next();
                const r = it2.next();
                return a.value * 100000000 + b.value * 1000000 + c.value * 10000 + d.value * 100
                    + p.value * 10000 + q.value * 100 + r.value;
            }
            """);

        long result = NativeExecution.Execute<Int64Func, long>(image, "run", f => f());
        // g: 1,5,77,3 ; h: 1,7,3 (finally suspends on the normal exit too)
        Assert.Equal(1L * 100000000 + 5L * 1000000 + 77L * 10000 + 3L * 100 + 1L * 10000 + 7L * 100 + 3, result);
    }

    [Fact]
    [SpecificationTest("TR-041-A")]
    public void GeneratorYieldsAndThrowsInsideTryCatch()
    {
        var image = Compile("""
            function* g() { try { yield 1; throw 41; } catch (e) { yield e + 1; } yield 3; }
            function* h() { let s = 0; try { yield 1; throw 5; } catch (e) { yield e; } finally { s = 77; } yield s; }
            function run() {
                const it = g();
                const a = it.next();
                const b = it.next();
                const c = it.next();
                const it2 = h();
                const p = it2.next();
                const q = it2.next();
                const r = it2.next();
                return a.value * 10000000 + b.value * 100000 + c.value * 1000
                    + p.value * 100000000 + q.value * 1000000 + r.value;
            }
            """);

        long result = NativeExecution.Execute<Int64Func, long>(image, "run", f => f());
        // g: 1,42,3 scaled; h: 1,5,77 scaled (finally assigns s=77)
        Assert.Equal(1L * 10000000 + 42L * 100000 + 3L * 1000 + 1L * 100000000 + 5L * 1000000 + 77, result);
    }

    [Fact]
    [SpecificationTest("TR-041-C")]
    public void AsyncGeneratorThrowInsideTryIsCaught()
    {
        string output = TempPath("async-gen-try");
        try
        {
            var image = Compile(
                "function run() {\n" +
                "    async function* g() { try { yield await Promise.resolve(1); throw 7; } catch (e) { yield e + 1; } yield 3; }\n" +
                "    const it = g();\n" +
                $"    it.next().then(a => {{ fs.appendFileSync(\"{output}\", `${{a.value}}`); it.next().then(b => {{ fs.appendFileSync(\"{output}\", `,${{b.value}}`); it.next().then(c => {{ fs.appendFileSync(\"{output}\", `,${{c.value}}`); }}); }}); }});\n" +
                "    return 1;\n" +
                "}\n");

            long ran = NativeExecution.Execute<Int64Func, long>(image, "run", f => f());
            Assert.Equal(1, ran);
            Assert.Equal("1,8,3", File.ReadAllText(output));
        }
        finally { TryDelete(output); }
    }

    [Fact]
    [SpecificationTest("TR-041-A")]
    public void YieldStarDelegatesAndCapturesReturnValue()
    {
        var image = Compile("""
            function* inner() { yield 1; yield 2; return 9; }
            function* outer() { const r = yield* inner(); yield r; }
            function* sentOuter() { yield* inner2(); }
            function* inner2() { const x = yield 1; yield x + 1; }
            function run() {
                const it = outer();
                const a = it.next();
                const b = it.next();
                const c = it.next();
                const d = it.next();
                const it2 = sentOuter();
                const p = it2.next();
                const q = it2.next(41);
                return a.value * 100000 + b.value * 10000 + c.value * 1000 + d.value * 100 + (d.done ? 1 : 0)
                    + p.value * 1000000 + q.value;
            }
            """);

        long result = NativeExecution.Execute<Int64Func, long>(image, "run", f => f());
        // outer: 1,2,9(r),done -> 129001; sentOuter: p=1 (x1000000), q=42 (sent 41 + 1)
        Assert.Equal(129001 + 1000042, result);
    }

    [Fact]
    [SpecificationTest("TR-041-C")]
    public void AsyncGeneratorYieldStarDelegatesAwaitedValues()
    {
        string output = TempPath("async-gen-star");
        try
        {
            var image = Compile(
                "function run() {\n" +
                "    async function* inner() { yield await Promise.resolve(3); yield 4; }\n" +
                "    async function* outer() { yield* inner(); yield 5; }\n" +
                "    const g = outer();\n" +
                $"    g.next().then(a => {{ fs.appendFileSync(\"{output}\", `${{a.value}}`); g.next().then(b => {{ fs.appendFileSync(\"{output}\", `,${{b.value}}`); g.next().then(c => {{ fs.appendFileSync(\"{output}\", `,${{c.value}}`); }}); }}); }});\n" +
                "    return 1;\n" +
                "}\n");

            long ran = NativeExecution.Execute<Int64Func, long>(image, "run", f => f());
            Assert.Equal(1, ran);
            Assert.Equal("3,4,5", File.ReadAllText(output));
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
