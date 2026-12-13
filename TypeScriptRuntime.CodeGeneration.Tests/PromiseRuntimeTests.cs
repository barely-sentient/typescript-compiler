using System.Diagnostics;
using System.Text;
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
    [SpecificationTest("TR-034-F")]
    public void AwaitedContinuationRunsAfterSynchronousCode()
    {
        string output = TempPath("await-order");
        try
        {
            var image = Compile(
                "function run() {\n" +
                "    let log = \"\";\n" +
                "    async function f() { log += \"A\"; await Promise.resolve(1); log += \"C\"; }\n" +
                $"    f().then(() => {{ fs.writeFileSync(\"{output}\", log); }});\n" +
                "    log += \"S\";\n" +
                "    return 1;\n" +
                "}\n");

            long ran = NativeExecution.Execute<Int64Func, long>(image, "run", f => f());
            Assert.Equal(1, ran);
            Assert.Equal("ASC", File.ReadAllText(output));
        }
        finally { TryDelete(output); }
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

    [Fact]
    [SpecificationTest("TR-034-A")]
    public void AsyncFunctionReturnsPromiseOfReturnValue()
    {
        string output = TempPath("async-return");
        try
        {
            var image = Compile(
                "async function f() { return \"async-value\"; }\n" +
                "function done(v: string) { fs.writeFileSync(\"" + output + "\", v); }\n" +
                "function run() { f().then(done); return 1; }\n");

            long ran = NativeExecution.Execute<Int64Func, long>(image, "run", f => f());
            Assert.Equal(1, ran);
            Assert.Equal("async-value", File.ReadAllText(output));
        }
        finally { TryDelete(output); }
    }

    [Fact]
    [SpecificationTest("TR-034-B")]
    public void AwaitUnwrapsFulfilledPromiseInsideAsyncFunction()
    {
        string output = TempPath("await-fulfilled");
        try
        {
            var image = Compile(
                "async function f() { const v = await Promise.resolve(\"xy\"); return v + \"z\"; }\n" +
                "function done(v: string) { fs.writeFileSync(\"" + output + "\", v); }\n" +
                "function run() { f().then(done); return 1; }\n");

            long ran = NativeExecution.Execute<Int64Func, long>(image, "run", f => f());
            Assert.Equal(1, ran);
            Assert.Equal("xyz", File.ReadAllText(output));
        }
        finally { TryDelete(output); }
    }

    [Fact]
    [SpecificationTest("TR-034-C")]
    public void AwaitRejectedDeliversReasonToCatchBlock()
    {
        string output = TempPath("await-rejected");
        try
        {
            var image = Compile(
                "async function f() { try { await Promise.reject(\"bad\"); return \"no\"; } catch (e) { return \"caught\"; } }\n" +
                "function done(v: string) { fs.writeFileSync(\"" + output + "\", v); }\n" +
                "function run() { f().then(done); return 1; }\n");

            long ran = NativeExecution.Execute<Int64Func, long>(image, "run", f => f());
            Assert.Equal(1, ran);
            Assert.Equal("caught", File.ReadAllText(output));
        }
        finally { TryDelete(output); }
    }

    [Fact]
    [SpecificationTest("TR-034-D")]
    public void ExecutorResolveFulfilsPromise()
    {
        string output = TempPath("executor-resolve");
        try
        {
            var image = Compile(
                "function done(v: string) { fs.writeFileSync(\"" + output + "\", v); }\n" +
                "function run() {\n" +
                "    new Promise(function (resolve, reject) { resolve(\"made\"); }).then(done);\n" +
                "    return 1;\n" +
                "}\n");

            long ran = NativeExecution.Execute<Int64Func, long>(image, "run", f => f());
            Assert.Equal(1, ran);
            Assert.Equal("made", File.ReadAllText(output));
        }
        finally { TryDelete(output); }
    }

    [Fact]
    [SpecificationTest("TR-034-F")]
    public void AwaitInsideConditionalDefersToMicrotask()
    {
        string output = TempPath("await-if-order");
        try
        {
            var image = Compile(
                "function run() {\n" +
                "    let log = \"\";\n" +
                $"    (async () => {{ log += \"A\"; if (true) {{ await Promise.resolve(1); log += \"C\"; }} log += \"D\"; fs.writeFileSync(\"{output}\", log); }})();\n" +
                "    log += \"S\";\n" +
                "    return 1;\n" +
                "}\n");

            long ran = NativeExecution.Execute<Int64Func, long>(image, "run", f => f());
            Assert.Equal(1, ran);
            Assert.Equal("ASCD", File.ReadAllText(output));
        }
        finally { TryDelete(output); }
    }

    [Fact]
    [SpecificationTest("TR-034-F")]
    public void AwaitInsideWhileLoopDefersEachIteration()
    {
        string output = TempPath("await-while-order");
        try
        {
            var image = Compile(
                "function run() {\n" +
                $"    (async () => {{ let s = 0; let i = 0; while (i < 3) {{ s += i; await Promise.resolve(1); i++; }} fs.writeFileSync(\"{output}\", `${{s}}`); }})();\n" +
                "    return 1;\n" +
                "}\n");

            long ran = NativeExecution.Execute<Int64Func, long>(image, "run", f => f());
            Assert.Equal(1, ran);
            Assert.Equal("3", File.ReadAllText(output));
        }
        finally { TryDelete(output); }
    }

    [Fact]
    [SpecificationTest("TR-034-F")]
    public void AwaitInsideWhileLoopWithBreakDefersEachIteration()
    {
        string output = TempPath("await-while-break");
        try
        {
            var image = Compile(
                "function run() {\n" +
                $"    (async () => {{ let s = 0; let i = 0; while (true) {{ i++; await Promise.resolve(1); s += i; if (i >= 3) {{ break; }} }} fs.writeFileSync(\"{output}\", `${{s}}`); }})();\n" +
                "    return 1;\n" +
                "}\n");

            long ran = NativeExecution.Execute<Int64Func, long>(image, "run", f => f());
            Assert.Equal(1, ran);
            Assert.Equal("6", File.ReadAllText(output));
        }
        finally { TryDelete(output); }
    }

    [Fact]
    [SpecificationTest("TR-034-F")]
    public void AwaitInsideForOfOverArrayAccumulates()
    {
        string output = TempPath("await-forof-array");
        try
        {
            var image = Compile(
                "function run() {\n" +
                $"    (async () => {{ let s = 0; for (const v of [10, 20, 30]) {{ await Promise.resolve(1); s += v; }} fs.writeFileSync(\"{output}\", `${{s}}`); }})();\n" +
                "    return 1;\n" +
                "}\n");

            long ran = NativeExecution.Execute<Int64Func, long>(image, "run", f => f());
            Assert.Equal(1, ran);
            Assert.Equal("60", File.ReadAllText(output));
        }
        finally { TryDelete(output); }
    }

    [Fact]
    [SpecificationTest("TR-034-F")]
    public void ForAwaitOverAsyncGeneratorWithAwaitInside()
    {
        string output = TempPath("forawait-gen");
        try
        {
            var image = Compile(
                "function run() {\n" +
                "    async function* src() { yield 4; yield 5; }\n" +
                $"    (async () => {{ let s = 0; for await (const v of src()) {{ await Promise.resolve(1); s += v; }} fs.writeFileSync(\"{output}\", `${{s}}`); }})();\n" +
                "    return 1;\n" +
                "}\n");

            long ran = NativeExecution.Execute<Int64Func, long>(image, "run", f => f());
            Assert.Equal(1, ran);
            Assert.Equal("9", File.ReadAllText(output));
        }
        finally { TryDelete(output); }
    }

    [Fact]
    [SpecificationTest("TR-034-F")]
    public void AwaitAndThrowInsideSegmentedTryCatchFinally()
    {
        string output = TempPath("await-try-seg");
        try
        {
            var image = Compile(
                "function run() {\n" +
                $"    (async () => {{ let s = \"\"; try {{ s += \"A\"; await Promise.resolve(1); s += \"B\"; throw new Error(\"z\"); }} catch (e) {{ await Promise.resolve(2); s += \"C\" + e.message; }} finally {{ s += \"F\"; }} fs.writeFileSync(\"{output}\", s); }})();\n" +
                "    return 1;\n" +
                "}\n");

            long ran = NativeExecution.Execute<Int64Func, long>(image, "run", f => f());
            Assert.Equal(1, ran);
            Assert.Equal("ABCzF", File.ReadAllText(output));
        }
        finally { TryDelete(output); }
    }

    [Fact]
    [SpecificationTest("TR-034-F")]
    public void AwaitRejectionInsideSegmentedTryIsCaught()
    {
        string output = TempPath("await-try-reject");
        try
        {
            var image = Compile(
                "function run() {\n" +
                $"    (async () => {{ let s = \"\"; try {{ await Promise.reject(new Error(\"r\")); s += \"NO\"; }} catch (e) {{ s += \"C:\" + e.message; }} fs.writeFileSync(\"{output}\", s); }})();\n" +
                "    return 1;\n" +
                "}\n");

            long ran = NativeExecution.Execute<Int64Func, long>(image, "run", f => f());
            Assert.Equal(1, ran);
            Assert.Equal("C:r", File.ReadAllText(output));
        }
        finally { TryDelete(output); }
    }

    [Fact]
    [SpecificationTest("TR-034-F")]
    public void AwaitInsideSwitchCaseInSegmentedAsync()
    {
        string output = TempPath("await-switch");
        try
        {
            var image = Compile(
                "function run() {\n" +
                $"    (async () => {{ let s = 0; switch (2) {{ case 1: s = 1; break; case 2: await Promise.resolve(1); s = 22; break; default: s = 99; }} fs.writeFileSync(\"{output}\", `${{s}}`); }})();\n" +
                "    return 1;\n" +
                "}\n");

            long ran = NativeExecution.Execute<Int64Func, long>(image, "run", f => f());
            Assert.Equal(1, ran);
            Assert.Equal("22", File.ReadAllText(output));
        }
        finally { TryDelete(output); }
    }

    [Fact]
    [SpecificationTest("TR-034-F")]
    public void AwaitInsideForInOverLiteralKeys()
    {
        string output = TempPath("await-forin");
        try
        {
            var image = Compile(
                "function run() {\n" +
                $"    (async () => {{ const o = {{ a: 1, b: 2 }}; let s = \"\"; for (const k in o) {{ await Promise.resolve(1); s += k + o[k]; }} fs.writeFileSync(\"{output}\", s); }})();\n" +
                "    return 1;\n" +
                "}\n");

            long ran = NativeExecution.Execute<Int64Func, long>(image, "run", f => f());
            Assert.Equal(1, ran);
            Assert.Equal("a1b2", File.ReadAllText(output));
        }
        finally { TryDelete(output); }
    }

    [Fact]
    [SpecificationTest("TR-034-F")]
    public void AwaitInsideFinallyRunsOnThrowAndNormalExits()
    {
        string output = TempPath("await-finally-susp");
        try
        {
            var image = Compile(
                "function run() {\n" +
                $"    (async () => {{ let s = \"\"; try {{ await Promise.resolve(1); s += \"A\"; throw new Error(\"z\"); }} catch (e) {{ await Promise.resolve(2); s += \"C\"; }} finally {{ await Promise.resolve(3); s += \"F\"; }} s += \"E\"; fs.writeFileSync(\"{output}\", s); }})();\n" +
                "    return 1;\n" +
                "}\n");

            long ran = NativeExecution.Execute<Int64Func, long>(image, "run", f => f());
            Assert.Equal(1, ran);
            Assert.Equal("ACFE", File.ReadAllText(output));
        }
        finally { TryDelete(output); }
    }

    [Fact]
    [SpecificationTest("TR-034-F")]
    public void AwaitInsideSwitchCaseTests()
    {
        string output = TempPath("await-switch-tests");
        try
        {
            var image = Compile(
                "function run() {\n" +
                $"    (async () => {{ let s = 0; switch (7) {{ case await Promise.resolve(1): s = 1; break; case await Promise.resolve(2): s = 22; break; default: s = 99; }} fs.writeFileSync(\"{output}\", `${{s}}`); }})();\n" +
                "    return 1;\n" +
                "}\n");

            long ran = NativeExecution.Execute<Int64Func, long>(image, "run", f => f());
            Assert.Equal(1, ran);
            Assert.Equal("99", File.ReadAllText(output));
        }
        finally { TryDelete(output); }
    }

    [Fact]
    [SpecificationTest("TR-034-F")]
    public void NestedTryCatchRethrowAcrossAwaits()
    {
        string output = TempPath("await-nested-try");
        try
        {
            var image = Compile(
                "function run() {\n" +
                $"    (async () => {{ let s = \"\"; try {{ try {{ await Promise.resolve(1); s += \"A\"; throw 5; }} catch (e) {{ await Promise.resolve(2); s += \"I\" + e; throw e + 1; }} }} catch (e2) {{ s += \"O\" + e2; }} finally {{ s += \"F\"; }} fs.writeFileSync(\"{output}\", s); }})();\n" +
                "    return 1;\n" +
                "}\n");

            long ran = NativeExecution.Execute<Int64Func, long>(image, "run", f => f());
            Assert.Equal(1, ran);
            Assert.Equal("AI5O6F", File.ReadAllText(output));
        }
        finally { TryDelete(output); }
    }

    [Fact]
    [SpecificationTest("TR-034-F")]
    public void ReturnInsideSegmentedTryRunsFinallyAndResolves()
    {
        string output = TempPath("await-return-try");
        try
        {
            var image = Compile(
                "function run() {\n" +
                "    let s = \"\";\n" +
                $"    (async () => {{ try {{ await Promise.resolve(1); s += \"A\"; return 42; }} finally {{ s += \"F\"; }} }})().then(v => {{ fs.writeFileSync(\"{output}\", `${{v}}:${{s}}`); }});\n" +
                "    return 1;\n" +
                "}\n");

            long ran = NativeExecution.Execute<Int64Func, long>(image, "run", f => f());
            Assert.Equal(1, ran);
            Assert.Equal("42:AF", File.ReadAllText(output));
        }
        finally { TryDelete(output); }
    }

    [Fact]
    [SpecificationTest("TR-034-F")]
    public void ThrowAndRejectionThroughFinallyRethrowToOuterCatch()
    {
        string output = TempPath("await-finally-rethrow");
        try
        {
            var image = Compile(
                "function run() {\n" +
                $"    (async () => {{ let s = \"\"; try {{ try {{ await Promise.resolve(1); s += \"A\"; throw new Error(\"z\"); }} finally {{ await Promise.resolve(2); s += \"F\"; }} }} catch (e) {{ s += \"C:\" + e.message; }} fs.writeFileSync(\"{output}\", s); }})();\n" +
                "    return 1;\n" +
                "}\n");

            long ran = NativeExecution.Execute<Int64Func, long>(image, "run", f => f());
            Assert.Equal(1, ran);
            Assert.Equal("AFC:z", File.ReadAllText(output));
        }
        finally { TryDelete(output); }
    }

    [Fact]
    [SpecificationTest("TR-034-A")]
    public void AsyncMethodSeesThisAcrossAwaits()
    {
        string output = TempPath("async-this");
        try
        {
            var image = Compile(
                "class C { constructor() { this.x = 5; } async m() { const y = this.x; await Promise.resolve(1); return this.x + y; } }\n" +
                "function run() {\n" +
                "    const c = new C();\n" +
                $"    c.m().then(v => {{ fs.writeFileSync(\"{output}\", `${{v}}`); }});\n" +
                "    return 1;\n" +
                "}\n");

            long ran = NativeExecution.Execute<Int64Func, long>(image, "run", f => f());
            Assert.Equal(1, ran);
            Assert.Equal("10", File.ReadAllText(output));
        }
        finally { TryDelete(output); }
    }

    [Fact]
    [SpecificationTest("TR-034-D")]
    public void SingleParameterExecutorResolvesPromise()
    {
        string output = TempPath("executor-single");
        try
        {
            var image = Compile(
                "function run() {\n" +
                $"    new Promise(res => setTimeout(res, 1)).then(() => {{\n" +
                $"        fs.writeFileSync(\"{output}\", \"resolved\");\n" +
                "    });\n" +
                "    return 1;\n" +
                "}\n");

            long ran = NativeExecution.Execute<Int64Func, long>(image, "run", f => f());
            Assert.Equal(1, ran);
            Assert.Equal("resolved", File.ReadAllText(output));
        }
        finally { TryDelete(output); }
    }

    [Fact]
    [SpecificationTest("TR-034-D")]
    public void ExecutorThrowRejectsPromise()
    {
        string output = TempPath("executor-throw");
        try
        {
            var image = Compile(
                "function onR(r: string) { fs.writeFileSync(\"" + output + "\", r); }\n" +
                "function run() {\n" +
                "    new Promise(function (resolve, reject) { throw \"oops\"; }).catch(onR);\n" +
                "    return 1;\n" +
                "}\n");

            long ran = NativeExecution.Execute<Int64Func, long>(image, "run", f => f());
            Assert.Equal(1, ran);
            Assert.Equal("oops", File.ReadAllText(output));
        }
        finally { TryDelete(output); }
    }

    [Fact]
    [SpecificationTest("TR-034-E")]
    public void FsPromisesReadFileReturnsRealPromise()
    {
        string input = TempPath("fs-promises-in");
        string output = TempPath("fs-promises-out");
        try
        {
            File.WriteAllText(input, "promised-data");
            var image = Compile(
                "function done(v: string) { fs.writeFileSync(\"" + output + "\", v); }\n" +
                "function run() { fs.promises.readFile(\"" + input + "\", \"utf8\").then(done); return 1; }\n");

            long ran = NativeExecution.Execute<Int64Func, long>(image, "run", f => f());
            Assert.Equal(1, ran);
            Assert.Equal("promised-data", File.ReadAllText(output));
        }
        finally { TryDelete(input); TryDelete(output); }
    }

    [Fact]
    [SpecificationTest("TR-035-A")]
    public void PromiseAllResolvesValuesInInputOrder()
    {
        string output = TempPath("promise-all-order");
        try
        {
            var image = Compile(
                "function done(v: string[]) { fs.writeFileSync(\"" + output + "\", v[0] + v[1] + v[2]); }\n" +
                "function run() {\n" +
                "    Promise.all([Promise.resolve(\"a\"), Promise.resolve(\"b\"), \"c\"]).then(done);\n" +
                "    return 1;\n" +
                "}\n");

            long ran = NativeExecution.Execute<Int64Func, long>(image, "run", f => f());
            Assert.Equal(1, ran);
            Assert.Equal("abc", File.ReadAllText(output));
        }
        finally { TryDelete(output); }
    }

    [Fact]
    [SpecificationTest("TR-035-B")]
    public void PromiseAllRejectsWithFirstRejection()
    {
        string output = TempPath("promise-all-reject");
        try
        {
            var image = Compile(
                "function onR(r: string) { fs.writeFileSync(\"" + output + "\", r); }\n" +
                "function run() {\n" +
                "    Promise.all([Promise.resolve(\"a\"), Promise.reject(\"bad\")]).catch(onR);\n" +
                "    return 1;\n" +
                "}\n");

            long ran = NativeExecution.Execute<Int64Func, long>(image, "run", f => f());
            Assert.Equal(1, ran);
            Assert.Equal("bad", File.ReadAllText(output));
        }
        finally { TryDelete(output); }
    }

    [Fact]
    [SpecificationTest("TR-035-C")]
    public void PromiseRaceSettlesWithEarliestSettlement()
    {
        string output = TempPath("promise-race");
        try
        {
            var image = Compile(
                "function never() { return new Promise(function (resolve, reject) {}); }\n" +
                "function done(v: string) { fs.writeFileSync(\"" + output + "\", v); }\n" +
                "function run() {\n" +
                "    Promise.race([never(), Promise.resolve(\"winner\")]).then(done);\n" +
                "    return 1;\n" +
                "}\n");

            long ran = NativeExecution.Execute<Int64Func, long>(image, "run", f => f());
            Assert.Equal(1, ran);
            Assert.Equal("winner", File.ReadAllText(output));
        }
        finally { TryDelete(output); }
    }

    [Fact]
    [SpecificationTest("TR-048-A")]
    public void PromiseAllSettledReportsOutcomesInInputOrder()
    {
        string output = TempPath("promise-settled");
        try
        {
            var image = Compile(
                "function run() {\n" +
                $"    Promise.allSettled([Promise.resolve(1), Promise.reject(\"bad\"), 3]).then(r => {{\n" +
                $"        fs.writeFileSync(\"{output}\", `${{r[0].status}}:${{r[0].value}},${{r[1].status}}:${{r[1].reason}},${{r[2].status}}:${{r[2].value}}`);\n" +
                "    });\n" +
                "    return 1;\n" +
                "}\n");

            long ran = NativeExecution.Execute<Int64Func, long>(image, "run", f => f());
            Assert.Equal(1, ran);
            Assert.Equal("fulfilled:1,rejected:bad,fulfilled:3", File.ReadAllText(output));
        }
        finally { TryDelete(output); }
    }

    [Fact]
    [SpecificationTest("TR-048-B")]
    public void PromiseAnyFulfilsWithFirstFulfillmentDespiteRejections()
    {
        string output = TempPath("promise-any");
        try
        {
            var image = Compile(
                "function run() {\n" +
                $"    Promise.any([Promise.reject(\"no\"), Promise.resolve(42), Promise.resolve(9)]).then(v => {{\n" +
                $"        fs.writeFileSync(\"{output}\", `${{v}}`);\n" +
                "    });\n" +
                "    return 1;\n" +
                "}\n");

            long ran = NativeExecution.Execute<Int64Func, long>(image, "run", f => f());
            Assert.Equal(1, ran);
            Assert.Equal("42", File.ReadAllText(output));
        }
        finally { TryDelete(output); }
    }

    [Fact]
    [SpecificationTest("TR-048-B")]
    public void PromiseAnyRejectsWithAggregateErrorWhenAllReject()
    {
        string output = TempPath("promise-any-agg");
        try
        {
            var image = Compile(
                "function run() {\n" +
                $"    Promise.any([Promise.reject(\"a\"), Promise.reject(\"b\")]).then(\n" +
                $"        () => {{ fs.writeFileSync(\"{output}\", \"FUL\"); }},\n" +
                $"        e => {{ fs.writeFileSync(\"{output}\", `${{e.name}},${{e.errors.length}},${{e.errors[0]}},${{e.errors[1]}}`); }});\n" +
                "    return 1;\n" +
                "}\n");

            long ran = NativeExecution.Execute<Int64Func, long>(image, "run", f => f());
            Assert.Equal(1, ran);
            Assert.Equal("AggregateError,2,a,b", File.ReadAllText(output));
        }
        finally { TryDelete(output); }
    }

    [Fact]
    [SpecificationTest("TR-048-C")]
    public void UnhandledRejectionProducesDiagnosticInExecutable()
    {
        byte[] pe = new CompilerDriver().EmitExecutable(
            new IrLoweringPipeline().Lower(AstParser.Parse("Promise.reject(\"boom\");")),
            "windows");

        var (stdout, stderr, exitCode) = RunExecutableCapturingBoth(pe);
        Assert.Contains("UnhandledPromiseRejection", stderr);
        Assert.Contains("boom", stderr);
        Assert.Equal("", stdout);
        Assert.NotEqual(0, exitCode);
    }

    [Fact]
    [SpecificationTest("TR-048-C")]
    public void MultipleUnhandledRejectionsAreEachReportedInExecutable()
    {
        byte[] pe = new CompilerDriver().EmitExecutable(
            new IrLoweringPipeline().Lower(AstParser.Parse(
                "Promise.reject(new Error(\"first-boom\"));\n" +
                "Promise.reject(new Error(\"second-boom\"));")),
            "windows");

        var (stdout, stderr, exitCode) = RunExecutableCapturingBoth(pe);
        Assert.Contains("first-boom", stderr);
        Assert.Contains("second-boom", stderr);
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
