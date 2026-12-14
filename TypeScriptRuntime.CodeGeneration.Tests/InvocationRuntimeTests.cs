using Specman.Testing;
using TypeScriptRuntime.IntermediateRepresentation;
using TypeScriptRuntime.Parsing;

namespace TypeScriptRuntime.CodeGeneration.Tests;

public class InvocationRuntimeTests
{
    private static MachineCodeImage Compile(string source) =>
        new WindowsX64CodeGenerator().Compile(
            new IrLoweringPipeline().Lower(AstParser.Parse(source)));

    // Driver-linked compile for the one fs-using test below (TR-060):
    // bare `fs` needs the linker's ambient-import injection.
    private static MachineCodeImage CompileLinked(string source) =>
        new WindowsX64CodeGenerator().Compile(
            new CompilerDriver().CompileModuleFromText(source));

    [Fact]
    [SpecificationTest("TR-018-A")]
    public void MethodCallExecutesWithReceiverBound()
    {
        var image = Compile("""
            function f() {
              const o = { v: 41, get() { return this.v; } };
              return o.get();
            }
            """);

        long result = NativeExecution.Execute<Int64Func, long>(image, "f", f => f());
        Assert.Equal(41, result);
    }

    [Fact]
    [SpecificationTest("TR-018-B")]
    public void NewExpressionExecutesConstructorAndYieldsObject()
    {
        var image = Compile("""
            class Point {
              constructor(x, y) { this.x = x; this.y = y; }
              sum() { return this.x + this.y; }
            }
            function f() { const p = new Point(3, 4); return p.sum(); }
            """);

        long result = NativeExecution.Execute<Int64Func, long>(image, "f", f => f());
        Assert.Equal(7, result);
    }

    [Fact]
    [SpecificationTest("TR-018-C")]
    public void IndirectCallThroughFunctionValuedVariableExecutes()
    {
        var image = Compile("""
            function inc(x) { return x + 1; }
            function f() { const g = inc; return g(41); }
            """);

        long result = NativeExecution.Execute<Int64Func, long>(image, "f", f => f());
        Assert.Equal(42, result);
    }

    [Fact]
    [SpecificationTest("TR-018-A")]
    public void ArrowFunctionsCaptureLexicalThis()
    {
        var image = Compile("""
            class C {
                constructor() { this.x = 7; }
                immediate() { const f = () => this.x; return f(); }
                detached() { return () => this.x; }
                nested() { const g = () => () => this.x; return g()(); }
                later() { const f = () => this.x; this.x = 42; return f(); }
            }
            function f2(a) { const g = () => this.x + a; return g(); }
            function run() {
                const c = new C();
                const detached = c.detached();
                const o = { x: 5 };
                o.m = f2;
                return c.immediate() * 100000 + detached() * 10000 + c.nested() * 1000
                    + c.later() * 10 + o.m(3);
            }
            """);

        long result = NativeExecution.Execute<Int64Func, long>(image, "run", f => f());
        // 7, 7 (detached), 9? no: nested x=7 -> digits: 7*100000 + 7*10000 + 7*1000 + 42*10 + 8
        Assert.Equal(700000 + 70000 + 7000 + 420 + 8, result);
    }

    [Fact]
    [SpecificationTest("TR-018-A")]
    public void PlainFunctionUsingThisBindsReceiverBeforeArguments()
    {
        var image = Compile("""
            function f(a, b: number) { return this.x * 10000 + a * 1000 + b; }
            function run() {
                const o = { x: 5 };
                o.m = f;
                const lit = { x: 5, m: f };
                return o.m(2, 3) * 100000 + lit.m(2, 3);
            }
            """);

        long result = NativeExecution.Execute<Int64Func, long>(image, "run", f => f());
        Assert.Equal(52003L * 100000 + 52003, result);
    }

    [Fact]
    [SpecificationTest("TR-018-C")]
    public void PlainFunctionCalledDirectlyBindsArgumentsAfterUndefinedThis()
    {
        var image = Compile("""
            function f(a) { return this.x * 1000 + a; }
            function run() {
                const g = f;
                return f(3) * 100 + g(4);
            }
            """);

        long result = NativeExecution.Execute<Int64Func, long>(image, "run", f => f());
        // this is undefined: this.x misses to 0, explicit args still bind.
        Assert.Equal(304, result);
    }

    [Fact]
    [SpecificationTest("TR-018-A")]
    public void ExtractedMethodsCalledPlainlyGetUndefinedThisWithoutCrashing()
    {
        var image = Compile("""
            function run() {
                class C {
                    constructor() { this.x = 7; }
                    m(a) { return this.x + a; }
                    s(a) { this.x = a; return this.x; }
                }
                const c = new C();
                const m = c.m;
                const s = c.s;
                const o = { x: 5, n(a) { return this.x + a; } };
                const n = o.n;
                // Plain calls: this is undefined, so this.x reads as the
                // graceful miss (0) and this.x writes are dropped, while the
                // real receiver keeps its value. Encoded: m(3)=3, n(4)=4,
                // s(9)=0 then c.x still 7 -> 3*1000 + 4*100 + 0*10 + 7.
                return m(3) * 1000 + n(4) * 100 + s(9) * 10 + c.x + c.m(0);
            }
            """);

        long result = NativeExecution.Execute<Int64Func, long>(image, "run", f => f());
        // 3000 + 400 + 0 + 7 + c.m(0)=7  => 3414
        Assert.Equal(3414, result);
    }

    [Fact]
    [SpecificationTest("TR-018-A")]
    public void ArrowFieldsCaptureThisAtConstruction()
    {
        var image = Compile("""
            function run() {
                class A { constructor() { this.x = 7; } f = () => this.x; }
                class B { x = 9; g = () => this.x; }
                const a = new A();
                const b = new B();
                const fa = a.f;
                const gb = b.g;
                b.x = 42;
                // direct 7, extracted 7, synthetic-ctor extracted 9 (before
                // mutation would be 9; after b.x=42 the g arrow reads 42):
                // a.f()=7, fa()=7, gb()=42 -> 7*100 + 7*10 + 42 = 812
                return a.f() * 100 + fa() * 10 + gb();
            }
            """);

        long result = NativeExecution.Execute<Int64Func, long>(image, "run", f => f());
        Assert.Equal(812, result);
    }

    [Fact]
    [SpecificationTest("TR-018-C")]
    public void ExtractedFloatReturningCallsTypeTheirResults()
    {
        string output = Path.Combine(Path.GetTempPath(), $"tsrt-float-ret-{Guid.NewGuid():N}.txt").Replace('\\', '/');
        try
        {
            var image = CompileLinked(
                "function g(a: number): number { return a * 1000 + 0.5; }\n" +
                "function run() {\n" +
                "    const f = g;\n" +
                "    const r = f(5);\n" +
                $"    fs.writeFileSync(\"{output}\", `${{r}}`);\n" +
                "    return r === 5000.5 ? 1 : 0;\n" +
                "}\n");

            long result = NativeExecution.Execute<Int64Func, long>(image, "run", f => f());
            Assert.Equal(1, result);
            Assert.Equal("5000.5", File.ReadAllText(output));
        }
        finally
        {
            try { File.Delete(output); } catch (IOException) { /* temp cleanup best-effort */ }
        }
    }

    [Fact]
    [SpecificationTest("TR-018-C")]
    public void HeterogeneousLiteralArraysSpreadWithPerIndexConversion()
    {
        var image = Compile("""
            function g(a: number, b: number, c: number) { return (a * 100 + b * 10 + c === 530) ? 1 : 0; }
            function run() {
                const f = g;
                const arr = [5, 2.5, 5];
                return f(...arr) * 10 + g(...arr);
            }
            """);

        long result = NativeExecution.Execute<Int64Func, long>(image, "run", f => f());
        Assert.Equal(11, result);
    }

    [Fact]
    [SpecificationTest("TR-018-C")]
    public void IndirectCallsDispatchMixedIntFloatSignaturesByIdentity()
    {
        var image = Compile("""
            function intFloat(a, b: number) { return a * 1000 + b; }
            function floatInt(a: number, b) { return a * 1000 + b; }
            function many(a, b: number, c, d: number, e) { return a * 10000 + b * 1000 + c * 100 + d * 10 + e; }
            function f() {
                const g1 = intFloat;
                const g2 = floatInt;
                const g3 = many;
                return g1(5, 6) * 10000000 + g2(5, 6) * 10000 + g3(1, 2, 3, 4, 5);
            }
            """);

        long result = NativeExecution.Execute<Int64Func, long>(image, "f", f => f());
        Assert.Equal(5006L * 10000000 + 5006L * 10000 + 12345, result);
    }

    [Fact]
    [SpecificationTest("TR-018-C")]
    public void SpreadCallsConvertElementsForFloatParametersByIdentity()
    {
        var image = Compile("""
            function floatPair(a: number, b: number) { return (a * 1000 + b === 5006) ? 1 : 0; }
            function mixed(a, b: number, c) { return (a * 10000 + b * 1000 + c === 12003) ? 1 : 0; }
            function many(a: number, b: number, c: number, d: number, e: number) {
                return (a * 10000 + b * 1000 + c * 100 + d * 10 + e === 12345) ? 1 : 0;
            }
            function f() {
                const g1 = floatPair;
                const g2 = mixed;
                const g3 = many;
                return g1(...[5, 6]) * 100 + g2(...[1, 2, 3]) * 10 + g3(...[1, 2, 3, 4, 5]);
            }
            """);

        long result = NativeExecution.Execute<Int64Func, long>(image, "f", f => f());
        Assert.Equal(111, result);
    }

    [Fact]
    [SpecificationTest("TR-018-A")]
    public void MethodSpreadCallsConvertElementsForFloatParameters()
    {
        var image = Compile("""
            function f() {
                class C {
                    constructor() { this.x = 100; }
                    m(a, b: number) { return (this.x + a * 1000 + b === 5106) ? 1 : 0; }
                }
                function make() { return new C(); }
                const o: any = make();
                return o.m(...[5, 6]);
            }
            """);

        long result = NativeExecution.Execute<Int64Func, long>(image, "f", f => f());
        Assert.Equal(1, result);
    }

    [Fact]
    [SpecificationTest("TR-018-A")]
    public void IndirectMethodCallsDispatchMixedSignaturesByIdentity()
    {
        var image = Compile("""
            function f() {
                class C {
                    constructor() { this.x = 100; }
                    m(a, b: number) { return this.x + a * 1000 + b; }
                    n(a: number, b) { return this.x + a * 1000 + b; }
                }
                function make() { return new C(); }
                const c = make();
                const o: any = c;
                return o.m(5, 6) * 100000 + o.n(5, 6);
            }
            """);

        long result = NativeExecution.Execute<Int64Func, long>(image, "f", f => f());
        // m: 100 + 5000 + 6 = 5106; n: 100 + 5000 + 6 = 5106
        Assert.Equal(5106L * 100000 + 5106, result);
    }
}
