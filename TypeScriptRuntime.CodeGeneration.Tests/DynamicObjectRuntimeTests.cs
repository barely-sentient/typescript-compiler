using Specman.Testing;
using TypeScriptRuntime.IntermediateRepresentation;
using TypeScriptRuntime.Parsing;

namespace TypeScriptRuntime.CodeGeneration.Tests;

public class DynamicObjectRuntimeTests
{
    private static MachineCodeImage Compile(string source) =>
        new WindowsX64CodeGenerator().Compile(
            new IrLoweringPipeline().Lower(AstParser.Parse(source)));

    [Fact]
    [SpecificationTest("TR-037-B")]
    public void ObjectKeysListsFixedAndDynamicPropertiesOnce()
    {
        var image = Compile("""
            class C { constructor() { this.v = 5; } }
            function run() {
                const lit = { a: 1, b: 2 };
                const lk = Object.keys(lit);
                const c = new C();
                (c as any).extra = 9;
                const ck = Object.keys(c);
                return lk.length * 10000 + (lk[0] === "a" ? 1000 : 0) + (lk[1] === "b" ? 100 : 0)
                     + ck.length * 10 + (ck[0] === "v" ? 2 : 0) + (ck[1] === "extra" ? 1 : 0);
            }
            """);

        long result = NativeExecution.Execute<Int64Func, long>(image, "run", f => f());
        // lit keys [a,b] length 2; c keys [v, extra] length 2 (fixed mirror deduped)
        Assert.Equal(21123, result);
    }

    [Fact]
    [SpecificationTest("TR-037-B")]
    public void DynamicPropertyEnumerationFollowsInsertionOrder()
    {
        var image = Compile("""
            function run() {
                const o: any = {};
                o.x = 1; o.y = 2; o.z = 3; o.x = 9;
                const ks = Object.keys(o);
                let s = "";
                for (const k in o) { s += k; }
                return ks.length * 100000 + (ks[0] === "x" ? 10000 : 0) + (ks[1] === "y" ? 1000 : 0)
                     + (ks[2] === "z" ? 100 : 0) + (o.x === 9 ? 10 : 0) + (s === "xyz" ? 1 : 0);
            }
            """);

        long result = NativeExecution.Execute<Int64Func, long>(image, "run", f => f());
        Assert.Equal(311111, result);
    }

    [Fact]
    [SpecificationTest("TR-037-B")]
    public void ForInIteratesKeysNotValues()
    {
        var image = Compile("""
            function run() {
                const o = { a: 1, b: 2 };
                let s = "";
                for (const k in o) { s += k; }
                return s.length * 1000 + (s === "ab" ? 1 : 0);
            }
            """);

        long result = NativeExecution.Execute<Int64Func, long>(image, "run", f => f());
        Assert.Equal(2001, result);
    }

    [Fact]
    [SpecificationTest("TR-039-F")]
    public void ObjectSpreadCopiesOwnPropertiesWithOverrideOrder()
    {
        var image = Compile("""
            function run() {
                const s = { x: 5, y: 6 };
                const o = { y: 60, ...s, z: 7 };
                const t = { ...s, y: 60 };
                const deep = { a: { b: 4 } };
                const deepSpread = { ...{ a: { ...{ b: 9 } } } };
                return o.x * 100000 + o.y * 10000 + o.z * 1000
                     + t.y * 100 + deep.a.b * 10 + deepSpread.a.b;
            }
            """);

        long result = NativeExecution.Execute<Int64Func, long>(image, "run", f => f());
        // o: x=5 (spread), y=6 (spread overrides 60), z=7; t.y=60; deep.a.b=4; deepSpread.a.b=9
        Assert.Equal(573049, result);
    }

    [Fact]
    [SpecificationTest("TR-039-F")]
    public void ObjectSpreadPreservesInsertionOrder()
    {
        string output = Path.Combine(Path.GetTempPath(), $"tsrt-spread-order-{Guid.NewGuid():N}.txt").Replace('\\', '/');
        try
        {
            var image = Compile(
                "function run() {\n" +
                "    const o = {};\n" +
                "    o.a = 1; o.b = 2; o.c = 3; o.a = 9;\n" +
                "    const s = { ...o };\n" +
                "    const t = { ...s };\n" +
                "    let keys = \"\";\n" +
                "    for (const k in t) { keys += k; }\n" +
                $"    fs.writeFileSync(\"{output}\", keys + \"|\" + Object.keys(s).join(\",\") + \"|\" + s.a + s.b + s.c);\n" +
                "    return t.a + t.b + t.c;\n" +
                "}\n");

            long result = NativeExecution.Execute<Int64Func, long>(image, "run", f => f());
            Assert.Equal(14, result);
            Assert.Equal("abc|a,b,c|923", File.ReadAllText(output));
        }
        finally
        {
            try { File.Delete(output); } catch (IOException) { /* temp cleanup best-effort */ }
        }
    }

    [Fact]
    [SpecificationTest("TR-037-A")]
    public void ComputedPropertyAssignmentAndReadWork()
    {
        var image = Compile("""
            function run() {
                const o = { a: 1 };
                const k = "b";
                o[k] = 42;
                o["a"] = 2;
                return o[k] + o["a"] + o.b;
            }
            """);

        long result = NativeExecution.Execute<Int64Func, long>(image, "run", f => f());
        Assert.Equal(86, result); // dynamic "b"=42 (twice: o[k] and o.b) + fixed "a"=2
    }

    [Fact]
    [SpecificationTest("TR-037-B")]
    public void PrototypeAddedMethodIsVisibleThroughInstances()
    {
        var image = Compile("""
            function run() {
                class Greeter { hello() { return 1; } }
                Greeter.prototype.extra = function () { return 7; };
                const g = new Greeter();
                return g.extra();
            }
            """);

        long result = NativeExecution.Execute<Int64Func, long>(image, "run", f => f());
        Assert.Equal(7, result);
    }

    [Fact]
    [SpecificationTest("TR-037-B")]
    public void ClassExpressionPrototypeAndInstanceofWork()
    {
        var image = Compile("""
            function run() {
                const C = class { m() { return 1; } };
                C.prototype.extra = function () { return 7; };
                const c = new C();
                return c.extra() + (c instanceof C ? 10 : 0);
            }
            """);

        long result = NativeExecution.Execute<Int64Func, long>(image, "run", f => f());
        Assert.Equal(17, result);
    }

    [Fact]
    [SpecificationTest("TR-037-B")]
    public void FunctionConstructorPrototypeAndInstanceofWork()
    {
        var image = Compile("""
            function P(x) { this.x = x; }
            function run() {
                P.prototype.get = function () { return this.x; };
                const p = new P(41);
                return p.get() + 1 + (p instanceof P ? 100 : 0);
            }
            """);

        long result = NativeExecution.Execute<Int64Func, long>(image, "run", f => f());
        Assert.Equal(142, result);
    }

    [Fact]
    [SpecificationTest("TR-037-B")]
    public void PlainFunctionsAndArrowsCalledAsMethodsDoNotShiftArguments()
    {
        var image = Compile("""
            function add(a, b) { return a * 1000 + b; }
            function sum5(a, b, c, d, e) { return a * 10000 + b * 1000 + c * 100 + d * 10 + e; }
            function run() {
                const o = { x: 5 };
                o.plain = add;
                o.arrow = (a, b) => a * 1000 + b;
                const lit = { m: add };
                const args = [1, 2, 3, 4, 5];
                return o.plain(3, 4) * 1000000 + o.arrow(3, 4) * 1000 + lit.m(3, 4) + o.plain(...[7, 8]) * 100000000 + sum5(...args) * 100;
            }
            """);

        long result = NativeExecution.Execute<Int64Func, long>(image, "run", f => f());
        // plain 3004 *10^6 + arrow 3004 *10^3 + lit 3004 + spread(7,8)=7008 *10^8 + sum5 12345*100
        Assert.Equal(3004L * 1000000 + 3004L * 1000 + 3004 + 7008L * 100000000 + 12345L * 100, result);
    }

    [Fact]
    [SpecificationTest("TR-037-B")]
    public void PrototypeMethodCallOnInstanceWithUnknownLayout()
    {
        // Receiver layout is unknown at compile time (returned from make()):
        // dispatch must walk the prototype chain dynamically.
        var image = Compile("""
            function run() {
                class C { constructor() { this.x = 7; } m(a) { return this.x * 1000 + a; } }
                function make() { return new C(); }
                const c = make();
                return c.m(3);
            }
            """);

        long result = NativeExecution.Execute<Int64Func, long>(image, "run", f => f());
        Assert.Equal(7003, result);
    }

    [Fact]
    [SpecificationTest("TR-037-A")]
    public void DynamicAccessOnPrimitivesMissesSafely()
    {
        var image = Compile("""
            function run() {
                const n: any = 42;
                const o = { a: 1 };
                return n.foo + o["missing"] + o.a;
            }
            """);

        long result = NativeExecution.Execute<Int64Func, long>(image, "run", f => f());
        Assert.Equal(1, result);
    }

    [Fact]
    [SpecificationTest("TR-037-C")]
    public void InstanceofReportsInstancesAndStrangers()
    {
        var image = Compile("""
            function run() {
                class Animal { breathe() { return 1; } }
                const a = new Animal();
                const o = { x: 1 };
                return (a instanceof Animal ? 10 : 0) + (o instanceof Animal ? 1 : 0);
            }
            """);

        long result = NativeExecution.Execute<Int64Func, long>(image, "run", f => f());
        Assert.Equal(10, result);
    }
}
