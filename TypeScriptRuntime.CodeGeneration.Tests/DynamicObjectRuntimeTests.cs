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
