using Specman.Testing;
using TypeScriptRuntime.IntermediateRepresentation;
using TypeScriptRuntime.Parsing;

namespace TypeScriptRuntime.CodeGeneration.Tests;

public class InvocationRuntimeTests
{
    private static MachineCodeImage Compile(string source) =>
        new WindowsX64CodeGenerator().Compile(
            new IrLoweringPipeline().Lower(AstParser.Parse(source)));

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
}
