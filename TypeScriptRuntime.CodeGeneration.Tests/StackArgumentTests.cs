using Specman.Testing;
using TypeScriptRuntime.IntermediateRepresentation;
using TypeScriptRuntime.Parsing;

namespace TypeScriptRuntime.CodeGeneration.Tests;

public class StackArgumentTests
{
    private static MachineCodeImage Compile(string source) =>
        new WindowsX64CodeGenerator().Compile(
            new IrLoweringPipeline().Lower(AstParser.Parse(source)));

    [Fact]
    [SpecificationTest("TR-020-A")]
    public void FiveIntegerArgumentsAreDeliveredCorrectly()
    {
        var image = Compile("""
            function sum5(a, b, c, d, e) { return a + b + c + d + e; }
            function f() { return sum5(1, 2, 3, 4, 5); }
            """);

        long result = NativeExecution.Execute<Int64Func, long>(image, "f", f => f());
        Assert.Equal(15, result);
    }

    [Fact]
    [SpecificationTest("TR-020-B")]
    public void MixedArgumentsBeyondFourRegistersAreDeliveredCorrectly()
    {
        // Overall positions: 0:a(f xmm0) 1:b(i rcx) 2:c(f xmm1) 3:d(i rdx)
        // 4:e(f, stack slot 0) 5:f(i, stack slot 1) — per MS x64 ABI.
        var image = Compile("""
            function pickE(a: number, b, c: number, d, e: number, f) { return e; }
            function pickF(a: number, b, c: number, d, e: number, f) { return f; }
            """);

        double eResult = NativeExecution.Execute<Mixed6, double>(image, "pickE", f => f(0.5, 1, 0.25, 2, 0.125, 4));
        Assert.Equal(0.125, eResult);

        long fResult = NativeExecution.Execute<Mixed6Int, long>(image, "pickF", f => f(0.5, 1, 0.25, 2, 0.125, 4));
        Assert.Equal(4, fResult);
    }
}
