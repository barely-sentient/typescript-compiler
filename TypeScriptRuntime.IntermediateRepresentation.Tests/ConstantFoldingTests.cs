using Specman.Testing;
using TypeScriptRuntime.IntermediateRepresentation;
using TypeScriptRuntime.Parsing;
using TypeScriptRuntime.Tokenisation;

namespace TypeScriptRuntime.IntermediateRepresentation.Tests;

public class ConstantFoldingTests
{
    private static IrModule Lower(string source) =>
        new IrLoweringPipeline().Lower(AstParser.Parse(source));

    private static IrFunction Function(IrModule module, string name)
    {
        var function = module.GetFunction(name);
        Assert.NotNull(function);
        return function!;
    }

    private static double[] NumericConstants(IrFunction function) =>
        function.AllInstructions
            .Where(i => i.Opcode == IrOpcode.Constant && i.Constant is { Kind: IrConstantKind.Numeric, Number: not null })
            .Select(i => i.Constant!.Number!.Value)
            .ToArray();

    [Fact]
    [SpecificationTest("TR-010-A")]
    public void ConstantArithmeticOperationIsReplacedByComputedValue()
    {
        var module = Lower("const r = 1 + 2 * 3; use(r); function use(v: any) {}");

        var main = Function(module, "$main");
        Assert.Contains(7.0, NumericConstants(main));
        Assert.DoesNotContain(main.AllInstructions, i => i.Opcode == IrOpcode.Binary);
    }

    [Fact]
    [SpecificationTest("TR-010-A")]
    public void ConstantOperationsFoldAcrossOperators()
    {
        var module = Lower("""
            const a = 10 / 2;
            const b = 10 % 3;
            const c = 2 ** 4;
            const d = 1 << 3;
            const e = 5 > 3;
            const f = "a" + "b";
            const g = -5;
            const h = !false;
            use(a); use(b); use(c); use(d); use(e); use(f); use(g); use(h);
            function use(v: any) {}
            """);

        var main = Function(module, "$main");
        Assert.DoesNotContain(main.AllInstructions, i => i.Opcode is IrOpcode.Binary or IrOpcode.Unary);
        double[] numbers = NumericConstants(main);
        Assert.Contains(5.0, numbers);   // 10 / 2
        Assert.Contains(1.0, numbers);   // 10 % 3
        Assert.Contains(16.0, numbers);  // 2 ** 4
        Assert.Contains(8.0, numbers);   // 1 << 3
        Assert.Contains(-5.0, numbers);  // -5
        Assert.Contains(main.AllInstructions, i => i.Constant is { Kind: IrConstantKind.Boolean, Bool: true });
        Assert.Contains(main.AllInstructions, i => i.Constant is { Kind: IrConstantKind.String, StringValue: "ab" });
    }

    [Fact]
    [SpecificationTest("TR-010-A")]
    public void NestedConstantExpressionsFoldTransitively()
    {
        var module = Lower("const r = (1 + 2) * (3 + 4); use(r); function use(v: any) {}");

        var main = Function(module, "$main");
        Assert.Contains(21.0, NumericConstants(main));
        Assert.DoesNotContain(main.AllInstructions, i => i.Opcode == IrOpcode.Binary);
    }

    [Fact]
    [SpecificationTest("TR-010-B")]
    public void NonConstantOperationIsLeftUnchanged()
    {
        var module = Lower("""
            function f(x: number): number { const r = x + 1; const s = x * 2; return r + s; }
            """);

        var f = Function(module, "f");
        var binaries = f.AllInstructions.Where(i => i.Opcode == IrOpcode.Binary).ToArray();
        Assert.Equal(3, binaries.Length); // x + 1, x * 2, and the return sum r + s
        Assert.All(binaries, b =>
        {
            // Left operand is the loaded variable register, right is the literal's register: untouched.
            Assert.Equal(IrOperandKind.Register, b.Left!.Value.Kind);
            Assert.Equal(IrOperandKind.Register, b.Right!.Value.Kind);
        });
        Assert.Contains(binaries, b => b.Operator == TokenKind.Plus);
        Assert.Contains(binaries, b => b.Operator == TokenKind.Star);
    }

    [Fact]
    [SpecificationTest("TR-010-B")]
    public void PartiallyConstantExpressionLeavesOuterOperationUnchanged()
    {
        var module = Lower("""
            function f(x: number): number { return x * (2 + 3); }
            """);

        var f = Function(module, "f");
        // Inner 2 + 3 folds; the outer multiplication by x does not.
        Assert.Contains(5.0, NumericConstants(f));
        var star = Assert.Single(f.AllInstructions, i => i.Opcode == IrOpcode.Binary);
        Assert.Equal(TokenKind.Star, star.Operator);
    }

    [Fact]
    [SpecificationTest("TR-010-B")]
    public void DivisionByZeroIsNotFolded()
    {
        var module = Lower("const r = 1 / 0; use(r); function use(v: any) {}");

        var main = Function(module, "$main");
        var slash = Assert.Single(main.AllInstructions, i => i.Opcode == IrOpcode.Binary);
        Assert.Equal(TokenKind.Slash, slash.Operator);
    }
}
