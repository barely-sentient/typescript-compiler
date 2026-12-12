using Specman.Testing;
using TypeScriptRuntime.IntermediateRepresentation;
using TypeScriptRuntime.Parsing;
using TypeScriptRuntime.Tokenisation;

namespace TypeScriptRuntime.IntermediateRepresentation.Tests;

public class DeadCodeTests
{
    private static IrModule Lower(string source) =>
        new IrLoweringPipeline().Lower(AstParser.Parse(source));

    private static IrFunction Function(IrModule module, string name)
    {
        var function = module.GetFunction(name);
        Assert.NotNull(function);
        return function!;
    }

    [Fact]
    [SpecificationTest("TR-011-A")]
    public void UnusedPureInstructionAndItsDeadStoreAreRemoved()
    {
        var module = Lower("""
            function f(): number { const unused = 1 + 2; const used = 3; return used; }
            """);
        var f = Function(module, "f");

        Assert.DoesNotContain(f.AllInstructions,
            i => i.Opcode == IrOpcode.StoreVariable && i.Name is not null && i.Name.StartsWith("unused@", StringComparison.Ordinal));
        // Only the used constant survives; the folded 3 feeding the dead store cascades away.
        Assert.Single(f.AllInstructions, i => i.Opcode == IrOpcode.Constant);
        Assert.Equal(3.0, Assert.Single(f.AllInstructions, i => i.Opcode == IrOpcode.Constant).Constant!.Number);
    }

    [Fact]
    [SpecificationTest("TR-011-A")]
    public void UnusedBinaryChainIsRemovedTransitively()
    {
        var module = Lower("""
            function f(x: number): number { const a = x + 1; const b = a * 2; return x; }
            """);
        var f = Function(module, "f");

        Assert.DoesNotContain(f.AllInstructions, i => i.Opcode == IrOpcode.Binary);
        // Only the LoadVariable feeding the return survives.
        Assert.Single(f.AllInstructions, i => i.Opcode == IrOpcode.LoadVariable);
    }

    [Fact]
    [SpecificationTest("TR-011-A")]
    public void UnreachableBlockAfterReturnIsRemoved()
    {
        var module = Lower("""
            function f(): number { return 1; const dead = 2; }
            """);
        var f = Function(module, "f");

        Assert.DoesNotContain(f.AllInstructions,
            i => i.Name is not null && i.Name.StartsWith("dead@", StringComparison.Ordinal));
        Assert.Contains(f.AllInstructions, i => i.Opcode == IrOpcode.Return);
    }

    [Fact]
    [SpecificationTest("TR-011-B")]
    public void SideEffectingInstructionsAreRetainedEvenWhenResultsUnused()
    {
        var module = Lower("""
            function side(): number { return 9; }
            function f(o: any): number {
              const ignored = side();
              const probed = o.p;
              o.p = 1;
              return 0;
            }
            """);
        var f = Function(module, "f");

        // Unused call result: the call itself is side-effecting and stays.
        Assert.Contains(f.AllInstructions, i => i.Opcode == IrOpcode.Call
            && i.Left is { Kind: IrOperandKind.FunctionReference, Name: "side" });
        // Unused member load stays (may trap / invoke a getter).
        Assert.Contains(f.AllInstructions, i => i.Opcode == IrOpcode.LoadMember && i.Name == "p");
        // Member store stays.
        Assert.Contains(f.AllInstructions, i => i.Opcode == IrOpcode.StoreMember && i.Name == "p");
    }

    [Fact]
    [SpecificationTest("TR-011-B")]
    public void UsedStoresAndCallsSurviveElimination()
    {
        var module = Lower("""
            function sink(v: number) {}
            function f(): number {
              let x = 1;
              x = 2;
              sink(x);
              return x;
            }
            """);
        var f = Function(module, "f");

        Assert.Contains(f.AllInstructions, i => i.Opcode == IrOpcode.Call
            && i.Left is { Kind: IrOperandKind.FunctionReference, Name: "sink" });
        // x is loaded (by sink argument and the return), so its stores are live.
        Assert.Contains(f.AllInstructions, i => i.Opcode == IrOpcode.StoreVariable
            && i.Name is not null && i.Name.StartsWith("x@", StringComparison.Ordinal));
        Assert.Contains(f.AllInstructions, i => i.Opcode == IrOpcode.LoadVariable
            && i.Name is not null && i.Name.StartsWith("x@", StringComparison.Ordinal));
    }
}
