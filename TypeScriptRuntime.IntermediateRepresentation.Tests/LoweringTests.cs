using Specman.Testing;
using TypeScriptRuntime.IntermediateRepresentation;
using TypeScriptRuntime.Parsing;
using TypeScriptRuntime.Tokenisation;

namespace TypeScriptRuntime.IntermediateRepresentation.Tests;

public class LoweringTests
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
    [SpecificationTest("TR-009-A")]
    public void VariableAndExpressionStatementsProduceInstructions()
    {
        var module = Lower("""
            const x = 1 + 2;
            x += 3;
            let y;
            """);

        var main = Function(module, "$main");
        // Globals live in heap cells (TR-036): $main opens with the global-env
        // init, x's declaration stores through its cell, and x += 3 loads/stores
        // the cell around the Binary. 1 + 2 folds to a Constant (TR-010).
        var instructions = main.AllInstructions.ToArray();
        Assert.Equal(IrOpcode.Call, instructions[0].Opcode); // $envGlobal
        Assert.Equal(IrOpcode.StoreVariable, instructions[1].Opcode); // $envSelf
        Assert.Contains(instructions, i => i.Opcode == IrOpcode.Constant);
        Assert.Contains(instructions, i => i.Opcode == IrOpcode.StoreMember && i.Name == "value");
        Assert.DoesNotContain(instructions, i => i.Opcode == IrOpcode.LoadVariable
            && i.Name is not null && i.Name.StartsWith("x@", StringComparison.Ordinal));
        Assert.Contains(instructions, i => i.Opcode == IrOpcode.Return);
        var binary = main.AllInstructions.First(i => i.Opcode == IrOpcode.Binary);
        Assert.Equal(TokenKind.Plus, binary.Operator);
    }

    [Fact]
    [SpecificationTest("TR-009-A")]
    public void ControlFlowProducesBlocksBranchesAndReturns()
    {
        var module = Lower("""
            function f(n: number): number {
              if (n > 0) { return 1; } else { return 2; }
            }
            function g(): void {
              let i = 0;
              while (i < 3) { i++; if (i == 2) { break; } }
              for (const x of xs) { use(x); }
            }
            const xs: number[] = [1];
            function use(v: number) {}
            """);

        var f = Function(module, "f");
        Assert.True(f.Blocks.Count >= 3, $"expected branch blocks, got {f.Blocks.Count}");
        Assert.Contains(f.AllInstructions, i => i.Opcode == IrOpcode.ConditionalBranch);
        // Two explicit returns (then/else) plus the implicit return in the merge block.
        Assert.True(f.AllInstructions.Count(i => i.Opcode == IrOpcode.Return) >= 2);

        var g = Function(module, "g");
        Assert.Contains(g.AllInstructions, i => i.Opcode == IrOpcode.Branch);
        Assert.Contains(g.AllInstructions, i => i.Opcode == IrOpcode.Binary && i.Operator == TokenKind.LessThan);
        Assert.Contains(g.AllInstructions, i => i.Opcode == IrOpcode.Call);
        Assert.True(g.Blocks.Count >= 5, $"expected loop blocks, got {g.Blocks.Count}");
    }

    [Fact]
    [SpecificationTest("TR-009-A")]
    public void SwitchTryThrowProduceInstructions()
    {
        var module = Lower("""
            const err = 1;
            function note() {}
            function h(x: number): number {
              try { if (x < 0) { throw err; } } catch (e) { return e; } finally { note(); }
              switch (x) { case 1: return 10; default: return 20; }
            }
            """);

        var h = Function(module, "h");
        // The explicit throw routes to the catch dispatch via the exception slot (proper try lowering).
        Assert.Contains(h.AllInstructions, i => i.Opcode == IrOpcode.StoreVariable
            && i.Name is not null && i.Name.StartsWith("$exception", StringComparison.Ordinal));
        Assert.Contains(h.AllInstructions, i => i.Opcode == IrOpcode.Return);
        Assert.Contains(h.AllInstructions, i => i.Opcode == IrOpcode.ConditionalBranch);
        Assert.True(h.Blocks.Count >= 4, $"expected switch/try blocks, got {h.Blocks.Count}");
    }

    [Fact]
    [SpecificationTest("TR-009-B")]
    public void BinaryUnaryCallMemberAndNewProduceInstructions()
    {
        var module = Lower("""
            class Thing { constructor(v: number) { this.v = v; } }
            function f(a: any): any { const r = -a.b(1) + new Thing(2); return r; }
            """);

        var f = Function(module, "f");
        Assert.Contains(f.AllInstructions, i => i.Opcode == IrOpcode.Unary && i.Operator == TokenKind.Minus);
        Assert.Contains(f.AllInstructions, i => i.Opcode == IrOpcode.Call && i.MethodName == "b");
        // Class identifiers materialize constructor objects (residual
        // cleanup), so the new-call callee is a register, not a bare
        // function reference.
        Assert.Contains(f.AllInstructions, i => i.Opcode == IrOpcode.Call && i.IsNew);
        Assert.Contains(f.AllInstructions, i => i.Opcode == IrOpcode.Binary && i.Operator == TokenKind.Plus);

        var ctor = Function(module, "Thing");
        Assert.Equal(2, ctor.Parameters.Count); // $this + v
    }

    [Fact]
    [SpecificationTest("TR-009-B")]
    public void ArrowFunctionProducesOwnFunctionAndCallReference()
    {
        var module = Lower("""
            const add = (a: number, b: number) => a + b;
            const total = add(1, 2);
            """);

        var add = Function(module, "add");
        Assert.Equal(2, add.Parameters.Count);
        Assert.Contains(add.AllInstructions, i => i.Opcode == IrOpcode.Binary && i.Operator == TokenKind.Plus);
        Assert.Contains(add.AllInstructions, i => i.Opcode == IrOpcode.Return);

        var main = Function(module, "$main");
        // The only user call is to the add closure loaded from its variable cell
        // (the $envGlobal init call is excluded); env travels in r10, not IR args.
        var call = Assert.Single(main.AllInstructions, i => i.Opcode == IrOpcode.Call
            && i.Left is { Kind: IrOperandKind.Register });
        Assert.Equal(2, call.Arguments.Count);
    }

    [Fact]
    [SpecificationTest("TR-009-B")]
    public void ObjectArrayTemplateAndJsxProduceInstructions()
    {
        var module = Lower("""
            const name = "n";
            const extra = { z: 9 };
            const obj = { a: 1, b: name, method() { return 2; }, ...extra };
            const arr2 = [3];
            const arr = [1, , ...arr2];
            const s = `hi ${name}!`;
            const el = <div id={name}>text {name}</div>;
            use(obj); use(arr); use(s); use(el);
            function use(v: any) {}
            """);

        var opcodes = module.AllInstructions.Select(i => i.Opcode).ToHashSet();
        Assert.Contains(IrOpcode.AllocateObject, opcodes);
        Assert.Contains(IrOpcode.StoreMember, opcodes);
        Assert.Contains(IrOpcode.AllocateArray, opcodes);
        Assert.Contains(IrOpcode.StoreIndex, opcodes);
        Assert.Contains(IrOpcode.AssignSpread, opcodes);
        Assert.Contains(module.AllInstructions, i => i.Opcode == IrOpcode.Binary && i.Operator == TokenKind.Plus);
        Assert.Contains(module.AllInstructions, i => i.Opcode == IrOpcode.Call
            && i.Left is { Kind: IrOperandKind.FunctionReference, Name: "$jsx" } && i.MethodName is null);
        Assert.Contains(module.AllInstructions, i => i.Opcode == IrOpcode.Constant && i.Constant is { StringValue: "div" });
    }

    [Fact]
    [SpecificationTest("TR-009-C")]
    public void DefaultPipelinePassesExecuteInDefinedOrder()
    {
        var pipeline = new IrLoweringPipeline();
        Assert.Equal(
            ["scope-resolution", "function-discovery", "ast-to-ir", "constant-folding", "dead-code-elimination"],
            pipeline.Passes.Select(p => p.Name).ToArray());

        var module = pipeline.Lower(AstParser.Parse("const x = 1;"));

        Assert.Equal(
            ["scope-resolution", "function-discovery", "ast-to-ir", "constant-folding", "dead-code-elimination"],
            pipeline.ExecutionLog.ToArray());
        Assert.NotNull(module.GetFunction("$main"));
    }

    private sealed class RecordingPass : ILoweringPass
    {
        public string Name => "recording";
        public bool Ran { get; private set; }
        public void Execute(IrLoweringContext context) => Ran = true;
    }

    [Fact]
    [SpecificationTest("TR-009-C")]
    public void CustomPassRunsAtItsPipelinePositionWithoutScannerChanges()
    {
        var recording = new RecordingPass();
        var pipeline = new IrLoweringPipeline(
        [
            new ScopeResolutionPass(),
            recording,
            new FunctionDiscoveryPass(),
            new AstToIrPass(),
        ]);

        pipeline.Lower(AstParser.Parse("const x = 1;"));

        Assert.True(recording.Ran);
        Assert.Equal(
            ["scope-resolution", "recording", "function-discovery", "ast-to-ir"],
            pipeline.ExecutionLog.ToArray());
    }
}
