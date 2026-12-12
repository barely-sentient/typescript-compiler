using Specman.Testing;
using TypeScriptRuntime.IntermediateRepresentation;
using TypeScriptRuntime.Parsing;
using TypeScriptRuntime.Tokenisation;

namespace TypeScriptRuntime.IntermediateRepresentation.Tests;

/// <summary>Tests for the previously-simplified lowerings, now proper:
/// exception-edge try/catch/finally, rest destructuring copies with key
/// exclusion / index slicing, optional-chain short-circuiting, and resolved
/// JSX callees.</summary>
public class ProperLoweringTests
{
    private static IrModule Lower(string source) =>
        new IrLoweringPipeline().Lower(AstParser.Parse(source));

    private static IrFunction Function(IrModule module, string name)
    {
        var function = module.GetFunction(name);
        Assert.NotNull(function);
        return function!;
    }

    private static bool IsCallTo(IrInstruction i, string name) =>
        i.Opcode == IrOpcode.Call && i.Left is { Kind: IrOperandKind.FunctionReference, Name: var n } && n == name;

    [Fact]
    [SpecificationTest("TR-009-A")]
    public void TryCatchFinallyRunsFinallyOnReturnCatchAndNormalPaths()
    {
        var module = Lower("""
            function note() {}
            function f(): number {
              try { if (true) { return 1; } } catch (e) { return 3; } finally { note(); }
              return 2;
            }
            """);
        var f = Function(module, "f");

        // Exception edge: try-body blocks dispatch to the try-dispatch block.
        var dispatch = Assert.Single(f.Blocks, b => b.Label.StartsWith("try-dispatch", StringComparison.Ordinal));
        Assert.Contains(f.Blocks, b => b.ExceptionBlock == dispatch.Label);

        // Finally is inlined on the return path: the block returning 1 calls note() first.
        Assert.Contains(f.Blocks, b =>
        {
            int noteIndex = b.Instructions.ToList().FindIndex(i => IsCallTo(i, "note"));
            int returnIndex = b.Instructions.ToList().FindIndex(i => i.Opcode == IrOpcode.Return
                && i.Left is { Kind: IrOperandKind.Register });
            return noteIndex >= 0 && returnIndex > noteIndex;
        });

        // Finally also runs on the catch-completion and normal-completion paths.
        Assert.True(f.AllInstructions.Count(i => IsCallTo(i, "note")) >= 3,
            $"expected >=3 finally copies, got {f.AllInstructions.Count(i => IsCallTo(i, "note"))}");
    }

    [Fact]
    [SpecificationTest("TR-009-A")]
    public void CatchBindsThrownValueAndBreakPassesThroughFinally()
    {
        var module = Lower("""
            const err = 1;
            function note() {}
            function use(v: any) {}
            function f(): void {
              while (true) {
                try { throw err; } catch (e) { use(e); }
                try { break; } finally { note(); }
              }
            }
            """);
        var f = Function(module, "f");

        // Explicit throw inside try is routed to dispatch via the exception slot.
        Assert.Contains(f.AllInstructions,
            i => i.Opcode == IrOpcode.StoreVariable && i.Name is not null && i.Name.StartsWith("$exception", StringComparison.Ordinal));

        // Catch binding loads the exception slot, then stores the catch parameter.
        Assert.Contains(f.Blocks, b =>
        {
            var instrs = b.Instructions.ToList();
            int loadIndex = instrs.FindIndex(i => i.Opcode == IrOpcode.LoadVariable && i.Name is not null
                && i.Name.StartsWith("$exception", StringComparison.Ordinal));
            int storeIndex = instrs.FindIndex(i => i.Opcode == IrOpcode.StoreVariable && i.Name is not null
                && i.Name.StartsWith("e@", StringComparison.Ordinal));
            return loadIndex >= 0 && storeIndex > loadIndex;
        });

        // Break inside try/finally: the finally copy precedes the branch to loop end.
        Assert.Contains(f.Blocks, b =>
        {
            var instrs = b.Instructions.ToList();
            int noteIndex = instrs.FindIndex(i => IsCallTo(i, "note"));
            int branchIndex = instrs.FindIndex(i => i.Opcode == IrOpcode.Branch
                && i.TargetBlock is not null && i.TargetBlock.Contains("while-end", StringComparison.Ordinal));
            return noteIndex >= 0 && branchIndex > noteIndex;
        });
    }

    [Fact]
    [SpecificationTest("TR-009-A")]
    public void ObjectRestCopiesSourceExcludingBoundKeys()
    {
        var module = Lower("""
            const obj = { a: 1, b: 2, c: 3 };
            const { a, b, ...rest } = obj;
            use(rest);
            function use(v: any) {}
            """);
        var main = Function(module, "$main");
        var instructions = main.AllInstructions.ToList();

        int allocateIndex = instructions.FindIndex(i => i.Opcode == IrOpcode.AllocateObject
            && instructions.IndexOf(i) > instructions.FindLastIndex(j => j.Opcode == IrOpcode.StoreMember));
        var spread = Assert.Single(instructions, i => i.Opcode == IrOpcode.AssignSpread);
        Assert.True(instructions.IndexOf(spread) > allocateIndex);
        var deletes = instructions.Where(i => i.Opcode == IrOpcode.DeleteMember).Select(i => i.Name!).ToArray();
        Assert.Equal(new[] { "a", "b" }, deletes);
        Assert.All(instructions.Where(i => i.Opcode == IrOpcode.DeleteMember),
            d => Assert.True(instructions.IndexOf(d) > instructions.IndexOf(spread)));
        // rest is a heap global (TR-036): its cell is loaded by slot name and the
        // rest object stored through the cell's "value" field.
        Assert.Contains(instructions, i => i.Opcode == IrOpcode.LoadMember
            && i.Name is not null && i.Name.StartsWith("rest@", StringComparison.Ordinal));
    }

    [Fact]
    [SpecificationTest("TR-009-A")]
    public void ArrayRestSlicesFromBindingIndex()
    {
        var module = Lower("""
            const arr = [1, 2, 3];
            const [first, ...tail] = arr;
            use(tail);
            function use(v: any) {}
            """);
        var main = Function(module, "$main");
        var instructions = main.AllInstructions.ToList();

        var spread = Assert.Single(instructions, i => i.Opcode == IrOpcode.AssignSpread);
        Assert.Equal("fromIndex:1", spread.Name);
        Assert.Contains(instructions, i => i.Opcode == IrOpcode.LoadMember
            && i.Name is not null && i.Name.StartsWith("tail@", StringComparison.Ordinal));
        Assert.Contains(instructions, i => i.Opcode == IrOpcode.AllocateArray);
    }

    [Fact]
    [SpecificationTest("TR-009-B")]
    public void OptionalMemberShortCircuitsRemainingChain()
    {
        var module = Lower("function f(a: any): any { return a?.b.c; }");
        var f = Function(module, "f");

        Assert.Contains(f.AllInstructions, i => i.Opcode == IrOpcode.ConditionalBranch);
        Assert.Single(f.AllInstructions, i => i.Opcode == IrOpcode.LoadMember && i.Name == "b");
        Assert.Single(f.AllInstructions, i => i.Opcode == IrOpcode.LoadMember && i.Name == "c");

        // The short-circuit block stores undefined and loads neither b nor c.
        var shortBlock = Assert.Single(f.Blocks, b => b.Instructions.Any(i => i.Opcode == IrOpcode.StoreVariable
            && i.Left is { Kind: IrOperandKind.Constant, Constant: { Kind: IrConstantKind.Undefined } }));
        Assert.DoesNotContain(shortBlock.Instructions, i => i.Opcode == IrOpcode.LoadMember);
        Assert.Contains(shortBlock.Instructions, i => i.Opcode == IrOpcode.Branch);

        // The c load lives in a different (value) block than the short-circuit store.
        var cBlock = Assert.Single(f.Blocks, b => b.Instructions.Any(i => i.Opcode == IrOpcode.LoadMember && i.Name == "c"));
        Assert.NotSame(shortBlock, cBlock);
    }

    [Fact]
    [SpecificationTest("TR-009-B")]
    public void OptionalChainSkipsArgumentEvaluationOnNullish()
    {
        var module = Lower("""
            function side(): number { return 1; }
            function f(a: any): any { return a?.b(side()); }
            """);
        var f = Function(module, "f");

        var valueBlock = Assert.Single(f.Blocks, b => b.Instructions.Any(i => i.Opcode == IrOpcode.LoadMember && i.Name == "b"));
        // side() is evaluated in the value flow (with/after the b load), never in the short block.
        var sideCallBlock = Assert.Single(f.Blocks, b => b.Instructions.Any(i => IsCallTo(i, "side")));
        Assert.Same(valueBlock, sideCallBlock);
    }

    [Fact]
    [SpecificationTest("TR-009-B")]
    public void OptionalMethodCallGuardsTheLoadedMethod()
    {
        var module = Lower("function f(a: any): any { return a.b?.(); }");
        var f = Function(module, "f");

        // The method load and its nullish guard share a block; the call consumes that register.
        var guardBlock = Assert.Single(f.Blocks, b => b.Instructions.Any(i => i.Opcode == IrOpcode.ConditionalBranch));
        var load = Assert.Single(guardBlock.Instructions, i => i.Opcode == IrOpcode.LoadMember && i.Name == "b");
        var valueBlockLabel = guardBlock.Instructions.First(i => i.Opcode == IrOpcode.ConditionalBranch).ElseBlock;
        var valueBlock = Assert.Single(f.Blocks, b => b.Label == valueBlockLabel);
        var call = Assert.Single(valueBlock.Instructions, i => i.Opcode == IrOpcode.Call);
        Assert.Equal(load.Result, call.Left!.Value.Name);
    }

    [Fact]
    [SpecificationTest("TR-009-B")]
    public void NonOptionalChainHasNoShortCircuitBlocks()
    {
        var module = Lower("function f(a: any): any { return a.b.c; }");
        var f = Function(module, "f");

        Assert.DoesNotContain(f.AllInstructions, i => i.Name is not null
            && i.Name.StartsWith("$opt", StringComparison.Ordinal));
        Assert.DoesNotContain(f.AllInstructions, i => i.Opcode == IrOpcode.ConditionalBranch);
        Assert.Contains(f.AllInstructions, i => i.Opcode == IrOpcode.LoadMember && i.Name == "b");
        Assert.Contains(f.AllInstructions, i => i.Opcode == IrOpcode.LoadMember && i.Name == "c");
    }

    [Fact]
    [SpecificationTest("TR-009-B")]
    public void IntrinsicJsxLowersToHelperWithStringTagArgument()
    {
        var module = Lower("""const el = <div id="x">hi</div>;""");
        var main = Function(module, "$main");

        var call = Assert.Single(main.AllInstructions, i => i.Opcode == IrOpcode.Call);
        Assert.Equal(IrOperand.Function("$jsx"), call.Left!.Value);
        var tagConstant = Assert.Single(main.AllInstructions,
            i => i.Opcode == IrOpcode.Constant && i.Constant is { StringValue: "div" });
        Assert.Equal(tagConstant.Result, call.Arguments[0].Operand.Name);
        Assert.Contains(main.AllInstructions, i => i.Opcode == IrOpcode.AllocateObject);
        Assert.Contains(call.Arguments, a => a.Operand.Kind == IrOperandKind.Register);
    }

    [Fact]
    [SpecificationTest("TR-009-B")]
    public void ComponentAndMemberJsxResolveTheirCallees()
    {
        var module = Lower("""
            function Comp() { return null; }
            const ns = { Panel: Comp };
            const a = <Comp />;
            const b = <ns.Panel />;
            """);
        var main = Function(module, "$main");
        var calls = main.AllInstructions.Where(i => i.Opcode == IrOpcode.Call
            && i.Left is { Kind: IrOperandKind.Register }).ToArray();
        Assert.Equal(2, calls.Length);

        // Direct component: callee is the Comp closure materialized from its
        // function reference (env captured at the use site, TR-036).
        Assert.Contains(main.AllInstructions, i => i.Opcode == IrOpcode.AllocateObject
            && i.FieldNames.SequenceEqual(["code", "env"]));

        // Member component: callee register is the LoadMember "Panel" result.
        var memberLoad = Assert.Single(main.AllInstructions, i => i.Opcode == IrOpcode.LoadMember && i.Name == "Panel");
        Assert.Contains(calls, c => c.Left is { Kind: IrOperandKind.Register, Name: var n } && n == memberLoad.Result);
    }
}
