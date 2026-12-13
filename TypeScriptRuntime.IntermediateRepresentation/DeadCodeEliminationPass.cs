using TypeScriptRuntime.Tokenisation;

namespace TypeScriptRuntime.IntermediateRepresentation;

/// <summary>
/// Dead-code elimination pass (TR-011), running after constant folding.
/// Reachability is computed first (branch targets, exception edges, and
/// fallthrough); unreachable blocks are removed. Within reachable blocks a
/// monotone liveness fixpoint then removes pure instructions whose result
/// register is never used by a kept instruction (TR-011-A) — Constant,
/// LoadVariable, Binary, Unary, Update, AllocateObject/Array — and removes
/// stores/declarations to slots that are never loaded. Side-effecting
/// instructions are always retained (TR-011-B): calls, member/index stores,
/// spread-assign, member deletes, member/index loads (which may trap or
/// invoke getters), throw/yield, await (may throw the rejection reason and
/// drains microtasks, TR-034), and all terminators. Removal cascades:
/// freeing a store can orphan the pure instructions that fed it.
/// </summary>
public sealed class DeadCodeEliminationPass : ILoweringPass
{
    /// <inheritdoc />
    public string Name => "dead-code-elimination";

    /// <inheritdoc />
    public void Execute(IrLoweringContext context)
    {
        IrModule module = context.Module
            ?? throw new InvalidOperationException("Dead-code elimination requires a lowered IR module (run ast-to-ir first).");
        context.Module = Eliminate(module);
    }

    /// <summary>Eliminates unreachable blocks and dead pure instructions (usable without the pipeline).</summary>
    /// <param name="module">The lowered module to clean up.</param>
    /// <returns>A new module without dead code.</returns>
    public static IrModule Eliminate(IrModule module) =>
        new(module.Functions.Select(EliminateFunction).ToArray());

    private static IrFunction EliminateFunction(IrFunction function)
    {
        var reachable = ComputeReachable(function);
        var keptBlocks = function.Blocks.Where(reachable.Contains).ToArray();
        var kept = ComputeKeptInstructions(keptBlocks);

        var blocks = keptBlocks.Select(block => new IrBasicBlock(
            block.Label,
            block.Instructions.Where(kept.Contains).ToArray())
        {
            ExceptionBlock = block.ExceptionBlock,
        }).ToArray();
        return new IrFunction(function.Name, function.Parameters, function.ReturnType, blocks);
    }

    private static HashSet<IrBasicBlock> ComputeReachable(IrFunction function)
    {
        var byLabel = function.Blocks.ToDictionary(b => b.Label, StringComparer.Ordinal);
        var indexByBlock = function.Blocks.Select((b, i) => (b, i)).ToDictionary(x => x.b, x => x.i);
        var seen = new HashSet<IrBasicBlock>();
        var stack = new Stack<IrBasicBlock>();
        if (function.Blocks.Count > 0) stack.Push(function.EntryBlock);
        while (stack.Count > 0)
        {
            IrBasicBlock block = stack.Pop();
            if (!seen.Add(block)) continue;
            if (block.ExceptionBlock is not null && byLabel.TryGetValue(block.ExceptionBlock, out var handler))
                stack.Push(handler);
            // Handler records reference their dispatch blocks via lea (PushExceptionHandler).
            foreach (IrInstruction instruction in block.Instructions)
                if (instruction.Opcode == IrOpcode.PushExceptionHandler && instruction.TargetBlock is not null
                    && byLabel.TryGetValue(instruction.TargetBlock, out var dispatchBlock))
                    stack.Push(dispatchBlock);
            IrInstruction? last = block.Instructions.Count > 0 ? block.Instructions[^1] : null;
            switch (last)
            {
                case { Opcode: IrOpcode.Branch, TargetBlock: { } branchTarget }:
                    if (byLabel.TryGetValue(branchTarget, out var branchBlock)) stack.Push(branchBlock);
                    break;
                case { Opcode: IrOpcode.ConditionalBranch, TargetBlock: { } thenLabel, ElseBlock: { } elseLabel }:
                    if (byLabel.TryGetValue(thenLabel, out var thenBlock)) stack.Push(thenBlock);
                    if (byLabel.TryGetValue(elseLabel, out var elseBlock)) stack.Push(elseBlock);
                    break;
                case { IsTerminator: true }:
                    break;
                default:
                    int index = indexByBlock[block];
                    if (index + 1 < function.Blocks.Count) stack.Push(function.Blocks[index + 1]);
                    break;
            }
        }
        return seen;
    }

    /// <summary>
    /// Joint register/slot liveness fixpoint. Stores are seeded optimistically
    /// (a store whose slot is loaded anywhere starts kept), register liveness
    /// is propagated from kept roots, and slots whose loads all died are then
    /// pruned — repeating until stable. This handles cycles such as
    /// <c>x += 1</c> (store ← binary ← load ← store) that a purely bottom-up
    /// seeding from terminators can never bootstrap.
    /// </summary>
    private static HashSet<IrInstruction> ComputeKeptInstructions(IrBasicBlock[] blocks)
    {
        var activeSlots = new HashSet<string>(StringComparer.Ordinal);
        foreach (IrBasicBlock block in blocks)
        foreach (IrInstruction instruction in block.Instructions)
        {
            if (instruction.Opcode == IrOpcode.LoadVariable && instruction.Name is not null)
                activeSlots.Add(instruction.Name);
            // The environment slot is also read by generated code that IR
            // liveness cannot see (prototype loads, closure env capture) (TR-037).
            // $super is likewise read directly by super-dispatch codegen (TR-040).
            if (instruction.Opcode == IrOpcode.StoreVariable && instruction.Name is "$envSelf" or "$super")
                activeSlots.Add(instruction.Name);
        }

        bool envPinned = activeSlots.Contains("$envSelf");
        bool superPinned = activeSlots.Contains("$super");
        HashSet<IrInstruction> live;
        while (true)
        {
            live = ComputeLiveRegisters(blocks, activeSlots);
            var loadedNow = new HashSet<string>(StringComparer.Ordinal);
            foreach (IrInstruction instruction in live)
                if (instruction.Opcode == IrOpcode.LoadVariable && instruction.Name is not null)
                    loadedNow.Add(instruction.Name);
            if (envPinned) loadedNow.Add("$envSelf");
            if (superPinned) loadedNow.Add("$super");
            if (loadedNow.SetEquals(activeSlots)) break;
            activeSlots = loadedNow;
        }

        var usedSlots = new HashSet<string>(StringComparer.Ordinal);
        foreach (IrInstruction instruction in live)
            if (instruction.Opcode is IrOpcode.LoadVariable or IrOpcode.StoreVariable && instruction.Name is not null)
                usedSlots.Add(instruction.Name);
        live.RemoveWhere(instruction => instruction.Opcode == IrOpcode.DeclareVariable
            && instruction.Type is null
            && (instruction.Name is null || !usedSlots.Contains(instruction.Name)));
        return live;
    }

    private static HashSet<IrInstruction> ComputeLiveRegisters(IrBasicBlock[] blocks, HashSet<string> activeSlots)
    {
        var kept = new HashSet<IrInstruction>(ReferenceEqualityComparer.Instance);
        var liveRegisters = new HashSet<string>(StringComparer.Ordinal);
        bool changed = true;
        while (changed)
        {
            changed = false;
            foreach (IrBasicBlock block in blocks)
            foreach (IrInstruction instruction in block.Instructions)
            {
                if (kept.Contains(instruction)) continue;
                if (ShouldKeep(instruction, liveRegisters, activeSlots))
                {
                    kept.Add(instruction);
                    changed = true;
                }
            }
            foreach (IrInstruction instruction in kept)
                foreach (string register in OperandRegisters(instruction))
                    if (liveRegisters.Add(register)) changed = true;
        }
        return kept;
    }

    private static bool ShouldKeep(
        IrInstruction instruction,
        HashSet<string> liveRegisters,
        HashSet<string> activeSlots)
    {
        if (instruction.IsTerminator) return true;
        if (instruction.Opcode == IrOpcode.Unary && instruction.Name == "await") return true;
        return instruction.Opcode switch
        {
            // Side-effecting: always retained (TR-011-B).
            IrOpcode.Call or IrOpcode.StoreMember or IrOpcode.StoreIndex or IrOpcode.AssignSpread
                or IrOpcode.DeleteMember or IrOpcode.LoadMember or IrOpcode.LoadIndex
                or IrOpcode.Throw or IrOpcode.Yield
                or IrOpcode.PushExceptionHandler or IrOpcode.PopExceptionHandler => true,
            // Typed declarations carry typing info codegen harvests for
            // heap-cell loads, so they survive even when the slot itself is
            // no longer loaded/stored directly (residual cleanup).
            IrOpcode.DeclareVariable =>
                instruction.Type is not null
                || (instruction.Name is not null && activeSlots.Contains(instruction.Name)),
            IrOpcode.StoreVariable =>
                instruction.Name is not null && activeSlots.Contains(instruction.Name),
            // Pure: kept only while some kept instruction uses the result register.
            _ => instruction.Result is not null && liveRegisters.Contains(instruction.Result),
        };
    }

    private static IEnumerable<string> OperandRegisters(IrInstruction instruction)
    {
        if (instruction.Left is { Kind: IrOperandKind.Register, Name: { } left }) yield return left;
        if (instruction.Right is { Kind: IrOperandKind.Register, Name: { } right }) yield return right;
        foreach (IrArgument argument in instruction.Arguments)
            if (argument.Operand is { Kind: IrOperandKind.Register, Name: { } argRegister })
                yield return argRegister;
    }
}
