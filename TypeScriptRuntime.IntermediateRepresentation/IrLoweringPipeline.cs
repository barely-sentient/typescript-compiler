using TypeScriptRuntime.Parsing;
using TypeScriptRuntime.SemanticAnalysis;

namespace TypeScriptRuntime.IntermediateRepresentation;

/// <summary>Shared state threaded through lowering passes (TR-009).</summary>
public sealed class IrLoweringContext(ProgramNode program)
{
    public ProgramNode Program { get; } = program;
    public ScopeResolution? Scopes { get; set; }

    /// <summary>Function-like AST node → IR function name (discovery).</summary>
    public Dictionary<AstNode, string> FunctionNames { get; } = new(ReferenceEqualityComparer.Instance);

    /// <summary>Names of synthetic default constructors (classes without one).</summary>
    public List<string> SyntheticConstructors { get; } = [];

    /// <summary>Relative-module import bindings: local name → final renamed IR
    /// function name in the linked module (supplied by the module linker, TR-047).</summary>
    public Dictionary<string, string> ExternalBindings { get; } = new(StringComparer.Ordinal);

    /// <summary>Namespace import bindings: local name → (exported name, final
    /// IR function name) list for building namespace objects (TR-047).</summary>
    public Dictionary<string, IReadOnlyList<(string ExportedName, string IrName, string? ValueSlot)>> ExternalNamespaces { get; } = new(StringComparer.Ordinal);

    /// <summary>Imported value bindings (exported consts of relative modules):
    /// local name → final global-env field slot holding the value cell
    /// (residual cleanup, TR-047).</summary>
    public Dictionary<string, string> ExternalValues { get; } = new(StringComparer.Ordinal);

    /// <summary>Imported class bindings: local name → (final constructor IR
    /// name, final prototype cell slot) for materializing constructor
    /// objects like local classes (residual cleanup, TR-047).</summary>
    public Dictionary<string, (string CtorIrName, string ProtoSlot, string[] Fields)> ExternalClasses { get; } = new(StringComparer.Ordinal);

    /// <summary>Own exported-value/class slots renamed with the module prefix
    /// so cross-module env fields cannot collide (residual cleanup).</summary>
    public Dictionary<string, string> SlotRenames { get; } = new(StringComparer.Ordinal);

    /// <summary>Slots (post-rename) forced into heap cells even when no
    /// intra-module reference would capture them: exported consts are read
    /// by importing modules through the global env (residual cleanup).</summary>
    public HashSet<string> ForcedHeapSlots { get; } = new(StringComparer.Ordinal);

    /// <summary>Force heap-environment closure mode for this module even if
    /// it captures nothing itself: linked multi-module programs must agree
    /// on the closure calling convention, since one module's callbacks are
    /// invoked by another's indirect calls (layered SDK http).</summary>
    public bool ForceClosures { get; set; }

    public IrModule? Module { get; set; }
}

/// <summary>One stage of IR lowering. Passes execute strictly in pipeline order (TR-009-C).</summary>
public interface ILoweringPass
{
    string Name { get; }
    void Execute(IrLoweringContext context);
}

/// <summary>Pass 1: lexical scope resolution (checked-AST prerequisite).</summary>
public sealed class ScopeResolutionPass : ILoweringPass
{
    public string Name => "scope-resolution";
    public void Execute(IrLoweringContext context) => context.Scopes = ScopeResolver.Resolve(context.Program);
}

/// <summary>Pass 2: discover every function-like node and assign IR names.</summary>
public sealed class FunctionDiscoveryPass : ILoweringPass
{
    public string Name => "function-discovery";
    public void Execute(IrLoweringContext context) => FunctionDiscovery.Run(context);
}

/// <summary>Pass 3: lower AST statements/expressions to IR instructions (TR-009-A/B).
/// Optimisation passes (constant folding TR-010, dead-code TR-011) append
/// after this pass and transform the module.</summary>
public sealed class AstToIrPass : ILoweringPass
{
    public string Name => "ast-to-ir";
    public void Execute(IrLoweringContext context) => new AstLowerer(context).LowerModule();
}

/// <summary>
/// Pass-based IR lowering pipeline (TR-009-C). The default pass order is
/// scope-resolution → function-discovery → ast-to-ir → constant-folding →
/// dead-code-elimination; callers may supply a
/// custom pass sequence, which executes in exactly the given order.
/// </summary>
public sealed class IrLoweringPipeline
{
    public IrLoweringPipeline(IEnumerable<ILoweringPass>? passes = null)
    {
        Passes = (passes ?? DefaultPasses()).ToArray();
    }

    public IReadOnlyList<ILoweringPass> Passes { get; }

    /// <summary>Pass names in execution order for the most recent <see cref="Lower"/> call.</summary>
    public List<string> ExecutionLog { get; } = [];

    public IrModule Lower(ProgramNode program, IrLoweringContext? context = null)
    {
        ArgumentNullException.ThrowIfNull(program);
        ExecutionLog.Clear();
        var ctx = context ?? new IrLoweringContext(program);
        if (!ReferenceEquals(ctx.Program, program))
            throw new ArgumentException("Supplied lowering context wraps a different program.", nameof(context));
        foreach (ILoweringPass pass in Passes)
        {
            ExecutionLog.Add(pass.Name);
            pass.Execute(ctx);
        }
        return ctx.Module
            ?? throw new InvalidOperationException("Lowering pipeline produced no IR module (AstToIrPass missing?).");
    }

    public static IReadOnlyList<ILoweringPass> DefaultPasses() =>
        [new ScopeResolutionPass(), new FunctionDiscoveryPass(), new AstToIrPass(), new ConstantFoldingPass(), new DeadCodeEliminationPass()];
}
