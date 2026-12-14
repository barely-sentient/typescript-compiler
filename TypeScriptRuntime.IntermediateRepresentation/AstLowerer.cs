// <summary>
// AstLowerer.cs — AST-to-IR lowering engine (pipeline pass 3).
//
// The largest translation unit in the compiler: statements become
// basic blocks, expressions become register computations, scope
// resolution supplies variable slots, and the Node-API surface is
// recognized here (ambient namespaces, fs/path/process specials) or
// routed through provider registries (net). Types are erased except
// where annotations are retained to drive codegen classes. Read it
// alongside IrModel.cs (the IR shapes) and FunctionDiscovery.cs
// (function naming). Unsupported constructs fail loudly with
// IrLoweringException rather than being silently dropped.
// </summary>

using TypeScriptRuntime.Parsing;
using TypeScriptRuntime.SemanticAnalysis;
using TypeScriptRuntime.Tokenisation;
using TypeScriptRuntime.TypeSystem;

namespace TypeScriptRuntime.IntermediateRepresentation;

/// <summary>
/// AST→IR lowering engine (pipeline pass 3, TR-009-A/B). Statements become
/// basic-block instructions (branches for conditionals/loops/switch, slots
/// for variables resolved via TR-007); expressions become register
/// computations. Types are erased except where an annotation is retained on
/// the instruction. Unsupported constructs fail with
/// <see cref="IrLoweringException"/> rather than being silently dropped.
/// </summary>
internal sealed class AstLowerer
{
    private sealed class BlockBuilder(string label, string? exceptionLabel = null)
    {
        public string Label { get; } = label;
        public List<IrInstruction> Instructions { get; } = [];
        public string? ExceptionLabel { get; set; } = exceptionLabel;
        public bool Terminated => Instructions.Count > 0 && Instructions[^1].IsTerminator;
    }

    private sealed class FunctionBuilder(string name, RuntimeType? returnType)
    {
        public string Name { get; } = name;
        public RuntimeType? ReturnType { get; } = returnType;
        public List<IrParameter> Parameters { get; } = [];
        public List<BlockBuilder> Blocks { get; } = [new BlockBuilder("entry")];
        public BlockBuilder Current { get; private set; } = null!;
        public int RegisterCounter;
        /// <summary>Instructions in block 0 exempt from heap-access rewriting
        /// (environment-init prefix, per builder so segment builders cannot
        /// clobber the entry function's exemption).</summary>
        public int EntrySkipCount;
        private readonly Dictionary<string, int> _labelCounters = new(StringComparer.Ordinal);

        public void InitCurrent() => Current = Blocks[0];
        public bool CurrentTerminated => Current.Terminated;
        public string NewRegister() => $"%{RegisterCounter++}";

        public string NewLabel(string prefix)
        {
            int n = _labelCounters.GetValueOrDefault(prefix) + 1;
            _labelCounters[prefix] = n;
            return $"{prefix}-{n}";
        }

        /// <summary>Exception-handler label captured by newly created blocks.</summary>
        public string? CurrentExceptionLabel { get; set; }

        public BlockBuilder NewBlock(string prefix)
        {
            var block = new BlockBuilder(NewLabel(prefix), CurrentExceptionLabel);
            Blocks.Add(block);
            return block;
        }

        public void Start(BlockBuilder block) => Current = block;

        public void Emit(IrInstruction instruction)
        {
            if (Current.Terminated) Current = NewBlock("cont");
            Current.Instructions.Add(instruction);
        }

        public IrFunction Build() =>
            new(Name, Parameters, ReturnType,
                Blocks.Select(b => new IrBasicBlock(b.Label, b.Instructions) { ExceptionBlock = b.ExceptionLabel }).ToArray());
    }

    private sealed record LoopContext(string? Label, string BreakLabel, string? ContinueLabel);

    private sealed class ChainLink
    {
        public required AstNode Node { get; init; }
        public MemberExpressionNode? Member { get; init; }
        public CallExpressionNode? Call { get; init; }
        public TaggedTemplateExpressionNode? Tagged { get; init; }
        public string? MethodName { get; init; }
        public bool IsOptional { get; init; }
    }

    private sealed class TryContextState
    {
        public required string ExceptionSlot { get; init; }
        public required string DispatchLabel { get; init; }
        public required BlockNode? FinallyBlock { get; init; }
        public required bool HasCatch { get; init; }
        public required string? OuterExceptionLabel { get; init; }

        /// <summary>Frame slot holding this try's handler-record predecessor (TR-021).</summary>
        public required string HandlerSlot { get; init; }

        /// <summary>Handler slot for the catch body (finally-then-rethrow dispatch), when present.</summary>
        public string? CatchHandlerSlot { get; init; }
    }

    private readonly IrLoweringContext _context;
    private readonly ScopeResolution _scopes;
    private readonly Dictionary<AstNode, SymbolDeclaration> _declByNode = new(ReferenceEqualityComparer.Instance);
    private readonly Dictionary<SymbolDeclaration, string> _slots = [];
    private readonly Dictionary<string, int> _slotNameCounts = new(StringComparer.Ordinal);
    private readonly ParsedTypeConverter _converter = new();
    private readonly List<IrFunction> _functions = [];
    private readonly List<LoopContext> _loops = [];
    private readonly List<TryContextState> _tryStack = [];
    private FunctionBuilder _builder = null!;
    private int _syntheticSlotCounter;
    private string? _asyncPromiseSlot;
    private string? _asyncHandlerSlot;
    // Promise executor resolve/reject parameter pattern nodes -> isResolve (TR-034).
    private readonly Dictionary<AstNode, bool> _executorParams = new(ReferenceEqualityComparer.Instance);

    // Node builtin import bindings by local name (TR-025): (module, imported name or null for namespace/default).
    private readonly Dictionary<string, (string Module, string? ImportedName)> _builtinImports = new(StringComparer.Ordinal);

    public AstLowerer(IrLoweringContext context)
    {
        _context = context;
        _scopes = context.Scopes ?? throw new InvalidOperationException("Scope resolution pass must run before AST-to-IR lowering.");
        CollectDeclarations(_scopes.GlobalScope);
        foreach (AstNode statement in context.Program.Statements)
        {
            if (statement is not ImportDeclarationNode import || import.IsTypeOnly) continue;
            string module = UnquoteModuleSpecifier(import.ModuleSpecifier.Text);
            if (module.StartsWith("node:", StringComparison.Ordinal)) module = module[5..];
            // "http"/"https" are deliberately absent: they are bundled SDK
            // modules (layered SDK, TR-058/TR-056) resolved by the linker,
            // not lowering special cases. "tls" is a codegen provider like
            // "net" (WinHTTP/Schannel primitives behind stdlib/https.ts).
            if (module is not ("fs" or "os" or "path" or "process" or "console" or "tls" or "net")) continue;
            if (import.DefaultName is not null) _builtinImports[import.DefaultName] = (module, null);
            if (import.NamespaceName is not null) _builtinImports[import.NamespaceName] = (module, null);
            foreach (ImportSpecifierNode specifier in import.Specifiers)
                _builtinImports[specifier.LocalName] = (module, specifier.ImportedName);
        }
        CollectExecutorParams(context.Program);
        ComputeCaptureUniverse(context.Program);
        _needsClosures = context.ForceClosures || _envFields.Length > 0 || AstUsesPromises(context.Program);
    }

    /// <summary>Closures/env-init are only needed when the module captures or
    /// shares variables, or uses promises/async (whose callbacks the drain
    /// invokes as closures); otherwise lowering keeps the legacy shape
    /// bit-for-bit (TR-036).</summary>
    private bool _needsClosures;

    private bool AstUsesPromises(AstNode node)
    {
        bool found = node switch
        {
            AwaitExpressionNode => true,
            YieldExpressionNode => true,
            FunctionDeclarationNode f => f.IsAsync || f.IsGenerator,
            FunctionExpressionNode f => f.IsAsync || f.IsGenerator,
            ArrowFunctionExpressionNode a => a.IsAsync,
            MethodDefinitionNode m => m.IsAsync || m.IsGenerator,
            MethodPropertyNode m => m.IsAsync || m.IsGenerator,
            MemberExpressionNode { PropertyName: "then" or "catch" or "finally" } => true,
            MemberExpressionNode { PropertyName: "nextTick" } => true,
            MemberExpressionNode { PropertyName: "createReadStream" } => true,
            IdentifierNode id => BuiltinModuleOf(id) == "Promise"
                || id.Name is "setTimeout" or "setInterval" or "clearTimeout" or "clearInterval",
            _ => false,
        };
        return found || node.Children.Any(AstUsesPromises);
    }

    // ---------- heap-environment capture analysis (TR-036) ----------

    private readonly HashSet<SymbolDeclaration> _heapDecls = [];
    private readonly HashSet<string> _heapSlots = new(StringComparer.Ordinal);
    private string[] _envFields = [];
    private readonly Dictionary<AstNode, int> _functionDepth = new(ReferenceEqualityComparer.Instance);
    private readonly Dictionary<AstNode, List<SymbolDeclaration>> _ownCapturedByFunction = new(ReferenceEqualityComparer.Instance);
    // Synthetic prototype cells for class expressions and function-as-constructor
    // declarations (TR-037 completion): node -> env field name.
    private readonly Dictionary<AstNode, string> _syntheticProtoFieldByNode = new(ReferenceEqualityComparer.Instance);
    // Class semantics (TR-040): method/ctor node -> owning class node; class
    // node -> (static cell slot, mangled static field names); lowering context.
    private readonly Dictionary<AstNode, AstNode> _classOfFunction = new(ReferenceEqualityComparer.Instance);
    private readonly Dictionary<AstNode, (string Slot, HashSet<string> Names)> _staticFieldsByClass = new(ReferenceEqualityComparer.Instance);
    private readonly Dictionary<AstNode, HashSet<string>> _privateNamesByClass = new(ReferenceEqualityComparer.Instance);
    private AstNode? _currentClass;
    private AstNode? _currentCtorClass;

    /// <summary>#private names are mangled with the declaring class's token
    /// offset so they cannot collide with ordinary properties (TR-040).</summary>
    private static string MangleFieldName(AstNode classNode, string name) =>
        name.StartsWith('#') ? name + "$" + classNode.Token.Start : name;

    private static IReadOnlyList<AstNode> ClassMembersOf(AstNode classNode) =>
        classNode is ClassDeclarationNode cd ? cd.Members : ((ClassExpressionNode)classNode).Members;
    private readonly Dictionary<AstNode, List<string>> _ownSyntheticByFunction = new(ReferenceEqualityComparer.Instance);
    private readonly Dictionary<AstNode, AstNode> _varInitializerByPattern = new(ReferenceEqualityComparer.Instance);
    private readonly HashSet<AstNode> _functionCtors = new(ReferenceEqualityComparer.Instance);

    private static LexicalScope InnermostFunctionOrGlobal(LexicalScope scope)
    {
        for (LexicalScope? current = scope; current is not null; current = current.Parent)
            if (current.Kind is ScopeKind.Function or ScopeKind.Global)
                return current;
        return scope;
    }

    private void AddOwnSynthetic(AstNode owner, string field)
    {
        if (!_ownSyntheticByFunction.TryGetValue(owner, out var list))
            _ownSyntheticByFunction[owner] = list = [];
        if (!list.Contains(field)) list.Add(field);
    }

    private void RegisterSyntheticFnProto(FunctionDeclarationNode fn, AstNode? owner)
    {
        string field = $"$fnproto@{fn.Token.Start}";
        _syntheticProtoFieldByNode[fn] = field;
        _heapSlots.Add(field);
        if (owner is not null) AddOwnSynthetic(owner, field);
    }

    private void ComputeCaptureUniverse(ProgramNode program)
    {
        // AST walk: function nesting depth per function-like node, and the
        // enclosing function-like node for every declaration pattern node.
        var enclosingByDeclNode = new Dictionary<AstNode, AstNode?>(ReferenceEqualityComparer.Instance);
        var stack = new List<AstNode>();
        var classStack = new List<AstNode>();
        void Walk(AstNode node)
        {
            bool isFunctionLike = node is FunctionDeclarationNode or FunctionExpressionNode
                or ArrowFunctionExpressionNode or MethodDefinitionNode or MethodPropertyNode or ConstructorDefinitionNode;
            bool isClass = node is ClassDeclarationNode or ClassExpressionNode;
            if (isClass) classStack.Add(node);
            if (isFunctionLike)
            {
                _functionDepth[node] = stack.Count;
                stack.Add(node);
                if ((node is MethodDefinitionNode or ConstructorDefinitionNode) && classStack.Count > 0)
                    _classOfFunction[node] = classStack[^1];
                // Arrow-this capture (P3.14): arrows using `this` read a
                // synthetic heap cell owned by the nearest non-arrow function.
                if (node is ArrowFunctionExpressionNode arrowNode && BodyUsesThis(arrowNode.Body))
                {
                    bool registered = false;
                    for (int si = stack.Count - 2; si >= 0; si--)
                    {
                        if (stack[si] is ArrowFunctionExpressionNode) continue;
                        _heapSlots.Add("$arrowThis");
                        AddOwnSynthetic(stack[si], "$arrowThis");
                        _arrowThisOwners.Add(stack[si]);
                        registered = true;
                        break;
                    }
                    if (!registered)
                    {
                        // Top-level arrows: the program ($main/global env)
                        // owns the cell so the heap slot + global cell exist.
                        _heapSlots.Add("$arrowThis");
                        AddOwnSynthetic(program, "$arrowThis");
                        _arrowThisOwners.Add(program);
                    }
                }
            }
            if (node is IdentifierNode && _declByNode.ContainsKey(node))
                enclosingByDeclNode[node] = stack.Count > 0 ? stack[^1] : null;
            if (node is ClassDeclarationNode or ClassExpressionNode)
                enclosingByDeclNode[node] = stack.Count > 0 ? stack[^1] : null;
            if (node is VariableDeclaratorNode declarator && declarator.Initializer is not null)
                _varInitializerByPattern[declarator.Name] = declarator.Initializer;
            if (node is ClassExpressionNode)
            {
                string field = $"$classproto@{node.Token.Start}";
                _syntheticProtoFieldByNode[node] = field;
                _heapSlots.Add(field);
                if (stack.Count > 0) AddOwnSynthetic(stack[^1], field);
            }
            if (isClass)
            {
                var classMembers = node is ClassDeclarationNode cd ? cd.Members : ((ClassExpressionNode)node).Members;
                var privateNames = new HashSet<string>(StringComparer.Ordinal);
                foreach (AstNode member in classMembers)
                {
                    string? memberName = member switch
                    {
                        MethodDefinitionNode md => md.Name,
                        PropertyDefinitionNode pd => pd.Name,
                        _ => null,
                    };
                    if (memberName is not null && memberName.StartsWith('#')) privateNames.Add(memberName);
                }
                if (privateNames.Count > 0) _privateNamesByClass[node] = privateNames;
                var staticProps = classMembers.OfType<PropertyDefinitionNode>()
                    .Where(p => p.Modifiers.Contains(TokenKind.KeywordStatic)).ToList();
                // Names assigned through `this` inside static blocks or
                // static initializers are static fields too (JS creates
                // them on the class), so class-name reads route to the
                // static object for them as well.
                var assignedStaticNames = new HashSet<string>(StringComparer.Ordinal);
                void ScanStaticAssignments(AstNode scanNode)
                {
                    if (scanNode is ClassDeclarationNode or ClassExpressionNode) return;
                    if (scanNode is FunctionDeclarationNode or FunctionExpressionNode) return;
                    if (scanNode is AssignmentExpressionNode { Left: MemberExpressionNode { Object: ThisNode, PropertyName: { } assignedField } })
                        assignedStaticNames.Add(MangleFieldName(node, assignedField));
                    foreach (AstNode child in scanNode.Children) ScanStaticAssignments(child);
                }
                foreach (AstNode member in classMembers)
                {
                    if (member is StaticBlockNode staticBlock) ScanStaticAssignments(staticBlock.Body);
                    else if (member is PropertyDefinitionNode { Initializer: { } init } prop2
                        && prop2.Modifiers.Contains(TokenKind.KeywordStatic)) ScanStaticAssignments(init);
                }
                if (staticProps.Count > 0 || assignedStaticNames.Count > 0)
                {
                    string field = $"$static@{node.Token.Start}";
                    _heapSlots.Add(field);
                    if (stack.Count > 0) AddOwnSynthetic(stack[^1], field);
                    var names = new HashSet<string>(StringComparer.Ordinal);
                    foreach (var p in staticProps) names.Add(MangleFieldName(node, p.Name));
                    foreach (string assigned in assignedStaticNames) names.Add(assigned);
                    _staticFieldsByClass[node] = (field, names);
                }
            }
            if (node is NewExpressionNode creationNode && creationNode.Callee is IdentifierNode newId
                && _scopes.TryResolve(newId, out var newDecl) && newDecl is not null)
            {
                if (newDecl.Node is FunctionDeclarationNode newFn)
                {
                    RegisterSyntheticFnProto(newFn, stack.Count > 0 ? stack[^1] : null);
                    _functionCtors.Add(newFn);
                }
                else if (newDecl.Node is IdentifierNode newPattern
                    && _varInitializerByPattern.TryGetValue(newPattern, out var newInit)
                    && newInit is FunctionExpressionNode)
                {
                    _functionCtors.Add(newInit);
                }
            }
            if (node is BinaryExpressionNode { Operator: TokenKind.KeywordInstanceOf, Right: IdentifierNode rightId }
                && _scopes.TryResolve(rightId, out var rightDecl) && rightDecl?.Node is FunctionDeclarationNode rightFn)
                RegisterSyntheticFnProto(rightFn, stack.Count > 0 ? stack[^1] : null);
            if (node is MemberExpressionNode { PropertyName: "prototype", Object: IdentifierNode protoId }
                && _scopes.TryResolve(protoId, out var protoDecl) && protoDecl?.Node is FunctionDeclarationNode protoFn)
                RegisterSyntheticFnProto(protoFn, stack.Count > 0 ? stack[^1] : null);
            foreach (AstNode child in node.Children) Walk(child);
            if (isFunctionLike) stack.RemoveAt(stack.Count - 1);
            if (isClass) classStack.RemoveAt(classStack.Count - 1);
        }
        Walk(program);

        foreach (ResolvedIdentifier reference in _scopes.References)
        {
            SymbolDeclaration declaration = reference.Declaration;
            if (declaration.Node is ProgramNode) continue; // ambient globals are not variables
            if (declaration.Kind is DeclarationKind.Function or DeclarationKind.Class or DeclarationKind.ImportBinding) continue;
            LexicalScope declFunc = InnermostFunctionOrGlobal(declaration.Scope);
            if (declFunc.Kind == ScopeKind.Global
                || InnermostFunctionOrGlobal(reference.Scope) != declFunc)
                _heapDecls.Add(declaration);
        }

        // Class declarations are heap-backed so their prototype objects have a
        // well-known cell reachable from any function (TR-037).
        foreach (SymbolDeclaration declaration in _declByNode.Values)
            if (declaration.Kind == DeclarationKind.Class)
                _heapDecls.Add(declaration);

        // Exported consts of linked modules are read by importers through
        // the global env, so they are heap-backed even when this module
        // never reads them itself (residual cleanup).
        foreach (SymbolDeclaration declaration in _declByNode.Values)
            if (_context.ForcedHeapSlots.Contains(SlotForDecl(declaration)))
                _heapDecls.Add(declaration);

        // Segmented async functions (await deferral): every local becomes a
        // heap cell so segments share state through the closure environment,
        // and the result promise lives in a synthetic env field.
        foreach (AstNode fnNode in _functionDepth.Keys)
        {
            if (!IsAsyncFunctionLike(fnNode) || BodyBlockOf(fnNode) is not { } blk) continue;
            if (IsGeneratorFunctionLike(fnNode)) continue; // handled by generator segmentation below
            var delegateTempsBefore = new HashSet<string>(_delegateTemps);
            var linearPlan = TryPlanAsyncSegments(blk);
            bool cfgPlan = linearPlan is null
                && TryPlanControlFlowSegments(blk, includeAwait: true, includeYield: false) is not null;
            if (linearPlan is not { Segments.Count: >= 2 } && !cfgPlan) continue;
            if (cfgPlan) _cfgAsyncFns.Add(fnNode); else _segmentedAsyncFns.Add(fnNode);
            string field = $"$asyncResult@{fnNode.Token.Start}";
            _heapSlots.Add(field);
            AddOwnSynthetic(fnNode, field);
            foreach (string t in _delegateTemps)
            {
                if (delegateTempsBefore.Contains(t)) continue;
                string f = "$" + t;
                _heapSlots.Add(f);
                AddOwnSynthetic(fnNode, f);
            }
            // `this` travels in a heap field too: segments are invoked by
            // promise machinery with only the awaited value (residual cleanup).
            string thisField = $"$asyncThis@{fnNode.Token.Start}";
            _heapSlots.Add(thisField);
            AddOwnSynthetic(fnNode, thisField);
            foreach (SymbolDeclaration decl in _declByNode.Values)
            {
                if (decl.Kind is DeclarationKind.Function or DeclarationKind.Class or DeclarationKind.ImportBinding) continue;
                if (enclosingByDeclNode.TryGetValue(decl.Node, out var owner) && owner == fnNode)
                    _heapDecls.Add(decl);
            }
        }

        // Generator functions (TR-041): every local becomes a heap cell so
        // segments share state through the closure environment, and the
        // generator object lives in a synthetic env field.
        foreach (AstNode fnNode in _functionDepth.Keys)
        {
            if (!IsGeneratorFunctionLike(fnNode) || BodyBlockOf(fnNode) is not { } blk) continue;
            var delegateTempsBefore = new HashSet<string>(_delegateTemps);
            if (TryPlanGeneratorSegments(blk, IsAsyncFunctionLike(fnNode)) is null
                && TryPlanControlFlowSegments(blk, includeAwait: IsAsyncFunctionLike(fnNode), includeYield: true) is null) continue;
            _generatorFns.Add(fnNode);
            string field = $"$gen@{fnNode.Token.Start}";
            _heapSlots.Add(field);
            AddOwnSynthetic(fnNode, field);
            foreach (string t in _delegateTemps)
            {
                if (delegateTempsBefore.Contains(t)) continue;
                string f = "$" + t;
                _heapSlots.Add(f);
                AddOwnSynthetic(fnNode, f);
            }
            foreach (SymbolDeclaration decl in _declByNode.Values)
            {
                if (decl.Kind is DeclarationKind.Function or DeclarationKind.Class or DeclarationKind.ImportBinding) continue;
                if (enclosingByDeclNode.TryGetValue(decl.Node, out var owner) && owner == fnNode)
                    _heapDecls.Add(decl);
            }
        }

        foreach (SymbolDeclaration declaration in _heapDecls)
        {
            _heapSlots.Add(SlotForDecl(declaration));
            if (InnermostFunctionOrGlobal(declaration.Scope).Kind == ScopeKind.Global) continue;
            if (enclosingByDeclNode.TryGetValue(declaration.Node, out var owner) && owner is not null)
            {
                if (!_ownCapturedByFunction.TryGetValue(owner, out var list))
                    _ownCapturedByFunction[owner] = list = [];
                list.Add(declaration);
            }
        }
        _envFields = _heapSlots.OrderBy(s => s, StringComparer.Ordinal).ToArray();
    }

    /// <summary>Pre-scan for `new Promise(executor)` sites so executor bodies know
    /// their resolve/reject parameters regardless of lowering order (TR-034).</summary>
    private void CollectExecutorParams(AstNode node)
    {
        if (node is NewExpressionNode creation
            && creation.Callee is IdentifierNode promiseId
            && BuiltinModuleOf(promiseId) == "Promise"
            && creation.Arguments.Count == 1
            && ExecutorParameterIds(creation) is { } ids)
        {
            _executorParams[ids.Resolve] = true;
            if (ids.Reject is not null) _executorParams[ids.Reject] = false;
        }
        foreach (AstNode child in node.Children) CollectExecutorParams(child);
    }

    private (IdentifierNode Resolve, IdentifierNode? Reject)? ExecutorParameterIds(NewExpressionNode creation)
    {
        AstNode? executorNode = creation.Arguments[0] switch
        {
            FunctionExpressionNode function => function,
            ArrowFunctionExpressionNode arrow => arrow,
            IdentifierNode id when _scopes.TryResolve(id, out var decl) && decl is not null
                && decl.Node is FunctionDeclarationNode => decl.Node,
            _ => null,
        };
        IReadOnlyList<ParameterNode>? parameters = executorNode switch
        {
            FunctionExpressionNode function => function.Parameters,
            ArrowFunctionExpressionNode arrow => arrow.Parameters,
            FunctionDeclarationNode function => function.Parameters,
            _ => null,
        };
        // One parameter (resolve only) is enough: the executor is still
        // invoked with both bound settlers and ignores the second.
        if (parameters is null || parameters.Count < 1) return null;
        if (parameters[0].Name is not IdentifierNode resolve) return null;
        IdentifierNode? reject = parameters.Count >= 2 && parameters[1].Name is IdentifierNode rejectId ? rejectId : null;
        return (resolve, reject);
    }

    private static string UnquoteModuleSpecifier(string text) =>
        text.Length >= 2 && (text[0] is '"' or '\'') && text[^1] == text[0] ? text[1..^1] : text;

    private void CollectDeclarations(LexicalScope scope)
    {
        foreach (SymbolDeclaration declaration in scope.Declarations.Values)
            _declByNode[declaration.Node] = declaration;
        foreach (LexicalScope child in scope.Children) CollectDeclarations(child);
    }

    public void LowerModule()
    {
        LowerMain();
        var lowered = new HashSet<string>(StringComparer.Ordinal) { "$main" };
        foreach ((AstNode node, string name) in _context.FunctionNames)
        {
            if (node is IdentifierNode) continue; // declarator pattern alias keys
            if (node is ClassDeclarationNode or ClassExpressionNode) continue; // ctor entry handles it
            if (!lowered.Add(name)) continue; // constructor node shares the class name
            LowerFunctionNode(node, name);
        }
        foreach (string synthetic in _context.SyntheticConstructors)
        {
            if (!lowered.Add(synthetic)) continue;
            AstNode? classNode = _context.FunctionNames
                .FirstOrDefault(kv => kv.Value == synthetic && kv.Key is ClassDeclarationNode or ClassExpressionNode).Key;
            _builder = new FunctionBuilder(synthetic, returnType: null);
            _builder.InitCurrent();
            _builder.Parameters.Add(new IrParameter("$this", "$this", null));
            _builder.EntrySkipCount = 0;
            if (classNode is not null)
            {
                EmitEnvironmentInit(classNode, isMain: false);
                _currentClass = classNode;
                _currentCtorClass = classNode;
                EmitSuperSlotSetup(classNode);
                if (BaseInfoOf(classNode) is not null)
                    EmitSuperCall([], classNode);
                EmitInstanceFieldInits(classNode);
                _currentCtorClass = null;
                _currentClass = null;
            }
            EmitReturn(UndefinedOperand());
            FinishFunction();
        }
        if (_statHelpersNeeded) EmitStatHelpers();
        _context.Module = new IrModule(_functions);
    }

    private void LowerMain()
    {
        _builder = new FunctionBuilder("$main", returnType: null);
        _builder.InitCurrent();
        _builder.EntrySkipCount = 0;
        EmitEnvironmentInit(_context.Program, isMain: true);
        foreach (AstNode statement in _context.Program.Statements) LowerStatement(statement);
        FinishFunction();
    }

    private void FinishFunction()
    {
        TransformHeapAccesses();
        if (!_builder.CurrentTerminated) EmitReturn(UndefinedOperand());
        _functions.Add(_builder.Build());
    }

    private void LowerFunctionNode(AstNode node, string name)
    {
        AstNode? ownerClass = _classOfFunction.GetValueOrDefault(node);
        AstNode? prevClass = _currentClass;
        AstNode? prevFunction = _currentFunctionNode;
        _currentFunctionNode = node;
        _currentClass = ownerClass;
        switch (node)
        {
            case FunctionDeclarationNode function:
                _builder = new FunctionBuilder(name, SafeConvert(function.ReturnType));
                _builder.InitCurrent();
                _builder.EntrySkipCount = 0;
                EmitEnvironmentInit(function, isMain: false);
                // Function-as-constructor declarations receive `this` as a leading
                // parameter, matching LowerCall(New)'s implicit this argument (TR-037).
                // Plain functions whose bodies use `this` do too (P1.4), so
                // explicit parameters bind after the receiver instead of
                // colliding with it in rcx.
                if (_functionCtors.Contains(function) || BodyUsesThis(function.Body))
                    _builder.Parameters.Add(new IrParameter("$this", "$this", null));
                SetupParameters(function.Parameters);
                LowerFunctionBody(function.IsAsync, () => LowerBody(function.Body), function, function.Body);
                break;
            case FunctionExpressionNode function:
                _builder = new FunctionBuilder(name, SafeConvert(function.ReturnType));
                _builder.InitCurrent();
                _builder.EntrySkipCount = 0;
                EmitEnvironmentInit(function, isMain: false);
                if (_functionCtors.Contains(function) || BodyUsesThis(function.Body))
                    _builder.Parameters.Add(new IrParameter("$this", "$this", null));
                SetupParameters(function.Parameters);
                LowerFunctionBody(function.IsAsync, () => LowerBody(function.Body), function, function.Body);
                break;
            case ArrowFunctionExpressionNode arrow:
                _builder = new FunctionBuilder(name, SafeConvert(arrow.ReturnType));
                _builder.InitCurrent();
                _builder.EntrySkipCount = 0;
                EmitEnvironmentInit(arrow, isMain: false);
                SetupParameters(arrow.Parameters);
                _arrowDepth++;
                try
                {
                    LowerFunctionBody(arrow.IsAsync, () =>
                    {
                        if (arrow.Body is BlockNode blockBody) LowerBody(blockBody);
                        else EmitReturn(LowerExpression(arrow.Body));
                    }, arrow, arrow.Body as BlockNode);
                }
                finally { _arrowDepth--; }
                break;
            case MethodDefinitionNode method:
                _builder = new FunctionBuilder(name, SafeConvert(method.ReturnType));
                _builder.InitCurrent();
                _builder.Parameters.Add(new IrParameter("$this", "$this", null));
                _builder.EntrySkipCount = 0;
                EmitEnvironmentInit(method, isMain: false);
                SetupParameters(method.Parameters);
                EmitSuperSlotSetup(ownerClass);
                LowerFunctionBody(method.IsAsync, () => LowerBody(method.Body), method, method.Body);
                break;
            case MethodPropertyNode method:
                _builder = new FunctionBuilder(name, SafeConvert(method.ReturnType));
                _builder.InitCurrent();
                _builder.Parameters.Add(new IrParameter("$this", "$this", null));
                _builder.EntrySkipCount = 0;
                EmitEnvironmentInit(method, isMain: false);
                SetupParameters(method.Parameters);
                EmitSuperSlotSetup(ownerClass);
                LowerFunctionBody(method.IsAsync, () => LowerBody(method.Body), method, method.Body);
                break;
            case ConstructorDefinitionNode ctor:
                _builder = new FunctionBuilder(name, returnType: null);
                _builder.InitCurrent();
                _builder.Parameters.Add(new IrParameter("$this", "$this", null));
                _builder.EntrySkipCount = 0;
                EmitEnvironmentInit(ctor, isMain: false);
                SetupParameters(ctor.Parameters);
                EmitSuperSlotSetup(ownerClass);
                _currentCtorClass = ownerClass;
                LowerConstructorBody(ctor, ownerClass);
                _currentCtorClass = null;
                break;
            default:
                throw new IrLoweringException(node, $"Node kind {node.Kind} is not a function-like node.");
        }
        _currentClass = prevClass;
        _currentFunctionNode = prevFunction;
        FinishFunction();
    }

    /// <summary>Base-class (slot, ctor name) for a class node, when it extends
    /// a resolvable class-like identifier (TR-040).</summary>
    private (string SlotName, string CtorName)? BaseInfoOf(AstNode? classNode)
    {
        AstNode? baseType = classNode switch
        {
            ClassDeclarationNode c => c.BaseType,
            ClassExpressionNode c => c.BaseType,
            _ => null,
        };
        switch (baseType)
        {
            case IdentifierNode id when ResolveClassLikeNode(id) is { } info:
                return (info.SlotName, info.CtorName);
            case TypeReferenceNode tr when !tr.Name.Contains('.'):
                // Parser shapes `extends A` as a type reference by name.
                foreach (SymbolDeclaration decl in _declByNode.Values)
                {
                    if (decl.Name == tr.Name && decl.Node is ClassDeclarationNode cd
                        && _context.FunctionNames.TryGetValue(cd, out string? ctorName))
                        return (SlotForDecl(decl), ctorName);
                }
                return null;
            default:
                return null;
        }
    }

    /// <summary>Publish the base prototype into the $super slot so super.*
    /// lookups start at the home object's parent (TR-040).</summary>
    private void EmitSuperSlotSetup(AstNode? classNode)
    {
        if (classNode is null || BaseInfoOf(classNode) is not { } info) return;
        IrOperand proto = EmitProtoOfCall(info.SlotName);
        _builder.Emit(new IrInstruction { Opcode = IrOpcode.StoreVariable, Name = "$super", Left = proto });
    }

    /// <summary>Emit `super(args)` against the current constructor's base
    /// (TR-040): a direct call to the base constructor with $this first.</summary>
    private IrOperand EmitSuperCall(List<IrArgument> args, AstNode node)
    {
        if (_currentCtorClass is null || BaseInfoOf(_currentCtorClass) is not { } info)
            throw new IrLoweringException(node, "super() is only valid in a derived constructor (TR-040).");
        var all = new List<IrArgument> { new(LowerExpression(new ThisNode(node.Token))) };
        all.AddRange(args);
        string result = _builder.NewRegister();
        _builder.Emit(new IrInstruction
        {
            Opcode = IrOpcode.Call, Result = result, Left = IrOperand.Function(info.CtorName),
            Arguments = all, CalleeIsClosure = false, IsNew = true,
        });
        return IrOperand.Register(result);
    }

    /// <summary>Instance field initializers in declaration order (TR-040):
    /// base-class fields at construction start; derived fields right after the
    /// super() call statement.</summary>
    private void EmitInstanceFieldInits(AstNode classNode)
    {
        foreach (AstNode member in ClassMembersOf(classNode))
        {
            if (member is PropertyDefinitionNode prop
                && !prop.Modifiers.Contains(TokenKind.KeywordStatic)
                && prop.Initializer is not null)
            {
                IrOperand thisOp = LowerExpression(new ThisNode(prop.Token));
                IrOperand value = LowerExpression(prop.Initializer);
                _builder.Emit(new IrInstruction
                {
                    Opcode = IrOpcode.StoreMember, Left = thisOp, Right = value,
                    Name = MangleFieldName(classNode, prop.Name),
                });
            }
        }
    }

    private void LowerConstructorBody(ConstructorDefinitionNode ctor, AstNode? classNode)
    {
        if (classNode is null || BaseInfoOf(classNode) is null)
        {
            if (classNode is not null) EmitInstanceFieldInits(classNode);
            LowerBody(ctor.Body);
            return;
        }
        bool emitted = false;
        foreach (AstNode stmt in ctor.Body.Statements)
        {
            LowerStatement(stmt);
            if (!emitted && stmt is ExpressionStatementNode { Expression: CallExpressionNode { Callee: SuperNode } })
            {
                EmitInstanceFieldInits(classNode);
                emitted = true;
            }
        }
        if (!emitted) EmitInstanceFieldInits(classNode);
    }

    private void LowerBody(BlockNode? body)
    {
        if (body is null) return;
        foreach (AstNode statement in body.Statements) LowerStatement(statement);
    }

    private static IReadOnlyList<ParameterNode> ParametersOf(AstNode node) => node switch
    {
        FunctionDeclarationNode function => function.Parameters,
        FunctionExpressionNode function => function.Parameters,
        ArrowFunctionExpressionNode arrow => arrow.Parameters,
        MethodDefinitionNode method => method.Parameters,
        MethodPropertyNode method => method.Parameters,
        ConstructorDefinitionNode ctor => ctor.Parameters,
        _ => [],
    };

    /// <summary>Heap-environment activation (TR-036): build this activation's env
    /// object by copying cell pointers from the incoming env (r10-stored $envSelf
    /// for nested functions, the cached global env for top-level ones), allocate
    /// cells for declarations captured by nested functions, and seed captured
    /// parameters from their frame slots. $main adopts the global env directly.</summary>
    private void EmitEnvironmentInit(AstNode node, bool isMain)
    {
        if (!_needsClosures)
        {
            _builder.EntrySkipCount = _builder.Current.Instructions.Count;
            return;
        }
        // Emitted whenever closures are in play (even with an empty field
        // universe) so $envSelf exists and function values are uniformly
        // closures the drain can call (TR-036).
        if (isMain)
        {
            IrOperand globalEnv = EmitFsSpecialCall("$envGlobal");
            _builder.Emit(new IrInstruction { Opcode = IrOpcode.StoreVariable, Name = "$envSelf", Left = globalEnv });
            _builder.EntrySkipCount = _builder.Current.Instructions.Count;
            return;
        }

        bool topLevel = !_functionDepth.TryGetValue(node, out int depth) || depth == 0;
        IrOperand incoming = topLevel
            ? EmitFsSpecialCall("$envGlobal")
            : EmitLoadSlotOperand("$envSelf");

        string envReg = _builder.NewRegister();
        _builder.Emit(new IrInstruction { Opcode = IrOpcode.AllocateObject, Result = envReg, FieldNames = _envFields });
        var envOperand = IrOperand.Register(envReg);
        foreach (string field in _envFields)
        {
            string tmp = _builder.NewRegister();
            _builder.Emit(new IrInstruction { Opcode = IrOpcode.LoadMember, Result = tmp, Left = incoming, Name = field });
            _builder.Emit(new IrInstruction { Opcode = IrOpcode.StoreMember, Left = envOperand, Right = IrOperand.Register(tmp), Name = field });
        }

        if (_ownCapturedByFunction.TryGetValue(node, out var own))
        {
            var paramSlots = new Dictionary<AstNode, string>(ReferenceEqualityComparer.Instance);
            foreach (ParameterNode parameter in ParametersOf(node))
                if (parameter.Name is IdentifierNode pattern)
                    paramSlots[pattern] = SlotForPattern(pattern);
            foreach (SymbolDeclaration declaration in own)
            {
                string cell = _builder.NewRegister();
                _builder.Emit(new IrInstruction { Opcode = IrOpcode.AllocateObject, Result = cell, FieldNames = ["value"] });
                _builder.Emit(new IrInstruction
                {
                    Opcode = IrOpcode.StoreMember, Left = envOperand,
                    Right = IrOperand.Register(cell), Name = SlotForDecl(declaration),
                });
                if (paramSlots.TryGetValue(declaration.Node, out string? paramSlot))
                {
                    string value = _builder.NewRegister();
                    _builder.Emit(new IrInstruction { Opcode = IrOpcode.LoadVariable, Result = value, Name = paramSlot });
                    _builder.Emit(new IrInstruction
                    {
                        Opcode = IrOpcode.StoreMember, Left = IrOperand.Register(cell),
                        Right = IrOperand.Register(value), Name = "value",
                    });
                }
            }
        }

        // Synthetic prototype cells owned by this function (class expressions /
        // function declarations) start null; values publish at definition sites.
        if (_ownSyntheticByFunction.TryGetValue(node, out var synthetics))
        {
            foreach (string field in synthetics)
            {
                string cell = _builder.NewRegister();
                _builder.Emit(new IrInstruction { Opcode = IrOpcode.AllocateObject, Result = cell, FieldNames = ["value"] });
                _builder.Emit(new IrInstruction
                {
                    Opcode = IrOpcode.StoreMember, Left = envOperand,
                    Right = IrOperand.Register(cell), Name = field,
                });
            }
        }

        _builder.Emit(new IrInstruction { Opcode = IrOpcode.StoreVariable, Name = "$envSelf", Left = envOperand });
        _builder.EntrySkipCount = _builder.Current.Instructions.Count;
    }

    /// <summary>Rewrite loads/stores of heap-backed declarations (globals and
    /// cross-function captures) into cell accesses through $envSelf (TR-036).
    /// The entry prefix (environment init) is exempt so parameter seeding reads
    /// frame slots directly.</summary>
    private void TransformHeapAccesses()
    {
        if (_heapSlots.Count == 0) return;
        for (int b = 0; b < _builder.Blocks.Count; b++)
        {
            BlockBuilder block = _builder.Blocks[b];
            var rebuilt = new List<IrInstruction>(block.Instructions.Count);
            for (int i = 0; i < block.Instructions.Count; i++)
            {
                IrInstruction instruction = block.Instructions[i];
                bool skip = b == 0 && i < _builder.EntrySkipCount;
                if (!skip && instruction.Opcode == IrOpcode.LoadVariable
                    && instruction.Name is { } loadSlot && _heapSlots.Contains(loadSlot) && instruction.Result is not null)
                {
                    string envReg = _builder.NewRegister();
                    string cellReg = _builder.NewRegister();
                    rebuilt.Add(new IrInstruction { Opcode = IrOpcode.LoadVariable, Result = envReg, Name = "$envSelf" });
                    rebuilt.Add(new IrInstruction { Opcode = IrOpcode.LoadMember, Result = cellReg, Left = IrOperand.Register(envReg), Name = loadSlot });
                    rebuilt.Add(new IrInstruction { Opcode = IrOpcode.LoadMember, Result = instruction.Result, Left = IrOperand.Register(cellReg), Name = "value" });
                }
                else if (!skip && instruction.Opcode == IrOpcode.StoreVariable
                    && instruction.Name is { } storeSlot && _heapSlots.Contains(storeSlot) && instruction.Left is not null)
                {
                    string envReg = _builder.NewRegister();
                    string cellReg = _builder.NewRegister();
                    rebuilt.Add(new IrInstruction { Opcode = IrOpcode.LoadVariable, Result = envReg, Name = "$envSelf" });
                    rebuilt.Add(new IrInstruction { Opcode = IrOpcode.LoadMember, Result = cellReg, Left = IrOperand.Register(envReg), Name = storeSlot });
                    rebuilt.Add(new IrInstruction { Opcode = IrOpcode.StoreMember, Left = IrOperand.Register(cellReg), Right = instruction.Left, Name = "value" });
                }
                else rebuilt.Add(instruction);
            }
            block.Instructions.Clear();
            block.Instructions.AddRange(rebuilt);
        }
    }

    // ---------- async segmentation (await deferral, TR-034 completion) ----------
    // Async bodies whose top-level statements are transformable are split into
    // segment functions at await points: each segment runs synchronously until
    // its suspension statement, registers the next segment as the awaited
    // promise's continuation, and returns. Continuations therefore always run
    // as microtasks (Node ordering), even for already-settled promises.
    private sealed class SegmentAbortException : Exception { }

    private readonly HashSet<AstNode> _segmentedAsyncFns = new(ReferenceEqualityComparer.Instance);
    private readonly HashSet<AstNode> _cfgAsyncFns = new(ReferenceEqualityComparer.Instance);
    private readonly HashSet<string> _delegateTemps = new(StringComparer.Ordinal);
    private int _segmentCounter;

    // ---------- generator segmentation (TR-041) ----------
    // Generator bodies split into segment closures at yield (and, for async
    // generators, await) suspension points in top-level statements, sharing
    // one heap environment. The generator initializer allocates the generator
    // object {state, env, this, segments, next, pending} without running the
    // body; the dispatcher (`next`) invokes the current segment. Sync
    // segments return control objects {kind, value, state}; async segments
    // settle the pending next() promise directly.
    private enum GenSuspensionKind { None, Await, Yield }
    private enum GenSegmentMode { None, Sync, Async }
    private readonly HashSet<AstNode> _generatorFns = new(ReferenceEqualityComparer.Instance);
    private int _genSegmentCounter;
    private GenSegmentMode _genMode;
    private int _arrowDepth;
    private AstNode? _currentFunctionNode;
    private readonly HashSet<AstNode> _arrowThisOwners = new(ReferenceEqualityComparer.Instance);
    private string? _genFieldSlot;
    private string? _genHandlerSlot;

    private static bool IsAsyncFunctionLike(AstNode node) => node switch
    {
        FunctionDeclarationNode f => f.IsAsync,
        FunctionExpressionNode f => f.IsAsync,
        ArrowFunctionExpressionNode a => a.IsAsync,
        MethodDefinitionNode m => m.IsAsync,
        MethodPropertyNode m => m.IsAsync,
        _ => false,
    };

    private static bool IsGeneratorFunctionLike(AstNode node) => node switch
    {
        FunctionDeclarationNode f => f.IsGenerator,
        FunctionExpressionNode f => f.IsGenerator,
        MethodDefinitionNode m => m.IsGenerator,
        MethodPropertyNode m => m.IsGenerator,
        _ => false,
    };

    private static BlockNode? BodyBlockOf(AstNode node) => node switch
    {
        FunctionDeclarationNode f => f.Body,
        FunctionExpressionNode f => f.Body,
        ArrowFunctionExpressionNode a => a.Body as BlockNode,
        MethodDefinitionNode m => m.Body,
        MethodPropertyNode m => m.Body,
        _ => null,
    };

    /// <summary>True when the subtree contains an await belonging to this
    /// function (nested function/class bodies are their own contexts).</summary>
    private static bool ContainsAwait(AstNode node)
    {
        if (node is AwaitExpressionNode) return true;
        if (node is FunctionDeclarationNode or FunctionExpressionNode or ArrowFunctionExpressionNode
            or MethodDefinitionNode or MethodPropertyNode or ConstructorDefinitionNode
            or ClassDeclarationNode or ClassExpressionNode)
            return false;
        return node.Children.Any(ContainsAwait);
    }

    /// <summary>True when the subtree references `this` belonging to this
    /// function (nested non-arrow functions/classes are their own contexts;
    /// arrows inherit the enclosing this so they are transparent).</summary>
    private static bool BodyUsesThis(AstNode? node)
    {
        if (node is null) return false;
        if (node is ThisNode) return true;
        if (node is FunctionDeclarationNode or FunctionExpressionNode
            or MethodDefinitionNode or MethodPropertyNode or ConstructorDefinitionNode
            or ClassDeclarationNode or ClassExpressionNode)
            return false;
        return node.Children.Any(BodyUsesThis);
    }

    /// <summary>Plan segmentation of an async body: rewrite top-level statements
    /// so every await becomes a suspension statement (`const $awaitTempN = await
    /// simple;`) followed by the rewritten statement using the temp. Returns the
    /// segments (each ending at a suspension, except the last) plus the value
    /// temp each segment receives (null for the first), or null when the body
    /// shape is not transformable (caller keeps the legacy inline-await path).</summary>
    private (List<List<AstNode>> Segments, List<string?> ValueTemps)? TryPlanAsyncSegments(BlockNode body)
    {
        try
        {
            var flat = new List<(AstNode Stmt, bool IsSuspension, string? TempName)>();
            int tempCounter = 0;

            (List<(AstNode, bool, string?)> Prefix, AstNode Simple) TransformExpr(AstNode e)
            {
                if (!ContainsAwait(e)) return ([], e);
                switch (e)
                {
                    case AwaitExpressionNode aw:
                    {
                        var (pre, simpleArg) = TransformExpr(aw.Argument);
                        string tempName = "awaitTemp" + tempCounter++;
                        var tempId = new IdentifierNode(aw.Token, tempName);
                        var susp = new VariableDeclarationNode(aw.Token, TokenKind.KeywordLet,
                        [
                            new VariableDeclaratorNode(aw.Token, tempId, null,
                                new AwaitExpressionNode(aw.Token, simpleArg)),
                        ]);
                        var result = new List<(AstNode, bool, string?)>(pre) { (susp, true, tempName) };
                        return (result, tempId);
                    }
                    case BinaryExpressionNode b:
                    {
                        bool logical = b.Operator is TokenKind.LogicAnd or TokenKind.LogicOr or TokenKind.NullCoalescing;
                        if (logical)
                        {
                            if (ContainsAwait(b.Right)) throw new SegmentAbortException();
                            var (preL, simpleL) = TransformExpr(b.Left);
                            return (preL, new BinaryExpressionNode(b.Token, b.Operator, simpleL, b.Right));
                        }
                        var (preL2, simpleL2) = TransformExpr(b.Left);
                        var (preR, simpleR) = TransformExpr(b.Right);
                        preL2.AddRange(preR);
                        return (preL2, new BinaryExpressionNode(b.Token, b.Operator, simpleL2, simpleR));
                    }
                    case UnaryExpressionNode u:
                    {
                        var (pre, simple) = TransformExpr(u.Argument);
                        return (pre, new UnaryExpressionNode(u.Token, u.Operator, simple));
                    }
                    case AssignmentExpressionNode a:
                    {
                        if (ContainsAwait(a.Left)) throw new SegmentAbortException();
                        var (pre, simpleR) = TransformExpr(a.Right);
                        return (pre, new AssignmentExpressionNode(a.Token, a.Operator, a.Left, simpleR));
                    }
                    case CallExpressionNode c:
                    {
                        var (pre, simpleCallee) = TransformExpr(c.Callee);
                        var args = new List<AstNode>();
                        foreach (AstNode arg in c.Arguments)
                        {
                            if (arg is SpreadElementNode sp)
                            {
                                var (preS, simpleS) = TransformExpr(sp.Argument);
                                pre.AddRange(preS);
                                args.Add(new SpreadElementNode(sp.Token, simpleS));
                            }
                            else
                            {
                                var (preA, simpleA) = TransformExpr(arg);
                                pre.AddRange(preA);
                                args.Add(simpleA);
                            }
                        }
                        return (pre, new CallExpressionNode(c.Token, simpleCallee, args, c.TypeArguments, c.IsOptional));
                    }
                    case MemberExpressionNode m:
                    {
                        var (pre, simpleObj) = TransformExpr(m.Object);
                        AstNode? simpleProp = m.Property;
                        if (m.IsComputed && m.Property is not null)
                        {
                            var (preP, simpleP) = TransformExpr(m.Property);
                            pre.AddRange(preP);
                            simpleProp = simpleP;
                        }
                        return (pre, new MemberExpressionNode(m.Token, simpleObj, m.PropertyName, simpleProp, m.IsComputed, m.IsOptional));
                    }
                    case TemplateLiteralNode t:
                    {
                        var pre = new List<(AstNode, bool, string?)>();
                        var exprs = new List<AstNode>();
                        foreach (AstNode expr in t.Expressions)
                        {
                            var (preE, simpleE) = TransformExpr(expr);
                            pre.AddRange(preE);
                            exprs.Add(simpleE);
                        }
                        return (pre, new TemplateLiteralNode(t.Token, t.Quasis, exprs));
                    }
                    case TaggedTemplateExpressionNode tt:
                    {
                        var (preT, simpleTag) = TransformExpr(tt.Tag);
                        var (preTpl, simpleTpl) = TransformExpr(tt.Template);
                        preT.AddRange(preTpl);
                        return (preT, new TaggedTemplateExpressionNode(tt.Token, simpleTag, (TemplateLiteralNode)simpleTpl, tt.TypeArguments, tt.IsOptional));
                    }
                    case ObjectLiteralNode o:
                    {
                        var pre = new List<(AstNode, bool, string?)>();
                        var props = new List<AstNode>();
                        foreach (AstNode prop in o.Properties)
                        {
                            switch (prop)
                            {
                                case PropertyAssignmentNode pa:
                                {
                                    if (pa.IsComputed)
                                    {
                                        var (preK, simpleK) = TransformExpr(pa.Key);
                                        pre.AddRange(preK);
                                        var (preV, simpleV) = TransformExpr(pa.Value);
                                        pre.AddRange(preV);
                                        props.Add(new PropertyAssignmentNode(pa.Token, simpleK, simpleV, pa.IsComputed));
                                    }
                                    else
                                    {
                                        var (preV, simpleV) = TransformExpr(pa.Value);
                                        pre.AddRange(preV);
                                        props.Add(new PropertyAssignmentNode(pa.Token, pa.Key, simpleV, pa.IsComputed));
                                    }
                                    break;
                                }
                                case SpreadElementNode sp:
                                {
                                    var (preS, simpleS) = TransformExpr(sp.Argument);
                                    pre.AddRange(preS);
                                    props.Add(new SpreadElementNode(sp.Token, simpleS));
                                    break;
                                }
                                default:
                                    if (ContainsAwait(prop)) throw new SegmentAbortException();
                                    props.Add(prop);
                                    break;
                            }
                        }
                        return (pre, new ObjectLiteralNode(o.Token, props));
                    }
                    case ArrayLiteralNode arr:
                    {
                        var pre = new List<(AstNode, bool, string?)>();
                        var elems = new List<AstNode?>();
                        foreach (AstNode? elem in arr.Elements)
                        {
                            if (elem is null) { elems.Add(null); continue; }
                            var (preE, simpleE) = TransformExpr(elem);
                            pre.AddRange(preE);
                            elems.Add(simpleE);
                        }
                        return (pre, new ArrayLiteralNode(arr.Token, elems));
                    }
                    case NewExpressionNode n:
                    {
                        var (pre, simpleCallee) = TransformExpr(n.Callee);
                        var args = new List<AstNode>();
                        foreach (AstNode arg in n.Arguments)
                        {
                            if (arg is SpreadElementNode sp)
                            {
                                var (preS, simpleS) = TransformExpr(sp.Argument);
                                pre.AddRange(preS);
                                args.Add(new SpreadElementNode(sp.Token, simpleS));
                            }
                            else
                            {
                                var (preA, simpleA) = TransformExpr(arg);
                                pre.AddRange(preA);
                                args.Add(simpleA);
                            }
                        }
                        return (pre, new NewExpressionNode(n.Token, simpleCallee, args, n.TypeArguments));
                    }
                    case SequenceExpressionNode seq:
                    {
                        var pre = new List<(AstNode, bool, string?)>();
                        var exprs = new List<AstNode>();
                        foreach (AstNode expr in seq.Expressions)
                        {
                            var (preE, simpleE) = TransformExpr(expr);
                            pre.AddRange(preE);
                            exprs.Add(simpleE);
                        }
                        return (pre, new SequenceExpressionNode(seq.Token, exprs));
                    }
                    case AsExpressionNode ase:
                    {
                        var (pre, simple) = TransformExpr(ase.Expression);
                        return (pre, new AsExpressionNode(ase.Token, ase.Operator, simple, ase.Type));
                    }
                    case NonNullExpressionNode nn:
                    {
                        var (pre, simple) = TransformExpr(nn.Expression);
                        return (pre, new NonNullExpressionNode(nn.Token, simple));
                    }
                    case SpreadElementNode sp:
                    {
                        var (pre, simple) = TransformExpr(sp.Argument);
                        return (pre, new SpreadElementNode(sp.Token, simple));
                    }
                    default:
                        throw new SegmentAbortException();
                }
            }

            void TransformStatement(AstNode stmt)
            {
                switch (stmt)
                {
                    case ExpressionStatementNode es:
                    {
                        var (pre, simple) = TransformExpr(es.Expression);
                        flat.AddRange(pre);
                        flat.Add((new ExpressionStatementNode(es.Token, simple), false, null));
                        break;
                    }
                    case VariableDeclarationNode vd:
                    {
                        foreach (VariableDeclaratorNode declarator in vd.Declarations)
                        {
                            if (declarator.Initializer is null)
                            {
                                flat.Add((new VariableDeclarationNode(vd.Token, vd.DeclarationKind, [declarator]), false, null));
                                continue;
                            }
                            var (pre, simpleInit) = TransformExpr(declarator.Initializer);
                            flat.AddRange(pre);
                            flat.Add((new VariableDeclarationNode(vd.Token, vd.DeclarationKind,
                                [new VariableDeclaratorNode(declarator.Token, declarator.Name, declarator.Type, simpleInit)]), false, null));
                        }
                        break;
                    }
                    case ReturnStatementNode r:
                    {
                        if (r.Argument is null)
                        {
                            flat.Add((stmt, false, null));
                        }
                        else
                        {
                            var (pre, simple) = TransformExpr(r.Argument);
                            flat.AddRange(pre);
                            flat.Add((new ReturnStatementNode(r.Token, simple), false, null));
                        }
                        break;
                    }
                    case ThrowStatementNode th:
                    {
                        var (pre, simple) = TransformExpr(th.Argument);
                        flat.AddRange(pre);
                        flat.Add((new ThrowStatementNode(th.Token, simple), false, null));
                        break;
                    }
                    default:
                        if (ContainsAwait(stmt)) throw new SegmentAbortException();
                        flat.Add((stmt, false, null));
                        break;
                }
            }

            foreach (AstNode statement in body.Statements) TransformStatement(statement);
            if (!flat.Any(f => f.IsSuspension)) return null;
            var segments = new List<List<AstNode>>();
            var valueTemps = new List<string?> { null };
            var current = new List<AstNode>();
            foreach (var (stmt, isSuspension, tempName) in flat)
            {
                current.Add(stmt);
                if (isSuspension)
                {
                    segments.Add(current);
                    current = [];
                    valueTemps.Add(tempName);
                }
            }
            segments.Add(current);
            return (segments, valueTemps);
        }
        catch (SegmentAbortException)
        {
            return null;
        }
    }

    /// <summary>True when the subtree contains a yield (or, for async
    /// generators, an await) belonging to this function (TR-041).</summary>
    private static bool ContainsGenSuspension(AstNode node, bool includeAwait)
    {
        if (node is YieldExpressionNode) return true;
        if (includeAwait && node is AwaitExpressionNode) return true;
        if (node is FunctionDeclarationNode or FunctionExpressionNode or ArrowFunctionExpressionNode
            or MethodDefinitionNode or MethodPropertyNode or ConstructorDefinitionNode
            or ClassDeclarationNode or ClassExpressionNode)
            return false;
        return node.Children.Any(c => ContainsGenSuspension(c, includeAwait));
    }

    /// <summary>Plan generator segmentation (TR-041): like the async planner,
    /// but suspension points are yields (and awaits for async generators).
    /// Returns segments plus the value temp each segment receives and the
    /// suspension kind ending each segment, or null when the body shape is
    /// not transformable (suspensions in loops/conditions/try, yield*).</summary>
    private (List<List<AstNode>> Segments, List<string?> ValueTemps, List<GenSuspensionKind> EndKinds)?
        TryPlanGeneratorSegments(BlockNode body, bool isAsync)
    {
        try
        {
            if (!isAsync && ContainsAwait(body)) return null;
            var flat = new List<(AstNode Stmt, bool IsSuspension, string? TempName, GenSuspensionKind Kind)>();
            int tempCounter = 0;

            (List<(AstNode, bool, string?, GenSuspensionKind)> Prefix, AstNode Simple) TransformExpr(AstNode e)
            {
                if (!ContainsGenSuspension(e, isAsync)) return ([], e);
                switch (e)
                {
                    case AwaitExpressionNode aw:
                    {
                        var (pre, simpleArg) = TransformExpr(aw.Argument);
                        string tempName = "awaitTemp" + tempCounter++;
                        var tempId = new IdentifierNode(aw.Token, tempName);
                        var susp = new VariableDeclarationNode(aw.Token, TokenKind.KeywordLet,
                        [
                            new VariableDeclaratorNode(aw.Token, tempId, null,
                                new AwaitExpressionNode(aw.Token, simpleArg)),
                        ]);
                        var result = new List<(AstNode, bool, string?, GenSuspensionKind)>(pre) { (susp, true, tempName, GenSuspensionKind.Await) };
                        return (result, tempId);
                    }
                    case YieldExpressionNode y:
                    {
                        if (y.IsGenerator) throw new SegmentAbortException(); // yield* delegation unsupported
                        var (pre, simpleArg) = y.Argument is not null
                            ? TransformExpr(y.Argument)
                            : (new List<(AstNode, bool, string?, GenSuspensionKind)>(),
                               (AstNode)new LiteralNode(y.Token, LiteralKind.Null, "undefined"));
                        string tempName = "yieldTemp" + tempCounter++;
                        var tempId = new IdentifierNode(y.Token, tempName);
                        var susp = new VariableDeclarationNode(y.Token, TokenKind.KeywordLet,
                        [
                            new VariableDeclaratorNode(y.Token, tempId, null,
                                new YieldExpressionNode(y.Token, simpleArg, false)),
                        ]);
                        var result = new List<(AstNode, bool, string?, GenSuspensionKind)>(pre) { (susp, true, tempName, GenSuspensionKind.Yield) };
                        return (result, tempId);
                    }
                    case BinaryExpressionNode b:
                    {
                        bool logical = b.Operator is TokenKind.LogicAnd or TokenKind.LogicOr or TokenKind.NullCoalescing;
                        if (logical)
                        {
                            if (ContainsGenSuspension(b.Right, isAsync)) throw new SegmentAbortException();
                            var (preL, simpleL) = TransformExpr(b.Left);
                            return (preL, new BinaryExpressionNode(b.Token, b.Operator, simpleL, b.Right));
                        }
                        var (preL2, simpleL2) = TransformExpr(b.Left);
                        var (preR, simpleR) = TransformExpr(b.Right);
                        preL2.AddRange(preR);
                        return (preL2, new BinaryExpressionNode(b.Token, b.Operator, simpleL2, simpleR));
                    }
                    case UnaryExpressionNode u:
                    {
                        var (pre, simple) = TransformExpr(u.Argument);
                        return (pre, new UnaryExpressionNode(u.Token, u.Operator, simple));
                    }
                    case AssignmentExpressionNode a:
                    {
                        if (ContainsGenSuspension(a.Left, isAsync)) throw new SegmentAbortException();
                        var (pre, simpleR) = TransformExpr(a.Right);
                        return (pre, new AssignmentExpressionNode(a.Token, a.Operator, a.Left, simpleR));
                    }
                    case CallExpressionNode c:
                    {
                        var (pre, simpleCallee) = TransformExpr(c.Callee);
                        var args = new List<AstNode>();
                        foreach (AstNode arg in c.Arguments)
                        {
                            if (arg is SpreadElementNode sp)
                            {
                                var (preS, simpleS) = TransformExpr(sp.Argument);
                                pre.AddRange(preS);
                                args.Add(new SpreadElementNode(sp.Token, simpleS));
                            }
                            else
                            {
                                var (preA, simpleA) = TransformExpr(arg);
                                pre.AddRange(preA);
                                args.Add(simpleA);
                            }
                        }
                        return (pre, new CallExpressionNode(c.Token, simpleCallee, args, c.TypeArguments, c.IsOptional));
                    }
                    case MemberExpressionNode m:
                    {
                        var (pre, simpleObj) = TransformExpr(m.Object);
                        AstNode? simpleProp = m.Property;
                        if (m.IsComputed && m.Property is not null)
                        {
                            var (preP, simpleP) = TransformExpr(m.Property);
                            pre.AddRange(preP);
                            simpleProp = simpleP;
                        }
                        return (pre, new MemberExpressionNode(m.Token, simpleObj, m.PropertyName, simpleProp, m.IsComputed, m.IsOptional));
                    }
                    case TemplateLiteralNode t:
                    {
                        var pre = new List<(AstNode, bool, string?, GenSuspensionKind)>();
                        var exprs = new List<AstNode>();
                        foreach (AstNode expr in t.Expressions)
                        {
                            var (preE, simpleE) = TransformExpr(expr);
                            pre.AddRange(preE);
                            exprs.Add(simpleE);
                        }
                        return (pre, new TemplateLiteralNode(t.Token, t.Quasis, exprs));
                    }
                    case TaggedTemplateExpressionNode tt:
                    {
                        var (preT, simpleTag) = TransformExpr(tt.Tag);
                        var (preTpl, simpleTpl) = TransformExpr(tt.Template);
                        preT.AddRange(preTpl);
                        return (preT, new TaggedTemplateExpressionNode(tt.Token, simpleTag, (TemplateLiteralNode)simpleTpl, tt.TypeArguments, tt.IsOptional));
                    }
                    case ObjectLiteralNode o:
                    {
                        var pre = new List<(AstNode, bool, string?, GenSuspensionKind)>();
                        var props = new List<AstNode>();
                        foreach (AstNode prop in o.Properties)
                        {
                            switch (prop)
                            {
                                case PropertyAssignmentNode pa:
                                {
                                    if (pa.IsComputed)
                                    {
                                        var (preK, simpleK) = TransformExpr(pa.Key);
                                        pre.AddRange(preK);
                                        var (preV, simpleV) = TransformExpr(pa.Value);
                                        pre.AddRange(preV);
                                        props.Add(new PropertyAssignmentNode(pa.Token, simpleK, simpleV, pa.IsComputed));
                                    }
                                    else
                                    {
                                        var (preV, simpleV) = TransformExpr(pa.Value);
                                        pre.AddRange(preV);
                                        props.Add(new PropertyAssignmentNode(pa.Token, pa.Key, simpleV, pa.IsComputed));
                                    }
                                    break;
                                }
                                case SpreadElementNode sp:
                                {
                                    var (preS, simpleS) = TransformExpr(sp.Argument);
                                    pre.AddRange(preS);
                                    props.Add(new SpreadElementNode(sp.Token, simpleS));
                                    break;
                                }
                                default:
                                    if (ContainsGenSuspension(prop, isAsync)) throw new SegmentAbortException();
                                    props.Add(prop);
                                    break;
                            }
                        }
                        return (pre, new ObjectLiteralNode(o.Token, props));
                    }
                    case ArrayLiteralNode arr:
                    {
                        var pre = new List<(AstNode, bool, string?, GenSuspensionKind)>();
                        var elems = new List<AstNode?>();
                        foreach (AstNode? elem in arr.Elements)
                        {
                            if (elem is null) { elems.Add(null); continue; }
                            var (preE, simpleE) = TransformExpr(elem);
                            pre.AddRange(preE);
                            elems.Add(simpleE);
                        }
                        return (pre, new ArrayLiteralNode(arr.Token, elems));
                    }
                    case NewExpressionNode n:
                    {
                        var (pre, simpleCallee) = TransformExpr(n.Callee);
                        var args = new List<AstNode>();
                        foreach (AstNode arg in n.Arguments)
                        {
                            if (arg is SpreadElementNode sp)
                            {
                                var (preS, simpleS) = TransformExpr(sp.Argument);
                                pre.AddRange(preS);
                                args.Add(new SpreadElementNode(sp.Token, simpleS));
                            }
                            else
                            {
                                var (preA, simpleA) = TransformExpr(arg);
                                pre.AddRange(preA);
                                args.Add(simpleA);
                            }
                        }
                        return (pre, new NewExpressionNode(n.Token, simpleCallee, args, n.TypeArguments));
                    }
                    case SequenceExpressionNode seq:
                    {
                        var pre = new List<(AstNode, bool, string?, GenSuspensionKind)>();
                        var exprs = new List<AstNode>();
                        foreach (AstNode expr in seq.Expressions)
                        {
                            var (preE, simpleE) = TransformExpr(expr);
                            pre.AddRange(preE);
                            exprs.Add(simpleE);
                        }
                        return (pre, new SequenceExpressionNode(seq.Token, exprs));
                    }
                    case AsExpressionNode ase:
                    {
                        var (pre, simple) = TransformExpr(ase.Expression);
                        return (pre, new AsExpressionNode(ase.Token, ase.Operator, simple, ase.Type));
                    }
                    case NonNullExpressionNode nn:
                    {
                        var (pre, simple) = TransformExpr(nn.Expression);
                        return (pre, new NonNullExpressionNode(nn.Token, simple));
                    }
                    case SpreadElementNode sp:
                    {
                        var (pre, simple) = TransformExpr(sp.Argument);
                        return (pre, new SpreadElementNode(sp.Token, simple));
                    }
                    default:
                        throw new SegmentAbortException();
                }
            }

            void TransformStatement(AstNode stmt)
            {
                switch (stmt)
                {
                    case ExpressionStatementNode es:
                    {
                        var (pre, simple) = TransformExpr(es.Expression);
                        flat.AddRange(pre);
                        flat.Add((new ExpressionStatementNode(es.Token, simple), false, null, GenSuspensionKind.None));
                        break;
                    }
                    case VariableDeclarationNode vd:
                    {
                        foreach (VariableDeclaratorNode declarator in vd.Declarations)
                        {
                            if (declarator.Initializer is null)
                            {
                                flat.Add((new VariableDeclarationNode(vd.Token, vd.DeclarationKind, [declarator]), false, null, GenSuspensionKind.None));
                                continue;
                            }
                            var (pre, simpleInit) = TransformExpr(declarator.Initializer);
                            flat.AddRange(pre);
                            flat.Add((new VariableDeclarationNode(vd.Token, vd.DeclarationKind,
                                [new VariableDeclaratorNode(declarator.Token, declarator.Name, declarator.Type, simpleInit)]), false, null, GenSuspensionKind.None));
                        }
                        break;
                    }
                    case ReturnStatementNode r:
                    {
                        if (r.Argument is null)
                        {
                            flat.Add((stmt, false, null, GenSuspensionKind.None));
                        }
                        else
                        {
                            var (pre, simple) = TransformExpr(r.Argument);
                            flat.AddRange(pre);
                            flat.Add((new ReturnStatementNode(r.Token, simple), false, null, GenSuspensionKind.None));
                        }
                        break;
                    }
                    case ThrowStatementNode th:
                    {
                        var (pre, simple) = TransformExpr(th.Argument);
                        flat.AddRange(pre);
                        flat.Add((new ThrowStatementNode(th.Token, simple), false, null, GenSuspensionKind.None));
                        break;
                    }
                    default:
                        if (ContainsGenSuspension(stmt, isAsync)) throw new SegmentAbortException();
                        flat.Add((stmt, false, null, GenSuspensionKind.None));
                        break;
                }
            }

            foreach (AstNode statement in body.Statements) TransformStatement(statement);
            var segments = new List<List<AstNode>>();
            var valueTemps = new List<string?> { null };
            var endKinds = new List<GenSuspensionKind>();
            var current = new List<AstNode>();
            foreach (var (stmt, isSuspension, tempName, kind) in flat)
            {
                current.Add(stmt);
                if (isSuspension)
                {
                    segments.Add(current);
                    current = [];
                    valueTemps.Add(tempName);
                    endKinds.Add(kind);
                }
            }
            segments.Add(current);
            endKinds.Add(GenSuspensionKind.None);
            return (segments, valueTemps, endKinds);
        }
        catch (SegmentAbortException)
        {
            return null;
        }
    }

    // ---------- generator runtime helpers (TR-041) ----------
    // Generator/control/iterator-result objects are dynamic objects (no
    // fixed-field layout) so member loads through unknown-typed operands
    // find them in the dynamic map.

    private IrOperand EmitGenDynObject()
    {
        string reg = _builder.NewRegister();
        _builder.Emit(new IrInstruction { Opcode = IrOpcode.AllocateObject, Result = reg, FieldNames = [] });
        return IrOperand.Register(reg);
    }

    private void EmitGenStoreMember(IrOperand obj, string name, IrOperand value) =>
        _builder.Emit(new IrInstruction { Opcode = IrOpcode.StoreMember, Left = obj, Right = value, Name = name });

    private IrOperand EmitGenLoadMember(IrOperand obj, string name)
    {
        string reg = _builder.NewRegister();
        _builder.Emit(new IrInstruction { Opcode = IrOpcode.LoadMember, Result = reg, Left = obj, Name = name });
        return IrOperand.Register(reg);
    }

    /// <summary>Sync segment control object {kind, value, state} returned to
    /// the dispatcher (kind 0 = yielded, 1 = returned).</summary>
    private IrOperand EmitGenControl(int kind, IrOperand value, int state)
    {
        IrOperand obj = EmitGenDynObject();
        EmitGenStoreMember(obj, "kind", EmitConstantOperand(IrConstant.Numeric(kind.ToString(System.Globalization.CultureInfo.InvariantCulture))));
        EmitGenStoreMember(obj, "value", value);
        EmitGenStoreMember(obj, "state", EmitConstantOperand(IrConstant.Numeric(state.ToString(System.Globalization.CultureInfo.InvariantCulture))));
        return obj;
    }

    /// <summary>Iterator result object {value, done}.</summary>
    private IrOperand EmitIterResult(IrOperand value, bool done)
    {
        IrOperand obj = EmitGenDynObject();
        EmitGenStoreMember(obj, "value", value);
        EmitGenStoreMember(obj, "done", BoolOperand(done));
        return obj;
    }

    /// <summary>Async segment ending: settle the pending next() promise with
    /// an iterator result and update the generator state.</summary>
    private void EmitGenSettle(IrOperand value, bool done, int nextState)
    {
        IrOperand gen = EmitLoadSlotOperand(_genFieldSlot!);
        IrOperand pending = EmitGenLoadMember(gen, "pending");
        IrOperand result = EmitIterResult(value, done);
        EmitFsSpecialCall("$promiseSettleResolve", pending, result);
        EmitGenStoreMember(gen, "pending", EmitConstantOperand(IrConstant.Numeric("0")));
        EmitGenStoreMember(gen, "state", EmitConstantOperand(IrConstant.Numeric(nextState.ToString(System.Globalization.CultureInfo.InvariantCulture))));
    }

    // ---------- control-flow segmentation (residual cleanup) ----------
    // Fallback planner for bodies the linear planners reject because
    // suspensions sit inside if statements or loops: segments end with
    // explicit transfers (Jump / CondJump) instead of only fallthrough.
    // Only invoked when the linear planners return null, so existing
    // shapes are unaffected.
    private enum PlanEndKind { Fallthrough, Await, Yield, Jump, CondJump }

    private sealed class CfgTryCtx
    {
        public List<PlanSegment> Segments { get; } = [];
        public List<PlanSegment> Returns { get; } = [];
        public string? ReturnTempName { get; set; }
        public string? ReturnFlagName { get; set; }
        public bool SuppressRegistration { get; set; }
    }

    private sealed class CfgLoopCtx(string? label, bool isLoop)
    {
        public string? Label { get; } = label;
        public bool IsLoop { get; } = isLoop;
        public List<PlanSegment> Breaks { get; } = [];
        public List<PlanSegment> Continues { get; } = [];
    }

    private sealed class PlanSegment
    {
        public List<AstNode> Statements { get; } = [];
        public PlanEndKind EndKind { get; set; } = PlanEndKind.Fallthrough;
        public string? TempName { get; set; }
        public AstNode? SuspensionArg { get; set; }
        public int JumpTarget { get; set; }
        public AstNode? Cond { get; set; }
        public int TrueTarget { get; set; }
        public int FalseTarget { get; set; }
        /// <summary>Segment index of the enclosing catch entry, or -1 when the
        /// segment is not inside a try body (residual cleanup).</summary>
        public int CatchTarget { get; set; } = -1;
        /// <summary>Exception temp parameter name for catch-entry segments:
        /// the catch variable is bound from this slot at segment start.</summary>
        public string? CatchTempName { get; set; }
        /// <summary>Try/finally-without-catch segments (P2.8): heap slots the
        /// shim uses to stash the thrown value + set the rethrow flag.</summary>
        public string? FinallyExcTempSlot { get; set; }
        public string? FinallyExcFlagSlot { get; set; }
    }

    private List<PlanSegment>? TryPlanControlFlowSegments(BlockNode body, bool includeAwait, bool includeYield)
    {
        try
        {
            if (!includeAwait && ContainsAwait(body)) return null;
            var segments = new List<PlanSegment>();
            var cur = new List<AstNode>();
            string? curTemp = null;
            int tempCounter = 0;
            int delegateCounter = 0;
            int catchCounter = 0;
            string? pendingCatchTemp = null;
            bool suppressTryRegistration = false;
            var tryContexts = new Stack<CfgTryCtx>();

            bool ContainsSusp(AstNode node)
            {
                if (includeYield && node is YieldExpressionNode) return true;
                if (includeAwait && node is AwaitExpressionNode) return true;
                if (node is FunctionDeclarationNode or FunctionExpressionNode or ArrowFunctionExpressionNode
                    or MethodDefinitionNode or MethodPropertyNode or ConstructorDefinitionNode
                    or ClassDeclarationNode or ClassExpressionNode)
                    return false;
                return node.Children.Any(ContainsSusp);
            }

            bool ContainsBreakContinue(AstNode node)
            {
                if (node is BreakStatementNode or ContinueStatementNode) return true;
                if (node is WhileStatementNode or DoWhileStatementNode or ForStatementNode or ForOfStatementNode or ForInStatementNode
                    or FunctionDeclarationNode or FunctionExpressionNode or ArrowFunctionExpressionNode
                    or MethodDefinitionNode or MethodPropertyNode or ConstructorDefinitionNode
                    or ClassDeclarationNode or ClassExpressionNode)
                    return false;
                return node.Children.Any(ContainsBreakContinue);
            }

            var loopContexts = new Stack<CfgLoopCtx>();

            CfgLoopCtx? FindLoopCtx(string? label, bool loopsOnly)
            {
                foreach (CfgLoopCtx ctx in loopContexts)
                {
                    if (loopsOnly && !ctx.IsLoop) continue;
                    if (label is null || ctx.Label == label) return ctx;
                }
                return null;
            }

            IdentifierNode EmitYieldStarPrelude(YieldExpressionNode ystar)
            {
                int n = delegateCounter++;
                string tempName = "delegateTemp" + body.Token.Start + "_" + n;
                string resName = "delegateRes" + body.Token.Start + "_" + n;
                string sentName = "delegateSent" + body.Token.Start + "_" + n;
                string stepName = "delegateStep" + body.Token.Start + "_" + n;
                foreach (string t in new[] { tempName, resName, sentName, stepName })
                    _delegateTemps.Add(t);
                Token tok = ystar.Token;
                var tempId = new IdentifierNode(tok, tempName);
                var sentId = new IdentifierNode(tok, sentName);
                var resId = new IdentifierNode(tok, resName);
                var stepId = new IdentifierNode(tok, stepName);
                AstNode undef = new LiteralNode(tok, LiteralKind.Null, "undefined");
                var prelude = new List<AstNode>
                {
                    new VariableDeclarationNode(tok, TokenKind.KeywordConst,
                        [new VariableDeclaratorNode(tok, tempId, null, ystar.Argument!)]),
                    new VariableDeclarationNode(tok, TokenKind.KeywordLet,
                        [new VariableDeclaratorNode(tok, sentId, null, undef)]),
                    new VariableDeclarationNode(tok, TokenKind.KeywordLet,
                        [new VariableDeclaratorNode(tok, resId, null, undef)]),
                    new WhileStatementNode(tok,
                        new LiteralNode(tok, LiteralKind.True, "true"),
                        new BlockNode(tok, [
                            new VariableDeclarationNode(tok, TokenKind.KeywordConst,
                                [new VariableDeclaratorNode(tok, stepId, null,
                                    includeAwait
                                        ? new AwaitExpressionNode(tok,
                                            new CallExpressionNode(tok,
                                                new MemberExpressionNode(tok, tempId, "next", null, false, false),
                                                [sentId], [], false))
                                        : new CallExpressionNode(tok,
                                            new MemberExpressionNode(tok, tempId, "next", null, false, false),
                                            [sentId], [], false))]),
                            new IfStatementNode(tok,
                                new MemberExpressionNode(tok, stepId, "done", null, false, false),
                                new BlockNode(tok, [
                                    new ExpressionStatementNode(tok, new AssignmentExpressionNode(tok, TokenKind.Assign, resId,
                                        new MemberExpressionNode(tok, stepId, "value", null, false, false))),
                                    new BreakStatementNode(tok, null),
                                ]),
                                null),
                            new ExpressionStatementNode(tok, new AssignmentExpressionNode(tok, TokenKind.Assign, sentId,
                                new YieldExpressionNode(tok, new MemberExpressionNode(tok, stepId, "value", null, false, false), false))),
                        ])),
                };
                foreach (AstNode stmt in prelude) ProcessStmt(stmt);
                return resId;
            }

            /// <summary>For-of desugaring for bodies carrying suspensions
            /// (residual cleanup): arrays/strings become an indexed for loop,
            /// generators an explicit next() loop — both then segment
            /// through the ordinary loop machinery above.</summary>
            void EmitForOfDesugar(ForOfStatementNode forOf)
            {
                int n = delegateCounter++;
                string tempName = "delegateTemp" + body.Token.Start + "_" + n;
                string stepName = "delegateStep" + body.Token.Start + "_" + n;
                string idxName = "delegateIdx" + body.Token.Start + "_" + n;
                _delegateTemps.Add(tempName);
                _delegateTemps.Add(stepName);
                _delegateTemps.Add(idxName);
                Token tok = forOf.Token;
                var tempId = new IdentifierNode(tok, tempName);
                var stepId = new IdentifierNode(tok, stepName);
                var idxId = new IdentifierNode(tok, idxName);

                AstNode DeclareLeft(AstNode valueExpr)
                {
                    if (forOf.Left is VariableDeclarationNode vd && vd.Declarations.Count == 1)
                    {
                        VariableDeclaratorNode d0 = vd.Declarations[0];
                        return new VariableDeclarationNode(tok, vd.DeclarationKind,
                            [new VariableDeclaratorNode(d0.Token, d0.Name, d0.Type, valueExpr)]);
                    }
                    return new ExpressionStatementNode(tok,
                        new AssignmentExpressionNode(tok, TokenKind.Assign, forOf.Left, valueExpr));
                }

                var prelude = new List<AstNode>
                {
                    new VariableDeclarationNode(tok, TokenKind.KeywordConst,
                        [new VariableDeclaratorNode(tok, tempId, null, forOf.Right)]),
                };
                if (IsGeneratorIterable(forOf.Right))
                {
                    prelude.Add(new VariableDeclarationNode(tok, TokenKind.KeywordLet,
                        [new VariableDeclaratorNode(tok, stepId, null, new LiteralNode(tok, LiteralKind.Null, "undefined"))]));
                    AstNode nextCall = new CallExpressionNode(tok,
                        new MemberExpressionNode(tok, tempId, "next", null, false, false), [], [], false);
                    if (forOf.IsAwait) nextCall = new AwaitExpressionNode(tok, nextCall);
                    prelude.Add(new WhileStatementNode(tok,
                        new LiteralNode(tok, LiteralKind.True, "true"),
                        new BlockNode(tok, [
                            new ExpressionStatementNode(tok, new AssignmentExpressionNode(tok, TokenKind.Assign, stepId, nextCall)),
                            new IfStatementNode(tok,
                                new MemberExpressionNode(tok, stepId, "done", null, false, false),
                                new BlockNode(tok, [new BreakStatementNode(tok, null)]),
                                null),
                            DeclareLeft(new MemberExpressionNode(tok, stepId, "value", null, false, false)),
                            forOf.Body,
                        ])));
                }
                else
                {
                    AstNode indexExpr = new MemberExpressionNode(tok, tempId, null, idxId, true, false);
                    if (forOf.IsAwait) indexExpr = new AwaitExpressionNode(tok, indexExpr);
                    prelude.Add(new ForStatementNode(tok,
                        new VariableDeclarationNode(tok, TokenKind.KeywordLet,
                            [new VariableDeclaratorNode(tok, idxId, null, new LiteralNode(tok, LiteralKind.Numeric, "0"))]),
                        new BinaryExpressionNode(tok, TokenKind.LessThan, idxId,
                            new MemberExpressionNode(tok, tempId, "length", null, false, false)),
                        new AssignmentExpressionNode(tok, TokenKind.Assign, idxId,
                            new BinaryExpressionNode(tok, TokenKind.Plus, idxId, new LiteralNode(tok, LiteralKind.Numeric, "1"))),
                        new BlockNode(tok, [DeclareLeft(indexExpr), forOf.Body])));
                }
                foreach (AstNode stmt in prelude) ProcessStmt(stmt);
            }

            /// <summary>For-in desugaring for bodies carrying suspensions
            /// (residual cleanup): iterate Object.keys(right) by index —
            /// the synthetic $objectKeys callee routes to the same runtime
            /// enumeration as a user Object.keys call.</summary>
            void EmitForInDesugar(ForInStatementNode forIn)
            {
                int n = delegateCounter++;
                string tempName = "delegateTemp" + body.Token.Start + "_" + n;
                string idxName = "delegateIdx" + body.Token.Start + "_" + n;
                _delegateTemps.Add(tempName);
                _delegateTemps.Add(idxName);
                Token tok = forIn.Token;
                var tempId = new IdentifierNode(tok, tempName);
                var idxId = new IdentifierNode(tok, idxName);

                AstNode DeclareLeft(AstNode valueExpr)
                {
                    if (forIn.Left is VariableDeclarationNode vd && vd.Declarations.Count == 1)
                    {
                        VariableDeclaratorNode d0 = vd.Declarations[0];
                        return new VariableDeclarationNode(tok, vd.DeclarationKind,
                            [new VariableDeclaratorNode(d0.Token, d0.Name, d0.Type, valueExpr)]);
                    }
                    return new ExpressionStatementNode(tok,
                        new AssignmentExpressionNode(tok, TokenKind.Assign, forIn.Left, valueExpr));
                }

                AstNode indexExpr = new MemberExpressionNode(tok, tempId, null, idxId, true, false);
                var prelude = new List<AstNode>
                {
                    new VariableDeclarationNode(tok, TokenKind.KeywordConst,
                        [new VariableDeclaratorNode(tok, tempId, null,
                            new CallExpressionNode(tok,
                                new MemberExpressionNode(tok, new IdentifierNode(tok, "$objectKeys"), "keys", null, false, false),
                                [forIn.Right], [], false))]),
                    new ForStatementNode(tok,
                        new VariableDeclarationNode(tok, TokenKind.KeywordLet,
                            [new VariableDeclaratorNode(tok, idxId, null, new LiteralNode(tok, LiteralKind.Numeric, "0"))]),
                        new BinaryExpressionNode(tok, TokenKind.LessThan, idxId,
                            new MemberExpressionNode(tok, tempId, "length", null, false, false)),
                        new AssignmentExpressionNode(tok, TokenKind.Assign, idxId,
                            new BinaryExpressionNode(tok, TokenKind.Plus, idxId, new LiteralNode(tok, LiteralKind.Numeric, "1"))),
                        new BlockNode(tok, [DeclareLeft(indexExpr), forIn.Body])),
                };
                foreach (AstNode stmt in prelude) ProcessStmt(stmt);
            }

            PlanSegment CloseCurrent(PlanEndKind kind)
            {
                var seg = new PlanSegment { EndKind = kind, TempName = curTemp };
                if (pendingCatchTemp is not null)
                {
                    seg.CatchTempName = pendingCatchTemp;
                    pendingCatchTemp = null;
                }
                if (!suppressTryRegistration)
                {
                    foreach (CfgTryCtx ctx in tryContexts)
                    {
                        if (ctx.SuppressRegistration) continue;
                        ctx.Segments.Add(seg);
                        break;
                    }
                }
                seg.Statements.AddRange(cur);
                segments.Add(seg);
                cur = new List<AstNode>();
                curTemp = null;
                return seg;
            }

            void EnsureReturnTemps(CfgTryCtx ctx)
            {
                if (ctx.ReturnTempName is not null) return;
                int rn = delegateCounter++;
                ctx.ReturnTempName = "delegateRet" + body.Token.Start + "_" + rn;
                ctx.ReturnFlagName = "delegateRetF" + body.Token.Start + "_" + rn;
                _delegateTemps.Add(ctx.ReturnTempName);
                _delegateTemps.Add(ctx.ReturnFlagName);
            }

            /// <summary>Segment that completes a return through the current
            /// try chain: inside an outer try it re-stashes into the outer
            /// return slot and jumps onward; otherwise a plain return segment.</summary>
            int CreateReturnExitSeg(CfgTryCtx innerCtx, Token tok)
            {
                if (tryContexts.Count > 0)
                {
                    CfgTryCtx outer = tryContexts.Peek();
                    EnsureReturnTemps(outer);
                    cur.Add(new VariableDeclarationNode(tok, TokenKind.KeywordConst,
                        [new VariableDeclaratorNode(tok, new IdentifierNode(tok, outer.ReturnTempName!),
                            null, new IdentifierNode(tok, innerCtx.ReturnTempName!))]));
                    cur.Add(new ExpressionStatementNode(tok,
                        new AssignmentExpressionNode(tok, TokenKind.Assign,
                            new IdentifierNode(tok, outer.ReturnFlagName!),
                            new LiteralNode(tok, LiteralKind.Numeric, "1"))));
                    PlanSegment seg = CloseCurrent(PlanEndKind.Jump);
                    outer.Returns.Add(seg);
                    return segments.Count - 1;
                }
                suppressTryRegistration = true;
                cur.Add(new ReturnStatementNode(tok, new IdentifierNode(tok, innerCtx.ReturnTempName!)));
                CloseCurrent(PlanEndKind.Fallthrough);
                suppressTryRegistration = false;
                return segments.Count - 1;
            }

            bool TryGetSuspension(AstNode stmt, out PlanEndKind kind, out string temp, out AstNode arg)
            {
                kind = PlanEndKind.Fallthrough;
                temp = "";
                arg = stmt;
                if (stmt is VariableDeclarationNode { Declarations: { Count: 1 } decls }
                    && decls[0].Name is IdentifierNode id
                    && decls[0].Initializer is { } init)
                {
                    if (includeAwait && id.Name.StartsWith("awaitTemp", StringComparison.Ordinal) && init is AwaitExpressionNode aw)
                    {
                        kind = PlanEndKind.Await;
                        temp = id.Name;
                        arg = aw.Argument;
                        return true;
                    }
                    if (includeYield && id.Name.StartsWith("yieldTemp", StringComparison.Ordinal) && init is YieldExpressionNode y)
                    {
                        kind = PlanEndKind.Yield;
                        temp = id.Name;
                        arg = y.Argument ?? new LiteralNode(y.Token, LiteralKind.Null, "undefined");
                        return true;
                    }
                }
                return false;
            }

            void EmitPrefix(List<(AstNode, bool)> pre)
            {
                foreach ((AstNode stmt, bool isSusp) in pre)
                {
                    if (!isSusp)
                    {
                        cur.Add(stmt);
                        continue;
                    }
                    if (!TryGetSuspension(stmt, out PlanEndKind kind, out string temp, out AstNode arg))
                        throw new SegmentAbortException();
                    PlanSegment seg = CloseCurrent(kind);
                    seg.SuspensionArg = arg;
                    curTemp = temp;
                }
            }

            (List<(AstNode, bool)> Prefix, AstNode Simple) TransformExpr(AstNode e)
            {
                if (!ContainsSusp(e)) return ([], e);
                switch (e)
                {
                    case AwaitExpressionNode aw when includeAwait:
                    {
                        var (pre, simpleArg) = TransformExpr(aw.Argument);
                        string tempName = "awaitTemp" + tempCounter++;
                        var tempId = new IdentifierNode(aw.Token, tempName);
                        var susp = new VariableDeclarationNode(aw.Token, TokenKind.KeywordLet,
                        [
                            new VariableDeclaratorNode(aw.Token, tempId, null,
                                new AwaitExpressionNode(aw.Token, simpleArg)),
                        ]);
                        var result = new List<(AstNode, bool)>(pre) { (susp, true) };
                        return (result, tempId);
                    }
                    case YieldExpressionNode y when includeYield:
                    {
                        if (y.IsGenerator) throw new SegmentAbortException(); // yield* unsupported
                        var (pre, simpleArg) = y.Argument is not null
                            ? TransformExpr(y.Argument)
                            : (new List<(AstNode, bool)>(),
                               (AstNode)new LiteralNode(y.Token, LiteralKind.Null, "undefined"));
                        string tempName = "yieldTemp" + tempCounter++;
                        var tempId = new IdentifierNode(y.Token, tempName);
                        var susp = new VariableDeclarationNode(y.Token, TokenKind.KeywordLet,
                        [
                            new VariableDeclaratorNode(y.Token, tempId, null,
                                new YieldExpressionNode(y.Token, simpleArg, false)),
                        ]);
                        var result = new List<(AstNode, bool)>(pre) { (susp, true) };
                        return (result, tempId);
                    }
                    case BinaryExpressionNode b:
                    {
                        bool logical = b.Operator is TokenKind.LogicAnd or TokenKind.LogicOr or TokenKind.NullCoalescing;
                        if (logical)
                        {
                            if (ContainsSusp(b.Right)) throw new SegmentAbortException();
                            var (preL, simpleL) = TransformExpr(b.Left);
                            return (preL, new BinaryExpressionNode(b.Token, b.Operator, simpleL, b.Right));
                        }
                        var (preL2, simpleL2) = TransformExpr(b.Left);
                        var (preR, simpleR) = TransformExpr(b.Right);
                        preL2.AddRange(preR);
                        return (preL2, new BinaryExpressionNode(b.Token, b.Operator, simpleL2, simpleR));
                    }
                    case UnaryExpressionNode u:
                    {
                        var (pre, simple) = TransformExpr(u.Argument);
                        return (pre, new UnaryExpressionNode(u.Token, u.Operator, simple));
                    }
                    case AssignmentExpressionNode a:
                    {
                        if (ContainsSusp(a.Left)) throw new SegmentAbortException();
                        var (pre, simpleR) = TransformExpr(a.Right);
                        return (pre, new AssignmentExpressionNode(a.Token, a.Operator, a.Left, simpleR));
                    }
                    case CallExpressionNode c:
                    {
                        var (pre, simpleCallee) = TransformExpr(c.Callee);
                        var args = new List<AstNode>();
                        foreach (AstNode arg in c.Arguments)
                        {
                            if (arg is SpreadElementNode sp)
                            {
                                var (preS, simpleS) = TransformExpr(sp.Argument);
                                pre.AddRange(preS);
                                args.Add(new SpreadElementNode(sp.Token, simpleS));
                            }
                            else
                            {
                                var (preA, simpleA) = TransformExpr(arg);
                                pre.AddRange(preA);
                                args.Add(simpleA);
                            }
                        }
                        return (pre, new CallExpressionNode(c.Token, simpleCallee, args, c.TypeArguments, c.IsOptional));
                    }
                    case MemberExpressionNode m:
                    {
                        var (pre, simpleObj) = TransformExpr(m.Object);
                        AstNode? simpleProp = m.Property;
                        if (m.IsComputed && m.Property is not null)
                        {
                            var (preP, simpleP) = TransformExpr(m.Property);
                            pre.AddRange(preP);
                            simpleProp = simpleP;
                        }
                        return (pre, new MemberExpressionNode(m.Token, simpleObj, m.PropertyName, simpleProp, m.IsComputed, m.IsOptional));
                    }
                    case TemplateLiteralNode t:
                    {
                        var pre = new List<(AstNode, bool)>();
                        var exprs = new List<AstNode>();
                        foreach (AstNode expr in t.Expressions)
                        {
                            var (preE, simpleE) = TransformExpr(expr);
                            pre.AddRange(preE);
                            exprs.Add(simpleE);
                        }
                        return (pre, new TemplateLiteralNode(t.Token, t.Quasis, exprs));
                    }
                    case TaggedTemplateExpressionNode tt:
                    {
                        var (preT, simpleTag) = TransformExpr(tt.Tag);
                        var (preTpl, simpleTpl) = TransformExpr(tt.Template);
                        preT.AddRange(preTpl);
                        return (preT, new TaggedTemplateExpressionNode(tt.Token, simpleTag, (TemplateLiteralNode)simpleTpl, tt.TypeArguments, tt.IsOptional));
                    }
                    case ObjectLiteralNode o:
                    {
                        var pre = new List<(AstNode, bool)>();
                        var props = new List<AstNode>();
                        foreach (AstNode prop in o.Properties)
                        {
                            switch (prop)
                            {
                                case PropertyAssignmentNode pa:
                                {
                                    if (pa.IsComputed)
                                    {
                                        var (preK, simpleK) = TransformExpr(pa.Key);
                                        pre.AddRange(preK);
                                        var (preV, simpleV) = TransformExpr(pa.Value);
                                        pre.AddRange(preV);
                                        props.Add(new PropertyAssignmentNode(pa.Token, simpleK, simpleV, pa.IsComputed));
                                    }
                                    else
                                    {
                                        var (preV, simpleV) = TransformExpr(pa.Value);
                                        pre.AddRange(preV);
                                        props.Add(new PropertyAssignmentNode(pa.Token, pa.Key, simpleV, pa.IsComputed));
                                    }
                                    break;
                                }
                                case SpreadElementNode sp:
                                {
                                    var (preS, simpleS) = TransformExpr(sp.Argument);
                                    pre.AddRange(preS);
                                    props.Add(new SpreadElementNode(sp.Token, simpleS));
                                    break;
                                }
                                default:
                                    if (ContainsSusp(prop)) throw new SegmentAbortException();
                                    props.Add(prop);
                                    break;
                            }
                        }
                        return (pre, new ObjectLiteralNode(o.Token, props));
                    }
                    case ArrayLiteralNode arr:
                    {
                        var pre = new List<(AstNode, bool)>();
                        var elems = new List<AstNode?>();
                        foreach (AstNode? elem in arr.Elements)
                        {
                            if (elem is null) { elems.Add(null); continue; }
                            var (preE, simpleE) = TransformExpr(elem);
                            pre.AddRange(preE);
                            elems.Add(simpleE);
                        }
                        return (pre, new ArrayLiteralNode(arr.Token, elems));
                    }
                    case NewExpressionNode n:
                    {
                        var (pre, simpleCallee) = TransformExpr(n.Callee);
                        var args = new List<AstNode>();
                        foreach (AstNode arg in n.Arguments)
                        {
                            if (arg is SpreadElementNode sp)
                            {
                                var (preS, simpleS) = TransformExpr(sp.Argument);
                                pre.AddRange(preS);
                                args.Add(new SpreadElementNode(sp.Token, simpleS));
                            }
                            else
                            {
                                var (preA, simpleA) = TransformExpr(arg);
                                pre.AddRange(preA);
                                args.Add(simpleA);
                            }
                        }
                        return (pre, new NewExpressionNode(n.Token, simpleCallee, args, n.TypeArguments));
                    }
                    case SequenceExpressionNode seq:
                    {
                        var pre = new List<(AstNode, bool)>();
                        var exprs = new List<AstNode>();
                        foreach (AstNode expr in seq.Expressions)
                        {
                            var (preE, simpleE) = TransformExpr(expr);
                            pre.AddRange(preE);
                            exprs.Add(simpleE);
                        }
                        return (pre, new SequenceExpressionNode(seq.Token, exprs));
                    }
                    case AsExpressionNode ase:
                    {
                        var (pre, simple) = TransformExpr(ase.Expression);
                        return (pre, new AsExpressionNode(ase.Token, ase.Operator, simple, ase.Type));
                    }
                    case NonNullExpressionNode nn:
                    {
                        var (pre, simple) = TransformExpr(nn.Expression);
                        return (pre, new NonNullExpressionNode(nn.Token, simple));
                    }
                    case SpreadElementNode sp:
                    {
                        var (pre, simple) = TransformExpr(sp.Argument);
                        return (pre, new SpreadElementNode(sp.Token, simple));
                    }
                    default:
                        throw new SegmentAbortException();
                }
            }

            void ProcessStmt(AstNode stmt, string? loopLabel = null)
            {
                switch (stmt)
                {
                    case BlockNode block:
                        foreach (AstNode inner in block.Statements) ProcessStmt(inner);
                        break;
                    case ExpressionStatementNode es:
                    {
                        if (includeYield && es.Expression is YieldExpressionNode { IsGenerator: true } ystar)
                        {
                            EmitYieldStarPrelude(ystar);
                            break;
                        }
                        var (pre, simple) = TransformExpr(es.Expression);
                        EmitPrefix(pre);
                        cur.Add(new ExpressionStatementNode(es.Token, simple));
                        break;
                    }
                    case VariableDeclarationNode vd:
                    {
                        foreach (VariableDeclaratorNode declarator in vd.Declarations)
                        {
                            if (includeYield && declarator.Initializer is YieldExpressionNode { IsGenerator: true } ystar)
                            {
                                IdentifierNode resId = EmitYieldStarPrelude(ystar);
                                cur.Add(new VariableDeclarationNode(vd.Token, vd.DeclarationKind,
                                    [new VariableDeclaratorNode(declarator.Token, declarator.Name, declarator.Type, resId)]));
                                continue;
                            }
                            if (declarator.Initializer is null)
                            {
                                cur.Add(new VariableDeclarationNode(vd.Token, vd.DeclarationKind, [declarator]));
                                continue;
                            }
                            var (pre, simpleInit) = TransformExpr(declarator.Initializer);
                            EmitPrefix(pre);
                            cur.Add(new VariableDeclarationNode(vd.Token, vd.DeclarationKind,
                                [new VariableDeclaratorNode(declarator.Token, declarator.Name, declarator.Type, simpleInit)]));
                        }
                        break;
                    }
                    case ReturnStatementNode r:
                    {
                        AstNode simpleArg;
                        if (includeYield && r.Argument is YieldExpressionNode { IsGenerator: true } ystar)
                        {
                            simpleArg = EmitYieldStarPrelude(ystar);
                        }
                        else if (r.Argument is null)
                        {
                            simpleArg = new LiteralNode(r.Token, LiteralKind.Null, "undefined");
                        }
                        else
                        {
                            var (pre, simple) = TransformExpr(r.Argument);
                            EmitPrefix(pre);
                            simpleArg = simple;
                        }
                        if (tryContexts.Count > 0)
                        {
                            // Return inside try/catch (P2.5): stash the value,
                            // flag, and jump to the try-finally exit chain
                            // (or the dedicated return segment without finally).
                            CfgTryCtx retCtx = tryContexts.Peek();
                            EnsureReturnTemps(retCtx);
                            var retTempId = new IdentifierNode(r.Token, retCtx.ReturnTempName);
                            var retFlagId = new IdentifierNode(r.Token, retCtx.ReturnFlagName);
                            cur.Add(new VariableDeclarationNode(r.Token, TokenKind.KeywordConst,
                                [new VariableDeclaratorNode(r.Token, retTempId, null, simpleArg)]));
                            cur.Add(new ExpressionStatementNode(r.Token,
                                new AssignmentExpressionNode(r.Token, TokenKind.Assign, retFlagId,
                                    new LiteralNode(r.Token, LiteralKind.Numeric, "1"))));
                            PlanSegment retSeg = CloseCurrent(PlanEndKind.Jump);
                            retCtx.Returns.Add(retSeg);
                        }
                        else
                        {
                            cur.Add(new ReturnStatementNode(r.Token, simpleArg));
                        }
                        break;
                    }
                    case ThrowStatementNode th:
                    {
                        var (pre, simple) = TransformExpr(th.Argument);
                        EmitPrefix(pre);
                        cur.Add(new ThrowStatementNode(th.Token, simple));
                        break;
                    }
                    case IfStatementNode ifStmt:
                    {
                        // Decompose when the condition/branches suspend, or
                        // when a branch breaks/continues across segments.
                        if (!ContainsSusp(ifStmt)
                            && !(loopContexts.Count > 0 && ContainsBreakContinue(ifStmt))) { cur.Add(stmt); break; }
                        var (pre, simpleCond) = TransformExpr(ifStmt.Condition);
                        EmitPrefix(pre);
                        PlanSegment seg = CloseCurrent(PlanEndKind.CondJump);
                        seg.Cond = simpleCond;
                        seg.TrueTarget = segments.Count;
                        ProcessStmt(ifStmt.ThenStatement);
                        PlanSegment thenFinal = CloseCurrent(PlanEndKind.Jump);
                        var patches = new List<Action<int>> { target => thenFinal.JumpTarget = target };
                        if (ifStmt.ElseStatement is not null)
                        {
                            seg.FalseTarget = segments.Count;
                            ProcessStmt(ifStmt.ElseStatement);
                            PlanSegment elseFinal = CloseCurrent(PlanEndKind.Jump);
                            patches.Add(target => elseFinal.JumpTarget = target);
                        }
                        else
                        {
                            patches.Add(target => seg.FalseTarget = target);
                        }
                        int contSeg = segments.Count;
                        foreach (Action<int> patch in patches) patch(contSeg);
                        break;
                    }
                    case WhileStatementNode whileStmt:
                    {
                        if (!ContainsSusp(whileStmt)) { cur.Add(stmt); break; }
                        var (pre, simpleCond) = TransformExpr(whileStmt.Condition);
                        EmitPrefix(pre);
                        PlanSegment preSeg = CloseCurrent(PlanEndKind.Jump);
                        int headIndex = segments.Count;
                        preSeg.JumpTarget = headIndex;
                        PlanSegment head = CloseCurrent(PlanEndKind.CondJump);
                        head.Cond = simpleCond;
                        head.TrueTarget = segments.Count;
                        var ctx = new CfgLoopCtx(loopLabel, isLoop: true);
                        loopContexts.Push(ctx);
                        ProcessStmt(whileStmt.Body);
                        loopContexts.Pop();
                        PlanSegment bodyFinal = CloseCurrent(PlanEndKind.Jump);
                        bodyFinal.JumpTarget = headIndex;
                        int exitSeg = segments.Count;
                        head.FalseTarget = exitSeg;
                        foreach (PlanSegment b in ctx.Breaks) b.JumpTarget = exitSeg;
                        foreach (PlanSegment c in ctx.Continues) c.JumpTarget = headIndex;
                        break;
                    }
                    case DoWhileStatementNode doWhile:
                    {
                        if (!ContainsSusp(doWhile)) { cur.Add(stmt); break; }
                        PlanSegment preSeg = CloseCurrent(PlanEndKind.Jump);
                        int bodySeg = segments.Count;
                        preSeg.JumpTarget = bodySeg;
                        var ctx = new CfgLoopCtx(loopLabel, isLoop: true);
                        loopContexts.Push(ctx);
                        ProcessStmt(doWhile.Body);
                        loopContexts.Pop();
                        PlanSegment bodyFinal = CloseCurrent(PlanEndKind.Jump);
                        int headIndex = segments.Count;
                        bodyFinal.JumpTarget = headIndex;
                        var (pre, simpleCond) = TransformExpr(doWhile.Condition);
                        EmitPrefix(pre);
                        PlanSegment head = CloseCurrent(PlanEndKind.CondJump);
                        head.Cond = simpleCond;
                        head.TrueTarget = bodySeg;
                        int exitSeg = segments.Count;
                        head.FalseTarget = exitSeg;
                        foreach (PlanSegment b in ctx.Breaks) b.JumpTarget = exitSeg;
                        foreach (PlanSegment c in ctx.Continues) c.JumpTarget = headIndex;
                        break;
                    }
                    case ForStatementNode forStmt:
                    {
                        if (!ContainsSusp(forStmt)) { cur.Add(stmt); break; }
                        if (forStmt.Initializer is not null) ProcessStmt(forStmt.Initializer);
                        AstNode simpleCond = new LiteralNode(forStmt.Token, LiteralKind.True, "true");
                        if (forStmt.Condition is not null)
                        {
                            var (preC, simpleC) = TransformExpr(forStmt.Condition);
                            EmitPrefix(preC);
                            simpleCond = simpleC;
                        }
                        PlanSegment preSeg = CloseCurrent(PlanEndKind.Jump);
                        int headIndex = segments.Count;
                        preSeg.JumpTarget = headIndex;
                        PlanSegment head = CloseCurrent(PlanEndKind.CondJump);
                        head.Cond = simpleCond;
                        head.TrueTarget = segments.Count;
                        var ctx = new CfgLoopCtx(loopLabel, isLoop: true);
                        loopContexts.Push(ctx);
                        ProcessStmt(forStmt.Body);
                        loopContexts.Pop();
                        PlanSegment bodyFinal = CloseCurrent(PlanEndKind.Jump);
                        int incrSeg = segments.Count;
                        bodyFinal.JumpTarget = incrSeg;
                        if (forStmt.Increment is not null)
                        {
                            var (preI, simpleI) = TransformExpr(forStmt.Increment);
                            EmitPrefix(preI);
                            cur.Add(new ExpressionStatementNode(forStmt.Token, simpleI));
                        }
                        PlanSegment incrFinal = CloseCurrent(PlanEndKind.Jump);
                        incrFinal.JumpTarget = headIndex;
                        int exitSeg = segments.Count;
                        head.FalseTarget = exitSeg;
                        foreach (PlanSegment b in ctx.Breaks) b.JumpTarget = exitSeg;
                        foreach (PlanSegment c in ctx.Continues) c.JumpTarget = incrSeg;
                        break;
                    }
                    case BreakStatementNode breakStmt:
                    {
                        CfgLoopCtx? ctx = FindLoopCtx(breakStmt.Label, loopsOnly: false);
                        if (ctx is null) throw new SegmentAbortException();
                        PlanSegment seg = CloseCurrent(PlanEndKind.Jump);
                        ctx.Breaks.Add(seg);
                        break;
                    }
                    case ContinueStatementNode continueStmt:
                    {
                        CfgLoopCtx? ctx = FindLoopCtx(continueStmt.Label, loopsOnly: true);
                        if (ctx is null) throw new SegmentAbortException();
                        PlanSegment seg = CloseCurrent(PlanEndKind.Jump);
                        ctx.Continues.Add(seg);
                        break;
                    }
                    case LabeledStatementNode labeled:
                    {
                        if (!ContainsSusp(labeled)) { cur.Add(stmt); break; }
                        if (labeled.Statement is WhileStatementNode or DoWhileStatementNode or ForStatementNode)
                        {
                            ProcessStmt(labeled.Statement, labeled.Label);
                        }
                        else
                        {
                            var ctx = new CfgLoopCtx(labeled.Label, isLoop: false);
                            loopContexts.Push(ctx);
                            ProcessStmt(labeled.Statement);
                            loopContexts.Pop();
                            int contSeg = segments.Count;
                            foreach (PlanSegment b in ctx.Breaks) b.JumpTarget = contSeg;
                        }
                        break;
                    }
                    case ForOfStatementNode forOfStmt when ContainsSusp(forOfStmt):
                        EmitForOfDesugar(forOfStmt);
                        break;
                    case ForInStatementNode forInStmt when ContainsSusp(forInStmt):
                        EmitForInDesugar(forInStmt);
                        break;
                    case TryStatementNode tryStmt when ContainsSusp(tryStmt):
                    {
                        // Try/catch segmentation (residual cleanup): try-body
                        // segments carry a catch target; segment lowering
                        // wraps them in a handler shim that transfers the
                        // thrown value to the catch entry segment; the finally
                        // block segments on both exits. Returns in try/catch
                        // stash their value and jump through the finally
                        // chain to a dedicated return segment (P2.5).
                        // Try/finally without catch (P2.8) routes throws to
                        // the finally entry with a rethrow flag; a dedicated
                        // rethrow segment rethrows after finally completes.
                        bool finallyOnly = tryStmt.Catch is null && tryStmt.FinallyBlock is not null;
                        if (tryStmt.Catch is null && tryStmt.FinallyBlock is null)
                        {
                            ProcessStmt(tryStmt.Block);
                            break;
                        }
                        if (tryStmt.FinallyBlock is not null
                            && (ContainsBreakContinue(tryStmt.Block)
                                || (tryStmt.Catch is not null && ContainsBreakContinue(tryStmt.Catch.Body))))
                            throw new SegmentAbortException();
                        var tryCtx = new CfgTryCtx();
                        string? excTempSlot = null;
                        string? excFlagSlot = null;
                        if (finallyOnly)
                        {
                            int xn = delegateCounter++;
                            string excTempName = "delegateExc" + body.Token.Start + "_" + xn;
                            string excFlagName = "delegateExcF" + body.Token.Start + "_" + xn;
                            _delegateTemps.Add(excTempName);
                            _delegateTemps.Add(excFlagName);
                            excTempSlot = "$" + excTempName;
                            excFlagSlot = "$" + excFlagName;
                        }
                        tryContexts.Push(tryCtx);
                        ProcessStmt(tryStmt.Block);
                        if (finallyOnly)
                        {
                            // Normal exit clears the rethrow flag before finally.
                            cur.Add(new ExpressionStatementNode(tryStmt.Token,
                                new AssignmentExpressionNode(tryStmt.Token, TokenKind.Assign,
                                    new IdentifierNode(tryStmt.Token, excFlagSlot!.Substring(1)),
                                    new LiteralNode(tryStmt.Token, LiteralKind.Numeric, "0"))));
                        }
                        PlanSegment normalExit = CloseCurrent(PlanEndKind.Jump);
                        tryContexts.Pop();
                        PlanSegment catchExit;
                        if (!finallyOnly)
                        {
                            int catchSegIndex = segments.Count;
                            foreach (PlanSegment ts in tryCtx.Segments) ts.CatchTarget = catchSegIndex;
                            string catchTempName = "catchTemp" + catchCounter++;
                            // Not registered in _delegateTemps: the temp is the
                            // catch segment's frame parameter, not a heap field.
                            if (tryStmt.Catch!.Parameter is { } catchParam)
                            {
                                var tempId = new IdentifierNode(tryStmt.Token, catchTempName);
                                cur.Add(new VariableDeclarationNode(tryStmt.Token, TokenKind.KeywordConst,
                                    [new VariableDeclaratorNode(tryStmt.Token, catchParam.Name, null, tempId)]));
                            }
                            string? prevPendingCatchTemp = pendingCatchTemp;
                            pendingCatchTemp = catchTempName;
                            // Catch segments are not try segments (no shim), but
                            // returns inside catch still route through finally:
                            // keep the ctx on the stack with registration suppressed.
                            tryCtx.SuppressRegistration = true;
                            tryContexts.Push(tryCtx);
                            ProcessStmt(tryStmt.Catch.Body);
                            catchExit = CloseCurrent(PlanEndKind.Jump);
                            tryContexts.Pop();
                            tryCtx.SuppressRegistration = false;
                            pendingCatchTemp = prevPendingCatchTemp;
                        }
                        else
                        {
                            catchExit = normalExit;
                        }
                        if (tryStmt.FinallyBlock is not null)
                        {
                            int finallySegIndex = segments.Count;
                            if (finallyOnly)
                            {
                                foreach (PlanSegment ts in tryCtx.Segments)
                                {
                                    ts.CatchTarget = finallySegIndex;
                                    ts.FinallyExcTempSlot = excTempSlot;
                                    ts.FinallyExcFlagSlot = excFlagSlot;
                                }
                            }
                            ProcessStmt(tryStmt.FinallyBlock);
                            PlanSegment finExit = CloseCurrent(PlanEndKind.Jump);
                            int rethrowSegIndex = -1;
                            int returnSegIndex = -1;
                            if (finallyOnly)
                            {
                                rethrowSegIndex = segments.Count;
                                cur.Add(new ThrowStatementNode(tryStmt.Token,
                                    new IdentifierNode(tryStmt.Token, excTempSlot!.Substring(1))));
                                CloseCurrent(PlanEndKind.Fallthrough);
                            }
                            if (tryCtx.Returns.Count > 0)
                            {
                                returnSegIndex = CreateReturnExitSeg(tryCtx, tryStmt.Token);
                            }
                            int afterSeg = segments.Count;
                            normalExit.JumpTarget = finallySegIndex;
                            if (!finallyOnly) catchExit.JumpTarget = finallySegIndex;
                            foreach (PlanSegment rs in tryCtx.Returns) rs.JumpTarget = finallySegIndex;
                            if (finallyOnly && tryCtx.Returns.Count > 0)
                            {
                                suppressTryRegistration = true;
                                PlanSegment retCheck = CloseCurrent(PlanEndKind.CondJump);
                                retCheck.Cond = new BinaryExpressionNode(tryStmt.Token, TokenKind.NotEquals,
                                    new IdentifierNode(tryStmt.Token, tryCtx.ReturnFlagName!),
                                    new LiteralNode(tryStmt.Token, LiteralKind.Numeric, "0"));
                                retCheck.TrueTarget = returnSegIndex;
                                retCheck.FalseTarget = segments.Count;
                                suppressTryRegistration = false;
                                afterSeg = segments.Count;
                                finExit.EndKind = PlanEndKind.CondJump;
                                finExit.Cond = new BinaryExpressionNode(tryStmt.Token, TokenKind.NotEquals,
                                    new IdentifierNode(tryStmt.Token, excFlagSlot!.Substring(1)),
                                    new LiteralNode(tryStmt.Token, LiteralKind.Numeric, "0"));
                                finExit.TrueTarget = rethrowSegIndex;
                                finExit.FalseTarget = segments.Count - 1;
                            }
                            else if (finallyOnly)
                            {
                                finExit.EndKind = PlanEndKind.CondJump;
                                finExit.Cond = new BinaryExpressionNode(tryStmt.Token, TokenKind.NotEquals,
                                    new IdentifierNode(tryStmt.Token, excFlagSlot!.Substring(1)),
                                    new LiteralNode(tryStmt.Token, LiteralKind.Numeric, "0"));
                                finExit.TrueTarget = rethrowSegIndex;
                                finExit.FalseTarget = afterSeg;
                            }
                            else if (tryCtx.Returns.Count > 0)
                            {
                                finExit.EndKind = PlanEndKind.CondJump;
                                finExit.Cond = new BinaryExpressionNode(tryStmt.Token, TokenKind.NotEquals,
                                    new IdentifierNode(tryStmt.Token, tryCtx.ReturnFlagName!),
                                    new LiteralNode(tryStmt.Token, LiteralKind.Numeric, "0"));
                                finExit.TrueTarget = returnSegIndex;
                                finExit.FalseTarget = afterSeg;
                            }
                            else
                            {
                                finExit.JumpTarget = afterSeg;
                            }
                        }
                        else
                        {
                            int returnSegIndex = -1;
                            if (tryCtx.Returns.Count > 0)
                            {
                                returnSegIndex = CreateReturnExitSeg(tryCtx, tryStmt.Token);
                            }
                            int afterSeg = segments.Count;
                            normalExit.JumpTarget = afterSeg;
                            catchExit.JumpTarget = afterSeg;
                            foreach (PlanSegment rs in tryCtx.Returns) rs.JumpTarget = returnSegIndex;
                        }
                        break;
                    }
                    case SwitchStatementNode switchStmt when ContainsSusp(switchStmt):
                    {
                        // Switch segmentation (residual cleanup): discriminant
                        // into a delegate temp, strict-equality condition
                        // chain over all case tests in order, bodies with
                        // fallthrough jumps; default is the no-match target.
                        if (switchStmt.Cases.Count(c => c.Test is null) > 1) throw new SegmentAbortException();
                        // Case tests may themselves suspend (P2.9): they are
                        // hoisted through TransformExpr like the discriminant.
                        string switchTempName = "delegateTemp" + body.Token.Start + "_" + delegateCounter++;
                        _delegateTemps.Add(switchTempName);
                        var (discPre, discSimple) = TransformExpr(switchStmt.Discriminant);
                        EmitPrefix(discPre);
                        var switchTempId = new IdentifierNode(switchStmt.Token, switchTempName);
                        cur.Add(new VariableDeclarationNode(switchStmt.Token, TokenKind.KeywordConst,
                            [new VariableDeclaratorNode(switchStmt.Token, switchTempId, null, discSimple)]));
                        var switchCtx = new CfgLoopCtx(null, isLoop: false);
                        loopContexts.Push(switchCtx);
                        int caseCount = switchStmt.Cases.Count;
                        var condSegs = new List<(int CaseIndex, PlanSegment Seg)>();
                        for (int i = 0; i < caseCount; i++)
                        {
                            SwitchCaseNode kase = switchStmt.Cases[i];
                            if (kase.Test is null) continue;
                            var (testPre, testSimple) = TransformExpr(kase.Test);
                            EmitPrefix(testPre);
                            PlanSegment cond = CloseCurrent(PlanEndKind.CondJump);
                            cond.Cond = new BinaryExpressionNode(switchStmt.Token, TokenKind.StrictEquals, switchTempId, testSimple);
                            cond.FalseTarget = segments.Count;
                            condSegs.Add((i, cond));
                        }
                        var bodyStarts = new List<int>();
                        var fallSegs = new List<PlanSegment>();
                        for (int i = 0; i < caseCount; i++)
                        {
                            bodyStarts.Add(segments.Count);
                            foreach (AstNode caseStmt in switchStmt.Cases[i].Statements) ProcessStmt(caseStmt);
                            fallSegs.Add(CloseCurrent(PlanEndKind.Jump));
                        }
                        loopContexts.Pop();
                        int afterSeg = segments.Count;
                        int defaultIdx = -1;
                        for (int i = 0; i < caseCount; i++)
                            if (switchStmt.Cases[i].Test is null) defaultIdx = i;
                        int noMatchTarget = defaultIdx >= 0 ? bodyStarts[defaultIdx] : afterSeg;
                        for (int ci = 0; ci < condSegs.Count; ci++)
                        {
                            (int caseIndex, PlanSegment cond) = condSegs[ci];
                            cond.TrueTarget = bodyStarts[caseIndex];
                            if (ci == condSegs.Count - 1) cond.FalseTarget = noMatchTarget;
                        }
                        for (int i = 0; i < caseCount; i++)
                            fallSegs[i].JumpTarget = i + 1 < caseCount ? bodyStarts[i + 1] : afterSeg;
                        foreach (PlanSegment b in switchCtx.Breaks) b.JumpTarget = afterSeg;
                        break;
                    }
                    case ForOfStatementNode or ForInStatementNode or SwitchStatementNode:
                        if (ContainsSusp(stmt)) throw new SegmentAbortException();
                        cur.Add(stmt);
                        break;
                    default:
                        if (ContainsSusp(stmt)) throw new SegmentAbortException();
                        cur.Add(stmt);
                        break;
                }
            }

            foreach (AstNode statement in body.Statements) ProcessStmt(statement);
            CloseCurrent(PlanEndKind.Fallthrough);
            if (!segments.Any(s => s.EndKind is PlanEndKind.Await or PlanEndKind.Yield)) return null;
            return segments;
        }
        catch (SegmentAbortException)
        {
            return null;
        }
    }

    private static bool IsGenSuspensionStatement(AstNode stmt, out GenSuspensionKind kind, out string tempName, out AstNode argument)
    {
        kind = GenSuspensionKind.None;
        tempName = "";
        argument = stmt;
        if (stmt is VariableDeclarationNode { Declarations: { Count: 1 } decls }
            && decls[0].Name is IdentifierNode id
            && decls[0].Initializer is { } init)
        {
            if (id.Name.StartsWith("awaitTemp", StringComparison.Ordinal) && init is AwaitExpressionNode aw)
            {
                kind = GenSuspensionKind.Await;
                tempName = id.Name;
                argument = aw.Argument;
                return true;
            }
            if (id.Name.StartsWith("yieldTemp", StringComparison.Ordinal) && init is YieldExpressionNode y)
            {
                kind = GenSuspensionKind.Yield;
                tempName = id.Name;
                argument = y.Argument ?? new LiteralNode(y.Token, LiteralKind.Null, "undefined");
                return true;
            }
        }
        return false;
    }

    private static bool IsSuspensionStatement(AstNode stmt, out string tempName, out AstNode awaitArgument)
    {
        tempName = "";
        awaitArgument = stmt;
        if (stmt is VariableDeclarationNode { Declarations: { Count: 1 } decls }
            && decls[0].Name is IdentifierNode id
            && id.Name.StartsWith("awaitTemp", StringComparison.Ordinal)
            && decls[0].Initializer is AwaitExpressionNode aw)
        {
            tempName = id.Name;
            awaitArgument = aw.Argument;
            return true;
        }
        return false;
    }

    /// <summary>Segmented async lowering (await deferral): the entry allocates
    /// the result promise into a heap field and calls segment 0 synchronously;
    /// each segment ends at its suspension statement by registering the next
    /// segment as the awaited promise's continuation (via $promiseThen over a
    /// Promise.resolve adoption wrapper, so settled values still defer to a
    /// microtask like Node). Returns inside segments settle the result promise
    /// through the usual EmitReturn path; throws are caught per segment and
    /// reject it from the segment's own dispatch block.</summary>
    private void LowerSegmentedAsyncBody(AstNode node, BlockNode body)
    {
        var plan = TryPlanAsyncSegments(body)
            ?? throw new InvalidOperationException("Segmented async plan missing for eligible function.");
        var (segments, valueTemps) = plan;
        string fieldSlot = $"$asyncResult@{node.Token.Start}";
        string thisFieldSlot = $"$asyncThis@{node.Token.Start}";
        int baseId = _segmentCounter++;
        var segNames = segments.Select((_, i) => $"$awaitSeg{baseId}_{i}").ToList();
        var rejNames = segments.Select((_, i) => $"$awaitRej{baseId}_{i}").ToList();
        FunctionBuilder entryBuilder = _builder;

        for (int i = 0; i < segments.Count; i++)
        {
            _builder = new FunctionBuilder(segNames[i], returnType: null);
            _builder.InitCurrent();
            _builder.EntrySkipCount = 0;
            if (valueTemps[i] is { } tempName)
            {
                _builder.Parameters.Add(new IrParameter(tempName, "$" + tempName, null));
            }
            // Restore `this` from the heap field (continuations are invoked
            // by promise machinery with only the awaited value).
            {
                IrOperand thisVal = EmitLoadSlotOperand(thisFieldSlot);
                _builder.Emit(new IrInstruction { Opcode = IrOpcode.StoreVariable, Name = "$this", Left = thisVal });
            }
            string exceptionSlot = NewSyntheticSlot("asyncException");
            string handlerSlot = NewSyntheticSlot("asyncHandler");
            string? prevPromiseSlot = _asyncPromiseSlot;
            string? prevHandlerSlot = _asyncHandlerSlot;
            string? prevExceptionLabel = _builder.CurrentExceptionLabel;
            _asyncPromiseSlot = fieldSlot;
            _asyncHandlerSlot = handlerSlot;
            var catchBlock = _builder.NewBlock("async-seg-catch");
            EmitPushHandlerCore(exceptionSlot, handlerSlot, catchBlock.Label);
            _builder.CurrentExceptionLabel = catchBlock.Label;
            bool terminated = false;
            foreach (AstNode stmt in segments[i])
            {
                if (IsSuspensionStatement(stmt, out _, out AstNode awaitArg))
                {
                    IrOperand awaited = LowerExpression(awaitArg);
                    IrOperand awaitedPromise = EmitFsSpecialCall("$promiseResolveStatic", awaited);
                    IrOperand cont = EmitClosureValue(IrOperand.Function(segNames[i + 1]));
                    IrOperand rej = EmitClosureValue(IrOperand.Function(rejNames[i]));
                    IrOperand child = EmitFsSpecialCall("$promiseNew");
                    string childRegister = child.Name!;
                    _builder.Emit(new IrInstruction
                    {
                        Opcode = IrOpcode.Call, Result = childRegister, Left = IrOperand.Function("$promiseThen"),
                        Arguments =
                        [
                            new IrArgument(awaitedPromise), new IrArgument(cont), new IrArgument(rej),
                            new IrArgument(child),
                            new IrArgument(IrOperand.Literal(IrConstant.Numeric("0"))),
                        ],
                    });
                    EmitPopHandler(handlerSlot);
                    _builder.Emit(new IrInstruction { Opcode = IrOpcode.Return, Left = UndefinedOperand() });
                    terminated = true;
                    break;
                }
                LowerStatement(stmt);
            }
            _builder.CurrentExceptionLabel = prevExceptionLabel;
            if (!terminated && !_builder.CurrentTerminated) EmitReturn(UndefinedOperand());
            _builder.Start(catchBlock);
            EmitPopHandler(handlerSlot);
            EmitFsSpecialCall("$promiseSettleReject",
                EmitLoadSlotOperand(fieldSlot), EmitLoadSlotOperand(exceptionSlot));
            _builder.Emit(new IrInstruction { Opcode = IrOpcode.Return, Left = UndefinedOperand() });
            _asyncPromiseSlot = prevPromiseSlot;
            _asyncHandlerSlot = prevHandlerSlot;
            FinishFunction();

            if (i < segments.Count - 1)
            {
                // Rejection continuation: settle the result promise as rejected.
                string reasonSlot = $"$awaitRejVal{baseId}_{i}";
                _builder = new FunctionBuilder(rejNames[i], returnType: null);
                _builder.InitCurrent();
                _builder.EntrySkipCount = 0;
                _builder.Parameters.Add(new IrParameter("reason", reasonSlot, null));
                EmitFsSpecialCall("$promiseSettleReject",
                    EmitLoadSlotOperand(fieldSlot), EmitLoadSlotOperand(reasonSlot));
                _builder.Emit(new IrInstruction { Opcode = IrOpcode.Return, Left = UndefinedOperand() });
                FinishFunction();
            }
        }

        _builder = entryBuilder;
        _builder.Emit(new IrInstruction { Opcode = IrOpcode.StoreVariable, Name = thisFieldSlot, Left = EmitLoadSlotOperand("$this") });
        IrOperand promise = EmitFsSpecialCall("$promiseNew");
        _builder.Emit(new IrInstruction { Opcode = IrOpcode.StoreVariable, Name = fieldSlot, Left = promise });
        IrOperand seg0 = EmitClosureValue(IrOperand.Function(segNames[0]));
        string callResult = _builder.NewRegister();
        _builder.Emit(new IrInstruction
        {
            Opcode = IrOpcode.Call, Result = callResult, Left = seg0, CalleeIsClosure = _needsClosures,
        });
        EmitReturn(EmitLoadSlotOperand(fieldSlot));
    }

    /// <summary>Control-flow segmented async lowering (residual cleanup):
    /// like LowerSegmentedAsyncBody, but segments may end with Jump/CondJump
    /// transfers (tail calls) so awaits inside if/loops defer correctly.</summary>
    private void LowerCfgAsyncBody(AstNode node, BlockNode body)
    {
        var plan = TryPlanControlFlowSegments(body, includeAwait: true, includeYield: false)
            ?? throw new InvalidOperationException("CFG async plan missing for eligible function.");
        string fieldSlot = $"$asyncResult@{node.Token.Start}";
        string thisFieldSlot = $"$asyncThis@{node.Token.Start}";
        int baseId = _segmentCounter++;
        var segNames = plan.Select((_, i) => $"$awaitSeg{baseId}_{i}").ToList();
        var rejNames = plan.Select((_, i) => $"$awaitRej{baseId}_{i}").ToList();
        FunctionBuilder entryBuilder = _builder;

        void EmitTailCall(string targetName)
        {
            IrOperand cont = EmitClosureValue(IrOperand.Function(targetName));
            string res = _builder.NewRegister();
            _builder.Emit(new IrInstruction
            {
                Opcode = IrOpcode.Call, Result = res, Left = cont, CalleeIsClosure = _needsClosures,
            });
        }

        for (int i = 0; i < plan.Count; i++)
        {
            PlanSegment seg = plan[i];
            _builder = new FunctionBuilder(segNames[i], returnType: null);
            _builder.InitCurrent();
            _builder.EntrySkipCount = 0;
            if (seg.TempName is { } tempName)
                _builder.Parameters.Add(new IrParameter(tempName, "$" + tempName, null));
            if (seg.CatchTempName is { } cfgCatchTemp)
                _builder.Parameters.Add(new IrParameter(cfgCatchTemp, "$" + cfgCatchTemp, null));
            {
                IrOperand thisVal = EmitLoadSlotOperand(thisFieldSlot);
                _builder.Emit(new IrInstruction { Opcode = IrOpcode.StoreVariable, Name = "$this", Left = thisVal });
            }
            string exceptionSlot = NewSyntheticSlot("asyncException");
            string handlerSlot = NewSyntheticSlot("asyncHandler");
            string? prevPromiseSlot = _asyncPromiseSlot;
            string? prevHandlerSlot = _asyncHandlerSlot;
            _asyncPromiseSlot = fieldSlot;
            _asyncHandlerSlot = handlerSlot;
            var catchBlock = _builder.NewBlock("async-cfg-catch");
            EmitPushHandlerCore(exceptionSlot, handlerSlot, catchBlock.Label);
            _builder.CurrentExceptionLabel = catchBlock.Label;
            foreach (AstNode stmt in seg.Statements)
                LowerStatement(stmt);
            bool terminated = false;
            switch (seg.EndKind)
            {
                case PlanEndKind.Await:
                {
                    IrOperand awaited = LowerExpression(seg.SuspensionArg!);
                    IrOperand awaitedPromise = EmitFsSpecialCall("$promiseResolveStatic", awaited);
                    IrOperand cont = EmitClosureValue(IrOperand.Function(segNames[i + 1]));
                    IrOperand rej = EmitClosureValue(IrOperand.Function(rejNames[i]));
                    IrOperand child = EmitFsSpecialCall("$promiseNew");
                    _builder.Emit(new IrInstruction
                    {
                        Opcode = IrOpcode.Call, Result = child.Name!, Left = IrOperand.Function("$promiseThen"),
                        Arguments =
                        [
                            new IrArgument(awaitedPromise), new IrArgument(cont), new IrArgument(rej),
                            new IrArgument(child),
                            new IrArgument(IrOperand.Literal(IrConstant.Numeric("0"))),
                        ],
                    });
                    EmitPopHandler(handlerSlot);
                    _builder.Emit(new IrInstruction { Opcode = IrOpcode.Return, Left = UndefinedOperand() });
                    terminated = true;
                    break;
                }
                case PlanEndKind.Jump:
                    if (!_builder.CurrentTerminated)
                    {
                        EmitPopHandler(handlerSlot);
                        EmitTailCall(segNames[seg.JumpTarget]);
                        _builder.Emit(new IrInstruction { Opcode = IrOpcode.Return, Left = UndefinedOperand() });
                    }
                    terminated = true;
                    break;
                case PlanEndKind.CondJump:
                    if (!_builder.CurrentTerminated)
                    {
                        IrOperand cond = LowerExpression(seg.Cond!);
                        var trueBlock = _builder.NewBlock("async-cfg-true");
                        var falseBlock = _builder.NewBlock("async-cfg-false");
                        EmitConditionalBranch(cond, trueBlock.Label, falseBlock.Label);
                        _builder.Start(trueBlock);
                        EmitPopHandler(handlerSlot);
                        EmitTailCall(segNames[seg.TrueTarget]);
                        _builder.Emit(new IrInstruction { Opcode = IrOpcode.Return, Left = UndefinedOperand() });
                        _builder.Start(falseBlock);
                        EmitPopHandler(handlerSlot);
                        EmitTailCall(segNames[seg.FalseTarget]);
                        _builder.Emit(new IrInstruction { Opcode = IrOpcode.Return, Left = UndefinedOperand() });
                    }
                    terminated = true;
                    break;
                case PlanEndKind.Yield:
                    throw new InvalidOperationException("Yield terminator in async CFG plan.");
                default:
                    break;
            }
            if (!terminated && !_builder.CurrentTerminated) EmitReturn(UndefinedOperand());
            _builder.CurrentExceptionLabel = null;
            _builder.Start(catchBlock);
            EmitPopHandler(handlerSlot);
            if (seg.CatchTarget >= 0)
            {
                // Try-body segment (residual cleanup): transfer the thrown
                // value to the catch entry segment instead of rejecting.
                if (seg.FinallyExcTempSlot is not null)
                {
                    _builder.Emit(new IrInstruction { Opcode = IrOpcode.StoreVariable, Name = seg.FinallyExcTempSlot, Left = EmitLoadSlotOperand(exceptionSlot) });
                    _builder.Emit(new IrInstruction { Opcode = IrOpcode.StoreVariable, Name = seg.FinallyExcFlagSlot!, Left = EmitConstantOperand(IrConstant.Numeric("1")) });
                }
                IrOperand cont = EmitClosureValue(IrOperand.Function(segNames[seg.CatchTarget]));
                string tailRes = _builder.NewRegister();
                _builder.Emit(new IrInstruction
                {
                    Opcode = IrOpcode.Call, Result = tailRes, Left = cont, CalleeIsClosure = _needsClosures,
                    Arguments = [new IrArgument(EmitLoadSlotOperand(exceptionSlot))],
                });
            }
            else
            {
                EmitFsSpecialCall("$promiseSettleReject",
                    EmitLoadSlotOperand(fieldSlot), EmitLoadSlotOperand(exceptionSlot));
            }
            _builder.Emit(new IrInstruction { Opcode = IrOpcode.Return, Left = UndefinedOperand() });
            _asyncPromiseSlot = prevPromiseSlot;
            _asyncHandlerSlot = prevHandlerSlot;
            FinishFunction();

            if (seg.EndKind == PlanEndKind.Await)
            {
                string reasonSlot = $"$awaitRejVal{baseId}_{i}";
                _builder = new FunctionBuilder(rejNames[i], returnType: null);
                _builder.InitCurrent();
                _builder.EntrySkipCount = 0;
                _builder.Parameters.Add(new IrParameter("reason", reasonSlot, null));
                if (seg.CatchTarget >= 0)
                {
                    if (seg.FinallyExcTempSlot is not null)
                    {
                        _builder.Emit(new IrInstruction { Opcode = IrOpcode.StoreVariable, Name = seg.FinallyExcTempSlot, Left = EmitLoadSlotOperand(reasonSlot) });
                        _builder.Emit(new IrInstruction { Opcode = IrOpcode.StoreVariable, Name = seg.FinallyExcFlagSlot!, Left = EmitConstantOperand(IrConstant.Numeric("1")) });
                    }
                    IrOperand cont = EmitClosureValue(IrOperand.Function(segNames[seg.CatchTarget]));
                    string tailRes = _builder.NewRegister();
                    _builder.Emit(new IrInstruction
                    {
                        Opcode = IrOpcode.Call, Result = tailRes, Left = cont, CalleeIsClosure = _needsClosures,
                        Arguments = [new IrArgument(EmitLoadSlotOperand(reasonSlot))],
                    });
                }
                else
                {
                    EmitFsSpecialCall("$promiseSettleReject",
                        EmitLoadSlotOperand(fieldSlot), EmitLoadSlotOperand(reasonSlot));
                }
                _builder.Emit(new IrInstruction { Opcode = IrOpcode.Return, Left = UndefinedOperand() });
                FinishFunction();
            }
        }

        _builder = entryBuilder;
        _builder.Emit(new IrInstruction { Opcode = IrOpcode.StoreVariable, Name = thisFieldSlot, Left = EmitLoadSlotOperand("$this") });
        IrOperand promise = EmitFsSpecialCall("$promiseNew");
        _builder.Emit(new IrInstruction { Opcode = IrOpcode.StoreVariable, Name = fieldSlot, Left = promise });
        IrOperand seg0 = EmitClosureValue(IrOperand.Function(segNames[0]));
        string callResult = _builder.NewRegister();
        _builder.Emit(new IrInstruction
        {
            Opcode = IrOpcode.Call, Result = callResult, Left = seg0, CalleeIsClosure = _needsClosures,
        });
        EmitReturn(EmitLoadSlotOperand(fieldSlot));
    }

    /// <summary>Generator function wrapping (TR-041): the named function
    /// becomes an initializer that allocates the generator object and returns
    /// it without running the body. Segment closures (one per suspension
    /// boundary) share the activation environment through the generator
    /// object; the dispatcher (`next`) invokes the current segment. Sync
    /// segments return control objects; async segments settle the pending
    /// next() promise stored on the generator object.</summary>
    private void LowerGeneratorBody(AstNode node, BlockNode? body)
    {
        if (body is null)
            throw new IrLoweringException(node, "Generator function has no body to lower (TR-041).");
        bool isAsyncGen = IsAsyncFunctionLike(node);
        List<PlanSegment> planSegments;
        if (TryPlanGeneratorSegments(body, isAsyncGen) is { } linear)
        {
            var (linearSegments, linearTemps, linearEnds) = linear;
            planSegments = linearSegments.Select((stmts, i) =>
            {
                var seg = new PlanSegment
                {
                    EndKind = linearEnds[i] switch
                    {
                        GenSuspensionKind.Await => PlanEndKind.Await,
                        GenSuspensionKind.Yield => PlanEndKind.Yield,
                        _ => PlanEndKind.Fallthrough,
                    },
                    TempName = linearTemps[i],
                };
                // Linear segments carry their suspension statement last;
                // the generalized lowering takes it as the end transfer.
                foreach (AstNode stmt in stmts)
                {
                    if (IsGenSuspensionStatement(stmt, out _, out _, out AstNode suspArg))
                        seg.SuspensionArg = suspArg;
                    else
                        seg.Statements.Add(stmt);
                }
                return seg;
            }).ToList();
        }
        else if (TryPlanControlFlowSegments(body, includeAwait: isAsyncGen, includeYield: true) is { } cfgPlan)
        {
            planSegments = cfgPlan;
        }
        else
        {
            throw new IrLoweringException(node,
                "Generator segmentation is not supported for this body shape: yields/awaits must not appear inside nested try blocks, try/finally without catch, finally blocks, or across return/break in finally, and yield* delegation requires a .next() iterator in a whole statement (TR-041).");
        }
        string fieldSlot = $"$gen@{node.Token.Start}";
        int baseId = _genSegmentCounter++;
        var segNames = planSegments.Select((_, i) => $"$genSeg{baseId}_{i}").ToList();
        var rejNames = planSegments.Select((_, i) => $"$genRej{baseId}_{i}").ToList();
        string dispatcherName = $"$genNext{baseId}";
        FunctionBuilder entryBuilder = _builder;
        bool isMethod = node is MethodDefinitionNode or MethodPropertyNode;

        for (int i = 0; i < planSegments.Count; i++)
        {
            PlanSegment seg = planSegments[i];
            _builder = new FunctionBuilder(segNames[i], returnType: null);
            _builder.InitCurrent();
            _builder.EntrySkipCount = 0;
            if (seg.TempName is { } tempName)
                _builder.Parameters.Add(new IrParameter(tempName, "$" + tempName, null));
            if (seg.CatchTempName is { } segCatchTemp)
                _builder.Parameters.Add(new IrParameter(segCatchTemp, "$" + segCatchTemp, null));
            // `this` travels on the generator object (segments are invoked
            // by the dispatcher and by promise continuations alike).
            {
                IrOperand gen = EmitLoadSlotOperand(fieldSlot);
                string thisReg = _builder.NewRegister();
                _builder.Emit(new IrInstruction { Opcode = IrOpcode.LoadMember, Result = thisReg, Left = gen, Name = "this" });
                _builder.Emit(new IrInstruction { Opcode = IrOpcode.StoreVariable, Name = "$this", Left = IrOperand.Register(thisReg) });
            }
            EmitSuperSlotSetup(_currentClass);

            string? exceptionSlot = null;
            string? handlerSlot = null;
            BlockBuilder? catchBlock = null;
            string? tryExceptionSlot = null;
            string? tryHandlerSlot = null;
            BlockBuilder? tryCatchBlock = null;
            GenSegmentMode prevMode = _genMode;
            string? prevField = _genFieldSlot;
            string? prevHandler = _genHandlerSlot;
            _genFieldSlot = fieldSlot;
            if (isAsyncGen)
            {
                exceptionSlot = NewSyntheticSlot("genException");
                handlerSlot = NewSyntheticSlot("genHandler");
                catchBlock = _builder.NewBlock("gen-seg-catch");
                EmitPushHandlerCore(exceptionSlot, handlerSlot, catchBlock.Label);
                _builder.CurrentExceptionLabel = catchBlock.Label;
                _genMode = GenSegmentMode.Async;
                _genHandlerSlot = handlerSlot;
            }
            else
            {
                _genMode = GenSegmentMode.Sync;
                _genHandlerSlot = null;
                // Try-body segments (residual cleanup): handler shim routes
                // throws to the catch entry segment via a kind-2 control.
                if (seg.CatchTarget >= 0)
                {
                    tryExceptionSlot = NewSyntheticSlot("segException");
                    tryHandlerSlot = NewSyntheticSlot("segHandler");
                    tryCatchBlock = _builder.NewBlock("gen-seg-trycatch");
                    EmitPushHandlerCore(tryExceptionSlot, tryHandlerSlot, tryCatchBlock.Label);
                    _builder.CurrentExceptionLabel = tryCatchBlock.Label;
                }
            }

            foreach (AstNode stmt in seg.Statements)
                LowerStatement(stmt);
            bool terminated = false;
            switch (seg.EndKind)
            {
                case PlanEndKind.Await:
                {
                    IrOperand awaited = LowerExpression(seg.SuspensionArg!);
                    IrOperand awaitedPromise = EmitFsSpecialCall("$promiseResolveStatic", awaited);
                    IrOperand cont = EmitClosureValue(IrOperand.Function(segNames[i + 1]));
                    IrOperand rej = EmitClosureValue(IrOperand.Function(rejNames[i]));
                    IrOperand child = EmitFsSpecialCall("$promiseNew");
                    _builder.Emit(new IrInstruction
                    {
                        Opcode = IrOpcode.Call, Result = child.Name!, Left = IrOperand.Function("$promiseThen"),
                        Arguments =
                        [
                            new IrArgument(awaitedPromise), new IrArgument(cont), new IrArgument(rej),
                            new IrArgument(child),
                            new IrArgument(IrOperand.Literal(IrConstant.Numeric("0"))),
                        ],
                    });
                    EmitPopHandler(handlerSlot!);
                    _builder.Emit(new IrInstruction { Opcode = IrOpcode.Return, Left = UndefinedOperand() });
                    terminated = true;
                    break;
                }
                case PlanEndKind.Yield:
                {
                    IrOperand yielded = LowerExpression(seg.SuspensionArg!);
                    if (isAsyncGen)
                    {
                        EmitGenSettle(yielded, done: false, i + 1);
                        EmitPopHandler(handlerSlot!);
                        _builder.Emit(new IrInstruction { Opcode = IrOpcode.Return, Left = UndefinedOperand() });
                    }
                    else
                    {
                        if (tryHandlerSlot is not null) EmitPopHandler(tryHandlerSlot);
                        IrOperand control = EmitGenControl(0, yielded, i + 1);
                        _builder.Emit(new IrInstruction { Opcode = IrOpcode.Return, Left = control });
                    }
                    terminated = true;
                    break;
                }
                case PlanEndKind.Jump:
                    if (!_builder.CurrentTerminated)
                    {
                        if (isAsyncGen)
                        {
                            EmitPopHandler(handlerSlot!);
                            IrOperand cont = EmitClosureValue(IrOperand.Function(segNames[seg.JumpTarget]));
                            string tailRes = _builder.NewRegister();
                            _builder.Emit(new IrInstruction { Opcode = IrOpcode.Call, Result = tailRes, Left = cont, CalleeIsClosure = true });
                            _builder.Emit(new IrInstruction { Opcode = IrOpcode.Return, Left = UndefinedOperand() });
                        }
                        else
                        {
                            if (tryHandlerSlot is not null) EmitPopHandler(tryHandlerSlot);
                            IrOperand control = EmitGenControl(2, UndefinedOperand(), seg.JumpTarget);
                            _builder.Emit(new IrInstruction { Opcode = IrOpcode.Return, Left = control });
                        }
                    }
                    terminated = true;
                    break;
                case PlanEndKind.CondJump:
                    if (!_builder.CurrentTerminated)
                    {
                        IrOperand cond = LowerExpression(seg.Cond!);
                        var trueBlock = _builder.NewBlock("gen-cfg-true");
                        var falseBlock = _builder.NewBlock("gen-cfg-false");
                        EmitConditionalBranch(cond, trueBlock.Label, falseBlock.Label);
                        _builder.Start(trueBlock);
                        if (isAsyncGen)
                        {
                            EmitPopHandler(handlerSlot!);
                            IrOperand cont = EmitClosureValue(IrOperand.Function(segNames[seg.TrueTarget]));
                            string tailRes = _builder.NewRegister();
                            _builder.Emit(new IrInstruction { Opcode = IrOpcode.Call, Result = tailRes, Left = cont, CalleeIsClosure = true });
                            _builder.Emit(new IrInstruction { Opcode = IrOpcode.Return, Left = UndefinedOperand() });
                        }
                        else
                        {
                            if (tryHandlerSlot is not null) EmitPopHandler(tryHandlerSlot);
                            IrOperand control = EmitGenControl(2, UndefinedOperand(), seg.TrueTarget);
                            _builder.Emit(new IrInstruction { Opcode = IrOpcode.Return, Left = control });
                        }
                        _builder.Start(falseBlock);
                        if (isAsyncGen)
                        {
                            EmitPopHandler(handlerSlot!);
                            IrOperand cont = EmitClosureValue(IrOperand.Function(segNames[seg.FalseTarget]));
                            string tailRes = _builder.NewRegister();
                            _builder.Emit(new IrInstruction { Opcode = IrOpcode.Call, Result = tailRes, Left = cont, CalleeIsClosure = true });
                            _builder.Emit(new IrInstruction { Opcode = IrOpcode.Return, Left = UndefinedOperand() });
                        }
                        else
                        {
                            if (tryHandlerSlot is not null) EmitPopHandler(tryHandlerSlot);
                            IrOperand control = EmitGenControl(2, UndefinedOperand(), seg.FalseTarget);
                            _builder.Emit(new IrInstruction { Opcode = IrOpcode.Return, Left = control });
                        }
                    }
                    terminated = true;
                    break;
                default:
                    break;
            }
            if (!terminated && !_builder.CurrentTerminated)
            {
                if (tryHandlerSlot is not null) EmitPopHandler(tryHandlerSlot);
                EmitReturn(UndefinedOperand());
            }
            _genMode = prevMode;
            _genFieldSlot = prevField;
            _genHandlerSlot = prevHandler;
            _builder.CurrentExceptionLabel = null;
            if (isAsyncGen)
            {
                _builder.Start(catchBlock!);
                EmitPopHandler(handlerSlot!);
                if (seg.CatchTarget >= 0)
                {
                    if (seg.FinallyExcTempSlot is not null)
                    {
                        _builder.Emit(new IrInstruction { Opcode = IrOpcode.StoreVariable, Name = seg.FinallyExcTempSlot, Left = EmitLoadSlotOperand(exceptionSlot!) });
                        _builder.Emit(new IrInstruction { Opcode = IrOpcode.StoreVariable, Name = seg.FinallyExcFlagSlot!, Left = EmitConstantOperand(IrConstant.Numeric("1")) });
                    }
                    IrOperand cont = EmitClosureValue(IrOperand.Function(segNames[seg.CatchTarget]));
                    string tailRes = _builder.NewRegister();
                    _builder.Emit(new IrInstruction
                    {
                        Opcode = IrOpcode.Call, Result = tailRes, Left = cont, CalleeIsClosure = true,
                        Arguments = [new IrArgument(EmitLoadSlotOperand(exceptionSlot!))],
                    });
                }
                else
                {
                    IrOperand gen = EmitLoadSlotOperand(fieldSlot);
                    IrOperand pending = EmitGenLoadMember(gen, "pending");
                    EmitFsSpecialCall("$promiseSettleReject", pending, EmitLoadSlotOperand(exceptionSlot!));
                }
                _builder.Emit(new IrInstruction { Opcode = IrOpcode.Return, Left = UndefinedOperand() });
            }
            else if (tryCatchBlock is not null)
            {
                _builder.Start(tryCatchBlock);
                EmitPopHandler(tryHandlerSlot!);
                if (seg.FinallyExcTempSlot is not null)
                {
                    _builder.Emit(new IrInstruction { Opcode = IrOpcode.StoreVariable, Name = seg.FinallyExcTempSlot, Left = EmitLoadSlotOperand(tryExceptionSlot!) });
                    _builder.Emit(new IrInstruction { Opcode = IrOpcode.StoreVariable, Name = seg.FinallyExcFlagSlot!, Left = EmitConstantOperand(IrConstant.Numeric("1")) });
                }
                IrOperand control = EmitGenControl(2, EmitLoadSlotOperand(tryExceptionSlot!), seg.CatchTarget);
                _builder.Emit(new IrInstruction { Opcode = IrOpcode.Return, Left = control });
            }
            FinishFunction();

            if (isAsyncGen && seg.EndKind == PlanEndKind.Await)
            {
                // Rejection continuation: reject the pending next() promise.
                string reasonSlot = $"$genRejVal{baseId}_{i}";
                _builder = new FunctionBuilder(rejNames[i], returnType: null);
                _builder.InitCurrent();
                _builder.EntrySkipCount = 0;
                _builder.Parameters.Add(new IrParameter("reason", reasonSlot, null));
                if (seg.CatchTarget >= 0)
                {
                    if (seg.FinallyExcTempSlot is not null)
                    {
                        _builder.Emit(new IrInstruction { Opcode = IrOpcode.StoreVariable, Name = seg.FinallyExcTempSlot, Left = EmitLoadSlotOperand(reasonSlot) });
                        _builder.Emit(new IrInstruction { Opcode = IrOpcode.StoreVariable, Name = seg.FinallyExcFlagSlot!, Left = EmitConstantOperand(IrConstant.Numeric("1")) });
                    }
                    IrOperand cont = EmitClosureValue(IrOperand.Function(segNames[seg.CatchTarget]));
                    string tailRes = _builder.NewRegister();
                    _builder.Emit(new IrInstruction
                    {
                        Opcode = IrOpcode.Call, Result = tailRes, Left = cont, CalleeIsClosure = true,
                        Arguments = [new IrArgument(EmitLoadSlotOperand(reasonSlot))],
                    });
                }
                else
                {
                    IrOperand gen = EmitLoadSlotOperand(fieldSlot);
                    IrOperand pending = EmitGenLoadMember(gen, "pending");
                    EmitFsSpecialCall("$promiseSettleReject", pending, EmitLoadSlotOperand(reasonSlot));
                }
                _builder.Emit(new IrInstruction { Opcode = IrOpcode.Return, Left = UndefinedOperand() });
                FinishFunction();
            }
        }

        // Dispatcher: the generator object's `next(sent)` method.
        {
            _builder = new FunctionBuilder(dispatcherName, returnType: null);
            _builder.InitCurrent();
            _builder.EntrySkipCount = 0;
            _builder.Parameters.Add(new IrParameter("$this", "$this", null));
            string sentSlot = $"$genSent{baseId}";
            _builder.Parameters.Add(new IrParameter("sent", sentSlot, null));
            IrOperand gen = EmitLoadSlotOperand("$this");
            IrOperand state = EmitGenLoadMember(gen, "state");
            var doneBlock = _builder.NewBlock("gen-next-done");
            var runBlock = _builder.NewBlock("gen-next-run");
            var runLoopBlock = _builder.NewBlock("gen-next-loop");
            string cmpReg = _builder.NewRegister();
            _builder.Emit(new IrInstruction
            {
                Opcode = IrOpcode.Binary, Result = cmpReg, Left = state,
                Right = EmitConstantOperand(IrConstant.Numeric("0")), Operator = TokenKind.LessThan,
            });
            EmitConditionalBranch(IrOperand.Register(cmpReg), doneBlock.Label, runBlock.Label);
            _builder.Start(doneBlock);
            if (isAsyncGen)
            {
                IrOperand promise = EmitFulfilledPromise(UndefinedOperand());
                _builder.Emit(new IrInstruction { Opcode = IrOpcode.Return, Left = promise });
            }
            else
            {
                IrOperand result = EmitIterResult(UndefinedOperand(), done: true);
                _builder.Emit(new IrInstruction { Opcode = IrOpcode.Return, Left = result });
            }
            _builder.Start(runBlock);
            IrOperand? pendingPromise = null;
            if (isAsyncGen)
            {
                pendingPromise = EmitFsSpecialCall("$promiseNew");
                EmitGenStoreMember(gen, "pending", pendingPromise!.Value);
            }
            _builder.Start(runLoopBlock);
            state = EmitGenLoadMember(gen, "state");
            IrOperand segmentsArr = EmitGenLoadMember(gen, "segments");
            string segReg = _builder.NewRegister();
            _builder.Emit(new IrInstruction { Opcode = IrOpcode.LoadIndex, Result = segReg, Left = segmentsArr, Right = state });
            // Mark exhausted before running: a throw completes the generator,
            // and a yield installs the next state via its control object.
            EmitGenStoreMember(gen, "state", EmitConstantOperand(IrConstant.Numeric("-1")));
            string callReg = _builder.NewRegister();
            _builder.Emit(new IrInstruction
            {
                Opcode = IrOpcode.Call, Result = callReg, Left = IrOperand.Register(segReg),
                CalleeIsClosure = true, Arguments = [new IrArgument(EmitLoadSlotOperand(sentSlot))],
            });
            if (isAsyncGen)
            {
                _builder.Emit(new IrInstruction { Opcode = IrOpcode.Return, Left = pendingPromise });
            }
            else
            {
                IrOperand control = IrOperand.Register(callReg);
                IrOperand kindOp = EmitGenLoadMember(control, "kind");
                var yieldBlock = _builder.NewBlock("gen-next-yield");
                var jumpBlock = _builder.NewBlock("gen-next-jump");
                var checkJumpBlock = _builder.NewBlock("gen-next-checkjump");
                var retBlock = _builder.NewBlock("gen-next-return");
                string kindReg = _builder.NewRegister();
                _builder.Emit(new IrInstruction
                {
                    Opcode = IrOpcode.Binary, Result = kindReg, Left = kindOp,
                    Right = EmitConstantOperand(IrConstant.Numeric("0")), Operator = TokenKind.EqualsEquals,
                });
                EmitConditionalBranch(IrOperand.Register(kindReg), yieldBlock.Label, checkJumpBlock.Label);
                _builder.Start(checkJumpBlock);
                string kindReg2 = _builder.NewRegister();
                _builder.Emit(new IrInstruction
                {
                    Opcode = IrOpcode.Binary, Result = kindReg2, Left = kindOp,
                    Right = EmitConstantOperand(IrConstant.Numeric("2")), Operator = TokenKind.EqualsEquals,
                });
                EmitConditionalBranch(IrOperand.Register(kindReg2), jumpBlock.Label, retBlock.Label);
                _builder.Start(jumpBlock);
                IrOperand jumpState = EmitGenLoadMember(control, "state");
                EmitGenStoreMember(gen, "state", jumpState);
                // Catch entries receive the thrown value as their segment
                // argument (residual cleanup): kind-2 controls carry it.
                _builder.Emit(new IrInstruction
                {
                    Opcode = IrOpcode.StoreVariable, Name = sentSlot,
                    Left = EmitGenLoadMember(control, "value"),
                });
                EmitBranch(runLoopBlock.Label);
                _builder.Start(yieldBlock);
                IrOperand newState = EmitGenLoadMember(control, "state");
                EmitGenStoreMember(gen, "state", newState);
                IrOperand yieldedValue = EmitGenLoadMember(control, "value");
                IrOperand yieldResult = EmitIterResult(yieldedValue, done: false);
                _builder.Emit(new IrInstruction { Opcode = IrOpcode.Return, Left = yieldResult });
                _builder.Start(retBlock);
                IrOperand returnValue = EmitGenLoadMember(control, "value");
                IrOperand returnResult = EmitIterResult(returnValue, done: true);
                _builder.Emit(new IrInstruction { Opcode = IrOpcode.Return, Left = returnResult });
            }
            FinishFunction();
        }

        // Initializer: allocate the generator object (body does not run yet).
        _builder = entryBuilder;
        string genReg = _builder.NewRegister();
        _builder.Emit(new IrInstruction { Opcode = IrOpcode.AllocateObject, Result = genReg, FieldNames = [] });
        var genOperand = IrOperand.Register(genReg);
        EmitGenStoreMember(genOperand, "state", EmitConstantOperand(IrConstant.Numeric("0")));
        EmitGenStoreMember(genOperand, "env", EmitLoadSlotOperand("$envSelf"));
        IrOperand thisOperand = isMethod ? EmitLoadSlotOperand("$this") : UndefinedOperand();
        EmitGenStoreMember(genOperand, "this", thisOperand);
        string arrReg = _builder.NewRegister();
        _builder.Emit(new IrInstruction { Opcode = IrOpcode.AllocateArray, Result = arrReg, ElementCount = planSegments.Count });
        for (int i = 0; i < planSegments.Count; i++)
        {
            IrOperand segClosure = EmitClosureValue(IrOperand.Function(segNames[i]));
            _builder.Emit(new IrInstruction
            {
                Opcode = IrOpcode.StoreIndex, Left = IrOperand.Register(arrReg),
                Right = EmitConstantOperand(IrConstant.Numeric(i.ToString(System.Globalization.CultureInfo.InvariantCulture))),
                Arguments = [new IrArgument(segClosure)],
            });
        }
        EmitGenStoreMember(genOperand, "segments", IrOperand.Register(arrReg));
        EmitGenStoreMember(genOperand, "next", EmitClosureValue(IrOperand.Function(dispatcherName)));
        EmitGenStoreMember(genOperand, "pending", EmitConstantOperand(IrConstant.Numeric("0")));
        _builder.Emit(new IrInstruction { Opcode = IrOpcode.StoreVariable, Name = fieldSlot, Left = genOperand });
        EmitReturn(genOperand);
    }

    /// <summary>Async function wrapping (TR-034): allocate the result promise up
    /// front, resolve it on every return (see EmitReturn), and reject it from a
    /// dispatch block when the body throws.</summary>
    private void LowerFunctionBody(bool isAsync, Action lowerBody, AstNode node, BlockNode? asyncBody = null)
    {
        if (IsGeneratorFunctionLike(node))
        {
            LowerGeneratorBody(node, asyncBody ?? BodyBlockOf(node));
            return;
        }
        if (!isAsync)
        {
            lowerBody();
            return;
        }
        if (asyncBody is not null && _segmentedAsyncFns.Contains(node))
        {
            LowerSegmentedAsyncBody(node, asyncBody);
            return;
        }
        if (asyncBody is not null && _cfgAsyncFns.Contains(node))
        {
            LowerCfgAsyncBody(node, asyncBody);
            return;
        }
        string promiseSlot = NewSyntheticSlot("asyncPromise");
        string exceptionSlot = NewSyntheticSlot("asyncException");
        string handlerSlot = NewSyntheticSlot("asyncHandler");
        string? prevPromiseSlot = _asyncPromiseSlot;
        string? prevHandlerSlot = _asyncHandlerSlot;
        _asyncPromiseSlot = promiseSlot;
        _asyncHandlerSlot = handlerSlot;

        IrOperand promise = EmitFsSpecialCall("$promiseNew");
        _builder.Emit(new IrInstruction { Opcode = IrOpcode.StoreVariable, Name = promiseSlot, Left = promise });
        var catchBlock = _builder.NewBlock("async-catch");
        EmitPushHandlerCore(exceptionSlot, handlerSlot, catchBlock.Label);
        string? prevLabel = _builder.CurrentExceptionLabel;
        _builder.CurrentExceptionLabel = catchBlock.Label;
        lowerBody();
        _builder.CurrentExceptionLabel = prevLabel;
        if (!_builder.CurrentTerminated) EmitReturn(UndefinedOperand());

        _builder.Start(catchBlock);
        EmitPopHandler(handlerSlot);
        EmitFsSpecialCall("$promiseSettleReject",
            EmitLoadSlotOperand(promiseSlot), EmitLoadSlotOperand(exceptionSlot));
        _builder.Emit(new IrInstruction { Opcode = IrOpcode.Return, Left = EmitLoadSlotOperand(promiseSlot) });

        _asyncPromiseSlot = prevPromiseSlot;
        _asyncHandlerSlot = prevHandlerSlot;
    }

    private void SetupParameters(IReadOnlyList<ParameterNode> parameters)
    {
        foreach (ParameterNode parameter in parameters)
        {
            string slot;
            string paramName;
            if (parameter.Name is IdentifierNode id)
            {
                slot = SlotForPattern(id);
                paramName = id.Name;
            }
            else
            {
                slot = NewSyntheticSlot("param");
                paramName = slot;
            }
            _builder.Parameters.Add(new IrParameter(paramName, slot, SafeConvert(parameter.Type)));
            if (parameter.Name is not IdentifierNode)
                DestructureAssign(parameter.Name, IrOperand.Variable(slot));
        }
    }

    private RuntimeType? SafeConvert(TypeNode? type)
    {
        if (type is null) return null;
        try { return _converter.Convert(type); }
        catch (Exception ex) when (ex is InvalidOperationException or NotSupportedException) { return PrimitiveTypes.Any; }
    }

    // ---------- slots ----------

    private string SlotForDecl(SymbolDeclaration declaration)
    {
        if (_slots.TryGetValue(declaration, out string? existing)) return existing;
        // Purely name@offset: the same declaration site reached via different
        // SymbolDeclaration instances (e.g. a class also declared in its own
        // class scope) must map to the same heap cell (TR-037).
        string slot = $"{declaration.Name}@{declaration.Node.Token.Start}";
        // Exported slots of linked modules carry the module prefix so
        // cross-module env fields cannot collide (residual cleanup).
        if (_context.SlotRenames.TryGetValue(slot, out string? renamed)) slot = renamed;
        _slots[declaration] = slot;
        return slot;
    }

    private string SlotForPattern(IdentifierNode pattern) =>
        // Synthetic yield* delegate temps (CFG planner) live in named heap
        // fields so they persist across segments (residual cleanup).
        pattern.Name.StartsWith("delegate", StringComparison.Ordinal) ? "$" + pattern.Name
        : _declByNode.TryGetValue(pattern, out var declaration)
            ? SlotForDecl(declaration)
            : $"$anon@{pattern.Token.Start}";

    private string NewSyntheticSlot(string prefix) => $"${prefix}{_syntheticSlotCounter++}";

    private SymbolDeclaration ResolveDecl(IdentifierNode node) =>
        _scopes.TryResolve(node, out var declaration) && declaration is not null
            ? declaration
            : throw new IrLoweringException(node, $"Unresolved identifier '{node.Name}' cannot be lowered.");

    // ---------- emission helpers ----------

    private static IrOperand UndefinedOperand() => IrOperand.Literal(IrConstant.Undefined());
    private static IrOperand BoolOperand(bool value) => IrOperand.Literal(IrConstant.Boolean(value));

    private string EmitReturn(IrOperand? value)
    {
        IrOperand operand = value ?? UndefinedOperand();
        if (_genMode == GenSegmentMode.Sync)
        {
            // Generator segment return: hand a control object to the dispatcher.
            IrOperand control = EmitGenControl(1, operand, -1);
            _builder.Emit(new IrInstruction { Opcode = IrOpcode.Return, Left = control });
            return "";
        }
        if (_genMode == GenSegmentMode.Async)
        {
            // Async generator segment return: complete the pending next() promise.
            EmitGenSettle(operand, done: true, -1);
            if (_genHandlerSlot is not null) EmitPopHandler(_genHandlerSlot);
            _builder.Emit(new IrInstruction { Opcode = IrOpcode.Return, Left = UndefinedOperand() });
            return "";
        }
        if (_asyncPromiseSlot is not null && _asyncHandlerSlot is not null)
        {
            // Async functions resolve their promise (adopting returned promises)
            // and return the promise object itself (TR-034).
            EmitFsSpecialCall("$promiseSettleResolve", EmitLoadSlotOperand(_asyncPromiseSlot), operand);
            EmitPopHandler(_asyncHandlerSlot);
            _builder.Emit(new IrInstruction { Opcode = IrOpcode.Return, Left = EmitLoadSlotOperand(_asyncPromiseSlot) });
            return "";
        }
        _builder.Emit(new IrInstruction { Opcode = IrOpcode.Return, Left = operand });
        return "";
    }

    private IrOperand EmitLoadSlotOperand(string slot)
    {
        string result = _builder.NewRegister();
        _builder.Emit(new IrInstruction { Opcode = IrOpcode.LoadVariable, Result = result, Name = slot });
        return IrOperand.Register(result);
    }

    private IrOperand EmitConstantOperand(IrConstant constant)
    {
        string result = _builder.NewRegister();
        _builder.Emit(new IrInstruction { Opcode = IrOpcode.Constant, Result = result, Constant = constant });
        return IrOperand.Register(result);
    }

    private void EmitBranch(string target) =>
        _builder.Emit(new IrInstruction { Opcode = IrOpcode.Branch, TargetBlock = target });

    private void EmitConditionalBranch(IrOperand condition, string thenLabel, string elseLabel) =>
        _builder.Emit(new IrInstruction
        {
            Opcode = IrOpcode.ConditionalBranch,
            Left = condition,
            TargetBlock = thenLabel,
            ElseBlock = elseLabel,
        });

    // ---------- statements ----------

    private void LowerStatement(AstNode node)
    {
        switch (node)
        {
            case BlockNode block:
                foreach (AstNode statement in block.Statements) LowerStatement(statement);
                break;
            case EmptyStatementNode or DebuggerStatementNode:
                break;
            case VariableDeclarationNode declaration:
                foreach (VariableDeclaratorNode declarator in declaration.Declarations)
                    LowerDeclarator(declarator);
                break;
            case ExpressionStatementNode statement:
                LowerExpression(statement.Expression);
                break;
            case ReturnStatementNode returnStatement:
            {
                IrOperand operand = returnStatement.Argument is not null
                    ? LowerExpression(returnStatement.Argument) : UndefinedOperand();
                EmitThroughFinallys(() => EmitReturn(operand));
                break;
            }
            case ThrowStatementNode throwStatement:
            {
                IrOperand operand = LowerExpression(throwStatement.Argument);
                EmitThrowAbrupt(operand);
                break;
            }
            case IfStatementNode ifStatement:
            {
                IrOperand condition = LowerExpression(ifStatement.Condition);
                var thenBlock = _builder.NewBlock("then");
                var elseBlock = _builder.NewBlock("else");
                var endBlock = _builder.NewBlock("merge");
                EmitConditionalBranch(condition, thenBlock.Label, elseBlock.Label);
                _builder.Start(thenBlock);
                LowerStatement(ifStatement.ThenStatement);
                if (!_builder.CurrentTerminated) EmitBranch(endBlock.Label);
                _builder.Start(elseBlock);
                if (ifStatement.ElseStatement is not null) LowerStatement(ifStatement.ElseStatement);
                if (!_builder.CurrentTerminated) EmitBranch(endBlock.Label);
                _builder.Start(endBlock);
                break;
            }
            case WhileStatementNode or DoWhileStatementNode or ForStatementNode or ForOfStatementNode or ForInStatementNode:
                LowerLoop(node, label: null);
                break;
            case LabeledStatementNode labeled:
                if (labeled.Statement is WhileStatementNode or DoWhileStatementNode or ForStatementNode or ForOfStatementNode or ForInStatementNode)
                {
                    LowerLoop(labeled.Statement, labeled.Label);
                }
                else
                {
                    var endBlock = _builder.NewBlock("label-end");
                    _loops.Add(new LoopContext(labeled.Label, endBlock.Label, null));
                    LowerStatement(labeled.Statement);
                    _loops.RemoveAt(_loops.Count - 1);
                    if (!_builder.CurrentTerminated) EmitBranch(endBlock.Label);
                    _builder.Start(endBlock);
                }
                break;
            case BreakStatementNode breakStatement:
            {
                LoopContext context = FindLoopContext(breakStatement.Label, breakStatement);
                string target = context.BreakLabel;
                EmitThroughFinallys(() => EmitBranch(target));
                break;
            }
            case ContinueStatementNode continueStatement:
            {
                LoopContext context = FindLoopContext(continueStatement.Label, continueStatement, forContinue: true);
                string target = context.ContinueLabel!;
                EmitThroughFinallys(() => EmitBranch(target));
                break;
            }
            case SwitchStatementNode switchStatement:
                LowerSwitch(switchStatement);
                break;
            case TryStatementNode tryStatement:
                LowerTry(tryStatement);
                break;
            case FunctionDeclarationNode:
                break; // lowered as its own IrFunction by discovery
            case ClassDeclarationNode klass:
                LowerClassStatement(klass, klass.Name);
                break;
            case InterfaceDeclarationNode or TypeAliasDeclarationNode:
                break; // types are erased
            case EnumDeclarationNode enumDecl:
            {
                if (_declByNode.TryGetValue(enumDecl, out var enumDeclaration))
                {
                    _builder.Emit(new IrInstruction
                    {
                        Opcode = IrOpcode.DeclareVariable,
                        Name = SlotForDecl(enumDeclaration),
                    });
                }
                foreach (EnumMemberNode member in enumDecl.Members)
                    if (member.Initializer is not null) LowerExpression(member.Initializer);
                break;
            }
            case NamespaceDeclarationNode ns:
                foreach (AstNode statement in ns.Body.Statements) LowerStatement(statement);
                break;
            case ImportDeclarationNode:
                break; // bindings resolved by the module linker (later stage)
            case ExportNamedDeclarationNode exportNamed:
                if (exportNamed.Declaration is not null) LowerStatement(exportNamed.Declaration);
                break;
            case ExportDefaultDeclarationNode exportDefault:
                if (exportDefault.Declaration is not null) LowerStatement(exportDefault.Declaration);
                else if (exportDefault.Expression is not null) LowerExpression(exportDefault.Expression);
                break;
            case ExportAllDeclarationNode:
                break;
            default:
                throw new IrLoweringException(node, $"Unsupported statement kind {node.Kind} for IR lowering.");
        }
    }

    private void EmitPushHandler(TryContextState ctx, string dispatchLabel, string handlerSlot) =>
        EmitPushHandlerCore(ctx.ExceptionSlot, handlerSlot, dispatchLabel);

    private void EmitPushHandlerCore(string exceptionSlot, string handlerSlot, string dispatchLabel)
    {
        _builder.Emit(new IrInstruction
        {
            Opcode = IrOpcode.PushExceptionHandler,
            Name = handlerSlot,
            TargetBlock = dispatchLabel,
            Left = IrOperand.Variable(exceptionSlot),
        });
    }

    private void EmitPopHandler(string handlerSlot)
    {
        _builder.Emit(new IrInstruction { Opcode = IrOpcode.PopExceptionHandler, Name = handlerSlot });
    }

    /// <summary>
    /// Proper try/catch/finally lowering: try-body blocks carry an exception
    /// edge to a dispatch block; the finally block is inlined on every exit
    /// path (normal, return/break/continue through <see cref="EmitThroughFinallys"/>,
    /// explicit throw through <see cref="EmitThrowAbrupt"/>, and catch
    /// completion), and catch-body exceptions route through a
    /// finally-then-rethrow dispatch block.
    /// </summary>
    private void LowerTry(TryStatementNode node)
    {
        string? prevExceptionLabel = _builder.CurrentExceptionLabel;
        var afterBlock = _builder.NewBlock("try-after");
        var dispatchBlock = _builder.NewBlock("try-dispatch");
        var ctx = new TryContextState
        {
            ExceptionSlot = NewSyntheticSlot("exception"),
            DispatchLabel = dispatchBlock.Label,
            FinallyBlock = node.FinallyBlock,
            HasCatch = node.Catch is not null,
            OuterExceptionLabel = prevExceptionLabel,
            HandlerSlot = NewSyntheticSlot("handler"),
            CatchHandlerSlot = node.Catch is not null && node.FinallyBlock is not null
                ? NewSyntheticSlot("handler") : null,
        };

        _builder.CurrentExceptionLabel = dispatchBlock.Label;
        _builder.Current.ExceptionLabel = dispatchBlock.Label;
        _tryStack.Add(ctx);
        EmitPushHandler(ctx, dispatchBlock.Label, ctx.HandlerSlot);
        LowerStatement(node.Block);

        // Normal completion runs finally (this try popped while it lowers), then leaves.
        if (!_builder.CurrentTerminated)
        {
            if (node.FinallyBlock is not null)
            {
                _tryStack.Remove(ctx);
                EmitPopHandler(ctx.HandlerSlot);
                _builder.CurrentExceptionLabel = prevExceptionLabel;
                LowerStatement(node.FinallyBlock);
                _tryStack.Add(ctx);
                _builder.CurrentExceptionLabel = dispatchBlock.Label;
            }
            else EmitPopHandler(ctx.HandlerSlot);
            if (!_builder.CurrentTerminated) EmitBranch(afterBlock.Label);
        }

        // Exception dispatch: implicit exceptions (block edges) and explicit
        // throws (EmitThrowAbrupt stores into the exception slot and branches here).
        // The try record is consumed on entry to dispatch.
        _builder.Start(dispatchBlock);
        EmitPopHandler(ctx.HandlerSlot);
        BlockBuilder? catchDispatch = node.Catch is not null && node.FinallyBlock is not null
            ? _builder.NewBlock("catch-dispatch")
            : null;
        _builder.CurrentExceptionLabel = catchDispatch?.Label ?? prevExceptionLabel;
        if (node.Catch is not null)
        {
            // Catch-body exceptions route to catch-dispatch (finally + rethrow) when a finally exists.
            if (ctx.CatchHandlerSlot is not null)
                EmitPushHandler(ctx, catchDispatch!.Label, ctx.CatchHandlerSlot);
            string excReg = _builder.NewRegister();
            _builder.Emit(new IrInstruction { Opcode = IrOpcode.LoadVariable, Result = excReg, Name = ctx.ExceptionSlot });
            if (node.Catch.Parameter is not null)
                DestructureAssign(node.Catch.Parameter.Name, IrOperand.Register(excReg));
            LowerStatement(node.Catch.Body);
            if (!_builder.CurrentTerminated)
            {
                _tryStack.Remove(ctx);
                _builder.CurrentExceptionLabel = prevExceptionLabel;
                if (node.FinallyBlock is not null)
                {
                    if (ctx.CatchHandlerSlot is not null) EmitPopHandler(ctx.CatchHandlerSlot);
                    LowerStatement(node.FinallyBlock);
                }
                _tryStack.Add(ctx);
                if (!_builder.CurrentTerminated) EmitBranch(afterBlock.Label);
            }
        }
        else
        {
            _tryStack.Remove(ctx);
            _builder.CurrentExceptionLabel = prevExceptionLabel;
            if (node.FinallyBlock is not null) LowerStatement(node.FinallyBlock);
            if (!_builder.CurrentTerminated)
            {
                string excReg = _builder.NewRegister();
                _builder.Emit(new IrInstruction { Opcode = IrOpcode.LoadVariable, Result = excReg, Name = ctx.ExceptionSlot });
                EmitThrowAbrupt(IrOperand.Register(excReg));
            }
        }

        if (catchDispatch is not null)
        {
            _builder.Start(catchDispatch);
            EmitPopHandler(ctx.CatchHandlerSlot!);
            _tryStack.Remove(ctx);
            _builder.CurrentExceptionLabel = prevExceptionLabel;
            LowerStatement(node.FinallyBlock!);
            if (!_builder.CurrentTerminated)
            {
                string excReg = _builder.NewRegister();
                _builder.Emit(new IrInstruction { Opcode = IrOpcode.LoadVariable, Result = excReg, Name = ctx.ExceptionSlot });
                EmitThrowAbrupt(IrOperand.Register(excReg));
            }
        }

        _tryStack.Remove(ctx);
        _builder.Start(afterBlock);
        _builder.CurrentExceptionLabel = prevExceptionLabel;
    }

    /// <summary>Run enclosing finally blocks (innermost first, each popped while
    /// it lowers so its own abrupt paths are not re-intercepted by itself),
    /// then emit the abrupt action. The try stack is restored afterwards so
    /// lexically-following code still lowers under the same try contexts.</summary>
    private void EmitThroughFinallys(Action emitAbrupt)
    {
        if (_tryStack.All(c => c.FinallyBlock is null))
        {
            emitAbrupt();
            return;
        }
        var saved = _tryStack.ToList();
        string? savedLabel = _builder.CurrentExceptionLabel;
        while (_tryStack.Any(c => c.FinallyBlock is not null))
        {
            int index = _tryStack.FindLastIndex(c => c.FinallyBlock is not null);
            TryContextState ctx = _tryStack[index];
            _tryStack.RemoveRange(index, _tryStack.Count - index);
            EmitPopHandler(ctx.HandlerSlot);
            _builder.CurrentExceptionLabel = ctx.OuterExceptionLabel;
            LowerStatement(ctx.FinallyBlock!);
        }
        emitAbrupt();
        _tryStack.Clear();
        _tryStack.AddRange(saved);
        _builder.CurrentExceptionLabel = savedLabel;
    }

    /// <summary>Route an explicit throw: innermost catch receives it (slot +
    /// branch to dispatch); finally-only layers run their finally and keep
    /// propagating; with no handler left, emit a Throw terminator.</summary>
    private void EmitThrowAbrupt(IrOperand operand)
    {
        var saved = _tryStack.ToList();
        string? savedLabel = _builder.CurrentExceptionLabel;
        while (_tryStack.Count > 0)
        {
            TryContextState ctx = _tryStack[^1];
            if (ctx.HasCatch)
            {
                _builder.Emit(new IrInstruction
                {
                    Opcode = IrOpcode.StoreVariable, Name = ctx.ExceptionSlot, Left = operand,
                });
                EmitBranch(ctx.DispatchLabel);
                Restore();
                return;
            }
            _tryStack.RemoveAt(_tryStack.Count - 1);
            if (ctx.FinallyBlock is not null)
            {
                EmitPopHandler(ctx.HandlerSlot);
                _builder.CurrentExceptionLabel = ctx.OuterExceptionLabel;
                LowerStatement(ctx.FinallyBlock);
            }
        }
        _builder.Emit(new IrInstruction { Opcode = IrOpcode.Throw, Left = operand });
        Restore();

        void Restore()
        {
            _tryStack.Clear();
            _tryStack.AddRange(saved);
            _builder.CurrentExceptionLabel = savedLabel;
        }
    }

    /// <summary>Resolve an identifier to its class-like target (class declaration,
    /// class expression variable, or function-as-constructor declaration):
    /// (proto cell slot name, ctor function name, class/function node) (TR-037).</summary>
    private (string SlotName, string CtorName, AstNode ClassNode)? ResolveClassLikeNode(IdentifierNode id)
    {
        if (!_scopes.TryResolve(id, out var declaration) || declaration is null) return null;
        AstNode node = declaration.Node;
        for (int hops = 0; hops < 8; hops++)
        {
            if (node is ClassDeclarationNode classDecl
                && _context.FunctionNames.TryGetValue(classDecl, out string? ctorName))
                return (SlotForDecl(declaration), ctorName, classDecl);
            if (node is FunctionDeclarationNode fnDecl
                && _syntheticProtoFieldByNode.TryGetValue(fnDecl, out string? fnField)
                && _context.FunctionNames.TryGetValue(fnDecl, out string? fnCtorName))
                return (fnField, fnCtorName, fnDecl);
            if (node is IdentifierNode pattern
                && _varInitializerByPattern.TryGetValue(pattern, out var initializer))
            {
                if (initializer is ClassExpressionNode classExpr
                    && _syntheticProtoFieldByNode.TryGetValue(classExpr, out string? exprField)
                    && _context.FunctionNames.TryGetValue(classExpr, out string? exprCtorName))
                    return (exprField, exprCtorName, classExpr);
                if (initializer is IdentifierNode innerId
                    && _scopes.TryResolve(innerId, out var innerDecl) && innerDecl is not null)
                {
                    declaration = innerDecl;
                    node = innerDecl.Node;
                    continue;
                }
            }
            return null;
        }
        return null;
    }

    /// <summary>Allocate a prototype object for a class-like node: plain methods
    /// stored as dynamic entries on an initially field-less object (TR-037).</summary>
    private IrOperand EmitPrototypeObject(AstNode classNode, string name, string? slotNameForMap)
    {
        string protoReg = _builder.NewRegister();
        _builder.Emit(new IrInstruction
        {
            Opcode = IrOpcode.AllocateObject, Result = protoReg, FieldNames = [],
            ObjectTypeName = name, Name = slotNameForMap,
        });
        var proto = IrOperand.Register(protoReg);
        foreach (AstNode member in ClassMembersOf(classNode))
        {
            if (member is not MethodDefinitionNode method) continue;
            if (method.Modifiers.Contains(TokenKind.KeywordStatic)) continue;
            string fullName = _context.FunctionNames.GetValueOrDefault(member, $"{name}.{method.Name}");
            string key = MangleFieldName(classNode, method.Name);
            if (method.Accessor is TokenKind.KeywordGet or TokenKind.KeywordSet)
            {
                // Accessor wrapper {code, env, tag=5 getter / 6 setter}: the
                // member-access emitters recognise the tag and invoke it
                // instead of returning/storing the value (TR-040).
                bool isGet = method.Accessor == TokenKind.KeywordGet;
                string wrapReg = _builder.NewRegister();
                _builder.Emit(new IrInstruction
                {
                    Opcode = IrOpcode.AllocateObject, Result = wrapReg, FieldNames = ["code", "env", "tag"],
                });
                var wrap = IrOperand.Register(wrapReg);
                _builder.Emit(new IrInstruction { Opcode = IrOpcode.StoreMember, Left = wrap, Right = IrOperand.Function(fullName), Name = "code" });
                _builder.Emit(new IrInstruction { Opcode = IrOpcode.StoreMember, Left = wrap, Right = EmitLoadSlotOperand("$envSelf"), Name = "env" });
                _builder.Emit(new IrInstruction { Opcode = IrOpcode.StoreMember, Left = wrap, Right = EmitConstantOperand(IrConstant.Numeric(isGet ? "5" : "6")), Name = "tag" });
                _builder.Emit(new IrInstruction
                {
                    Opcode = IrOpcode.StoreMember, Left = proto, Right = wrap,
                    Name = isGet ? key : key + "$setter",
                });
                continue;
            }
            // Methods are stored as closures capturing the defining
            // environment, so nested-class methods see their defining
            // scope's cells rather than the caller's (residual cleanup).
            IrOperand methodValue = _needsClosures
                ? EmitClosureValue(IrOperand.Function(fullName))
                : IrOperand.Function(fullName);
            _builder.Emit(new IrInstruction
            {
                Opcode = IrOpcode.StoreMember, Left = proto,
                Right = methodValue, Name = key,
            });
        }
        // Prototype chain to the base class prototype (TR-040 extends).
        if (BaseInfoOf(classNode) is { } baseInfo)
        {
            IrOperand baseProto = EmitProtoOfCall(baseInfo.SlotName);
            string result = _builder.NewRegister();
            _builder.Emit(new IrInstruction
            {
                Opcode = IrOpcode.Call, Result = result, Left = IrOperand.Function("$protoSet"),
                Arguments = [new IrArgument(proto), new IrArgument(baseProto)],
            });
        }
        EmitStaticFieldDefinitions(classNode);
        return proto;
    }

    /// <summary>Static-context `this` value: the class's static fields
    /// object when the class declares static fields (so `this.y` and `C.y`
    /// agree), else the materialized constructor object.</summary>
    private IrOperand EmitStaticThisValue(AstNode classNode, string? name)
    {
        if (_staticFieldsByClass.TryGetValue(classNode, out var info))
            return EmitLoadSlotOperand(info.Slot);
        if (name is not null && _declByNode.TryGetValue(classNode, out var declaration))
            return LowerIdentifierFromDecl(declaration);
        var codeOperand = IrOperand.Function(_context.FunctionNames.GetValueOrDefault(classNode, "$unknown"));
        return _needsClosures ? EmitClosureValue(codeOperand) : codeOperand;
    }

    /// <summary>Lower a static block / static field initializer with `this`
    /// bound to the class (JS semantics), restoring the enclosing receiver
    /// afterwards. Arrow depth resets so `this` inside the block means the
    /// class binding, not an enclosing arrow's capture.</summary>
    private void LowerWithStaticThis(AstNode classNode, string? name, Action lower)
    {
        IrOperand saved = EmitLoadSlotOperand("$this");
        EmitBindThisSlot(EmitStaticThisValue(classNode, name));
        int savedDepth = _arrowDepth;
        _arrowDepth = 0;
        try { lower(); }
        finally { _arrowDepth = savedDepth; }
        _builder.Emit(new IrInstruction { Opcode = IrOpcode.StoreVariable, Name = "$this", Left = saved });
    }

    private void EmitBindThisSlot(IrOperand value)
    {
        _builder.Emit(new IrInstruction { Opcode = IrOpcode.StoreVariable, Name = "$this", Left = value });
    }

    /// <summary>Static field storage (TR-040): one object per class in a
    /// synthetic env cell, initializers evaluated at class definition.</summary>
    private void EmitStaticFieldDefinitions(AstNode classNode)
    {
        if (!_staticFieldsByClass.TryGetValue(classNode, out var info)) return;
        string reg = _builder.NewRegister();
        _builder.Emit(new IrInstruction { Opcode = IrOpcode.AllocateObject, Result = reg, FieldNames = [] });
        _builder.Emit(new IrInstruction { Opcode = IrOpcode.StoreVariable, Name = info.Slot, Left = IrOperand.Register(reg) });
        foreach (AstNode member in ClassMembersOf(classNode))
        {
            if (member is PropertyDefinitionNode prop && prop.Modifiers.Contains(TokenKind.KeywordStatic))
            {
                IrOperand? init = null;
                if (prop.Initializer is not null)
                    LowerWithStaticThis(classNode, null, () => init = LowerExpression(prop.Initializer));
                _builder.Emit(new IrInstruction
                {
                    Opcode = IrOpcode.StoreMember, Left = IrOperand.Register(reg), Right = init ?? UndefinedOperand(),
                    Name = MangleFieldName(classNode, prop.Name),
                });
            }
        }
    }

    /// <summary>#private access gate (TR-040): inside the declaring class the
    /// name mangles to its class-unique form; anywhere else it is rejected at
    /// lowering time, matching the SyntaxError behaviour.</summary>
    private string RequirePrivateAccess(AstNode node, string prop)
    {
        if (_currentClass is null
            || !_privateNamesByClass.TryGetValue(_currentClass, out var names)
            || !names.Contains(prop))
            throw new IrLoweringException(node,
                $"Private member '{prop}' is only accessible inside its declaring class (TR-040).");
        return MangleFieldName(_currentClass, prop);
    }

    private void LowerClassStatement(AstNode classNode, string? name)
    {
        var members = classNode is ClassDeclarationNode c ? c.Members : ((ClassExpressionNode)classNode).Members;
        if (name is not null
            && _declByNode.TryGetValue(classNode, out var declaration)
            && _context.FunctionNames.TryGetValue(classNode, out string? ctorName))
        {
            // Prototype object published into the class cell; constructor
            // references still resolve via the Function operand.
            IrOperand proto = EmitPrototypeObject(classNode, name, SlotForDecl(declaration));
            _builder.Emit(new IrInstruction
            {
                Opcode = IrOpcode.StoreVariable,
                Name = SlotForDecl(declaration),
                Left = proto,
            });
        }
        foreach (AstNode member in members)
            if (member is StaticBlockNode staticBlock)
                LowerWithStaticThis(classNode, name, () => LowerStatement(staticBlock.Body));
    }

    private LoopContext FindLoopContext(string? label, AstNode node, bool forContinue = false)
    {
        for (int i = _loops.Count - 1; i >= 0; i--)
        {
            LoopContext context = _loops[i];
            if (label is not null && context.Label != label) continue;
            if (forContinue && context.ContinueLabel is null) continue;
            return context;
        }
        throw new IrLoweringException(node,
            forContinue ? "continue outside a loop (or to a non-loop label)" : "break outside a loop/switch (or unknown label)");
    }

    private void LowerLoop(AstNode node, string? label)
    {
        switch (node)
        {
            case WhileStatementNode whileStatement:
            {
                var condBlock = _builder.NewBlock("while-cond");
                var bodyBlock = _builder.NewBlock("while-body");
                var endBlock = _builder.NewBlock("while-end");
                EmitBranch(condBlock.Label);
                _builder.Start(condBlock);
                IrOperand condition = LowerExpression(whileStatement.Condition);
                EmitConditionalBranch(condition, bodyBlock.Label, endBlock.Label);
                _builder.Start(bodyBlock);
                _loops.Add(new LoopContext(label, endBlock.Label, condBlock.Label));
                LowerStatement(whileStatement.Body);
                _loops.RemoveAt(_loops.Count - 1);
                if (!_builder.CurrentTerminated) EmitBranch(condBlock.Label);
                _builder.Start(endBlock);
                break;
            }
            case DoWhileStatementNode doWhile:
            {
                var bodyBlock = _builder.NewBlock("do-body");
                var condBlock = _builder.NewBlock("do-cond");
                var endBlock = _builder.NewBlock("do-end");
                EmitBranch(bodyBlock.Label);
                _builder.Start(bodyBlock);
                _loops.Add(new LoopContext(label, endBlock.Label, condBlock.Label));
                LowerStatement(doWhile.Body);
                _loops.RemoveAt(_loops.Count - 1);
                if (!_builder.CurrentTerminated) EmitBranch(condBlock.Label);
                _builder.Start(condBlock);
                IrOperand condition = LowerExpression(doWhile.Condition);
                EmitConditionalBranch(condition, bodyBlock.Label, endBlock.Label);
                _builder.Start(endBlock);
                break;
            }
            case ForStatementNode forStatement:
            {
                if (forStatement.Initializer is VariableDeclarationNode init
                    && init.Declarations.Count > 0)
                    LowerStatement(init);
                else if (forStatement.Initializer is not null)
                    LowerExpression(forStatement.Initializer);

                var condBlock = _builder.NewBlock("for-cond");
                var bodyBlock = _builder.NewBlock("for-body");
                var incrBlock = _builder.NewBlock("for-incr");
                var endBlock = _builder.NewBlock("for-end");
                EmitBranch(condBlock.Label);
                _builder.Start(condBlock);
                IrOperand condition = forStatement.Condition is not null
                    ? LowerExpression(forStatement.Condition)
                    : EmitConstantOperand(IrConstant.Boolean(true));
                EmitConditionalBranch(condition, bodyBlock.Label, endBlock.Label);
                _builder.Start(bodyBlock);
                _loops.Add(new LoopContext(label, endBlock.Label, incrBlock.Label));
                LowerStatement(forStatement.Body);
                _loops.RemoveAt(_loops.Count - 1);
                if (!_builder.CurrentTerminated) EmitBranch(incrBlock.Label);
                _builder.Start(incrBlock);
                if (forStatement.Increment is not null) LowerExpression(forStatement.Increment);
                if (!_builder.CurrentTerminated) EmitBranch(condBlock.Label);
                _builder.Start(endBlock);
                break;
            }
            case ForOfStatementNode forOf:
                LowerForEach(forOf.Left, forOf.Right, forOf.Body, label, isForOf: true, isAwait: forOf.IsAwait);
                break;
            case ForInStatementNode forIn:
                // For-in iterates Object.keys (residual cleanup): the
                // synthetic $objectKeys callee routes to $nodeObjectKeys.
                LowerForEach(forIn.Left,
                    new CallExpressionNode(forIn.Token,
                        new MemberExpressionNode(forIn.Token, new IdentifierNode(forIn.Token, "$objectKeys"), "keys", null, false, false),
                        [forIn.Right], [], false),
                    forIn.Body, label);
                break;
            default:
                throw new IrLoweringException(node, $"Unsupported loop kind {node.Kind}.");
        }
    }

    private void LowerForEach(AstNode left, AstNode right, AstNode body, string? label, bool isForOf = false, bool isAwait = false)
    {
        IrOperand iterable = LowerExpression(right);
        if (isForOf && IsGeneratorIterable(right))
        {
            LowerGeneratorForEach(left, iterable, body, label, isAwait);
            return;
        }
        string counterSlot = NewSyntheticSlot("iter");
        _builder.Emit(new IrInstruction
        {
            Opcode = IrOpcode.StoreVariable,
            Name = counterSlot,
            Left = EmitConstantOperand(IrConstant.Numeric("0")),
        });

        var condBlock = _builder.NewBlock("each-cond");
        var bodyBlock = _builder.NewBlock("each-body");
        var incrBlock = _builder.NewBlock("each-incr");
        var endBlock = _builder.NewBlock("each-end");
        EmitBranch(condBlock.Label);

        _builder.Start(condBlock);
        string indexRegister = _builder.NewRegister();
        _builder.Emit(new IrInstruction { Opcode = IrOpcode.LoadVariable, Result = indexRegister, Name = counterSlot });
        string lengthRegister = _builder.NewRegister();
        _builder.Emit(new IrInstruction
        {
            Opcode = IrOpcode.Unary, Result = lengthRegister, Left = iterable, Name = "length",
        });
        string compareRegister = _builder.NewRegister();
        _builder.Emit(new IrInstruction
        {
            Opcode = IrOpcode.Binary, Result = compareRegister,
            Left = IrOperand.Register(indexRegister), Right = IrOperand.Register(lengthRegister),
            Operator = TokenKind.LessThan,
        });
        EmitConditionalBranch(IrOperand.Register(compareRegister), bodyBlock.Label, endBlock.Label);

        _builder.Start(bodyBlock);
        _loops.Add(new LoopContext(label, endBlock.Label, incrBlock.Label));
        string elementRegister = _builder.NewRegister();
        // For-of elements (TR-039): strings yield 1-char strings, arrays their
        // element; the index travels as the sole argument.
        _builder.Emit(new IrInstruction
        {
            Opcode = IrOpcode.Unary, Result = elementRegister,
            Left = iterable, Name = "element",
            Arguments = [new IrArgument(IrOperand.Register(indexRegister))],
        });
        AssignToTarget(left, IrOperand.Register(elementRegister));
        LowerStatement(body);
        _loops.RemoveAt(_loops.Count - 1);
        if (!_builder.CurrentTerminated) EmitBranch(incrBlock.Label);

        _builder.Start(incrBlock);
        string currentRegister = _builder.NewRegister();
        _builder.Emit(new IrInstruction { Opcode = IrOpcode.LoadVariable, Result = currentRegister, Name = counterSlot });
        string nextRegister = _builder.NewRegister();
        _builder.Emit(new IrInstruction
        {
            Opcode = IrOpcode.Binary, Result = nextRegister,
            Left = IrOperand.Register(currentRegister),
            Right = EmitConstantOperand(IrConstant.Numeric("1")),
            Operator = TokenKind.Plus,
        });
        _builder.Emit(new IrInstruction
        {
            Opcode = IrOpcode.StoreVariable, Name = counterSlot, Left = IrOperand.Register(nextRegister),
        });
        if (!_builder.CurrentTerminated) EmitBranch(condBlock.Label);
        _builder.Start(endBlock);
    }

    /// <summary>Generator for-of (TR-041): drive the iterator protocol —
    /// repeatedly call next() (awaiting its result for async generators)
    /// until done. Detected statically (generator call or variable bound to
    /// one); other iterables keep the indexed loop above.</summary>
    private void LowerGeneratorForEach(AstNode left, IrOperand iterable, AstNode body, string? label, bool isAwait)
    {
        string resultSlot = NewSyntheticSlot("iterResult");
        _builder.Emit(new IrInstruction { Opcode = IrOpcode.StoreVariable, Name = resultSlot, Left = UndefinedOperand() });
        var condBlock = _builder.NewBlock("gen-each-cond");
        var bodyBlock = _builder.NewBlock("gen-each-body");
        var endBlock = _builder.NewBlock("gen-each-end");
        EmitBranch(condBlock.Label);

        _builder.Start(condBlock);
        string nextRegister = _builder.NewRegister();
        _builder.Emit(new IrInstruction
        {
            Opcode = IrOpcode.Call, Result = nextRegister, Left = iterable,
            MethodName = "next", Arguments = [],
        });
        IrOperand resultOperand = IrOperand.Register(nextRegister);
        if (isAwait)
        {
            string awaitedRegister = _builder.NewRegister();
            _builder.Emit(new IrInstruction
            {
                Opcode = IrOpcode.Unary, Result = awaitedRegister, Left = resultOperand, Name = "await",
            });
            resultOperand = IrOperand.Register(awaitedRegister);
        }
        _builder.Emit(new IrInstruction { Opcode = IrOpcode.StoreVariable, Name = resultSlot, Left = resultOperand });
        string doneRegister = _builder.NewRegister();
        _builder.Emit(new IrInstruction
        {
            Opcode = IrOpcode.LoadMember, Result = doneRegister,
            Left = EmitLoadSlotOperand(resultSlot), Name = "done",
        });
        EmitConditionalBranch(IrOperand.Register(doneRegister), endBlock.Label, bodyBlock.Label);

        _builder.Start(bodyBlock);
        _loops.Add(new LoopContext(label, endBlock.Label, condBlock.Label));
        string valueRegister = _builder.NewRegister();
        _builder.Emit(new IrInstruction
        {
            Opcode = IrOpcode.LoadMember, Result = valueRegister,
            Left = EmitLoadSlotOperand(resultSlot), Name = "value",
        });
        AssignToTarget(left, IrOperand.Register(valueRegister));
        LowerStatement(body);
        _loops.RemoveAt(_loops.Count - 1);
        if (!_builder.CurrentTerminated) EmitBranch(condBlock.Label);
        _builder.Start(endBlock);
    }

    /// <summary>True when the expression statically denotes a generator
    /// object: a call to a generator function/method, or a variable whose
    /// initializer does (TR-041).</summary>
    private bool IsGeneratorIterable(AstNode expr) =>
        IsGeneratorIterable(expr, new HashSet<AstNode>(ReferenceEqualityComparer.Instance));

    private bool IsGeneratorIterable(AstNode expr, HashSet<AstNode> seen) => expr switch
    {
        AsExpressionNode ase => IsGeneratorIterable(ase.Expression, seen),
        NonNullExpressionNode nn => IsGeneratorIterable(nn.Expression, seen),
        CallExpressionNode call => IsGeneratorCallee(call.Callee, seen),
        IdentifierNode id => _scopes.TryResolve(id, out var decl) && decl is not null
            && _varInitializerByPattern.TryGetValue(decl.Node, out var init) && seen.Add(decl.Node)
            && IsGeneratorIterable(init, seen),
        _ => false,
    };

    private bool IsGeneratorCallee(AstNode callee, HashSet<AstNode> seen)
    {
        switch (callee)
        {
            case FunctionExpressionNode fe:
                return fe.IsGenerator;
            case IdentifierNode id:
            {
                if (!_scopes.TryResolve(id, out var decl) || decl is null) return false;
                if (IsGeneratorFunctionLike(decl.Node)) return true;
                return _varInitializerByPattern.TryGetValue(decl.Node, out var init) && seen.Add(decl.Node)
                    && IsGeneratorCallee(init, seen);
            }
            case MemberExpressionNode { IsComputed: false } member when member.PropertyName is { } name:
            {
                AstNode? classNode = member.Object switch
                {
                    IdentifierNode oid when ResolveClassLikeNode(oid) is { } info => info.ClassNode,
                    NewExpressionNode nw when nw.Callee is IdentifierNode nid && ResolveClassLikeNode(nid) is { } info2 => info2.ClassNode,
                    _ => null,
                };
                return classNode is not null && ClassMembersOf(classNode).OfType<MethodDefinitionNode>()
                    .Any(m => m.Name == name && m.IsGenerator);
            }
            default:
                return false;
        }
    }

    private void LowerSwitch(SwitchStatementNode switchStatement)
    {
        IrOperand discriminant = LowerExpression(switchStatement.Discriminant);
        var endBlock = _builder.NewBlock("switch-end");
        var bodyBlocks = switchStatement.Cases.Select(_ => _builder.NewBlock("case-body")).ToArray();
        var testBlocks = switchStatement.Cases.Select(_ => _builder.NewBlock("case-test")).ToArray();
        if (testBlocks.Length > 0) EmitBranch(testBlocks[0].Label);

        for (int i = 0; i < switchStatement.Cases.Count; i++)
        {
            SwitchCaseNode switchCase = switchStatement.Cases[i];
            string nextTest = i + 1 < testBlocks.Length ? testBlocks[i + 1].Label : endBlock.Label;
            _builder.Start(testBlocks[i]);
            if (switchCase.Test is not null)
            {
                IrOperand testValue = LowerExpression(switchCase.Test);
                string compareRegister = _builder.NewRegister();
                _builder.Emit(new IrInstruction
                {
                    Opcode = IrOpcode.Binary, Result = compareRegister,
                    Left = discriminant, Right = testValue, Operator = TokenKind.StrictEquals,
                });
                EmitConditionalBranch(IrOperand.Register(compareRegister), bodyBlocks[i].Label, nextTest);
            }
            else EmitBranch(bodyBlocks[i].Label);
        }
        if (testBlocks.Length == 0) EmitBranch(endBlock.Label);

        for (int i = 0; i < switchStatement.Cases.Count; i++)
        {
            _builder.Start(bodyBlocks[i]);
            _loops.Add(new LoopContext(null, endBlock.Label, null));
            foreach (AstNode statement in switchStatement.Cases[i].Statements) LowerStatement(statement);
            _loops.RemoveAt(_loops.Count - 1);
            if (!_builder.CurrentTerminated)
                EmitBranch(i + 1 < bodyBlocks.Length ? bodyBlocks[i + 1].Label : endBlock.Label);
        }
        _builder.Start(endBlock);
    }

    private void LowerDeclarator(VariableDeclaratorNode declarator)
    {
        if (declarator.Name is IdentifierNode)
        {
            string slot = SlotForPattern((IdentifierNode)declarator.Name);
            // Typed declaration (residual cleanup): carries the annotation so
            // heap-cell loads of globals keep their numeric class instead of
            // falling back to Unknown (which misreads float bits as pointers).
            if (declarator.Type is not null)
                _builder.Emit(new IrInstruction { Opcode = IrOpcode.DeclareVariable, Name = slot, Type = SafeConvert(declarator.Type) });
            if (declarator.Initializer is not null)
            {
                IrOperand value = LowerExpression(declarator.Initializer);
                _builder.Emit(new IrInstruction { Opcode = IrOpcode.StoreVariable, Name = slot, Left = value });
            }
            else if (declarator.Type is null)
            {
                _builder.Emit(new IrInstruction { Opcode = IrOpcode.DeclareVariable, Name = slot });
            }
            return;
        }
        IrOperand source = declarator.Initializer is not null
            ? LowerExpression(declarator.Initializer)
            : UndefinedOperand();
        DestructureAssign(declarator.Name, source);
    }

    private void DestructureAssign(AstNode pattern, IrOperand source)
    {
        switch (pattern)
        {
            case IdentifierNode:
                _builder.Emit(new IrInstruction
                {
                    Opcode = IrOpcode.StoreVariable,
                    Name = SlotForPattern((IdentifierNode)pattern),
                    Left = source,
                });
                break;
            case ObjectPatternNode objectPattern:
            {
                // Object rest: a fresh object copied from the source with every
                // bound key deleted (computed keys evaluated exactly once, above).
                var excludedNames = new List<string>();
                var excludedKeys = new List<IrOperand>();
                RestElementNode? restElement = null;
                foreach (AstNode property in objectPattern.Properties)
                {
                    switch (property)
                    {
                        case BindingPropertyNode binding:
                        {
                            IrOperand value;
                            if (binding.Key is not null)
                            {
                                IrOperand key = LowerExpression(binding.Key);
                                excludedKeys.Add(key);
                                string result = _builder.NewRegister();
                                _builder.Emit(new IrInstruction
                                {
                                    Opcode = IrOpcode.LoadIndex, Result = result, Left = source, Right = key,
                                });
                                value = IrOperand.Register(result);
                            }
                            else
                            {
                                excludedNames.Add(binding.KeyName);
                                string result = _builder.NewRegister();
                                _builder.Emit(new IrInstruction
                                {
                                    Opcode = IrOpcode.LoadMember, Result = result, Left = source, Name = binding.KeyName,
                                });
                                value = IrOperand.Register(result);
                            }
                            if (binding.Initializer is not null)
                                value = LowerWithDefault(value, binding.Initializer);
                            DestructureAssign(binding.Value, value);
                            break;
                        }
                        case RestElementNode rest:
                            restElement = rest;
                            break;
                    }
                }
                if (restElement is not null)
                {
                    string restRegister = _builder.NewRegister();
                    _builder.Emit(new IrInstruction { Opcode = IrOpcode.AllocateObject, Result = restRegister });
                    var restOperand = IrOperand.Register(restRegister);
                    _builder.Emit(new IrInstruction
                    {
                        Opcode = IrOpcode.AssignSpread, Left = restOperand, Right = source,
                    });
                    foreach (string excluded in excludedNames)
                        _builder.Emit(new IrInstruction { Opcode = IrOpcode.DeleteMember, Left = restOperand, Name = excluded });
                    foreach (IrOperand excludedKey in excludedKeys)
                        _builder.Emit(new IrInstruction { Opcode = IrOpcode.DeleteMember, Left = restOperand, Right = excludedKey });
                    DestructureAssign(restElement.Argument, restOperand);
                }
                break;
            }
            case ArrayPatternNode arrayPattern:
                for (int i = 0; i < arrayPattern.Elements.Count; i++)
                {
                    AstNode? element = arrayPattern.Elements[i];
                    if (element is null) continue;
                    if (element is RestElementNode rest)
                    {
                        // Array rest: a fresh array copied from the source starting at this index.
                        string restRegister = _builder.NewRegister();
                        _builder.Emit(new IrInstruction { Opcode = IrOpcode.AllocateArray, Result = restRegister });
                        var restOperand = IrOperand.Register(restRegister);
                        _builder.Emit(new IrInstruction
                        {
                            Opcode = IrOpcode.AssignSpread, Left = restOperand, Right = source,
                            Name = $"fromIndex:{i.ToString(System.Globalization.CultureInfo.InvariantCulture)}",
                        });
                        DestructureAssign(rest.Argument, restOperand);
                        continue;
                    }
                    string result = _builder.NewRegister();
                    _builder.Emit(new IrInstruction
                    {
                        Opcode = IrOpcode.LoadIndex, Result = result, Left = source,
                        Right = EmitConstantOperand(IrConstant.Numeric(i.ToString(System.Globalization.CultureInfo.InvariantCulture))),
                    });
                    IrOperand value = IrOperand.Register(result);
                    if (element is AssignmentPatternNode assignment)
                    {
                        value = LowerWithDefault(value, assignment.Right);
                        DestructureAssign(assignment.Left, value);
                    }
                    else DestructureAssign(element, value);
                }
                break;
            case AssignmentPatternNode assignment:
                DestructureAssign(assignment.Left, LowerWithDefault(source, assignment.Right));
                break;
            case RestElementNode rest:
                DestructureAssign(rest.Argument, source);
                break;
            default:
                throw new IrLoweringException(pattern, $"Unsupported binding pattern kind {pattern.Kind}.");
        }
    }

    private IrOperand LowerWithDefault(IrOperand value, AstNode defaultExpression)
    {
        string resultSlot = NewSyntheticSlot("default");
        string compareRegister = _builder.NewRegister();
        _builder.Emit(new IrInstruction
        {
            Opcode = IrOpcode.Binary, Result = compareRegister,
            Left = value, Right = UndefinedOperand(), Operator = TokenKind.StrictEquals,
        });
        var defaultBlock = _builder.NewBlock("default");
        var valueBlock = _builder.NewBlock("dvalue");
        var endBlock = _builder.NewBlock("dmerge");
        EmitConditionalBranch(IrOperand.Register(compareRegister), defaultBlock.Label, valueBlock.Label);
        _builder.Start(defaultBlock);
        IrOperand defaultValue = LowerExpression(defaultExpression);
        _builder.Emit(new IrInstruction { Opcode = IrOpcode.StoreVariable, Name = resultSlot, Left = defaultValue });
        EmitBranch(endBlock.Label);
        _builder.Start(valueBlock);
        _builder.Emit(new IrInstruction { Opcode = IrOpcode.StoreVariable, Name = resultSlot, Left = value });
        EmitBranch(endBlock.Label);
        _builder.Start(endBlock);
        string result = _builder.NewRegister();
        _builder.Emit(new IrInstruction { Opcode = IrOpcode.LoadVariable, Result = result, Name = resultSlot });
        return IrOperand.Register(result);
    }

    // ---------- expressions ----------

    private IrOperand LowerExpression(AstNode node)
    {
        if (node is MemberExpressionNode or CallExpressionNode or TaggedTemplateExpressionNode)
        {
            var links = FlattenChain(node, out AstNode baseNode);
            if (links.Any(l => l.IsOptional)) return LowerOptionalChain(links, baseNode);
        }

        // Ambient process surface (TR-022): process.pid / process.platform.
        if (node is MemberExpressionNode { IsComputed: false, Object: IdentifierNode pidObject } pidMember
            && pidMember.PropertyName is { } pidProp && BuiltinModuleOf(pidObject) == "process")
        {
            if (pidProp == "pid")
            {
                string result = _builder.NewRegister();
                _builder.Emit(new IrInstruction
                {
                    Opcode = IrOpcode.Call, Result = result, Left = IrOperand.Function("GetCurrentProcessId"),
                });
                return IrOperand.Register(result);
            }
            if (pidProp == "platform")
                return EmitFsSpecialCall("$nodePlatform");
            if (pidProp == "argv")
                return EmitFsSpecialCall("$nodeProcessArgv");
            if (pidProp == "env")
                throw new IrLoweringException(node,
                    "process.env must be accessed by name (process.env.NAME or process.env[\"NAME\"]) in this slice (TR-026).");
        }

        // process.env.NAME / process.env["NAME"] (TR-026).
        if (node is MemberExpressionNode envMember
            && envMember.Object is MemberExpressionNode { IsComputed: false, PropertyName: "env", Object: IdentifierNode envObject }
            && BuiltinModuleOf(envObject) == "process")
        {
            if (!envMember.IsComputed && envMember.PropertyName is { } envName)
                return EmitFsSpecialCall("$nodeEnvGet",
                    EmitConstantOperand(IrConstant.String($"\"{envName}\"")));
            if (envMember.IsComputed && envMember.Property is not null)
                return EmitFsSpecialCall("$nodeEnvGet", LowerExpression(envMember.Property));
            throw new IrLoweringException(node, "Unsupported process.env access form (TR-026).");
        }

        switch (node)
        {
            case LiteralNode literal:
            {
                IrConstant constant = literal.LiteralKind switch
                {
                    LiteralKind.Numeric => IrConstant.Numeric(literal.Text),
                    LiteralKind.String => IrConstant.String(literal.Text),
                    LiteralKind.True => IrConstant.Boolean(true),
                    LiteralKind.False => IrConstant.Boolean(false),
                    LiteralKind.Null => literal.Text == "undefined" ? IrConstant.Undefined() : IrConstant.Null(),
                    LiteralKind.RegExp => IrConstant.String(literal.Text),
                    _ => IrConstant.String(literal.Text),
                };
                return EmitConstantOperand(constant);
            }
            case IdentifierNode identifier:
                return LowerIdentifier(identifier);
            case ThisNode:
            {
                string result = _builder.NewRegister();
                // Inside arrows, `this` is the lexical capture cell (P3.14).
                string thisSlot = _arrowDepth > 0 ? "$arrowThis" : "$this";
                _builder.Emit(new IrInstruction { Opcode = IrOpcode.LoadVariable, Result = result, Name = thisSlot });
                return IrOperand.Register(result);
            }
            case SuperNode:
                return IrOperand.Variable("$super");
            case BinaryExpressionNode binary:
            {
                IrOperand left = LowerExpression(binary.Left);
                // instanceof against a class-like identifier compares against its
                // prototype object directly (TR-037).
                IrOperand right;
                string? binaryName = null;
                if (binary.Operator == TokenKind.KeywordInstanceOf
                    && binary.Right is IdentifierNode rightId
                    && ResolveClassLikeNode(rightId) is { } classInfo)
                {
                    right = EmitProtoOfCall(classInfo.SlotName);
                    binaryName = "proto-right";
                }
                else
                {
                    right = LowerExpression(binary.Right);
                }
                string result = _builder.NewRegister();
                _builder.Emit(new IrInstruction
                {
                    Opcode = IrOpcode.Binary, Result = result, Left = left, Right = right,
                    Operator = binary.Operator, Name = binaryName,
                });
                return IrOperand.Register(result);
            }
            case UnaryExpressionNode unary:
            {
                string result = _builder.NewRegister();
                _builder.Emit(new IrInstruction
                {
                    Opcode = IrOpcode.Unary, Result = result, Left = LowerExpression(unary.Argument), Operator = unary.Operator,
                });
                return IrOperand.Register(result);
            }
            case UpdateExpressionNode update:
                return LowerUpdate(update);
            case AssignmentExpressionNode assignment:
                return LowerAssignment(assignment);
            case ConditionalExpressionNode conditional:
            {
                string resultSlot = NewSyntheticSlot("cond");
                IrOperand condition = LowerExpression(conditional.Condition);
                var thenBlock = _builder.NewBlock("cond-then");
                var elseBlock = _builder.NewBlock("cond-else");
                var endBlock = _builder.NewBlock("cond-end");
                EmitConditionalBranch(condition, thenBlock.Label, elseBlock.Label);
                _builder.Start(thenBlock);
                IrOperand consequent = LowerExpression(conditional.Consequent);
                _builder.Emit(new IrInstruction { Opcode = IrOpcode.StoreVariable, Name = resultSlot, Left = consequent });
                if (!_builder.CurrentTerminated) EmitBranch(endBlock.Label);
                _builder.Start(elseBlock);
                IrOperand alternate = LowerExpression(conditional.Alternate);
                _builder.Emit(new IrInstruction { Opcode = IrOpcode.StoreVariable, Name = resultSlot, Left = alternate });
                if (!_builder.CurrentTerminated) EmitBranch(endBlock.Label);
                _builder.Start(endBlock);
                string result = _builder.NewRegister();
                _builder.Emit(new IrInstruction { Opcode = IrOpcode.LoadVariable, Result = result, Name = resultSlot });
                return IrOperand.Register(result);
            }
            case CallExpressionNode call:
                return LowerCall(call, isNew: false);
            case NewExpressionNode creation:
                return LowerCall(creation, isNew: true);
            case MemberExpressionNode member:
                return LowerMemberLoad(member);
            case TemplateLiteralNode template:
                return LowerTemplateString(template);
            case TaggedTemplateExpressionNode tagged:
            {
                IrOperand tag = LowerExpression(tagged.Tag);
                var arguments = new List<IrArgument> { new(LowerExpression(tagged.Template)) };
                arguments.AddRange(tagged.Template.Expressions.Select(e => new IrArgument(LowerExpression(e))));
                string result = _builder.NewRegister();
                _builder.Emit(new IrInstruction
                {
                    Opcode = IrOpcode.Call, Result = result, Left = tag, Arguments = arguments, IsOptional = tagged.IsOptional, CalleeIsClosure = _needsClosures,
                });
                return IrOperand.Register(result);
            }
            case ObjectLiteralNode objectLiteral:
            {
                string obj = _builder.NewRegister();
                var fieldNames = objectLiteral.Properties.Select(p => p switch
                {
                    PropertyAssignmentNode assignment when !assignment.IsComputed => KeyName(assignment.Key),
                    ShorthandPropertyNode shorthand => shorthand.Name,
                    MethodPropertyNode method => method.Name,
                    _ => null,
                }).Where(n => n is not null).Select(n => n!).ToArray();
                _builder.Emit(new IrInstruction { Opcode = IrOpcode.AllocateObject, Result = obj, FieldNames = fieldNames });
                var target = IrOperand.Register(obj);
                foreach (AstNode property in objectLiteral.Properties)
                {
                    switch (property)
                    {
                        case PropertyAssignmentNode assignment:
                        {
                            IrOperand value = LowerExpression(assignment.Value);
                            if (assignment.IsComputed)
                            {
                                IrOperand key = LowerExpression(assignment.Key);
                                _builder.Emit(new IrInstruction
                                {
                                    Opcode = IrOpcode.StoreIndex, Left = target, Right = key, Arguments = [new(value)],
                                });
                            }
                            else
                            {
                                _builder.Emit(new IrInstruction
                                {
                                    Opcode = IrOpcode.StoreMember, Left = target, Right = value, Name = KeyName(assignment.Key),
                                });
                            }
                            break;
                        }
                        case ShorthandPropertyNode shorthand:
                        {
                            IrOperand value = LowerIdentifier(shorthand.Identifier);
                            _builder.Emit(new IrInstruction
                            {
                                Opcode = IrOpcode.StoreMember, Left = target, Right = value, Name = shorthand.Name,
                            });
                            break;
                        }
                        case MethodPropertyNode method:
                        {
                            // Shorthand methods materialize like function
                            // expressions: closures when the program needs
                            // them, raw code pointers otherwise. Storing raw
                            // under _needsClosures broke indirect-call
                            // unwrapping of extracted literal methods.
                            var codeOperand = IrOperand.Function(_context.FunctionNames.GetValueOrDefault(method, "$unknown"));
                            IrOperand value = _needsClosures ? EmitClosureValue(codeOperand) : codeOperand;
                            _builder.Emit(new IrInstruction
                            {
                                Opcode = IrOpcode.StoreMember, Left = target,
                                Right = value,
                                Name = method.Name,
                            });
                            break;
                        }
                        case SpreadElementNode spread:
                            _builder.Emit(new IrInstruction
                            {
                                Opcode = IrOpcode.AssignSpread, Left = target, Right = LowerExpression(spread.Argument),
                            });
                            break;
                        default:
                            throw new IrLoweringException(property, $"Unsupported object property kind {property.Kind}.");
                    }
                }
                return target;
            }
            case ArrayLiteralNode array:
            {
                string arr = _builder.NewRegister();
                _builder.Emit(new IrInstruction { Opcode = IrOpcode.AllocateArray, Result = arr, ElementCount = array.Elements.Count });
                var target = IrOperand.Register(arr);
                // After the first spread the running index is dynamic (TR-039):
                // a counter slot tracks target length across spreads and stores.
                string? spreadCounterSlot = null;
                for (int i = 0; i < array.Elements.Count; i++)
                {
                    AstNode? element = array.Elements[i];
                    if (element is null) continue;
                    if (element is SpreadElementNode spread)
                    {
                        if (spreadCounterSlot is null)
                        {
                            spreadCounterSlot = NewSyntheticSlot("arrIndex");
                            _builder.Emit(new IrInstruction
                            {
                                Opcode = IrOpcode.StoreVariable, Name = spreadCounterSlot,
                                Left = EmitConstantOperand(IrConstant.Numeric(i.ToString(System.Globalization.CultureInfo.InvariantCulture))),
                            });
                        }
                        _builder.Emit(new IrInstruction
                        {
                            Opcode = IrOpcode.AssignSpread, Left = target,
                            Right = LowerExpression(spread.Argument),
                            Name = $"slot:{spreadCounterSlot}",
                        });
                    }
                    else if (spreadCounterSlot is not null)
                    {
                        IrOperand value = LowerExpression(element);
                        string indexRegister = _builder.NewRegister();
                        _builder.Emit(new IrInstruction
                        {
                            Opcode = IrOpcode.LoadVariable, Result = indexRegister, Name = spreadCounterSlot,
                        });
                        _builder.Emit(new IrInstruction
                        {
                            Opcode = IrOpcode.StoreIndex, Left = target,
                            Right = IrOperand.Register(indexRegister),
                            Arguments = [new(value)],
                        });
                        string nextRegister = _builder.NewRegister();
                        _builder.Emit(new IrInstruction
                        {
                            Opcode = IrOpcode.Binary, Result = nextRegister,
                            Left = IrOperand.Register(indexRegister),
                            Right = EmitConstantOperand(IrConstant.Numeric("1")),
                            Operator = TokenKind.Plus,
                        });
                        _builder.Emit(new IrInstruction
                        {
                            Opcode = IrOpcode.StoreVariable, Name = spreadCounterSlot,
                            Left = IrOperand.Register(nextRegister),
                        });
                    }
                    else
                    {
                        IrOperand value = LowerExpression(element);
                        _builder.Emit(new IrInstruction
                        {
                            Opcode = IrOpcode.StoreIndex, Left = target,
                            Right = EmitConstantOperand(IrConstant.Numeric(i.ToString(System.Globalization.CultureInfo.InvariantCulture))),
                            Arguments = [new(value)],
                        });
                    }
                }
                return target;
            }
            case FunctionExpressionNode or ArrowFunctionExpressionNode:
            {
                var codeOperand = IrOperand.Function(_context.FunctionNames.GetValueOrDefault(node, "$unknown"));
                IrOperand arrowValue = _needsClosures ? EmitClosureValue(codeOperand) : codeOperand;
                // Seed unconditionally (when closures are in play): the
                // AST owner and the runtime enclosing function diverge for
                // class-field arrows (owner resolves to the enclosing
                // function, seeding runs in the ctor), and cell pointers are
                // copied down the env chain to wherever the arrow is made.
                if (node is ArrowFunctionExpressionNode arrowExpr && BodyUsesThis(arrowExpr.Body)
                    && _needsClosures)
                    EmitArrowThisCapture();
                return arrowValue;
            }
            case ClassExpressionNode classExpr:
            {
                string ctorName = _context.FunctionNames.GetValueOrDefault(classExpr, "$unknown");
                var codeOperand = IrOperand.Function(ctorName);
                if (!_needsClosures) return codeOperand;
                // Constructor object {code, proto, env, tag=1} (TR-037): new/instanceof
                // unwrap it, and the prototype publishes into the synthetic cell.
                string fieldName = _syntheticProtoFieldByNode[classExpr];
                string displayName = !string.IsNullOrEmpty(classExpr.Name) ? classExpr.Name : ctorName;
                IrOperand proto = EmitPrototypeObject(classExpr, displayName, fieldName);
                string envReg = _builder.NewRegister();
                _builder.Emit(new IrInstruction { Opcode = IrOpcode.LoadVariable, Result = envReg, Name = "$envSelf" });
                string cellReg = _builder.NewRegister();
                _builder.Emit(new IrInstruction { Opcode = IrOpcode.LoadMember, Result = cellReg, Left = IrOperand.Register(envReg), Name = fieldName });
                _builder.Emit(new IrInstruction { Opcode = IrOpcode.StoreMember, Left = IrOperand.Register(cellReg), Right = proto, Name = "value" });
                foreach (AstNode member in ClassMembersOf(classExpr))
                    if (member is StaticBlockNode staticBlock)
                        LowerWithStaticThis(classExpr, null, () => LowerStatement(staticBlock.Body));
                string ctorReg = _builder.NewRegister();
                _builder.Emit(new IrInstruction
                {
                    Opcode = IrOpcode.AllocateObject, Result = ctorReg,
                    FieldNames = ["code", "proto", "env", "tag"],
                });
                var ctorTarget = IrOperand.Register(ctorReg);
                _builder.Emit(new IrInstruction { Opcode = IrOpcode.StoreMember, Left = ctorTarget, Right = codeOperand, Name = "code" });
                _builder.Emit(new IrInstruction { Opcode = IrOpcode.StoreMember, Left = ctorTarget, Right = proto, Name = "proto" });
                _builder.Emit(new IrInstruction { Opcode = IrOpcode.StoreMember, Left = ctorTarget, Right = EmitLoadSlotOperand("$envSelf"), Name = "env" });
                IrOperand tag = EmitConstantOperand(IrConstant.Numeric("1"));
                _builder.Emit(new IrInstruction { Opcode = IrOpcode.StoreMember, Left = ctorTarget, Right = tag, Name = "tag" });
                return ctorTarget;
            }
            case AsExpressionNode asExpression:
                return LowerExpression(asExpression.Expression);
            case NonNullExpressionNode nonNull:
                return LowerExpression(nonNull.Expression);
            case AwaitExpressionNode awaitNode:
            {
                string result = _builder.NewRegister();
                _builder.Emit(new IrInstruction
                {
                    Opcode = IrOpcode.Unary, Result = result, Left = LowerExpression(awaitNode.Argument), Name = "await",
                });
                return IrOperand.Register(result);
            }
            case YieldExpressionNode yieldNode:
            {
                IrOperand argument = yieldNode.Argument is not null ? LowerExpression(yieldNode.Argument) : UndefinedOperand();
                string result = _builder.NewRegister();
                _builder.Emit(new IrInstruction { Opcode = IrOpcode.Yield, Result = result, Left = argument });
                return IrOperand.Register(result);
            }
            case SequenceExpressionNode sequence:
            {
                IrOperand last = UndefinedOperand();
                foreach (AstNode expression in sequence.Expressions) last = LowerExpression(expression);
                return last;
            }
            case ImportExpressionNode import:
            {
                string result = _builder.NewRegister();
                _builder.Emit(new IrInstruction
                {
                    Opcode = IrOpcode.Call, Result = result, Left = IrOperand.Function("$import"),
                    Arguments = [new(LowerExpression(import.Argument))],
                });
                return IrOperand.Register(result);
            }
            case JsxElementNode jsx:
                return LowerJsxElement(jsx);
            case JsxFragmentNode fragment:
            {
                var arguments = fragment.ChildrenNodes.Select(c => new IrArgument(LowerJsxChild(c))).ToList();
                string result = _builder.NewRegister();
                _builder.Emit(new IrInstruction
                {
                    Opcode = IrOpcode.Call, Result = result, Left = IrOperand.Function("$jsxFragment"), Arguments = arguments,
                });
                return IrOperand.Register(result);
            }
            case JsxExpressionContainerNode container:
                return container.Expression is not null ? LowerExpression(container.Expression) : UndefinedOperand();
            case JsxTextNode text:
                return EmitConstantOperand(new IrConstant(IrConstantKind.String, text.Text, StringValue: text.Text));
            case SpreadElementNode spread:
                return LowerExpression(spread.Argument);
            default:
                throw new IrLoweringException(node, $"Unsupported expression kind {node.Kind} for IR lowering.");
        }
    }

    private IrOperand LowerIdentifier(IdentifierNode identifier)
    {
        if (identifier.Name.StartsWith("awaitTemp", StringComparison.Ordinal)
            || identifier.Name.StartsWith("yieldTemp", StringComparison.Ordinal)
            || identifier.Name.StartsWith("delegate", StringComparison.Ordinal)
            || identifier.Name.StartsWith("catchTemp", StringComparison.Ordinal))
            return EmitLoadSlotOperand("$" + identifier.Name);
        // The ambient `undefined` binding (TR-022-D): evaluates to the
        // undefined value unless shadowed by a user declaration.
        if (identifier.Name == "undefined"
            && !(_scopes.TryResolve(identifier, out var declaration) && declaration is not null))
            return UndefinedOperand();
        return LowerIdentifierFromDecl(ResolveDecl(identifier));
    }

    /// <summary>Seed the lexical-this capture cell at arrow creation time
    /// (P3.14): the cell lives in the shared closure env and is owned
    /// (fresh per activation) by the enclosing non-arrow function.</summary>
    private void EmitArrowThisCapture()
    {
        string envReg = _builder.NewRegister();
        _builder.Emit(new IrInstruction { Opcode = IrOpcode.LoadVariable, Result = envReg, Name = "$envSelf" });
        string cellReg = _builder.NewRegister();
        _builder.Emit(new IrInstruction { Opcode = IrOpcode.LoadMember, Result = cellReg, Left = IrOperand.Register(envReg), Name = "$arrowThis" });
        string thisReg = _builder.NewRegister();
        string enclosingSlot = _arrowDepth > 0 ? "$arrowThis" : "$this";
        _builder.Emit(new IrInstruction { Opcode = IrOpcode.LoadVariable, Result = thisReg, Name = enclosingSlot });
        _builder.Emit(new IrInstruction { Opcode = IrOpcode.StoreMember, Left = IrOperand.Register(cellReg), Name = "value", Right = IrOperand.Register(thisReg) });
    }

    /// <summary>Materialize a function value as a closure object {code, env}
    /// capturing the current environment (TR-036).</summary>
    private IrOperand EmitClosureValue(IrOperand codeOperand)
    {
        string closureReg = _builder.NewRegister();
        _builder.Emit(new IrInstruction
        {
            Opcode = IrOpcode.AllocateObject, Result = closureReg, FieldNames = ["code", "env"],
        });
        var target = IrOperand.Register(closureReg);
        _builder.Emit(new IrInstruction { Opcode = IrOpcode.StoreMember, Left = target, Right = codeOperand, Name = "code" });
        _builder.Emit(new IrInstruction
        {
            Opcode = IrOpcode.StoreMember, Left = target,
            Right = EmitLoadSlotOperand("$envSelf"), Name = "env",
        });
        return target;
    }

    private IrOperand LowerIdentifierFromDecl(SymbolDeclaration declaration)
    {
        if (declaration.Kind == DeclarationKind.Function
            && _context.FunctionNames.TryGetValue(declaration.Node, out string? functionName))
        {
            var codeOperand = IrOperand.Function(functionName);
            return _needsClosures ? EmitClosureValue(codeOperand) : codeOperand;
        }
        if (declaration.Kind == DeclarationKind.Function
            && declaration.Node is FunctionDeclarationNode { Body: null })
            return IrOperand.Function(declaration.Name); // declare/extern: bound at codegen (TR-015)
        if (declaration.Kind == DeclarationKind.Class
            && _context.FunctionNames.TryGetValue(declaration.Node, out string? ctorName))
        {
            if (!_needsClosures) return IrOperand.Function(ctorName);
            // Class used as a value (returned, stored, passed): materialize a
            // constructor object {code, proto, env, tag=1} like class
            // expressions, so generic `new` on it unwraps correctly
            // (residual cleanup: nested classes returned from functions).
            IrOperand proto = EmitProtoOfCall(SlotForDecl(declaration));
            string ctorReg = _builder.NewRegister();
            _builder.Emit(new IrInstruction
            {
                Opcode = IrOpcode.AllocateObject, Result = ctorReg,
                FieldNames = ["code", "proto", "env", "tag"],
            });
            var ctorTarget = IrOperand.Register(ctorReg);
            _builder.Emit(new IrInstruction { Opcode = IrOpcode.StoreMember, Left = ctorTarget, Right = IrOperand.Function(ctorName), Name = "code" });
            _builder.Emit(new IrInstruction { Opcode = IrOpcode.StoreMember, Left = ctorTarget, Right = proto, Name = "proto" });
            _builder.Emit(new IrInstruction { Opcode = IrOpcode.StoreMember, Left = ctorTarget, Right = EmitLoadSlotOperand("$envSelf"), Name = "env" });
            IrOperand tag = EmitConstantOperand(IrConstant.Numeric("1"));
            _builder.Emit(new IrInstruction { Opcode = IrOpcode.StoreMember, Left = ctorTarget, Right = tag, Name = "tag" });
            return ctorTarget;
        }
        if (declaration.Kind == DeclarationKind.ImportBinding)
        {
            // Relative-module bindings resolved by the linker (TR-047).
            if (_context.ExternalNamespaces.TryGetValue(declaration.Name, out var nsExports))
            {
                string objReg = _builder.NewRegister();
                _builder.Emit(new IrInstruction { Opcode = IrOpcode.AllocateObject, Result = objReg, FieldNames = [] });
                var nsObj = IrOperand.Register(objReg);
                foreach (var (exportedName, irName, nsValueSlot) in nsExports)
                {
                    IrOperand fn = nsValueSlot is not null
                        ? EmitExternalValueLoad(nsValueSlot)
                        : _needsClosures ? EmitClosureValue(IrOperand.Function(irName)) : IrOperand.Function(irName);
                    _builder.Emit(new IrInstruction { Opcode = IrOpcode.StoreMember, Left = nsObj, Right = fn, Name = exportedName });
                }
                return nsObj;
            }
            if (_context.ExternalClasses.TryGetValue(declaration.Name, out var externalClass))
            {
                // Imported classes materialize like local ones (residual
                // cleanup): ctor object {code, proto, env, tag=1}.
                if (!_needsClosures) return IrOperand.Function(externalClass.CtorIrName);
                IrOperand proto = EmitProtoOfCall(externalClass.ProtoSlot);
                string ctorReg = _builder.NewRegister();
                _builder.Emit(new IrInstruction
                {
                    Opcode = IrOpcode.AllocateObject, Result = ctorReg,
                    FieldNames = ["code", "proto", "env", "tag"],
                });
                var ctorTarget = IrOperand.Register(ctorReg);
                _builder.Emit(new IrInstruction { Opcode = IrOpcode.StoreMember, Left = ctorTarget, Right = IrOperand.Function(externalClass.CtorIrName), Name = "code" });
                _builder.Emit(new IrInstruction { Opcode = IrOpcode.StoreMember, Left = ctorTarget, Right = proto, Name = "proto" });
                _builder.Emit(new IrInstruction { Opcode = IrOpcode.StoreMember, Left = ctorTarget, Right = EmitLoadSlotOperand("$envSelf"), Name = "env" });
                IrOperand tag = EmitConstantOperand(IrConstant.Numeric("1"));
                _builder.Emit(new IrInstruction { Opcode = IrOpcode.StoreMember, Left = ctorTarget, Right = tag, Name = "tag" });
                return ctorTarget;
            }
            if (_context.ExternalValues.TryGetValue(declaration.Name, out string? valueSlot))
                return EmitExternalValueLoad(valueSlot);
            if (_context.ExternalBindings.TryGetValue(declaration.Name, out string? externalName))
            {
                var codeOperand = IrOperand.Function(externalName);
                return _needsClosures ? EmitClosureValue(codeOperand) : codeOperand;
            }
        }
        if (declaration.Kind == DeclarationKind.ImportBinding && _builtinImports.ContainsKey(declaration.Name))
            throw new IrLoweringException(declaration.Node,
                $"Builtin import binding '{declaration.Name}' has no standalone runtime value in this slice; call it directly (member or named form) (TR-025).");
        string result = _builder.NewRegister();
        _builder.Emit(new IrInstruction
        {
            Opcode = IrOpcode.LoadVariable, Result = result, Name = SlotForDecl(declaration),
        });
        return IrOperand.Register(result);
    }

    private IrOperand LowerVariableLoad(IdentifierNode identifier)
    {
        if (identifier.Name.StartsWith("delegate", StringComparison.Ordinal)
            || identifier.Name.StartsWith("catchTemp", StringComparison.Ordinal))
            return EmitLoadSlotOperand("$" + identifier.Name);
        string result = _builder.NewRegister();
        _builder.Emit(new IrInstruction
        {
            Opcode = IrOpcode.LoadVariable, Result = result, Name = SlotForDecl(ResolveDecl(identifier)),
        });
        return IrOperand.Register(result);
    }

    /// <summary>Load an exported const's value cell from the shared global
    /// environment (linker-resolved slot, residual cleanup).</summary>
    private IrOperand EmitExternalValueLoad(string slotName)
    {
        string envReg = _builder.NewRegister();
        _builder.Emit(new IrInstruction
        {
            Opcode = IrOpcode.Call, Result = envReg,
            Left = IrOperand.Function("$envGlobal"),
        });
        string cellReg = _builder.NewRegister();
        _builder.Emit(new IrInstruction
        {
            Opcode = IrOpcode.LoadMember, Result = cellReg, Name = slotName,
            Left = IrOperand.Register(envReg),
        });
        string valueReg = _builder.NewRegister();
        _builder.Emit(new IrInstruction
        {
            Opcode = IrOpcode.LoadMember, Result = valueReg, Name = "value",
            Left = IrOperand.Register(cellReg),
        });
        return IrOperand.Register(valueReg);
    }

    /// <summary>$protoOf call: loads (lazily creating) the prototype object in the
    /// named heap cell (TR-037).</summary>
    private IrOperand EmitProtoOfCall(string slotName)
    {
        string result = _builder.NewRegister();
        _builder.Emit(new IrInstruction
        {
            Opcode = IrOpcode.Call, Result = result, Name = slotName,
            Left = IrOperand.Function("$protoOf"),
        });
        return IrOperand.Register(result);
    }

    private IrOperand LowerMemberLoad(MemberExpressionNode member)
    {
        // C.prototype resolves through the class-like proto cell (TR-037).
        if (!member.IsComputed && member.PropertyName == "prototype"
            && member.Object is IdentifierNode protoObjectId
            && ResolveClassLikeNode(protoObjectId) is { } protoInfo)
            return EmitProtoOfCall(protoInfo.SlotName);
        return LowerMemberLoadFrom(member, LowerExpression(member.Object));
    }

    private IrOperand LowerMemberLoadFrom(MemberExpressionNode member, IrOperand obj)
    {
        string result = _builder.NewRegister();
        if (member.IsComputed && member.Property is not null)
        {
            IrOperand index = LowerExpression(member.Property);
            _builder.Emit(new IrInstruction
            {
                Opcode = IrOpcode.LoadIndex, Result = result, Left = obj, Right = index, IsOptional = member.IsOptional,
            });
        }
        else
        {
            string effectiveName = member.PropertyName ?? "";
            if (effectiveName.StartsWith('#'))
                effectiveName = RequirePrivateAccess(member, effectiveName);
            // Static field read via the class name loads from the static cell (TR-040).
            if (member.Object is IdentifierNode staticId
                && ResolveClassLikeNode(staticId) is { } staticInfo
                && _staticFieldsByClass.TryGetValue(staticInfo.ClassNode, out var staticInfo2)
                && staticInfo2.Names.Contains(effectiveName))
                obj = EmitLoadSlotOperand(staticInfo2.Slot);
            _builder.Emit(new IrInstruction
            {
                Opcode = IrOpcode.LoadMember, Result = result, Left = obj, Name = effectiveName, IsOptional = member.IsOptional,
            });
        }
        return IrOperand.Register(result);
    }

    private IrOperand EmitLoadMemberOperand(IrOperand obj, string name)
    {
        string result = _builder.NewRegister();
        _builder.Emit(new IrInstruction { Opcode = IrOpcode.LoadMember, Result = result, Left = obj, Name = name });
        return IrOperand.Register(result);
    }

    private IrOperand EmitBinaryOperand(TokenKind op, IrOperand left, IrOperand right)
    {
        string result = _builder.NewRegister();
        _builder.Emit(new IrInstruction
        {
            Opcode = IrOpcode.Binary, Result = result, Left = left, Right = right, Operator = op,
        });
        return IrOperand.Register(result);
    }

    private List<ChainLink> FlattenChain(AstNode node, out AstNode baseNode)
    {
        var links = new List<ChainLink>();
        AstNode current = node;
        while (true)
        {
            switch (current)
            {
                case MemberExpressionNode member:
                    links.Add(new ChainLink { Node = member, Member = member, IsOptional = member.IsOptional });
                    current = member.Object;
                    break;
                case CallExpressionNode call:
                    if (call.Callee is MemberExpressionNode calleeMember && !calleeMember.IsComputed
                        && calleeMember.PropertyName is not null && !calleeMember.IsOptional)
                    {
                        links.Add(new ChainLink
                        {
                            Node = call, Call = call, MethodName = calleeMember.PropertyName, IsOptional = call.IsOptional,
                        });
                        current = calleeMember.Object;
                    }
                    else
                    {
                        links.Add(new ChainLink { Node = call, Call = call, IsOptional = call.IsOptional });
                        current = call.Callee;
                    }
                    break;
                case TaggedTemplateExpressionNode tagged:
                    links.Add(new ChainLink { Node = tagged, Tagged = tagged, IsOptional = tagged.IsOptional });
                    current = tagged.Tag;
                    break;
                default:
                    baseNode = current;
                    links.Reverse();
                    return links;
            }
        }
    }

    /// <summary>
    /// Proper optional-chain lowering: at the first <c>?.</c> link the operand
    /// is nullish-checked; the short-circuit block stores undefined into the
    /// chain result slot and jumps to the merge, skipping every remaining
    /// link (including argument/key evaluation). Later <c>?.</c> links guard
    /// again inside the value flow. Non-optional prefixes evaluate first.
    /// </summary>
    private IrOperand LowerOptionalChain(List<ChainLink> links, AstNode baseNode)
    {
        IrOperand current = LowerExpression(baseNode);
        string resultSlot = NewSyntheticSlot("opt");
        var endBlock = _builder.NewBlock("opt-end");
        int firstOptional = links.FindIndex(l => l.IsOptional);

        for (int i = 0; i < firstOptional; i++)
            current = ApplyChainLink(links[i], current, methodOperand: null);

        for (int i = firstOptional; i < links.Count; i++)
        {
            ChainLink link = links[i];
            IrOperand? methodOperand = null;
            if (link.IsOptional)
            {
                IrOperand guardOperand = current;
                if (link.MethodName is not null && link.Call is not null)
                {
                    methodOperand = EmitLoadMemberOperand(current, link.MethodName);
                    guardOperand = methodOperand.Value;
                }
                IrOperand eqUndefined = EmitBinaryOperand(TokenKind.StrictEquals, guardOperand, UndefinedOperand());
                IrOperand eqNull = EmitBinaryOperand(TokenKind.StrictEquals, guardOperand, IrOperand.Literal(IrConstant.Null()));
                IrOperand nullish = EmitBinaryOperand(TokenKind.LogicOr, eqUndefined, eqNull);
                var shortBlock = _builder.NewBlock("opt-short");
                var valueBlock = _builder.NewBlock("opt-value");
                EmitConditionalBranch(nullish, shortBlock.Label, valueBlock.Label);
                _builder.Start(shortBlock);
                _builder.Emit(new IrInstruction
                {
                    Opcode = IrOpcode.StoreVariable, Name = resultSlot, Left = UndefinedOperand(),
                });
                EmitBranch(endBlock.Label);
                _builder.Start(valueBlock);
            }
            current = ApplyChainLink(link, current, methodOperand);
        }

        if (!_builder.CurrentTerminated)
        {
            _builder.Emit(new IrInstruction { Opcode = IrOpcode.StoreVariable, Name = resultSlot, Left = current });
            EmitBranch(endBlock.Label);
        }
        _builder.Start(endBlock);
        string result = _builder.NewRegister();
        _builder.Emit(new IrInstruction { Opcode = IrOpcode.LoadVariable, Result = result, Name = resultSlot });
        return IrOperand.Register(result);
    }

    private IrOperand ApplyChainLink(ChainLink link, IrOperand current, IrOperand? methodOperand)
    {
        if (link.Member is not null) return LowerMemberLoadFrom(link.Member, current);

        if (link.Tagged is not null)
        {
            var taggedArgs = new List<IrArgument> { new(LowerExpression(link.Tagged.Template)) };
            taggedArgs.AddRange(link.Tagged.Template.Expressions.Select(e => new IrArgument(LowerExpression(e))));
            string taggedResult = _builder.NewRegister();
            _builder.Emit(new IrInstruction
            {
                Opcode = IrOpcode.Call, Result = taggedResult, Left = current, CalleeIsClosure = _needsClosures,
                Arguments = taggedArgs, IsOptional = link.Tagged.IsOptional,
            });
            return IrOperand.Register(taggedResult);
        }

        if (link.Call is not null)
        {
            var arguments = new List<IrArgument>();
            foreach (AstNode argument in link.Call.Arguments)
            {
                arguments.Add(argument is SpreadElementNode spread
                    ? new IrArgument(LowerExpression(spread.Argument), IsSpread: true)
                    : new IrArgument(LowerExpression(argument)));
            }
            IrOperand calleeOperand = link.MethodName is not null
                ? methodOperand ?? EmitLoadMemberOperand(current, link.MethodName)
                : current;
            string result = _builder.NewRegister();
            _builder.Emit(new IrInstruction
            {
                Opcode = IrOpcode.Call, Result = result, Left = calleeOperand, CalleeIsClosure = _needsClosures,
                Arguments = arguments, IsOptional = link.Call.IsOptional,
            });
            return IrOperand.Register(result);
        }

        throw new IrLoweringException(link.Node, $"Unsupported optional-chain link kind {link.Node.Kind}.");
    }

    private IrOperand LowerTargetLoad(AstNode target) => target switch
    {
        IdentifierNode id => LowerVariableLoad(id),
        MemberExpressionNode member => LowerMemberLoad(member),
        _ => throw new IrLoweringException(target, $"Unsupported assignment target kind {target.Kind}."),
    };

    private void AssignToTarget(AstNode target, IrOperand value)
    {
        switch (target)
        {
            case VariableDeclarationNode declaration:
                foreach (VariableDeclaratorNode declarator in declaration.Declarations)
                {
                    if (declarator.Name is IdentifierNode)
                    {
                        _builder.Emit(new IrInstruction
                        {
                            Opcode = IrOpcode.StoreVariable, Name = SlotForPattern((IdentifierNode)declarator.Name), Left = value,
                        });
                    }
                    else DestructureAssign(declarator.Name, value);
                }
                break;
            case IdentifierNode id:
                _builder.Emit(new IrInstruction
                {
                    Opcode = IrOpcode.StoreVariable,
                    Name = id.Name.StartsWith("delegate", StringComparison.Ordinal) ? "$" + id.Name : SlotForDecl(ResolveDecl(id)),
                    Left = value,
                });
                break;
            case MemberExpressionNode member when member.IsComputed && member.Property is not null:
            {
                IrOperand obj = LowerExpression(member.Object);
                IrOperand key = LowerExpression(member.Property);
                _builder.Emit(new IrInstruction { Opcode = IrOpcode.StoreIndex, Left = obj, Right = key, Arguments = [new(value)] });
                break;
            }
            case MemberExpressionNode member:
            {
                string effectiveName = member.PropertyName ?? "";
                if (effectiveName.StartsWith('#'))
                    effectiveName = RequirePrivateAccess(member, effectiveName);
                IrOperand obj;
                if (member.Object is IdentifierNode staticId
                    && ResolveClassLikeNode(staticId) is { } staticInfo
                    && _staticFieldsByClass.TryGetValue(staticInfo.ClassNode, out var staticInfo2)
                    && staticInfo2.Names.Contains(effectiveName))
                    obj = EmitLoadSlotOperand(staticInfo2.Slot);
                else
                    obj = LowerExpression(member.Object);
                _builder.Emit(new IrInstruction
                {
                    Opcode = IrOpcode.StoreMember, Left = obj, Right = value, Name = effectiveName,
                });
                break;
            }
            default:
                throw new IrLoweringException(target, $"Unsupported assignment target kind {target.Kind}.");
        }
    }

    private IrOperand LowerAssignment(AssignmentExpressionNode assignment)
    {
        if (assignment.Operator == TokenKind.Assign)
        {
            IrOperand value = LowerExpression(assignment.Right);
            AssignToTarget(assignment.Left, value);
            return value;
        }
        TokenKind binaryOperator = assignment.Operator switch
        {
            TokenKind.PlusAssign => TokenKind.Plus,
            TokenKind.MinusAssign => TokenKind.Minus,
            TokenKind.StarAssign => TokenKind.Star,
            TokenKind.SlashAssign => TokenKind.Slash,
            TokenKind.PercentAssign => TokenKind.Percent,
            TokenKind.StarStarAssign => TokenKind.StarStar,
            TokenKind.ShiftLeftAssign => TokenKind.ShiftLeft,
            TokenKind.ShiftRightAssign => TokenKind.ShiftRight,
            TokenKind.ShiftRightUnsignedAssign => TokenKind.ShiftRightUnsigned,
            TokenKind.BitAndAssign => TokenKind.BitAnd,
            TokenKind.BitOrAssign => TokenKind.BitOr,
            TokenKind.BitXorAssign => TokenKind.BitXor,
            TokenKind.LogicAndAssign => TokenKind.LogicAnd,
            TokenKind.LogicOrAssign => TokenKind.LogicOr,
            TokenKind.NullCoalescingAssign => TokenKind.NullCoalescing,
            _ => assignment.Operator,
        };
        IrOperand current = LowerTargetLoad(assignment.Left);
        IrOperand right = LowerExpression(assignment.Right);
        string result = _builder.NewRegister();
        _builder.Emit(new IrInstruction
        {
            Opcode = IrOpcode.Binary, Result = result, Left = current, Right = right, Operator = binaryOperator,
        });
        var operand = IrOperand.Register(result);
        AssignToTarget(assignment.Left, operand);
        return operand;
    }

    private IrOperand LowerUpdate(UpdateExpressionNode update)
    {
        IrOperand current = LowerTargetLoad(update.Argument);
        string result = _builder.NewRegister();
        _builder.Emit(new IrInstruction
        {
            Opcode = IrOpcode.Binary, Result = result, Left = current,
            Right = EmitConstantOperand(IrConstant.Numeric("1")),
            Operator = update.Operator == TokenKind.PlusPlus ? TokenKind.Plus : TokenKind.Minus,
        });
        var operand = IrOperand.Register(result);
        AssignToTarget(update.Argument, operand);
        return update.IsPrefix ? operand : current;
    }

    private bool IsAmbient(IdentifierNode id, string name) =>
        _scopes.TryResolve(id, out var declaration) && declaration is not null
        && declaration.Node is ProgramNode && declaration.Name == name;

    /// <summary>Canonical builtin module for an identifier: the ambient global name, or the
    /// module of an import binding (namespace/default/named) (TR-025).</summary>
    private string? BuiltinModuleOf(IdentifierNode id)
    {
        if (!_scopes.TryResolve(id, out var declaration) || declaration is null) return null;
        if (declaration.Node is ProgramNode) return declaration.Name;
        if (declaration.Node is ImportDeclarationNode or ImportSpecifierNode
            && _builtinImports.TryGetValue(declaration.Name, out var info))
            return info.Module;
        return null;
    }

    private bool TryNamedBuiltinImport(IdentifierNode id, out string module, out string importedName)
    {
        module = "";
        importedName = "";
        if (!_scopes.TryResolve(id, out var declaration) || declaration is null) return false;
        if (declaration.Node is not ImportSpecifierNode) return false;
        if (!_builtinImports.TryGetValue(declaration.Name, out var info) || info.ImportedName is null) return false;
        module = info.Module;
        importedName = info.ImportedName;
        return true;
    }

    private IrOperand LowerCall(CallExpressionNode call, bool isNew)
    {
        // Ambient Node surface handled at lowering (TR-022).
        if (!isNew && call.Callee is MemberExpressionNode { IsComputed: false, Object: IdentifierNode oid } memberNode
            && memberNode.PropertyName is { } prop)
        {
            if (BuiltinModuleOf(oid) == "os" && prop == "platform")
                return EmitFsSpecialCall("$nodePlatform");
            if (BuiltinModuleOf(oid) == "os" && prop == "arch")
                return EmitConstantOperand(IrConstant.String("\"x64\""));
            if ((BuiltinModuleOf(oid) == "Object" || oid.Name == "$objectKeys") && prop == "keys")
            {
                if (call.Arguments.Count != 1)
                    throw new IrLoweringException(call, "Object.keys expects exactly one argument.");
                return EmitFsSpecialCall("$nodeObjectKeys", LowerExpression(call.Arguments[0]));
            }
            if (BuiltinModuleOf(oid) == "console" && prop == "log")
                return LowerConsoleLogCall(call);
            if (BuiltinModuleOf(oid) == "console" && prop == "error")
                return LowerConsoleLogCall(call, stderr: true);
            if (BuiltinModuleOf(oid) == "net" && NetMethods.TryGetValue(prop, out var netLower))
                return netLower(this, call);
            if (BuiltinModuleOf(oid) == "tls" && TlsMethods.TryGetValue(prop, out var tlsLower))
                return tlsLower(this, call);
            if (BuiltinModuleOf(oid) == "process" && prop == "exit")
            {
                RequireArgumentCount(call, 0, 1, "process.exit");
                IrOperand code = call.Arguments.Count == 1
                    ? LowerExpression(call.Arguments[0])
                    : EmitConstantOperand(IrConstant.Numeric("0"));
                return EmitFsSpecialCall("$nodeProcessExit", code);
            }
        }

        // process.stdout.write / process.stderr.write (TR-046).
        if (!isNew && call.Callee is MemberExpressionNode { IsComputed: false, PropertyName: "write",
                Object: MemberExpressionNode { IsComputed: false, Object: IdentifierNode procId2 } stdioMember }
            && stdioMember.PropertyName is "stdout" or "stderr"
            && BuiltinModuleOf(procId2) == "process")
            return LowerStdioWrite(call, stderr: stdioMember.PropertyName == "stderr");

        // stream.pipe(process.stdout/stderr) (P3.11).
        if (!isNew && call.Callee is MemberExpressionNode { IsComputed: false, PropertyName: "pipe", Object: AstNode pipeSource }
            && call.Arguments.Count == 1
            && call.Arguments[0] is MemberExpressionNode { IsComputed: false, Object: IdentifierNode procId3 } pipeDest
            && pipeDest.PropertyName is "stdout" or "stderr"
            && BuiltinModuleOf(procId3) == "process")
        {
            IrOperand src = LowerExpression(pipeSource);
            string pipeResult = _builder.NewRegister();
            _builder.Emit(new IrInstruction
            {
                Opcode = IrOpcode.Call, Result = pipeResult,
                Left = IrOperand.Function(pipeDest.PropertyName == "stderr" ? "$nodeStreamPipeStderr" : "$nodeStreamPipeStdout"),
                Arguments = [new IrArgument(src)],
            });
            return IrOperand.Register(pipeResult);
        }

        // Ambient fs surface (TR-023): sync forms, fs.promises forms, callback readFile.
        if (!isNew && call.Callee is MemberExpressionNode { IsComputed: false } fsCallee && fsCallee.PropertyName is { } fsProp)
        {
            if (fsCallee.Object is MemberExpressionNode { IsComputed: false, PropertyName: "promises", Object: IdentifierNode promisesFs } promisesMember
                && BuiltinModuleOf(promisesFs) == "fs")
                return LowerFsPromisesCall(call, fsProp);
            if (fsCallee.Object is IdentifierNode namedPromises
                && TryNamedBuiltinImport(namedPromises, out string promisesModule, out string promisesImported)
                && promisesModule == "fs" && promisesImported == "promises")
                return LowerFsPromisesCall(call, fsProp);
            if (fsCallee.Object is IdentifierNode fsId && BuiltinModuleOf(fsId) == "fs")
                return LowerFsCall(call, fsProp);
        }

        // Ambient path surface (TR-024): win32 join/dirname/basename over runtime strings.
        if (!isNew && call.Callee is MemberExpressionNode { IsComputed: false, Object: IdentifierNode pathId } pathCallee
            && pathCallee.PropertyName is { } pathProp && BuiltinModuleOf(pathId) == "path")
            return LowerPathCall(call, pathProp);

        // Buffer statics (TR-043): Buffer.from / byteLength / isBuffer / alloc.
        if (!isNew && call.Callee is MemberExpressionNode { IsComputed: false, Object: IdentifierNode bufferId } bufferMember
            && bufferMember.PropertyName is { } bufferProp && BuiltinModuleOf(bufferId) == "Buffer")
            return LowerBufferCall(call, bufferProp);

        // Timers and process.nextTick (TR-045): ambient setTimeout/setInterval/
        // clearTimeout/clearInterval and process.nextTick schedule callbacks
        // on the event-loop queues drained at the epilogue.
        if (!isNew && call.Callee is IdentifierNode timerId && IsAmbient(timerId, timerId.Name)
            && timerId.Name is "setTimeout" or "setInterval")
            return LowerTimerSchedule(call, target: timerId.Name == "setInterval" ? "$nodeSetInterval" : "$nodeSetTimeout");
        if (!isNew && call.Callee is IdentifierNode clearId && IsAmbient(clearId, clearId.Name)
            && clearId.Name is "clearTimeout" or "clearInterval")
        {
            RequireArgumentCount(call, 0, 1, clearId.Name);
            IrOperand id = call.Arguments.Count == 1
                ? LowerExpression(call.Arguments[0])
                : EmitConstantOperand(IrConstant.Numeric("0"));
            return EmitFsSpecialCall("$nodeClearTimeout", id);
        }
        if (!isNew && call.Callee is MemberExpressionNode { IsComputed: false, PropertyName: "nextTick", Object: IdentifierNode procId } nextTickMember
            && BuiltinModuleOf(procId) == "process")
            return LowerProcessNextTick(call);

        // Named builtin imports called directly (TR-025).
        if (!isNew && call.Callee is IdentifierNode namedId
            && TryNamedBuiltinImport(namedId, out string namedModule, out string namedImported))
            return LowerNamedBuiltinCall(call, namedModule, namedImported);

        // Promise executor resolve/reject calls (TR-034).
        if (!isNew && call.Callee is IdentifierNode settleId
            && _scopes.TryResolve(settleId, out var settleDecl) && settleDecl is not null
            && _executorParams.TryGetValue(settleDecl.Node, out bool isResolve))
        {
            RequireArgumentCount(call, 0, 1, isResolve ? "resolve" : "reject");
            IrOperand bound = LowerExpression(settleId);
            IrOperand value = call.Arguments.Count == 1 ? LowerExpression(call.Arguments[0]) : UndefinedOperand();
            return EmitFsSpecialCall("$promiseSettleBound", bound, value);
        }

        // Error('x') without new also produces an error object (TR-042).
        if (!isNew && call.Callee is IdentifierNode errCallId && IsErrorConstructor(errCallId, out string errCallKind))
            return LowerErrorCreation(call.Arguments, errCallKind, call);

        // Promise surface (TR-033): Promise.resolve/reject statics and then/catch/finally.
        if (!isNew && call.Callee is MemberExpressionNode { IsComputed: false } promiseCallee && promiseCallee.PropertyName is { } promiseProp)
        {
            if (promiseCallee.Object is IdentifierNode promiseId && BuiltinModuleOf(promiseId) == "Promise")
            {
                if (promiseProp is "resolve" or "reject")
                {
                    RequireArgumentCount(call, promiseProp == "reject" ? 1 : 0, 1, $"Promise.{promiseProp}");
                    IrOperand value = call.Arguments.Count == 1 ? LowerExpression(call.Arguments[0]) : UndefinedOperand();
                    return EmitFsSpecialCall(promiseProp == "resolve" ? "$promiseResolveStatic" : "$promiseRejectStatic", value);
                }
                if (promiseProp is "all" or "race" or "allSettled" or "any")
                {
                    RequireArgumentCount(call, 1, 1, $"Promise.{promiseProp}");
                    IrOperand iterable = LowerExpression(call.Arguments[0]);
                    IrOperand resultPromise = EmitFsSpecialCall("$promiseNew");
                    string resultRegister = resultPromise.Name!;
                    _builder.Emit(new IrInstruction
                    {
                        Opcode = IrOpcode.Call, Result = resultRegister,
                        Left = IrOperand.Function(promiseProp switch
                        {
                            "all" => "$promiseAll",
                            "race" => "$promiseRace",
                            "allSettled" => "$promiseAllSettled",
                            _ => "$promiseAny",
                        }),
                        Arguments = [new IrArgument(resultPromise), new IrArgument(iterable)],
                    });
                    return resultPromise;
                }
                throw new IrLoweringException(call,
                    $"Promise.{promiseProp} is not supported in this runtime slice (TR-035/TR-048 support resolve, reject, all, race, allSettled and any).");
            }
            if (promiseProp is "then" or "catch" or "finally")
                return LowerPromiseThen(call, promiseCallee, promiseProp);
        }

        var arguments = new List<IrArgument>();
        foreach (AstNode argument in call.Arguments)
        {
            arguments.Add(argument is SpreadElementNode spread
                ? new IrArgument(LowerExpression(spread.Argument), IsSpread: true)
                : new IrArgument(LowerExpression(argument)));
        }

        if (!isNew && call.Callee is SuperNode)
            return EmitSuperCall(arguments, call);

        IrInstruction instruction;
        if (!isNew && call.Callee is MemberExpressionNode { IsComputed: false } member && member.PropertyName is not null)
        {
            IrOperand obj;
            string methodName = member.PropertyName;
            string? instrName = null;
            if (member.Object is SuperNode)
            {
                // super.m(...) (TR-040): lookup starts at the base prototype
                // ($super slot), but `this` is the current instance.
                obj = LowerExpression(new ThisNode(member.Token));
                instrName = "super";
                if (methodName.StartsWith('#'))
                    methodName = RequirePrivateAccess(member, methodName);
            }
            else
            {
                // Class-name receivers keep the raw constructor operand so
                // static dispatch finds "C.m" (class identifiers otherwise
                // materialize constructor objects as values).
                obj = member.Object is IdentifierNode classReceiverId
                    && ResolveClassLikeNode(classReceiverId) is { } receiverInfo
                    ? IrOperand.Function(receiverInfo.CtorName)
                    : LowerExpression(member.Object);
                if (methodName.StartsWith('#'))
                {
                    // Private static method of this class via the class name:
                    // keep the raw "#m" so codegen dispatch finds "C.#m".
                    bool ownStatic = member.Object is IdentifierNode classId
                        && ResolveClassLikeNode(classId) is { } classInfo
                        && classInfo.ClassNode == _currentClass;
                    if (!ownStatic)
                        methodName = RequirePrivateAccess(member, methodName);
                }
            }
            instruction = new IrInstruction
            {
                Opcode = IrOpcode.Call, Result = _builder.NewRegister(), Left = obj,
                MethodName = methodName, Arguments = arguments, IsOptional = call.IsOptional,
                Name = instrName ?? BufferToStringTag(call, methodName),
            };
        }
        else
        {
            // Direct calls to known function declarations stay direct (float-demand
            // inference keys off the callee name); the environment still travels
            // in r10 (TR-036). Everything else evaluates to a closure value.
            IrOperand callee;
            if (call.Callee is IdentifierNode directId
                && _scopes.TryResolve(directId, out var directDecl) && directDecl is not null
                && directDecl.Node is FunctionDeclarationNode or FunctionExpressionNode
                && _context.FunctionNames.TryGetValue(directDecl.Node, out var directName))
                callee = IrOperand.Function(directName);
            else
                callee = LowerExpression(call.Callee);
            instruction = new IrInstruction
            {
                Opcode = IrOpcode.Call, Result = _builder.NewRegister(), Left = callee,
                Arguments = arguments, IsNew = isNew, IsOptional = call.IsOptional,
                CalleeIsClosure = _needsClosures && callee.Kind != IrOperandKind.FunctionReference,
            };
        }
        _builder.Emit(instruction);
        return IrOperand.Register(instruction.Result!);
    }

    // ---------- shared builtin-call helpers (TR-022..025) ----------

    // ---------- Buffer surface (TR-043) ----------
    // A Buffer is a byte block shaped like a string header with
    // header[0] = header[8] = byte length and payload bytes at +16.
    // Encodings travel on the instruction Name ("bufenc:<enc>") because
    // they are restricted to string literals in this slice.

    private static string? StringLiteralInner(AstNode node) =>
        node is LiteralNode { LiteralKind: LiteralKind.String } literal
            ? UnquoteModuleSpecifier(literal.Text)
            : null;

    private static string? NormalizeBufferEncoding(string inner) => inner.ToLowerInvariant() switch
    {
        "utf8" or "utf-8" => "utf8",
        "hex" => "hex",
        "base64" => "base64",
        _ => null,
    };

    private string BufferEncodingArgument(AstNode node, CallExpressionNode call, string api)
    {
        string? inner = StringLiteralInner(node);
        if (inner is null || NormalizeBufferEncoding(inner) is not { } enc)
            throw new IrLoweringException(call,
                $"{api} requires a string literal 'utf8', 'hex' or 'base64' encoding argument in this slice (TR-043).");
        return enc;
    }

    /// <summary>Tag for `buf.toString('<enc>')` method calls (TR-043); other
    /// receivers ignore the tag in codegen.</summary>
    private string? BufferToStringTag(CallExpressionNode call, string methodName)
    {
        if (methodName != "toString" || call.Arguments.Count != 1) return null;
        string? inner = StringLiteralInner(call.Arguments[0]);
        if (inner is null) return null;
        return NormalizeBufferEncoding(inner) is { } enc ? "bufenc:" + enc : null;
    }

    private IrOperand LowerBufferCall(CallExpressionNode call, string prop) => prop switch
    {
        "from" => LowerBufferFrom(call),
        "byteLength" => LowerBufferByteLength(call),
        "isBuffer" => LowerBufferIsBuffer(call),
        "alloc" or "allocUnsafe" => LowerBufferAlloc(call, prop),
        _ => throw new IrLoweringException(call,
            $"Buffer.{prop} is not supported in this runtime slice (TR-043 supports from, byteLength, isBuffer and alloc)."),
    };

    private IrOperand LowerBufferFrom(CallExpressionNode call)
    {
        RequireArgumentCount(call, 1, 2, "Buffer.from");
        if (call.Arguments[0] is SpreadElementNode)
            throw new IrLoweringException(call, "Buffer.from spread arguments are not supported (TR-043).");
        IrOperand value = LowerExpression(call.Arguments[0]);
        string enc = call.Arguments.Count == 2
            ? BufferEncodingArgument(call.Arguments[1], call, "Buffer.from")
            : "utf8";
        string result = _builder.NewRegister();
        _builder.Emit(new IrInstruction
        {
            Opcode = IrOpcode.Call, Result = result, Left = IrOperand.Function("$nodeBufferFrom"),
            Name = "bufenc:" + enc, Arguments = [new IrArgument(value)],
        });
        return IrOperand.Register(result);
    }

    private IrOperand LowerBufferByteLength(CallExpressionNode call)
    {
        RequireArgumentCount(call, 1, 2, "Buffer.byteLength");
        IrOperand value = LowerExpression(call.Arguments[0]);
        if (call.Arguments.Count == 2)
        {
            string enc = BufferEncodingArgument(call.Arguments[1], call, "Buffer.byteLength");
            if (enc != "utf8")
                throw new IrLoweringException(call,
                    $"Buffer.byteLength with '{enc}' encoding is not supported in this slice (TR-043 supports utf8).");
        }
        return EmitFsSpecialCall("$nodeBufferByteLength", value);
    }

    private IrOperand LowerBufferIsBuffer(CallExpressionNode call)
    {
        RequireArgumentCount(call, 1, 1, "Buffer.isBuffer");
        return EmitFsSpecialCall("$nodeBufferIsBuffer", LowerExpression(call.Arguments[0]));
    }

    private IrOperand LowerBufferAlloc(CallExpressionNode call, string prop)
    {
        RequireArgumentCount(call, 1, 1, $"Buffer.{prop}");
        return EmitFsSpecialCall("$nodeBufferAlloc", LowerExpression(call.Arguments[0]));
    }

    private IrOperand LowerConsoleLogCall(CallExpressionNode call, bool stderr = false)
    {
        if (call.Arguments.Any(a => a is SpreadElementNode))
            throw new IrLoweringException(call,
                $"console.{(stderr ? "error" : "log")} with spread arguments is not supported in this slice (TR-022)");
        var arguments = new List<IrArgument>();
        foreach (AstNode node in call.Arguments)
            arguments.Add(new IrArgument(LowerExpression(node)));
        if (arguments.Count == 0)
            arguments.Add(new IrArgument(EmitConstantOperand(IrConstant.String("\"\""))));
        string result = _builder.NewRegister();
        _builder.Emit(new IrInstruction
        {
            Opcode = IrOpcode.Call, Result = result,
            Left = IrOperand.Function(stderr ? "$nodeConsoleError" : "$nodeConsoleLog"),
            Arguments = arguments,
        });
        return IrOperand.Register(result);
    }

    /// <summary>process.stdout.write / process.stderr.write (TR-046): raw
    /// string to the standard handle, no added newline, returns true.</summary>
    private IrOperand LowerStdioWrite(CallExpressionNode call, bool stderr)
    {
        string api = stderr ? "process.stderr.write" : "process.stdout.write";
        RequireArgumentCount(call, 1, 2, api);
        if (call.Arguments.Count == 2 && call.Arguments[1] is not LiteralNode { LiteralKind: LiteralKind.Null })
        {
            string? inner = StringLiteralInner(call.Arguments[1]);
            if (inner is null || NormalizeBufferEncoding(inner) != "utf8")
                throw new IrLoweringException(call,
                    $"{api} requires a string literal 'utf8' encoding argument in this slice (TR-046).");
        }
        IrOperand data = LowerExpression(call.Arguments[0]);
        return EmitFsSpecialCall(stderr ? "$nodeStderrWrite" : "$nodeStdoutWrite", data);
    }

    private IrOperand LowerPathCall(CallExpressionNode call, string prop) => prop switch
    {
        "join" => LowerPathJoin(call),
        "dirname" or "basename" => LowerPathUnary(call, prop),
        _ => throw new IrLoweringException(call,
            $"path.{prop} is not supported in this runtime slice (TR-024 supports join, dirname and basename)."),
    };

    private IrOperand LowerPathJoin(CallExpressionNode call)
    {
        var segments = new List<IrOperand>();
        foreach (AstNode argument in call.Arguments)
        {
            if (argument is SpreadElementNode)
                throw new IrLoweringException(call, "path.join spread arguments are not supported (TR-024).");
            segments.Add(LowerExpression(argument));
        }
        return EmitFsSpecialCall("$nodePathJoin", segments.ToArray());
    }

    private IrOperand LowerPathUnary(CallExpressionNode call, string prop)
    {
        RequireArgumentCount(call, 1, 1, $"path.{prop}");
        return EmitFsSpecialCall(prop == "dirname" ? "$nodePathDirname" : "$nodePathBasename",
            LowerExpression(call.Arguments[0]));
    }

    /// <summary>net provider (layered SDK composition root entry):
    /// method name → lowering, shared by member and named-import paths.</summary>
    private static readonly Dictionary<string, Func<AstLowerer, CallExpressionNode, IrOperand>> NetMethods = new()
    {
        ["createServer"] = static (self, call) => self.LowerNetCreateServer(call),
        ["connect"] = static (self, call) => self.LowerNetConnect(call),
        ["createConnection"] = static (self, call) => self.LowerNetConnect(call),
    };

    private IrOperand LowerNetCreateServer(CallExpressionNode call)
    {
        RequireArgumentCount(call, 0, 1, "net.createServer");
        IrOperand listener = call.Arguments.Count == 1
            ? LowerExpression(call.Arguments[0])
            : EmitConstantOperand(IrConstant.Numeric("0"));
        return EmitFsSpecialCall("$nodeNetCreateServer", listener);
    }

    private IrOperand LowerNetConnect(CallExpressionNode call)
    {
        RequireArgumentCount(call, 1, 3, "net.connect");
        return EmitFsSpecialCall("$nodeNetConnect",
            call.Arguments.Select(a => LowerExpression(a)).ToArray());
    }

    /// <summary>tls provider (layered SDK composition root entry):
    /// method name → lowering, shared by member and named-import paths.
    /// The surface is byte-stream shaped like <see cref="NetMethods"/> so
    /// stdlib/http-shared.ts can compose over either transport.</summary>
    private static readonly Dictionary<string, Func<AstLowerer, CallExpressionNode, IrOperand>> TlsMethods = new()
    {
        ["connect"] = static (self, call) => self.LowerTlsConnect(call),
        ["createServer"] = static (self, call) => self.LowerTlsCreateServer(call),
    };

    /// <summary>tls.connect(host, port, serverName, rejectUnauthorized):
    /// opens a WinHTTP TLS socket (Windows); Linux mode fails in codegen
    /// with a clear unsupported-target diagnostic (TR-056-C).</summary>
    private IrOperand LowerTlsConnect(CallExpressionNode call)
    {
        RequireArgumentCount(call, 4, 4, "tls.connect");
        return EmitFsSpecialCall("$nodeTlsConnect",
            call.Arguments.Select(a => LowerExpression(a)).ToArray());
    }

    /// <summary>tls.createServer(pfx, passphrase, connectionListener):
    /// Schannel listener (PFX bytes/path or null for the embedded
    /// development certificate) whose accepted sockets present the
    /// net-socket surface decrypted (TR-057).</summary>
    private IrOperand LowerTlsCreateServer(CallExpressionNode call)
    {
        RequireArgumentCount(call, 3, 3, "tls.createServer");
        return EmitFsSpecialCall("$nodeTlsCreateServer",
            call.Arguments.Select(a => LowerExpression(a)).ToArray());
    }

    private IrOperand LowerNamedBuiltinCall(CallExpressionNode call, string module, string imported)
    {
        if (module == "net" && NetMethods.TryGetValue(imported, out var netLower))
            return netLower(this, call);
        if (module == "tls" && TlsMethods.TryGetValue(imported, out var tlsLower))
            return tlsLower(this, call);
        return (module, imported) switch
        {
        ("fs", _) => LowerFsCall(call, imported),
        ("os", "platform") => EmitFsSpecialCall("$nodePlatform"),
        ("os", "arch") => EmitConstantOperand(IrConstant.String("\"x64\"")),
        ("os", _) => throw new IrLoweringException(call,
            $"os.{imported} is not supported in this runtime slice (TR-022 supports platform/arch)."),
        ("path", _) => LowerPathCall(call, imported),
        ("console", "log") => LowerConsoleLogCall(call),
        ("console", "error") => LowerConsoleLogCall(call, stderr: true),
        ("console", _) => throw new IrLoweringException(call,
            $"console.{imported} is not supported in this runtime slice (TR-022 supports log)."),
        _ => throw new IrLoweringException(call,
            $"Named import '{imported}' from '{module}' is not supported in this runtime slice (TR-025)."),
        };
    }

    // ---------- ambient fs surface (TR-023) ----------

    private IrOperand EmitFsSpecialCall(string target, params IrOperand[] arguments)
    {
        string result = _builder.NewRegister();
        _builder.Emit(new IrInstruction
        {
            Opcode = IrOpcode.Call, Result = result, Left = IrOperand.Function(target),
            Arguments = arguments.Select(a => new IrArgument(a)).ToList(),
        });
        return IrOperand.Register(result);
    }

    private static void RequireArgumentCount(NewExpressionNode creation, int min, int max, string api)
    {
        if (creation.Arguments.Count < min || creation.Arguments.Count > max)
            throw new IrLoweringException(creation,
                $"{api} expects {(min == max ? min.ToString(System.Globalization.CultureInfo.InvariantCulture) : $"{min}..{max}")} argument(s) but got {creation.Arguments.Count} (TR-034).");
    }

    private static void RequireArgumentCount(CallExpressionNode call, int min, int max, string api)
    {
        if (call.Arguments.Count < min || call.Arguments.Count > max)
            throw new IrLoweringException(call,
                $"{api} expects {(min == max ? min.ToString(System.Globalization.CultureInfo.InvariantCulture) : $"{min}..{max}")} argument(s) but got {call.Arguments.Count} (TR-023).");
    }

    private static void RequireUtf8Encoding(AstNode node, CallExpressionNode call, string api)
    {
        string? inner = node is LiteralNode { LiteralKind: LiteralKind.String } literal
            ? (literal.Text.Length >= 2 && (literal.Text[0] is '"' or '\'') && literal.Text[^1] == literal.Text[0]
                ? literal.Text[1..^1]
                : literal.Text)
            : null;
        if (inner is null || !(string.Equals(inner, "utf8", StringComparison.OrdinalIgnoreCase)
            || string.Equals(inner, "utf-8", StringComparison.OrdinalIgnoreCase)))
            throw new IrLoweringException(call,
                $"{api} requires a string literal 'utf8' encoding argument in this runtime slice (TR-023); other encodings and Buffer results are not supported yet.");
    }

    private IrOperand LowerFsCall(CallExpressionNode call, string prop) => prop switch
    {
        "existsSync" => LowerFsExists(call),
        "writeFileSync" => LowerFsWrite(call, argumentOffset: 0, "fs.writeFileSync"),
        "readFileSync" => LowerFsReadSync(call),
        "readFile" => LowerFsReadCallback(call),
        "appendFileSync" => LowerFsAppend(call, "fs.appendFileSync", "$nodeFsAppend"),
        "statSync" => LowerFsStat(call, "fs.statSync", "$nodeFsStat"),
        "readdirSync" => LowerFsReaddir(call, "fs.readdirSync", "$nodeFsReaddir"),
        "mkdirSync" => LowerFsMkdir(call, "fs.mkdirSync", "$nodeFsMkdir"),
        "rmSync" => LowerFsRm(call, "fs.rmSync", "$nodeFsRm"),
        "appendFile" => LowerFsAppendCallback(call),
        "createReadStream" => LowerFsCreateReadStream(call),
        "createWriteStream" => LowerFsCreateWriteStream(call),
        "stat" => LowerFsStatCallback(call),
        "readdir" => LowerFsReaddirCallback(call),
        "mkdir" => LowerFsMkdirCallback(call),
        "rm" => LowerFsRmCallback(call),
        _ => throw new IrLoweringException(call,
            $"fs.{prop} is not supported in this runtime slice (TR-023/TR-044 support existsSync, readFileSync, writeFileSync, appendFileSync, statSync, readdirSync, mkdirSync, rmSync and callback forms)."),
    };

    private IrOperand LowerFsPromisesCall(CallExpressionNode call, string prop) => prop switch
    {
        // fs.promises operations settle a real promise; failures reject with
        // an Error object rather than throwing synchronously (TR-044).
        "writeFile" => LowerFsWrite(call, argumentOffset: 0, "fs.promises.writeFile", "$nodeFsWritePromise"),
        "readFile" => LowerFsReadSync(call, "fs.promises.readFile", "$nodeFsReadPromise"),
        "appendFile" => LowerFsAppend(call, "fs.promises.appendFile", "$nodeFsAppendPromise"),
        "stat" => LowerFsStat(call, "fs.promises.stat", "$nodeFsStatPromise"),
        "readdir" => LowerFsReaddir(call, "fs.promises.readdir", "$nodeFsReaddirPromise"),
        "mkdir" => LowerFsMkdir(call, "fs.promises.mkdir", "$nodeFsMkdirPromise"),
        "rm" => LowerFsRm(call, "fs.promises.rm", "$nodeFsRmPromise"),
        _ => throw new IrLoweringException(call,
            $"fs.promises.{prop} is not supported in this runtime slice (TR-023/TR-044 support readFile, writeFile, appendFile, stat, readdir, mkdir and rm)."),
    };

    // ---------- expanded fs ops (TR-044) ----------

    private bool _statHelpersNeeded;

    private IrOperand EmitFsNamedSpecialCall(string target, string? name, params IrOperand[] arguments)
    {
        string result = _builder.NewRegister();
        _builder.Emit(new IrInstruction
        {
            Opcode = IrOpcode.Call, Result = result, Left = IrOperand.Function(target), Name = name,
            Arguments = arguments.Select(a => new IrArgument(a)).ToList(),
        });
        return IrOperand.Register(result);
    }

    private static bool OptionsHasTrue(AstNode? node, string name)
    {
        if (node is not ObjectLiteralNode obj) return false;
        foreach (AstNode prop in obj.Properties)
        {
            if (prop is not PropertyAssignmentNode pa || pa.Value is not LiteralNode { LiteralKind: LiteralKind.True })
                continue;
            string? key = pa.Key switch
            {
                IdentifierNode id => id.Name,
                LiteralNode { LiteralKind: LiteralKind.String } lit => StringLiteralInner(lit),
                _ => null,
            };
            if (key == name) return true;
        }
        return false;
    }

    // ---------- timers and process.nextTick (TR-045) ----------

    private IrOperand LowerTimerSchedule(CallExpressionNode call, string target)
    {
        if (call.Arguments.Count < 1)
            throw new IrLoweringException(call, $"{(target == "$nodeSetInterval" ? "setInterval" : "setTimeout")} expects at least a callback argument (TR-045).");
        if (call.Arguments.Any(a => a is SpreadElementNode))
            throw new IrLoweringException(call, "Timer spread arguments are not supported (TR-045).");
        var arguments = new List<IrArgument>();
        foreach (AstNode argument in call.Arguments)
            arguments.Add(new IrArgument(LowerExpression(argument)));
        string result = _builder.NewRegister();
        _builder.Emit(new IrInstruction
        {
            Opcode = IrOpcode.Call, Result = result, Left = IrOperand.Function(target), Arguments = arguments,
        });
        return IrOperand.Register(result);
    }

    private IrOperand LowerProcessNextTick(CallExpressionNode call)
    {
        if (call.Arguments.Count < 1)
            throw new IrLoweringException(call, "process.nextTick expects at least a callback argument (TR-045).");
        if (call.Arguments.Any(a => a is SpreadElementNode))
            throw new IrLoweringException(call, "process.nextTick spread arguments are not supported (TR-045).");
        var arguments = new List<IrArgument>();
        foreach (AstNode argument in call.Arguments)
            arguments.Add(new IrArgument(LowerExpression(argument)));
        string result = _builder.NewRegister();
        _builder.Emit(new IrInstruction
        {
            Opcode = IrOpcode.Call, Result = result, Left = IrOperand.Function("$nodeProcessNextTick"), Arguments = arguments,
        });
        return IrOperand.Register(result);
    }

    private IrOperand LowerFsStat(CallExpressionNode call, string api, string special)
    {
        RequireArgumentCount(call, 1, 2, api);
        _statHelpersNeeded = true;
        return EmitFsSpecialCall(special, LowerExpression(call.Arguments[0]));
    }

    private IrOperand LowerFsReaddir(CallExpressionNode call, string api, string special)
    {
        RequireArgumentCount(call, 1, 2, api);
        return EmitFsSpecialCall(special, LowerExpression(call.Arguments[0]));
    }

    private IrOperand LowerFsMkdir(CallExpressionNode call, string api, string special)
    {
        RequireArgumentCount(call, 1, 2, api);
        IrOperand path = LowerExpression(call.Arguments[0]);
        string? tag = call.Arguments.Count == 2 && OptionsHasTrue(call.Arguments[1], "recursive")
            ? "fsmkdir:recursive" : null;
        return EmitFsNamedSpecialCall(special, tag, path);
    }

    private IrOperand LowerFsAppend(CallExpressionNode call, string api, string special)
    {
        RequireArgumentCount(call, 2, 3, api);
        if (call.Arguments.Count == 3 && call.Arguments[2] is not LiteralNode { LiteralKind: LiteralKind.Null })
        {
            string? inner = StringLiteralInner(call.Arguments[2]);
            if (inner is null || NormalizeBufferEncoding(inner) != "utf8")
                throw new IrLoweringException(call,
                    $"{api} requires a string literal 'utf8' encoding argument in this slice (TR-044).");
        }
        IrOperand path = LowerExpression(call.Arguments[0]);
        IrOperand data = LowerExpression(call.Arguments[1]);
        return EmitFsSpecialCall(special, path, data);
    }

    private IrOperand LowerFsRm(CallExpressionNode call, string api, string special)
    {
        RequireArgumentCount(call, 1, 2, api);
        IrOperand path = LowerExpression(call.Arguments[0]);
        var flags = new List<string>();
        if (call.Arguments.Count == 2)
        {
            if (OptionsHasTrue(call.Arguments[1], "recursive")) flags.Add("recursive");
            if (OptionsHasTrue(call.Arguments[1], "force")) flags.Add("force");
        }
        string? tag = flags.Count > 0 ? "fsrm:" + string.Join(",", flags) : null;
        return EmitFsNamedSpecialCall(special, tag, path);
    }

    /// <summary>Error-first callback invocation shared by the fs callback
    /// forms (TR-044): the special call leaves err in $fsErr and data as its
    /// result; the callback receives (err, data).</summary>
    private IrOperand LowerFsErrCallback(CallExpressionNode call, AstNode callbackNode, Func<IrOperand> emitData)
    {
        if (callbackNode is SpreadElementNode)
            throw new IrLoweringException(call, "fs callback may not be a spread element (TR-044).");
        IrOperand data = emitData();
        IrOperand callback = LowerExpression(callbackNode);
        string callbackResult = _builder.NewRegister();
        _builder.Emit(new IrInstruction
        {
            Opcode = IrOpcode.Call, Result = callbackResult, Left = callback, CalleeIsClosure = _needsClosures,
            Arguments = [new IrArgument(IrOperand.Variable("$fsErr")), new IrArgument(data)],
        });
        return UndefinedOperand();
    }

    private IrOperand LowerFsCreateWriteStream(CallExpressionNode call)
    {
        RequireArgumentCount(call, 1, 2, "fs.createWriteStream");
        if (call.Arguments.Count == 2 && call.Arguments[1] is not ObjectLiteralNode)
            throw new IrLoweringException(call, "fs.createWriteStream options must be an object literal in this slice.");
        return EmitFsSpecialCall("$nodeFsCreateWriteStream", LowerExpression(call.Arguments[0]));
    }

    private IrOperand LowerFsCreateReadStream(CallExpressionNode call)
    {
        RequireArgumentCount(call, 1, 2, "fs.createReadStream");
        // Encoding option (P3.11): string-literal `encoding` in an object
        // literal selects utf8 string chunks; default (and anything else)
        // delivers Buffer chunks like Node. Travels as Name "bufsenc:<mode>".
        string enc = "buffer";
        if (call.Arguments.Count == 2)
        {
            if (call.Arguments[1] is not ObjectLiteralNode opts)
                throw new IrLoweringException(call, "fs.createReadStream options must be an object literal in this slice.");
            foreach (AstNode prop in opts.Properties)
            {
                if (prop is not PropertyAssignmentNode { IsComputed: false } pa) continue;
                bool isEncoding = (pa.Key is IdentifierNode kid && kid.Name == "encoding")
                    || (pa.Key is LiteralNode { LiteralKind: LiteralKind.String } kl && UnquoteModuleSpecifier(kl.Text) == "encoding");
                if (!isEncoding) continue;
                string? inner = StringLiteralInner(pa.Value);
                if (inner is null)
                    throw new IrLoweringException(call, "fs.createReadStream encoding requires a string literal in this slice.");
                enc = NormalizeBufferEncoding(inner) == "utf8" ? "utf8" : "buffer";
                if (NormalizeBufferEncoding(inner) is null)
                    throw new IrLoweringException(call, $"fs.createReadStream encoding '{inner}' is not supported in this slice (use 'utf8').");
            }
        }
        string result = _builder.NewRegister();
        _builder.Emit(new IrInstruction
        {
            Opcode = IrOpcode.Call, Result = result, Left = IrOperand.Function("$nodeFsCreateReadStream"),
            Name = "bufsenc:" + enc, Arguments = [new IrArgument(LowerExpression(call.Arguments[0]))],
        });
        return IrOperand.Register(result);
    }

    private IrOperand LowerFsStatCallback(CallExpressionNode call)
    {
        RequireArgumentCount(call, 1, 2, "fs.stat");
        _statHelpersNeeded = true;
        IrOperand path = LowerExpression(call.Arguments[0]);
        return LowerFsErrCallback(call, call.Arguments[^1], () => EmitFsSpecialCall("$nodeFsStatCb", path));
    }

    private IrOperand LowerFsReaddirCallback(CallExpressionNode call)
    {
        RequireArgumentCount(call, 1, 2, "fs.readdir");
        IrOperand path = LowerExpression(call.Arguments[0]);
        return LowerFsErrCallback(call, call.Arguments[^1], () => EmitFsSpecialCall("$nodeFsReaddirCb", path));
    }

    private IrOperand LowerFsMkdirCallback(CallExpressionNode call)
    {
        RequireArgumentCount(call, 2, 3, "fs.mkdir");
        IrOperand path = LowerExpression(call.Arguments[0]);
        string? tag = call.Arguments.Count == 3 && OptionsHasTrue(call.Arguments[1], "recursive")
            ? "fsmkdir:recursive" : null;
        return LowerFsErrCallback(call, call.Arguments[^1], () => EmitFsNamedSpecialCall("$nodeFsMkdirCb", tag, path));
    }

    private IrOperand LowerFsAppendCallback(CallExpressionNode call)
    {
        RequireArgumentCount(call, 3, 4, "fs.appendFile");
        if (call.Arguments.Count == 4 && call.Arguments[2] is not LiteralNode { LiteralKind: LiteralKind.Null })
        {
            string? inner = StringLiteralInner(call.Arguments[2]);
            if (inner is null || NormalizeBufferEncoding(inner) != "utf8")
                throw new IrLoweringException(call,
                    "fs.appendFile requires a string literal 'utf8' encoding argument in this slice (TR-044).");
        }
        IrOperand path = LowerExpression(call.Arguments[0]);
        IrOperand data = LowerExpression(call.Arguments[1]);
        return LowerFsErrCallback(call, call.Arguments[^1], () => EmitFsSpecialCall("$nodeFsAppendCb", path, data));
    }

    private IrOperand LowerFsRmCallback(CallExpressionNode call)
    {
        RequireArgumentCount(call, 2, 3, "fs.rm");
        IrOperand path = LowerExpression(call.Arguments[0]);
        var flags = new List<string>();
        if (call.Arguments.Count == 3)
        {
            if (OptionsHasTrue(call.Arguments[1], "recursive")) flags.Add("recursive");
            if (OptionsHasTrue(call.Arguments[1], "force")) flags.Add("force");
        }
        string? tag = flags.Count > 0 ? "fsrm:" + string.Join(",", flags) : null;
        return LowerFsErrCallback(call, call.Arguments[^1], () => EmitFsNamedSpecialCall("$nodeFsRmCb", tag, path));
    }

    /// <summary>Stat helper methods (TR-044): $statIsFile/$statIsDirectory
    /// read the stat object's mode field (0 = file, 1 = directory).</summary>
    private void EmitStatHelpers()
    {
        EmitStatHelper("$statIsFile", modeValue: 0);
        EmitStatHelper("$statIsDirectory", modeValue: 1);
    }

    private void EmitStatHelper(string name, int modeValue)
    {
        if (_functions.Any(f => f.Name == name)) return;
        _builder = new FunctionBuilder(name, returnType: null);
        _builder.InitCurrent();
        _builder.EntrySkipCount = 0;
        _builder.Parameters.Add(new IrParameter("$this", "$this", null));
        string modeReg = _builder.NewRegister();
        _builder.Emit(new IrInstruction { Opcode = IrOpcode.LoadMember, Result = modeReg, Left = IrOperand.Variable("$this"), Name = "mode" });
        string cmpReg = _builder.NewRegister();
        _builder.Emit(new IrInstruction
        {
            Opcode = IrOpcode.Binary, Result = cmpReg, Left = IrOperand.Register(modeReg),
            Right = IrOperand.Literal(IrConstant.Numeric(modeValue.ToString(System.Globalization.CultureInfo.InvariantCulture))),
            Operator = TokenKind.StrictEquals,
        });
        _builder.Emit(new IrInstruction { Opcode = IrOpcode.Return, Left = IrOperand.Register(cmpReg) });
        FinishFunction();
    }

    private IrOperand EmitFulfilledPromise(IrOperand value)
    {
        IrOperand promise = EmitFsSpecialCall("$promiseNew");
        EmitFsSpecialCall("$promiseSettleResolve", promise, value);
        return promise;
    }

    private IrOperand LowerFsExists(CallExpressionNode call)
    {
        RequireArgumentCount(call, 1, 1, "fs.existsSync");
        IrOperand path = LowerExpression(call.Arguments[0]);
        return EmitFsSpecialCall("$nodeFsExists", path);
    }

    private IrOperand LowerFsWrite(CallExpressionNode call, int argumentOffset, string api, string special = "$nodeFsWrite")
    {
        RequireArgumentCount(call, argumentOffset + 2, argumentOffset + 3, api);
        if (call.Arguments.Count == argumentOffset + 3)
            RequireUtf8Encoding(call.Arguments[argumentOffset + 2], call, api);
        IrOperand path = LowerExpression(call.Arguments[argumentOffset]);
        IrOperand data = LowerExpression(call.Arguments[argumentOffset + 1]);
        return EmitFsSpecialCall(special, path, data);
    }

    private IrOperand LowerFsReadSync(CallExpressionNode call, string api = "fs.readFileSync", string special = "$nodeFsReadUtf8")
    {
        RequireArgumentCount(call, 1, 2, api);
        IrOperand path = LowerExpression(call.Arguments[0]);
        // No (or null/undefined) encoding: the result is a Buffer (TR-043).
        string bufferSpecial = special == "$nodeFsReadPromise" ? "$nodeFsReadBufferPromise" : "$nodeFsReadBuffer";
        if (call.Arguments.Count == 1) return EmitFsSpecialCall(bufferSpecial, path);
        if (call.Arguments[1] is LiteralNode { LiteralKind: LiteralKind.Null })
            return EmitFsSpecialCall(bufferSpecial, path);
        RequireUtf8Encoding(call.Arguments[1], call, api);
        return EmitFsSpecialCall(special, path);
    }

    private IrOperand LowerFsReadCallback(CallExpressionNode call)
    {
        AstNode callbackNode;
        string readSpecial = "$nodeFsReadCbBuffer"; // no encoding -> Buffer data (TR-043)
        if (call.Arguments.Count == 2)
        {
            callbackNode = call.Arguments[1];
        }
        else if (call.Arguments.Count == 3)
        {
            RequireUtf8Encoding(call.Arguments[1], call, "fs.readFile");
            readSpecial = "$nodeFsReadCb";
            callbackNode = call.Arguments[2];
        }
        else
        {
            throw new IrLoweringException(call,
                $"fs.readFile expects (path, callback) or (path, 'utf8', callback) but got {call.Arguments.Count} argument(s) (TR-023).");
        }
        if (callbackNode is SpreadElementNode)
            throw new IrLoweringException(call, "fs.readFile callback may not be a spread element (TR-023).");

        IrOperand path = LowerExpression(call.Arguments[0]);
        IrOperand callback = LowerExpression(callbackNode);
        IrOperand data = EmitFsSpecialCall(readSpecial, path);
        string callbackResult = _builder.NewRegister();
        _builder.Emit(new IrInstruction
        {
            Opcode = IrOpcode.Call, Result = callbackResult, Left = callback, CalleeIsClosure = _needsClosures,
            Arguments = [new IrArgument(IrOperand.Variable("$fsErr")), new IrArgument(data)],
        });
        return UndefinedOperand(); // fs.readFile itself returns undefined in Node
    }

    private IrOperand LowerPromiseThen(CallExpressionNode call, MemberExpressionNode callee, string prop)
    {
        IrOperand parent = LowerExpression(callee.Object);
        IrOperand onFulfilled = UndefinedOperand();
        IrOperand onRejected = UndefinedOperand();
        int kind = 0;
        switch (prop)
        {
            case "then":
                RequireArgumentCount(call, 1, 2, "then");
                onFulfilled = LowerExpression(call.Arguments[0]);
                if (call.Arguments.Count == 2) onRejected = LowerExpression(call.Arguments[1]);
                break;
            case "catch":
                RequireArgumentCount(call, 1, 1, "catch");
                onRejected = LowerExpression(call.Arguments[0]);
                break;
            case "finally":
                RequireArgumentCount(call, 1, 1, "finally");
                onFulfilled = LowerExpression(call.Arguments[0]);
                kind = 2;
                break;
        }
        IrOperand child = EmitFsSpecialCall("$promiseNew");
        string childRegister = child.Name!;
        _builder.Emit(new IrInstruction
        {
            Opcode = IrOpcode.Call, Result = childRegister, Left = IrOperand.Function("$promiseThen"),
            Arguments =
            [
                new IrArgument(parent), new IrArgument(onFulfilled), new IrArgument(onRejected),
                new IrArgument(child),
                new IrArgument(IrOperand.Literal(IrConstant.Numeric(kind.ToString(System.Globalization.CultureInfo.InvariantCulture)))),
            ],
        });
        return child;
    }

    /// <summary>True for the ambient Error constructors (TR-042); a
    /// user-declared `Error` shadows the ambient and is not matched.</summary>
    private bool IsErrorConstructor(IdentifierNode id, out string kind)
    {
        kind = id.Name;
        return kind is "Error" or "TypeError" or "RangeError"
            && _scopes.TryResolve(id, out var declaration) && declaration is not null
            && declaration.Node is ProgramNode;
    }

    /// <summary>Error object creation (TR-042): a dynamic object carrying
    /// name/message/stack (message converted to string, default "").</summary>
    private IrOperand LowerErrorCreation(IReadOnlyList<AstNode> arguments, string kind, AstNode node)
    {
        if (arguments.Count > 1)
            throw new IrLoweringException(node, $"{kind} constructor takes at most one argument (TR-042).");
        IrOperand message = arguments.Count == 1
            ? EmitFsSpecialCall("$nodeToStringString", LowerExpression(arguments[0]))
            : EmitConstantOperand(IrConstant.String("\"\""));
        IrOperand obj = EmitGenDynObject();
        EmitGenStoreMember(obj, "name", EmitConstantOperand(IrConstant.String($"\"{kind}\"")));
        EmitGenStoreMember(obj, "message", message);
        EmitGenStoreMember(obj, "stack", EmitConstantOperand(IrConstant.String("\"\"")));
        return obj;
    }

    /// <summary>`new Promise(executor)` (TR-034): allocate the promise, hand the
    /// executor bound resolve/reject objects, and reject if the executor throws.</summary>
    private IrOperand LowerPromiseExecutor(NewExpressionNode creation)
    {
        RequireArgumentCount(creation, 1, 1, "Promise constructor");
        if (ExecutorParameterIds(creation) is not { } ids)
            throw new IrLoweringException(creation,
                "Promise executor must be an inline function or named function declaration with plain resolve/reject identifier parameters (TR-034).");
        _executorParams[ids.Resolve] = true;
        if (ids.Reject is not null) _executorParams[ids.Reject] = false;

        IrOperand executor = LowerExpression(creation.Arguments[0]);
        IrOperand promise = EmitFsSpecialCall("$promiseNew");
        IrOperand resolveObject = EmitBoundSettler(promise, fulfilled: true);
        IrOperand rejectObject = EmitBoundSettler(promise, fulfilled: false);

        string exceptionSlot = NewSyntheticSlot("promiseExc");
        string handlerSlot = NewSyntheticSlot("promiseHandler");
        var catchBlock = _builder.NewBlock("promise-executor-catch");
        var afterBlock = _builder.NewBlock("promise-executor-after");
        EmitPushHandlerCore(exceptionSlot, handlerSlot, catchBlock.Label);
        string executorResult = _builder.NewRegister();
        _builder.Emit(new IrInstruction
        {
            Opcode = IrOpcode.Call, Result = executorResult, Left = executor, CalleeIsClosure = _needsClosures,
            Arguments = [new IrArgument(resolveObject), new IrArgument(rejectObject)],
        });
        EmitPopHandler(handlerSlot);
        EmitBranch(afterBlock.Label);

        _builder.Start(catchBlock);
        EmitPopHandler(handlerSlot);
        EmitFsSpecialCall("$promiseSettleReject", promise, EmitLoadSlotOperand(exceptionSlot));
        EmitBranch(afterBlock.Label);

        _builder.Start(afterBlock);
        return promise;
    }

    private IrOperand EmitBoundSettler(IrOperand promise, bool fulfilled)
    {
        string bound = _builder.NewRegister();
        _builder.Emit(new IrInstruction
        {
            // Third field (tag) makes the header (3,3), distinguishing bound
            // settlers from closures (2,2) when invoked as timer callbacks.
            Opcode = IrOpcode.AllocateObject, Result = bound, FieldNames = ["promise", "fulfilled", "tag"],
        });
        var target = IrOperand.Register(bound);
        _builder.Emit(new IrInstruction { Opcode = IrOpcode.StoreMember, Left = target, Right = promise, Name = "promise" });
        IrOperand flag = EmitConstantOperand(IrConstant.Numeric(fulfilled ? "1" : "0"));
        _builder.Emit(new IrInstruction { Opcode = IrOpcode.StoreMember, Left = target, Right = flag, Name = "fulfilled" });
        IrOperand tag = EmitConstantOperand(IrConstant.Numeric("7"));
        _builder.Emit(new IrInstruction { Opcode = IrOpcode.StoreMember, Left = target, Right = tag, Name = "tag" });
        return target;
    }

    private IrOperand LowerCall(NewExpressionNode creation, bool isNew)
    {
        // new Promise(executor) (TR-034).
        if (creation.Callee is IdentifierNode promiseId && BuiltinModuleOf(promiseId) == "Promise")
            return LowerPromiseExecutor(creation);

        // new Error(...) / TypeError / RangeError (TR-042): build the error
        // object directly; user-declared shadow classes keep the generic path.
        if (creation.Callee is IdentifierNode errId && IsErrorConstructor(errId, out string errKind))
            return LowerErrorCreation(creation.Arguments, errKind, creation);

        // Evaluation order: callee, allocate `this`, then arguments, then construct.
        IrOperand callee = LowerExpression(creation.Callee);

        string? className = null;
        string? classSlotName = null;
        string[] fieldNames = [];
        if (creation.Callee is IdentifierNode id
            && ResolveClassLikeNode(id) is { } classInfo)
        {
            className = classInfo.CtorName;
            classSlotName = classInfo.SlotName;
            fieldNames = CollectClassFieldNamesFor(classInfo.ClassNode);
        }
        else if (creation.Callee is ClassExpressionNode inlineExpr
            && _syntheticProtoFieldByNode.TryGetValue(inlineExpr, out string? inlineField)
            && _context.FunctionNames.TryGetValue(inlineExpr, out string? inlineCtorName))
        {
            className = inlineCtorName;
            classSlotName = inlineField;
            fieldNames = CollectClassFieldNamesFor(inlineExpr);
        }
        else if (creation.Callee is IdentifierNode importId
            && _scopes.TryResolve(importId, out var importDecl) && importDecl is not null
            && importDecl.Kind == DeclarationKind.ImportBinding
            && _context.ExternalClasses.TryGetValue(importDecl.Name, out var extClass))
        {
            // Imported class (P3.13): allocate with the exporter's real
            // field layout and prototype cell so method dispatch works
            // chained or assigned, with or without closure materialization.
            classSlotName = extClass.ProtoSlot;
            fieldNames = extClass.Fields;
        }

        string thisRegister = _builder.NewRegister();
        _builder.Emit(new IrInstruction
        {
            Opcode = IrOpcode.AllocateObject, Result = thisRegister,
            FieldNames = fieldNames, ObjectTypeName = className, Name = classSlotName,
        });

        var arguments = new List<IrArgument> { new(IrOperand.Register(thisRegister)) };
        foreach (AstNode argument in creation.Arguments)
        {
            arguments.Add(argument is SpreadElementNode spread
                ? new IrArgument(LowerExpression(spread.Argument), IsSpread: true)
                : new IrArgument(LowerExpression(argument)));
        }
        string result = _builder.NewRegister();
        _builder.Emit(new IrInstruction
        {
            Opcode = IrOpcode.Call, Result = result, Left = callee, Arguments = arguments, IsNew = true, CalleeIsClosure = _needsClosures,
        });
        return IrOperand.Register(result);
    }

    /// <summary>
    /// Static field names of a class: declared properties in order, then any
    /// <c>this.&lt;field&gt;</c> assigned in constructor/method bodies
    /// (nested classes and nested non-arrow functions excluded).
    /// </summary>
    internal static string[] CollectClassFieldNamesFor(AstNode classNode)
    {
        if (classNode is FunctionDeclarationNode function)
        {
            var names = new List<string>();
            void Add(string name)
            {
                if (!names.Contains(name)) names.Add(name);
            }
            void ScanFunctionBody(AstNode node)
            {
                if (node is ClassDeclarationNode or ClassExpressionNode) return;
                if (node is FunctionDeclarationNode or FunctionExpressionNode) return;
                if (node is AssignmentExpressionNode { Left: MemberExpressionNode { Object: ThisNode, PropertyName: { } field } })
                    Add(MangleFieldName(classNode, field));
                foreach (AstNode child in node.Children) ScanFunctionBody(child);
            }
            if (function.Body is not null) ScanFunctionBody(function.Body);
            return [.. names];
        }
        return CollectClassFieldNames(classNode);
    }

    private static string[] CollectClassFieldNames(AstNode classNode)
    {
        var members = classNode is ClassDeclarationNode decl ? decl.Members
            : ((ClassExpressionNode)classNode).Members;
        var names = new List<string>();
        void Add(string name)
        {
            if (!names.Contains(name)) names.Add(name);
        }
        foreach (AstNode member in members)
            if (member is PropertyDefinitionNode { Name.Length: > 0 } property
                && !property.Modifiers.Contains(TokenKind.KeywordStatic))
                Add(MangleFieldName(classNode, property.Name));

        void Scan(AstNode node)
        {
            if (node is ClassDeclarationNode or ClassExpressionNode) return; // nested class: separate layout
            if (node is FunctionDeclarationNode or FunctionExpressionNode) return; // nested `this` is not ours (arrows capture this and are scanned)
            if (node is AssignmentExpressionNode { Left: MemberExpressionNode { Object: ThisNode, PropertyName: { } field } })
                Add(MangleFieldName(classNode, field));
            foreach (AstNode child in node.Children) Scan(child);
        }
        foreach (AstNode member in members) Scan(member);
        return [.. names];
    }

    private IrOperand LowerTemplateString(TemplateLiteralNode template)
    {
        IrOperand current = EmitConstantOperand(new IrConstant(
            IrConstantKind.String, TemplateQuasiContent(template.Quasis[0]),
            StringValue: TemplateQuasiContent(template.Quasis[0])));
        for (int i = 0; i < template.Expressions.Count; i++)
        {
            // Interpolated parts convert through ToString (TR-038).
            IrOperand part = EmitFsSpecialCall("$nodeToStringString", LowerExpression(template.Expressions[i]));
            string joined = _builder.NewRegister();
            _builder.Emit(new IrInstruction
            {
                Opcode = IrOpcode.Binary, Result = joined, Left = current, Right = part, Operator = TokenKind.Plus,
            });
            current = IrOperand.Register(joined);
            string quasi = TemplateQuasiContent(template.Quasis[i + 1]);
            if (quasi.Length > 0)
            {
                IrOperand quasiOperand = EmitConstantOperand(new IrConstant(IrConstantKind.String, quasi, StringValue: quasi));
                string next = _builder.NewRegister();
                _builder.Emit(new IrInstruction
                {
                    Opcode = IrOpcode.Binary, Result = next, Left = current, Right = quasiOperand, Operator = TokenKind.Plus,
                });
                current = IrOperand.Register(next);
            }
        }
        return current;
    }

    private static string TemplateQuasiContent(string segment)
    {
        string s = segment;
        if (s.Length > 0 && s[0] is '`' or '}') s = s[1..];
        if (s.EndsWith("${", StringComparison.Ordinal)) s = s[..^2];
        else if (s.Length > 0 && s[^1] == '`') s = s[..^1];
        return s;
    }

    private IrOperand LowerJsxChild(AstNode child) => child switch
    {
        JsxTextNode text => EmitConstantOperand(new IrConstant(IrConstantKind.String, text.Text, StringValue: text.Text)),
        JsxExpressionContainerNode container => container.Expression is not null
            ? LowerExpression(container.Expression) : UndefinedOperand(),
        _ => LowerExpression(child),
    };

    /// <summary>
    /// JSX lowering with resolved callees: intrinsic (lowercase/hyphenated)
    /// tags call the $jsx helper with the tag as a string constant argument;
    /// component tags resolve through scope (function reference or variable
    /// load); member tags (ns.Panel) load the member chain. Evaluation order
    /// is callee, then props, then children.
    /// </summary>
    private IrOperand LowerJsxElement(JsxElementNode element)
    {
        string tag = element.TagName;
        bool isMemberTag = tag.Contains('.');
        bool isComponent = !isMemberTag && tag.Length > 0 && char.IsUpper(tag[0]);

        IrOperand calleeOperand;
        IrOperand? tagConstantOperand = null;
        if (isMemberTag)
        {
            string[] parts = tag.Split('.');
            IrOperand current = LowerIdentifierFromDecl(FindJsxTagDeclaration(element, parts[0]));
            for (int i = 1; i < parts.Length; i++)
                current = EmitLoadMemberOperand(current, parts[i]);
            calleeOperand = current;
        }
        else if (isComponent)
        {
            calleeOperand = LowerIdentifierFromDecl(FindJsxTagDeclaration(element, tag));
        }
        else
        {
            calleeOperand = IrOperand.Function("$jsx");
            tagConstantOperand = EmitConstantOperand(
                new IrConstant(IrConstantKind.String, $"\"{tag}\"", StringValue: tag));
        }

        string propsRegister = _builder.NewRegister();
        _builder.Emit(new IrInstruction { Opcode = IrOpcode.AllocateObject, Result = propsRegister });
        var props = IrOperand.Register(propsRegister);

        foreach (AstNode attribute in element.Attributes)
        {
            switch (attribute)
            {
                case JsxAttributeNode attr:
                {
                    IrOperand value = attr.Value switch
                    {
                        null => EmitConstantOperand(IrConstant.Boolean(true)),
                        LiteralNode => LowerExpression(attr.Value),
                        JsxExpressionContainerNode container => container.Expression is not null
                            ? LowerExpression(container.Expression) : UndefinedOperand(),
                        _ => LowerExpression(attr.Value),
                    };
                    _builder.Emit(new IrInstruction
                    {
                        Opcode = IrOpcode.StoreMember, Left = props, Right = value, Name = attr.Name,
                    });
                    break;
                }
                case JsxSpreadAttributeNode spread:
                    _builder.Emit(new IrInstruction
                    {
                        Opcode = IrOpcode.AssignSpread, Left = props, Right = LowerExpression(spread.Expression),
                    });
                    break;
            }
        }

        var arguments = new List<IrArgument>();
        if (tagConstantOperand is not null) arguments.Add(new IrArgument(tagConstantOperand.Value));
        arguments.Add(new IrArgument(props));
        foreach (AstNode child in element.ChildrenNodes)
            arguments.Add(new IrArgument(LowerJsxChild(child)));

        string result = _builder.NewRegister();
        _builder.Emit(new IrInstruction
        {
            Opcode = IrOpcode.Call, Result = result,
            Left = calleeOperand,
            Arguments = arguments,
            CalleeIsClosure = _needsClosures && calleeOperand.Kind != IrOperandKind.FunctionReference,
        });
        return IrOperand.Register(result);
    }

    private SymbolDeclaration FindJsxTagDeclaration(JsxElementNode element, string rootName)
    {
        foreach (ResolvedIdentifier reference in _scopes.References)
        {
            if (reference.Node.Name == rootName && reference.Node.Token.Equals(element.NameToken))
                return reference.Declaration;
        }
        throw new IrLoweringException(element, $"Unresolved JSX component '{rootName}' cannot be lowered.");
    }

    private static string KeyName(AstNode key) => key switch
    {
        IdentifierNode id => id.Name,
        LiteralNode literal => literal.Text.Length >= 2 && (literal.Text[0] is '"' or '\'') && literal.Text[^1] == literal.Text[0]
            ? literal.Text[1..^1] : literal.Text,
        _ => "",
    };
}
