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
    private sealed class BlockBuilder(string label)
    {
        public string Label { get; } = label;
        public List<IrInstruction> Instructions { get; } = [];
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

        public BlockBuilder NewBlock(string prefix)
        {
            var block = new BlockBuilder(NewLabel(prefix));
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
                Blocks.Select(b => new IrBasicBlock(b.Label, b.Instructions)).ToArray());
    }

    private sealed record LoopContext(string? Label, string BreakLabel, string? ContinueLabel);

    private readonly IrLoweringContext _context;
    private readonly ScopeResolution _scopes;
    private readonly Dictionary<AstNode, SymbolDeclaration> _declByNode = new(ReferenceEqualityComparer.Instance);
    private readonly Dictionary<SymbolDeclaration, string> _slots = [];
    private readonly Dictionary<string, int> _slotNameCounts = new(StringComparer.Ordinal);
    private readonly ParsedTypeConverter _converter = new();
    private readonly List<IrFunction> _functions = [];
    private readonly List<LoopContext> _loops = [];
    private FunctionBuilder _builder = null!;
    private int _syntheticSlotCounter;

    public AstLowerer(IrLoweringContext context)
    {
        _context = context;
        _scopes = context.Scopes ?? throw new InvalidOperationException("Scope resolution pass must run before AST-to-IR lowering.");
        CollectDeclarations(_scopes.GlobalScope);
    }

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
            _builder = new FunctionBuilder(synthetic, returnType: null);
            _builder.InitCurrent();
            EmitReturn(UndefinedOperand());
            _functions.Add(_builder.Build());
        }
        _context.Module = new IrModule(_functions);
    }

    private void LowerMain()
    {
        _builder = new FunctionBuilder("$main", returnType: null);
        _builder.InitCurrent();
        foreach (AstNode statement in _context.Program.Statements) LowerStatement(statement);
        FinishFunction();
    }

    private void FinishFunction()
    {
        if (!_builder.CurrentTerminated) EmitReturn(UndefinedOperand());
        _functions.Add(_builder.Build());
    }

    private void LowerFunctionNode(AstNode node, string name)
    {
        switch (node)
        {
            case FunctionDeclarationNode function:
                _builder = new FunctionBuilder(name, SafeConvert(function.ReturnType));
                _builder.InitCurrent();
                SetupParameters(function.Parameters);
                LowerBody(function.Body);
                break;
            case FunctionExpressionNode function:
                _builder = new FunctionBuilder(name, SafeConvert(function.ReturnType));
                _builder.InitCurrent();
                SetupParameters(function.Parameters);
                LowerBody(function.Body);
                break;
            case ArrowFunctionExpressionNode arrow:
                _builder = new FunctionBuilder(name, SafeConvert(arrow.ReturnType));
                _builder.InitCurrent();
                SetupParameters(arrow.Parameters);
                if (arrow.Body is BlockNode blockBody) LowerBody(blockBody);
                else EmitReturn(LowerExpression(arrow.Body));
                break;
            case MethodDefinitionNode method:
                _builder = new FunctionBuilder(name, SafeConvert(method.ReturnType));
                _builder.InitCurrent();
                _builder.Parameters.Add(new IrParameter("$this", "$this", null));
                SetupParameters(method.Parameters);
                LowerBody(method.Body);
                break;
            case MethodPropertyNode method:
                _builder = new FunctionBuilder(name, SafeConvert(method.ReturnType));
                _builder.InitCurrent();
                _builder.Parameters.Add(new IrParameter("$this", "$this", null));
                SetupParameters(method.Parameters);
                LowerBody(method.Body);
                break;
            case ConstructorDefinitionNode ctor:
                _builder = new FunctionBuilder(name, returnType: null);
                _builder.InitCurrent();
                _builder.Parameters.Add(new IrParameter("$this", "$this", null));
                SetupParameters(ctor.Parameters);
                LowerBody(ctor.Body);
                break;
            default:
                throw new IrLoweringException(node, $"Node kind {node.Kind} is not a function-like node.");
        }
        FinishFunction();
    }

    private void LowerBody(BlockNode? body)
    {
        if (body is null) return;
        foreach (AstNode statement in body.Statements) LowerStatement(statement);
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
        string baseName = $"{declaration.Name}@{declaration.Node.Token.Start}";
        int count = _slotNameCounts.GetValueOrDefault(baseName) + 1;
        _slotNameCounts[baseName] = count;
        string slot = count == 1 ? baseName : $"{baseName}${count}";
        _slots[declaration] = slot;
        return slot;
    }

    private string SlotForPattern(IdentifierNode pattern) =>
        _declByNode.TryGetValue(pattern, out var declaration)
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
        _builder.Emit(new IrInstruction { Opcode = IrOpcode.Return, Left = value ?? UndefinedOperand() });
        return "";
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
                EmitReturn(returnStatement.Argument is not null ? LowerExpression(returnStatement.Argument) : UndefinedOperand());
                break;
            case ThrowStatementNode throwStatement:
                _builder.Emit(new IrInstruction { Opcode = IrOpcode.Throw, Left = LowerExpression(throwStatement.Argument) });
                break;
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
                EmitBranch(context.BreakLabel);
                break;
            }
            case ContinueStatementNode continueStatement:
            {
                LoopContext context = FindLoopContext(continueStatement.Label, continueStatement, forContinue: true);
                EmitBranch(context.ContinueLabel!);
                break;
            }
            case SwitchStatementNode switchStatement:
                LowerSwitch(switchStatement);
                break;
            case TryStatementNode tryStatement:
                LowerStatement(tryStatement.Block);
                if (tryStatement.Catch is not null)
                {
                    if (tryStatement.Catch.Parameter is not null)
                    {
                        string exceptionSlot = NewSyntheticSlot("exception");
                        DestructureAssign(tryStatement.Catch.Parameter.Name, IrOperand.Variable(exceptionSlot));
                    }
                    LowerStatement(tryStatement.Catch.Body);
                }
                if (tryStatement.FinallyBlock is not null) LowerStatement(tryStatement.FinallyBlock);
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

    private void LowerClassStatement(AstNode classNode, string? name)
    {
        if (name is not null
            && _declByNode.TryGetValue(classNode, out var declaration)
            && _context.FunctionNames.TryGetValue(classNode, out string? ctorName))
        {
            _builder.Emit(new IrInstruction
            {
                Opcode = IrOpcode.StoreVariable,
                Name = SlotForDecl(declaration),
                Left = IrOperand.Function(ctorName),
            });
        }
        var members = classNode is ClassDeclarationNode c ? c.Members : ((ClassExpressionNode)classNode).Members;
        foreach (AstNode member in members)
            if (member is StaticBlockNode staticBlock) LowerStatement(staticBlock.Body);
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
                LowerForEach(forOf.Left, forOf.Right, forOf.Body, label);
                break;
            case ForInStatementNode forIn:
                LowerForEach(forIn.Left, forIn.Right, forIn.Body, label);
                break;
            default:
                throw new IrLoweringException(node, $"Unsupported loop kind {node.Kind}.");
        }
    }

    private void LowerForEach(AstNode left, AstNode right, AstNode body, string? label)
    {
        IrOperand iterable = LowerExpression(right);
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
        _builder.Emit(new IrInstruction
        {
            Opcode = IrOpcode.LoadIndex, Result = elementRegister,
            Left = iterable, Right = IrOperand.Register(indexRegister),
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
            if (declarator.Initializer is not null)
            {
                IrOperand value = LowerExpression(declarator.Initializer);
                _builder.Emit(new IrInstruction { Opcode = IrOpcode.StoreVariable, Name = slot, Left = value });
            }
            else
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
                                string result = _builder.NewRegister();
                                _builder.Emit(new IrInstruction
                                {
                                    Opcode = IrOpcode.LoadIndex, Result = result, Left = source, Right = key,
                                });
                                value = IrOperand.Register(result);
                            }
                            else
                            {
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
                        case RestElementNode:
                            // Rest binds the remaining object as-is in this IR (approximation documented in Lowerer remarks).
                            DestructureAssign(((RestElementNode)property).Argument, source);
                            break;
                    }
                }
                break;
            case ArrayPatternNode arrayPattern:
                for (int i = 0; i < arrayPattern.Elements.Count; i++)
                {
                    AstNode? element = arrayPattern.Elements[i];
                    if (element is null) continue;
                    if (element is RestElementNode rest)
                    {
                        DestructureAssign(rest.Argument, source);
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
                _builder.Emit(new IrInstruction { Opcode = IrOpcode.LoadVariable, Result = result, Name = "$this" });
                return IrOperand.Register(result);
            }
            case SuperNode:
                return IrOperand.Variable("$super");
            case BinaryExpressionNode binary:
            {
                IrOperand left = LowerExpression(binary.Left);
                IrOperand right = LowerExpression(binary.Right);
                string result = _builder.NewRegister();
                _builder.Emit(new IrInstruction
                {
                    Opcode = IrOpcode.Binary, Result = result, Left = left, Right = right, Operator = binary.Operator,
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
                    Opcode = IrOpcode.Call, Result = result, Left = tag, Arguments = arguments, IsOptional = tagged.IsOptional,
                });
                return IrOperand.Register(result);
            }
            case ObjectLiteralNode objectLiteral:
            {
                string obj = _builder.NewRegister();
                _builder.Emit(new IrInstruction { Opcode = IrOpcode.AllocateObject, Result = obj });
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
                            _builder.Emit(new IrInstruction
                            {
                                Opcode = IrOpcode.StoreMember, Left = target,
                                Right = IrOperand.Function(_context.FunctionNames.GetValueOrDefault(method, "$unknown")),
                                Name = method.Name,
                            });
                            break;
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
                _builder.Emit(new IrInstruction { Opcode = IrOpcode.AllocateArray, Result = arr });
                var target = IrOperand.Register(arr);
                for (int i = 0; i < array.Elements.Count; i++)
                {
                    AstNode? element = array.Elements[i];
                    if (element is null) continue;
                    if (element is SpreadElementNode spread)
                    {
                        _builder.Emit(new IrInstruction
                        {
                            Opcode = IrOpcode.AssignSpread, Left = target,
                            Right = LowerExpression(spread.Argument),
                            Name = $"index:{i.ToString(System.Globalization.CultureInfo.InvariantCulture)}",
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
                return IrOperand.Function(_context.FunctionNames.GetValueOrDefault(node, "$unknown"));
            case ClassExpressionNode:
                return IrOperand.Function(_context.FunctionNames.GetValueOrDefault(node, "$unknown"));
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
        SymbolDeclaration declaration = ResolveDecl(identifier);
        if (declaration.Kind == DeclarationKind.Function
            && _context.FunctionNames.TryGetValue(declaration.Node, out string? functionName))
            return IrOperand.Function(functionName);
        if (declaration.Kind == DeclarationKind.Class
            && _context.FunctionNames.TryGetValue(declaration.Node, out string? ctorName))
            return IrOperand.Function(ctorName);
        if (_context.FunctionNames.TryGetValue(declaration.Node, out string? variableFunction))
            return IrOperand.Function(variableFunction);
        string result = _builder.NewRegister();
        _builder.Emit(new IrInstruction
        {
            Opcode = IrOpcode.LoadVariable, Result = result, Name = SlotForDecl(declaration),
        });
        return IrOperand.Register(result);
    }

    private IrOperand LowerVariableLoad(IdentifierNode identifier)
    {
        string result = _builder.NewRegister();
        _builder.Emit(new IrInstruction
        {
            Opcode = IrOpcode.LoadVariable, Result = result, Name = SlotForDecl(ResolveDecl(identifier)),
        });
        return IrOperand.Register(result);
    }

    private IrOperand LowerMemberLoad(MemberExpressionNode member)
    {
        IrOperand obj = LowerExpression(member.Object);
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
            _builder.Emit(new IrInstruction
            {
                Opcode = IrOpcode.LoadMember, Result = result, Left = obj, Name = member.PropertyName, IsOptional = member.IsOptional,
            });
        }
        return IrOperand.Register(result);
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
                    Opcode = IrOpcode.StoreVariable, Name = SlotForDecl(ResolveDecl(id)), Left = value,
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
                IrOperand obj = LowerExpression(member.Object);
                _builder.Emit(new IrInstruction
                {
                    Opcode = IrOpcode.StoreMember, Left = obj, Right = value, Name = member.PropertyName,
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

    private IrOperand LowerCall(CallExpressionNode call, bool isNew)
    {
        var arguments = new List<IrArgument>();
        foreach (AstNode argument in call.Arguments)
        {
            arguments.Add(argument is SpreadElementNode spread
                ? new IrArgument(LowerExpression(spread.Argument), IsSpread: true)
                : new IrArgument(LowerExpression(argument)));
        }

        IrInstruction instruction;
        if (!isNew && call.Callee is MemberExpressionNode { IsComputed: false } member && member.PropertyName is not null)
        {
            IrOperand obj = LowerExpression(member.Object);
            instruction = new IrInstruction
            {
                Opcode = IrOpcode.Call, Result = _builder.NewRegister(), Left = obj,
                MethodName = member.PropertyName, Arguments = arguments, IsOptional = call.IsOptional,
            };
        }
        else
        {
            IrOperand callee = LowerExpression(call.Callee);
            instruction = new IrInstruction
            {
                Opcode = IrOpcode.Call, Result = _builder.NewRegister(), Left = callee,
                Arguments = arguments, IsNew = isNew, IsOptional = call.IsOptional,
            };
        }
        _builder.Emit(instruction);
        return IrOperand.Register(instruction.Result!);
    }

    private IrOperand LowerCall(NewExpressionNode creation, bool isNew)
    {
        var arguments = new List<IrArgument>();
        foreach (AstNode argument in creation.Arguments)
        {
            arguments.Add(argument is SpreadElementNode spread
                ? new IrArgument(LowerExpression(spread.Argument), IsSpread: true)
                : new IrArgument(LowerExpression(argument)));
        }
        IrOperand callee = LowerExpression(creation.Callee);
        string result = _builder.NewRegister();
        _builder.Emit(new IrInstruction
        {
            Opcode = IrOpcode.Call, Result = result, Left = callee, Arguments = arguments, IsNew = true,
        });
        return IrOperand.Register(result);
    }

    private IrOperand LowerTemplateString(TemplateLiteralNode template)
    {
        IrOperand current = EmitConstantOperand(new IrConstant(
            IrConstantKind.String, TemplateQuasiContent(template.Quasis[0]),
            StringValue: TemplateQuasiContent(template.Quasis[0])));
        for (int i = 0; i < template.Expressions.Count; i++)
        {
            IrOperand part = LowerExpression(template.Expressions[i]);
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

    private IrOperand LowerJsxElement(JsxElementNode element)
    {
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

        var arguments = new List<IrArgument> { new(props) };
        foreach (AstNode child in element.ChildrenNodes)
            arguments.Add(new IrArgument(LowerJsxChild(child)));

        string tag = element.TagName;
        bool isComponent = tag.Length > 0 && (char.IsUpper(tag[0]) || tag.Contains('.'));
        string result = _builder.NewRegister();
        _builder.Emit(new IrInstruction
        {
            Opcode = IrOpcode.Call, Result = result,
            Left = IrOperand.Function(isComponent ? tag : "$jsx"),
            MethodName = isComponent ? null : tag,
            Arguments = arguments,
        });
        return IrOperand.Register(result);
    }

    private static string KeyName(AstNode key) => key switch
    {
        IdentifierNode id => id.Name,
        LiteralNode literal => literal.Text.Length >= 2 && (literal.Text[0] is '"' or '\'') && literal.Text[^1] == literal.Text[0]
            ? literal.Text[1..^1] : literal.Text,
        _ => "",
    };
}
