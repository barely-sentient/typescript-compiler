// <summary>
// TypeChecker.cs — no-coercion type checking (TR-008).
//
// Declared types come from annotations (converted via the type-system
// project), otherwise from inferred initializers or implicit any.
// Diagnostics are produced exactly where the criteria require them —
// assignment to a differently-typed target and return from a
// differently-typed function — and nowhere else: this checker is
// deliberately face-value, importing no JavaScript coercion rules.
// </summary>

using TypeScriptRuntime.Parsing;
using TypeScriptRuntime.Tokenisation;
using TypeScriptRuntime.TypeSystem;

namespace TypeScriptRuntime.SemanticAnalysis;

/// <summary>A type-compatibility diagnostic at an offending node (TR-008).</summary>
/// <param name="node">The offending node.</param>
/// <param name="message">Why the types are incompatible.</param>
public sealed class TypeDiagnostic(AstNode node, string message)
{
    /// <summary>The offending node.</summary>
    public AstNode Node { get; } = node;
    /// <summary>Why the types are incompatible.</summary>
    public string Message { get; } = message;
    /// <summary>0-based offset of the offending node.</summary>
    public int Offset => Node.Token.Start;
    /// <summary>1-based line of the offending node.</summary>
    public int Line => Node.Token.Line;
    /// <summary>1-based column of the offending node.</summary>
    public int Column => Node.Token.Column;
}

/// <summary>Result of type checking: scope resolution plus compatibility diagnostics.</summary>
/// <param name="scopes">The scope resolution the checker ran over.</param>
/// <param name="diagnostics">Compatibility diagnostics, in encounter order.</param>
public sealed class TypeCheckResult(ScopeResolution scopes, IReadOnlyList<TypeDiagnostic> diagnostics)
{
    /// <summary>The scope resolution the checker ran over.</summary>
    public ScopeResolution Scopes { get; } = scopes;
    /// <summary>Compatibility diagnostics, in encounter order.</summary>
    public IReadOnlyList<TypeDiagnostic> Diagnostics { get; } = diagnostics;
}

/// <summary>
/// Face-value type checking without JavaScript coercion (TR-008). Declared
/// types come from annotations (converted via TR-006), otherwise from inferred
/// initializers or implicit <c>any</c>. Diagnostics are produced exactly where
/// the criteria require them: assignment to a differently-typed target
/// (TR-008-A) and return from a differently-typed function (TR-008-B);
/// matching types produce none (TR-008-C). Argument checking is out of scope here.
/// </summary>
public static class TypeChecker
{
    /// <summary>Runs scope resolution plus face-value compatibility checking over a program.</summary>
    /// <param name="program">The parsed program to check.</param>
    /// <returns>Scopes and diagnostics (empty when the program type-checks clean).</returns>
    public static TypeCheckResult Check(ProgramNode program)
    {
        ArgumentNullException.ThrowIfNull(program);
        return new Checker().Run(program);
    }

    private sealed class Checker
    {
        private ScopeResolution _scopes = null!;
        private ParsedTypeConverter _converter = null!;
        private readonly Dictionary<AstNode, RuntimeType> _typeByDeclNode = new(ReferenceEqualityComparer.Instance);
        private readonly Dictionary<AstNode, SymbolDeclaration> _declByNode = new(ReferenceEqualityComparer.Instance);
        private readonly Dictionary<string, AstNode> _namedDecls = new(StringComparer.Ordinal);
        private readonly Dictionary<string, RuntimeType> _namedCache = new(StringComparer.Ordinal);
        private readonly Dictionary<string, RuntimeType> _valueTypesByName = new(StringComparer.Ordinal);

        /// <summary>Declared-parameter model for call checking (TR-029/TR-030).</summary>
        private sealed record SignatureInfo(
            IReadOnlyList<RuntimeType> ParamTypes, int RequiredCount, bool HasRest, RuntimeType ReturnType, bool HasBody);

        private readonly Dictionary<string, List<SignatureInfo>> _overloadsByName = new(StringComparer.Ordinal);
        private readonly Dictionary<AstNode, SignatureInfo> _signatureByNode = new(ReferenceEqualityComparer.Instance);
        private readonly Dictionary<string, List<SignatureInfo>> _methodSignaturesByName = new(StringComparer.Ordinal);
        private readonly HashSet<string> _resolving = new(StringComparer.Ordinal);
        private readonly List<TypeDiagnostic> _diagnostics = [];
        private readonly List<RuntimeType?> _returnStack = [];
        private readonly List<RuntimeType?> _classStack = [];

        public TypeCheckResult Run(ProgramNode program)
        {
            _scopes = ScopeResolver.Resolve(program);
            CollectScopeDeclarations(_scopes.GlobalScope);
            CollectNamedDeclarations(program);
            _converter = new ParsedTypeConverter(ResolveNamedType, ResolveValueType);
            CollectOverloadSignatures(program);
            CollectDeclarations(program);
            VisitCheck(program);
            return new TypeCheckResult(_scopes, _diagnostics);
        }

        // ---------- declaration collection ----------

        private void CollectScopeDeclarations(LexicalScope scope)
        {
            foreach (SymbolDeclaration declaration in scope.Declarations.Values)
                _declByNode[declaration.Node] = declaration;
            foreach (LexicalScope child in scope.Children) CollectScopeDeclarations(child);
        }

        private void CollectNamedDeclarations(AstNode node)
        {
            string? name = node switch
            {
                InterfaceDeclarationNode i => i.Name,
                TypeAliasDeclarationNode t => t.Name,
                ClassDeclarationNode c => c.Name,
                ClassExpressionNode c => c.Name,
                EnumDeclarationNode e => e.Name,
                NamespaceDeclarationNode n => n.Name.Split('.')[0],
                _ => null,
            };
            if (name is not null) _namedDecls.TryAdd(name, node);
            foreach (AstNode child in node.Children) CollectNamedDeclarations(child);
        }

        private RuntimeType? ResolveNamedType(string name)
        {
            if (_namedCache.TryGetValue(name, out var cached)) return cached;
            if (!_namedDecls.TryGetValue(name, out var node)) return null;
            if (!_resolving.Add(name)) return PrimitiveTypes.Object; // recursive reference: finite approximation
            try
            {
                RuntimeType result = node switch
                {
                    TypeAliasDeclarationNode alias => SafeConvert(alias.Type),
                    InterfaceDeclarationNode iface => BuildInterfaceRuntime(iface),
                    ClassDeclarationNode klass => BuildClassRuntime(klass.Members),
                    ClassExpressionNode klass => BuildClassRuntime(klass.Members),
                    EnumDeclarationNode => PrimitiveTypes.Number,
                    _ => PrimitiveTypes.Object,
                };
                _namedCache[name] = result;
                return result;
            }
            finally
            {
                _resolving.Remove(name);
            }
        }

        /// <summary>Value-side resolution for typeof queries (TR-028-C): declared or
        /// inferred types of variables and functions by name.</summary>
        private RuntimeType? ResolveValueType(string name) =>
            _valueTypesByName.GetValueOrDefault(name);

        private RuntimeType SafeConvert(TypeNode type)
        {
            try { return _converter.Convert(type); }
            catch (Exception ex) when (ex is InvalidOperationException or NotSupportedException)
            {
                return PrimitiveTypes.Any;
            }
        }

        /// <summary>Collect overload signature sets from function declarations (TR-029).
        /// Body-less signatures are the callable overloads; the implementation
        /// signature (with body) is only a candidate when it is the sole declaration.</summary>
        private void CollectOverloadSignatures(AstNode node)
        {
            if (node is FunctionDeclarationNode function && function.Name is not null)
            {
                SignatureInfo info = BuildSignatureInfo(function.Parameters, function.ReturnType, function.Body is not null);
                if (!_overloadsByName.TryGetValue(function.Name, out var list))
                    _overloadsByName[function.Name] = list = [];
                list.Add(info);
            }
            foreach (AstNode child in node.Children) CollectOverloadSignatures(child);
        }

        private SignatureInfo BuildSignatureInfo(IReadOnlyList<ParameterNode> parameters, TypeNode? returnType, bool hasBody)
        {
            var paramTypes = parameters
                .Select(p => p.Type is not null ? SafeConvert(p.Type) : PrimitiveTypes.Any)
                .ToArray();
            int required = 0;
            while (required < parameters.Count
                && !parameters[required].IsOptional
                && parameters[required].Initializer is null
                && !parameters[required].IsRest)
                required++;
            bool hasRest = parameters.Any(p => p.IsRest);
            return new SignatureInfo(paramTypes, required, hasRest,
                returnType is not null ? SafeConvert(returnType) : PrimitiveTypes.Any, hasBody);
        }

        /// <summary>Callable candidates in declaration order: body-less overload
        /// signatures when present, otherwise every declaration (TR-029).</summary>
        private static IReadOnlyList<SignatureInfo> CallableCandidates(IReadOnlyList<SignatureInfo> signatures)
        {
            var bodyless = signatures.Where(s => !s.HasBody).ToArray();
            return bodyless.Length > 0 ? bodyless : signatures;
        }

        private SignatureInfo? MatchSignature(SignatureInfo signature, IReadOnlyList<RuntimeType> argTypes)
        {
            if (argTypes.Count < signature.RequiredCount) return null;
            if (!signature.HasRest && argTypes.Count > signature.ParamTypes.Count) return null;
            for (int i = 0; i < argTypes.Count; i++)
            {
                RuntimeType paramType = ParameterTypeAt(signature, i);
                if (!IsCompatible(paramType, argTypes[i])) return null;
            }
            return signature;
        }

        private static RuntimeType ParameterTypeAt(SignatureInfo signature, int index)
        {
            if (signature.ParamTypes.Count == 0) return PrimitiveTypes.Any;
            if (index < signature.ParamTypes.Count)
            {
                RuntimeType declared = signature.ParamTypes[index];
                // A rest parameter's declared type is the array; elements check against its element type.
                return signature.HasRest && index == signature.ParamTypes.Count - 1 && declared is ArrayRuntimeType array
                    ? array.ElementType
                    : declared;
            }
            RuntimeType last = signature.ParamTypes[^1];
            return last is ArrayRuntimeType restArray ? restArray.ElementType : last;
        }

        private SignatureInfo? SelectOverload(string name, IReadOnlyList<RuntimeType> argTypes)
        {
            if (!_overloadsByName.TryGetValue(name, out var signatures)) return null;
            foreach (SignatureInfo candidate in CallableCandidates(signatures))
                if (MatchSignature(candidate, argTypes) is not null)
                    return candidate;
            return null;
        }

        private void CollectDeclarations(AstNode node)
        {
            switch (node)
            {
                case VariableDeclaratorNode declarator:
                {
                    RuntimeType type = declarator.Type is not null
                        ? SafeConvert(declarator.Type)
                        : declarator.Initializer is not null ? InferType(declarator.Initializer) : PrimitiveTypes.Any;
                    RegisterPatternTypes(declarator.Name, type);
                    // Function-valued variables check calls against the initializer's signature (TR-030).
                    switch (declarator.Initializer)
                    {
                        case ArrowFunctionExpressionNode arrow:
                            _signatureByNode[declarator.Name] = BuildSignatureInfo(arrow.Parameters, arrow.ReturnType, true);
                            break;
                        case FunctionExpressionNode function:
                            _signatureByNode[declarator.Name] = BuildSignatureInfo(function.Parameters, function.ReturnType, function.Body is not null);
                            break;
                    }
                    break;
                }
                case ParameterNode parameter:
                    RegisterPatternTypes(parameter.Name,
                        parameter.Type is not null ? SafeConvert(parameter.Type) : PrimitiveTypes.Any);
                    break;
                case FunctionDeclarationNode function:
                {
                    RuntimeType functionType = BuildFunctionType(function.Parameters, function.ReturnType);
                    _typeByDeclNode[function] = functionType;
                    if (function.Name is not null) _valueTypesByName.TryAdd(function.Name, functionType);
                    break;
                }
                case FunctionExpressionNode function:
                    _typeByDeclNode[function] = BuildFunctionType(function.Parameters, function.ReturnType);
                    _signatureByNode[function] = BuildSignatureInfo(function.Parameters, function.ReturnType, function.Body is not null);
                    break;
                case ArrowFunctionExpressionNode arrow:
                    _typeByDeclNode[arrow] = BuildFunctionType(arrow.Parameters, arrow.ReturnType);
                    _signatureByNode[arrow] = BuildSignatureInfo(arrow.Parameters, arrow.ReturnType, true);
                    break;
                case MethodDefinitionNode method:
                    _typeByDeclNode[method] = BuildFunctionType(method.Parameters, method.ReturnType);
                    RegisterMethodSignature(method.Name, BuildSignatureInfo(method.Parameters, method.ReturnType, method.Body is not null));
                    break;
                case MethodPropertyNode method:
                    _typeByDeclNode[method] = BuildFunctionType(method.Parameters, method.ReturnType);
                    RegisterMethodSignature(method.Name, BuildSignatureInfo(method.Parameters, method.ReturnType, method.Body is not null));
                    break;
                case ClassDeclarationNode klass:
                    _typeByDeclNode[klass] = BuildClassRuntime(klass.Members);
                    break;
                case ClassExpressionNode klass:
                    _typeByDeclNode[klass] = BuildClassRuntime(klass.Members);
                    break;
                case InterfaceDeclarationNode iface:
                    _typeByDeclNode[iface] = BuildInterfaceRuntime(iface);
                    break;
                case EnumDeclarationNode enumDecl:
                    _typeByDeclNode[enumDecl] = PrimitiveTypes.Number;
                    break;
                case ImportDeclarationNode import:
                    _typeByDeclNode[import] = PrimitiveTypes.Any;
                    foreach (ImportSpecifierNode specifier in import.Specifiers)
                        _typeByDeclNode[specifier] = PrimitiveTypes.Any;
                    break;
            }
            foreach (AstNode child in node.Children) CollectDeclarations(child);
        }

        private void RegisterPatternTypes(AstNode pattern, RuntimeType type)
        {
            switch (pattern)
            {
                case IdentifierNode identifier:
                    _typeByDeclNode[identifier] = type;
                    _valueTypesByName.TryAdd(identifier.Name, type);
                    break;
                case ObjectPatternNode objectPattern:
                    foreach (AstNode property in objectPattern.Properties)
                    {
                        switch (property)
                        {
                            case BindingPropertyNode binding:
                                RuntimeType fieldType = type is ObjectRuntimeType obj
                                    && obj.GetField(binding.KeyName) is { } field ? field.Type : PrimitiveTypes.Any;
                                RegisterPatternTypes(binding.Value, fieldType);
                                break;
                            case RestElementNode rest:
                                RegisterPatternTypes(rest.Argument, PrimitiveTypes.Object);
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
                            RuntimeType restType = type is ArrayRuntimeType arr
                                ? arr
                                : type is TupleRuntimeType ? PrimitiveTypes.Any : PrimitiveTypes.Any;
                            RegisterPatternTypes(rest.Argument, restType);
                        }
                        else
                        {
                            RuntimeType elementType = type switch
                            {
                                ArrayRuntimeType arr => arr.ElementType,
                                TupleRuntimeType tuple when i < tuple.Elements.Count => tuple.Elements[i],
                                _ => PrimitiveTypes.Any,
                            };
                            RegisterPatternTypes(element, elementType);
                        }
                    }
                    break;
                case AssignmentPatternNode assignment:
                    RegisterPatternTypes(assignment.Left, type);
                    break;
                case RestElementNode rest:
                    RegisterPatternTypes(rest.Argument, type);
                    break;
            }
        }

        private FunctionRuntimeType BuildFunctionType(IReadOnlyList<ParameterNode> parameters, TypeNode? returnType) =>
            new(parameters.Select(p => p.Type is not null ? SafeConvert(p.Type) : PrimitiveTypes.Any).ToArray(),
                returnType is not null ? SafeConvert(returnType) : PrimitiveTypes.Any);

        private ObjectRuntimeType BuildClassRuntime(IReadOnlyList<AstNode> members)
        {
            var fields = new List<(string Name, RuntimeType Type)>();
            foreach (AstNode member in members)
            {
                switch (member)
                {
                    case PropertyDefinitionNode property:
                        fields.Add((property.Name, property.Type is not null
                            ? SafeConvert(property.Type)
                            : property.Initializer is not null ? InferType(property.Initializer) : PrimitiveTypes.Any));
                        break;
                    case MethodDefinitionNode method:
                        fields.Add((method.Name, method.Accessor == TokenKind.KeywordGet
                            ? method.ReturnType is not null ? SafeConvert(method.ReturnType) : PrimitiveTypes.Any
                            : BuildFunctionType(method.Parameters, method.ReturnType)));
                        break;
                }
            }
            return new ObjectRuntimeType(fields);
        }

        private ObjectRuntimeType BuildInterfaceRuntime(InterfaceDeclarationNode iface)
        {
            var fields = new List<(string Name, RuntimeType Type)>();
            foreach (AstNode member in iface.Members)
            {
                switch (member)
                {
                    case PropertySignatureNode property:
                        fields.Add((property.Name, property.Type is not null ? SafeConvert(property.Type) : PrimitiveTypes.Any));
                        break;
                    case MethodSignatureNode method:
                        fields.Add((method.Name, BuildFunctionType(method.Parameters, method.ReturnType)));
                        break;
                }
            }
            return new ObjectRuntimeType(fields);
        }

        // ---------- checking ----------

        private void Diag(AstNode node, string message) => _diagnostics.Add(new TypeDiagnostic(node, message));

        private void VisitCheck(AstNode node)
        {
            if (node is TypeNode) return;

            switch (node)
            {
                case VariableDeclaratorNode declarator:
                    if (declarator.Type is not null && declarator.Initializer is not null)
                    {
                        RuntimeType declared = SafeConvert(declarator.Type);
                        RuntimeType source = InferType(declarator.Initializer);
                        if (!IsCompatible(declared, source))
                            Diag(declarator.Initializer,
                                $"Cannot assign {Describe(source)} to {Describe(declared)}: types do not match (no coercion).");
                    }
                    if (declarator.Initializer is not null) VisitCheck(declarator.Initializer);
                    break;
                case AssignmentExpressionNode assignment:
                {
                    RuntimeType target = InferType(assignment.Left);
                    RuntimeType source = InferType(assignment.Right);
                    if (!IsCompatible(target, source))
                        Diag(assignment.Right,
                            $"Cannot assign {Describe(source)} to {Describe(target)}: types do not match (no coercion).");
                    VisitCheck(assignment.Left);
                    VisitCheck(assignment.Right);
                    break;
                }
                case ReturnStatementNode returnStatement:
                {
                    RuntimeType? expected = _returnStack.Count > 0 ? _returnStack[^1] : null;
                    if (returnStatement.Argument is not null)
                    {
                        if (expected is not null)
                        {
                            RuntimeType source = InferType(returnStatement.Argument);
                            if (!IsCompatible(expected, source))
                                Diag(returnStatement.Argument,
                                    $"Cannot return {Describe(source)} from a function declared to return {Describe(expected)} (no coercion).");
                        }
                        VisitCheck(returnStatement.Argument);
                    }
                    else if (expected is not null && IsNonVoid(expected))
                    {
                        Diag(returnStatement,
                            $"Function declared to return {Describe(expected)} must return a value.");
                    }
                    break;
                }
                case FunctionDeclarationNode function:
                    VisitFunctionLike(function.Parameters, function.ReturnType, function.Body, function.Decorators);
                    break;
                case FunctionExpressionNode function:
                    VisitFunctionLike(function.Parameters, function.ReturnType, function.Body, []);
                    break;
                case ArrowFunctionExpressionNode arrow:
                {
                    // Expression bodies are implicit returns and are checked as such.
                    RuntimeType? expected = arrow.ReturnType is not null ? SafeConvert(arrow.ReturnType) : null;
                    _returnStack.Add(expected);
                    VisitParameterInitializers(arrow.Parameters);
                    if (arrow.Body is BlockNode) VisitCheck(arrow.Body);
                    else
                    {
                        if (expected is not null)
                        {
                            RuntimeType source = InferType(arrow.Body);
                            if (!IsCompatible(expected, source))
                                Diag(arrow.Body,
                                    $"Cannot return {Describe(source)} from a function declared to return {Describe(expected)} (no coercion).");
                        }
                        VisitCheck(arrow.Body);
                    }
                    _returnStack.RemoveAt(_returnStack.Count - 1);
                    break;
                }
                case MethodDefinitionNode method:
                    VisitFunctionLike(method.Parameters, method.ReturnType, method.Body, method.Decorators);
                    break;
                case MethodPropertyNode method:
                    VisitFunctionLike(method.Parameters, method.ReturnType, method.Body, []);
                    break;
                case ConstructorDefinitionNode ctor:
                    _returnStack.Add(PrimitiveTypes.Void);
                    foreach (AstNode decorator in ctor.Decorators) VisitCheck(decorator);
                    VisitParameterInitializers(ctor.Parameters);
                    VisitCheck(ctor.Body);
                    _returnStack.RemoveAt(_returnStack.Count - 1);
                    break;
                case CallExpressionNode call:
                    CheckCallArguments(call);
                    VisitCheck(call.Callee);
                    foreach (AstNode argument in call.Arguments)
                    {
                        if (argument is SpreadElementNode spread) VisitCheck(spread.Argument);
                        else VisitCheck(argument);
                    }
                    break;
                case ClassDeclarationNode klass:
                    VisitClassLike(klass.Decorators, klass.BaseType, klass.Members, BuildClassRuntime(klass.Members));
                    break;
                case ClassExpressionNode klass:
                    VisitClassLike([], klass.BaseType, klass.Members, BuildClassRuntime(klass.Members));
                    break;
                default:
                    foreach (AstNode child in node.Children) VisitCheck(child);
                    break;
            }
        }

        private void RegisterMethodSignature(string name, SignatureInfo signature)
        {
            if (!_methodSignaturesByName.TryGetValue(name, out var list))
                _methodSignaturesByName[name] = list = [];
            list.Add(signature);
        }

        private static SignatureInfo SignatureFromFunctionType(FunctionRuntimeType fnType) => new(
            fnType.Parameters,
            CountLeadingRequired(fnType.Parameters),
            HasRest: false,
            fnType.ReturnType,
            HasBody: true);

        private static int CountLeadingRequired(IReadOnlyList<RuntimeType> paramTypes)
        {
            int required = 0;
            while (required < paramTypes.Count && !IsOptionalType(paramTypes[required])) required++;
            return required;
        }

        private static bool IsOptionalType(RuntimeType type) => type switch
        {
            PrimitiveRuntimeType { PrimitiveKind: PrimitiveKind.Undefined } => true,
            LiteralRuntimeType { LiteralKind: LiteralKind.Null } => true,
            UnionRuntimeType union => union.Constituents.Any(IsOptionalType),
            _ => false,
        };

        /// <summary>Overload resolution and argument checking (TR-029/TR-030).
        /// Spread calls are not statically checkable and untyped/unknown callees
        /// are left alone.</summary>
        private void CheckCallArguments(CallExpressionNode call)
        {
            if (call.Arguments.Any(a => a is SpreadElementNode)) return;
            var argTypes = call.Arguments.Select(InferType).ToArray();

            string? displayName = null;
            IReadOnlyList<SignatureInfo>? candidates = null;
            bool isOverloadSet = false;

            switch (call.Callee)
            {
                case IdentifierNode identifier
                    when _scopes.TryResolve(identifier, out var identifierDecl) && identifierDecl is not null
                    && identifierDecl.Node is FunctionDeclarationNode
                    && _overloadsByName.TryGetValue(identifierDecl.Name, out var declSignatures):
                    candidates = CallableCandidates(declSignatures);
                    isOverloadSet = candidates.Count > 1 || declSignatures.Any(s => !s.HasBody);
                    displayName = identifierDecl.Name;
                    break;
                case IdentifierNode identifier
                    when _scopes.TryResolve(identifier, out var variableDecl) && variableDecl is not null
                    && _signatureByNode.TryGetValue(variableDecl.Node, out var variableSignature):
                    candidates = [variableSignature];
                    displayName = identifier.Name;
                    break;
                case MemberExpressionNode { IsComputed: false } memberCall
                    when memberCall.PropertyName is { } methodName
                    && _methodSignaturesByName.TryGetValue(methodName, out var methodSignatures):
                    candidates = CallableCandidates(methodSignatures);
                    isOverloadSet = candidates.Count > 1 || methodSignatures.Any(s => !s.HasBody);
                    displayName = methodName;
                    break;
                default:
                    if (InferType(call.Callee) is FunctionRuntimeType fnType)
                    {
                        candidates = [SignatureFromFunctionType(fnType)];
                        displayName = call.Callee is MemberExpressionNode m && m.PropertyName is { } pn ? pn : "callee";
                    }
                    break;
            }
            if (candidates is null || candidates.Count == 0) return;
            if (candidates.Any(c => MatchSignature(c, argTypes) is not null)) return;

            if (isOverloadSet)
            {
                string expected = string.Join("; ", candidates.Select(s =>
                    $"({string.Join(", ", s.ParamTypes.Select(Describe))}) -> {Describe(s.ReturnType)}"));
                Diag(call,
                    $"No overload of '{displayName}' matches ({string.Join(", ", argTypes.Select(Describe))}); expected one of: {expected} (no coercion).");
                return;
            }

            SignatureInfo signature = candidates[0];
            int maxArgs = signature.HasRest ? int.MaxValue : signature.ParamTypes.Count;
            if (argTypes.Length < signature.RequiredCount || argTypes.Length > maxArgs)
            {
                string range = signature.HasRest
                    ? $"at least {signature.RequiredCount}"
                    : signature.RequiredCount == signature.ParamTypes.Count
                        ? $"exactly {signature.ParamTypes.Count}"
                        : $"{signature.RequiredCount}..{signature.ParamTypes.Count}";
                Diag(call,
                    $"Cannot call '{displayName}': expected {range} argument(s) but got {argTypes.Length} (no coercion).");
                return;
            }
            for (int i = 0; i < argTypes.Length; i++)
            {
                RuntimeType paramType = ParameterTypeAt(signature, i);
                if (!IsCompatible(paramType, argTypes[i]))
                {
                    Diag(call.Arguments[i],
                        $"Cannot pass {Describe(argTypes[i])} to parameter {i + 1} of type {Describe(paramType)} of '{displayName}' (no coercion).");
                    return;
                }
            }
        }

        private void VisitParameterInitializers(IReadOnlyList<ParameterNode> parameters)
        {
            foreach (ParameterNode parameter in parameters)
            {
                foreach (AstNode decorator in parameter.Decorators) VisitCheck(decorator);
                if (parameter.Initializer is not null) VisitCheck(parameter.Initializer);
            }
        }

        private void VisitFunctionLike(
            IReadOnlyList<ParameterNode> parameters, TypeNode? returnType, AstNode? body, IReadOnlyList<AstNode> decorators)
        {
            foreach (AstNode decorator in decorators) VisitCheck(decorator);
            _returnStack.Add(returnType is not null ? SafeConvert(returnType) : null);
            VisitParameterInitializers(parameters);
            if (body is not null) VisitCheck(body);
            _returnStack.RemoveAt(_returnStack.Count - 1);
        }

        private void VisitClassLike(
            IReadOnlyList<AstNode> decorators, AstNode? baseType, IReadOnlyList<AstNode> members, RuntimeType classType)
        {
            foreach (AstNode decorator in decorators) VisitCheck(decorator);
            if (baseType is not null && baseType is not TypeNode) VisitCheck(baseType);
            _classStack.Add(classType);
            foreach (AstNode member in members) VisitCheck(member);
            _classStack.RemoveAt(_classStack.Count - 1);
        }

        private static bool IsNonVoid(RuntimeType type) =>
            type is not PrimitiveRuntimeType { PrimitiveKind: PrimitiveKind.Void or PrimitiveKind.Any or PrimitiveKind.Unknown };

        // ---------- inference ----------

        private RuntimeType DeclareTypeOf(SymbolDeclaration declaration) =>
            _typeByDeclNode.TryGetValue(declaration.Node, out var type) ? type : PrimitiveTypes.Any;

        private RuntimeType InferType(AstNode node)
        {
            switch (node)
            {
                case LiteralNode literal:
                    return new LiteralRuntimeType(literal.LiteralKind, literal.Text,
                        isUndefinedLiteral: literal.LiteralKind == LiteralKind.Null && literal.Text == "undefined");
                case IdentifierNode identifier:
                    if (_scopes.TryResolve(identifier, out var declaration) && declaration is not null)
                        return DeclareTypeOf(declaration);
                    if (_typeByDeclNode.TryGetValue(identifier, out var direct)) return direct;
                    return PrimitiveTypes.Any;
                case ThisNode when _classStack.Count > 0:
                    return _classStack[^1] ?? PrimitiveTypes.Any;
                case ThisNode:
                case SuperNode:
                    return PrimitiveTypes.Any;
                case TemplateLiteralNode or TemplateLiteralTypeNode:
                    return PrimitiveTypes.String;
                case BinaryExpressionNode binary:
                    return InferBinary(binary);
                case UnaryExpressionNode unary:
                    return unary.Operator switch
                    {
                        TokenKind.Not or TokenKind.KeywordDelete => PrimitiveTypes.Boolean,
                        TokenKind.KeywordTypeOf => PrimitiveTypes.String,
                        TokenKind.KeywordVoid => PrimitiveTypes.Void,
                        TokenKind.BitNot => IsBigInt(InferType(unary.Argument)) ? PrimitiveTypes.BigInt : PrimitiveTypes.Number,
                        _ => IsBigInt(InferType(unary.Argument)) ? PrimitiveTypes.BigInt : PrimitiveTypes.Number,
                    };
                case UpdateExpressionNode update:
                    return InferType(update.Argument);
                case AssignmentExpressionNode assignment:
                    return InferType(assignment.Right);
                case ConditionalExpressionNode conditional:
                {
                    RuntimeType consequent = InferType(conditional.Consequent);
                    RuntimeType alternate = InferType(conditional.Alternate);
                    return TypeEquals(consequent, alternate) ? consequent : MakeUnion(consequent, alternate);
                }
                case CallExpressionNode call:
                {
                    // Promise.resolve/reject inference (TR-032).
                    if (call.Callee is MemberExpressionNode { IsComputed: false, Object: IdentifierNode promiseId } promiseMember
                        && promiseMember.PropertyName is { } promiseProp
                        && _scopes.TryResolve(promiseId, out var promiseDecl) && promiseDecl is not null
                        && promiseDecl.Node is ProgramNode && promiseDecl.Name == "Promise")
                    {
                        if (promiseProp == "resolve" && call.Arguments.Count == 1)
                            return new PromiseRuntimeType(InferType(call.Arguments[0]));
                        if (promiseProp == "resolve" && call.Arguments.Count == 0)
                            return new PromiseRuntimeType(PrimitiveTypes.Undefined);
                        if (promiseProp == "reject")
                            return new PromiseRuntimeType(PrimitiveTypes.Never);
                    }
                    // Overloaded calls infer the matched signature's return type (TR-029).
                    if (call.Callee is IdentifierNode identifier
                        && _scopes.TryResolve(identifier, out var overloadDecl) && overloadDecl is not null
                        && overloadDecl.Node is FunctionDeclarationNode
                        && _overloadsByName.ContainsKey(overloadDecl.Name)
                        && !call.Arguments.Any(a => a is SpreadElementNode))
                    {
                        var argTypes = call.Arguments.Select(InferType).ToArray();
                        return SelectOverload(overloadDecl.Name, argTypes)?.ReturnType ?? PrimitiveTypes.Any;
                    }
                    return InferType(call.Callee) is FunctionRuntimeType fnType ? fnType.ReturnType : PrimitiveTypes.Any;
                }
                case MemberExpressionNode member:
                    return InferMember(member);
                case NewExpressionNode creation:
                {
                    RuntimeType callee = InferType(creation.Callee);
                    return callee is ObjectRuntimeType or PrimitiveRuntimeType { PrimitiveKind: PrimitiveKind.Object }
                        ? callee : PrimitiveTypes.Any;
                }
                case ObjectLiteralNode objectLiteral:
                {
                    var fields = new List<(string Name, RuntimeType Type)>();
                    foreach (AstNode property in objectLiteral.Properties)
                    {
                        switch (property)
                        {
                            case PropertyAssignmentNode assignment:
                                fields.Add((KeyName(assignment.Key), InferType(assignment.Value)));
                                break;
                            case MethodPropertyNode method:
                                fields.Add((method.Name, BuildFunctionType(method.Parameters, method.ReturnType)));
                                break;
                            case ShorthandPropertyNode shorthand:
                                fields.Add((shorthand.Name, InferType(shorthand.Identifier)));
                                break;
                        }
                    }
                    return new ObjectRuntimeType(fields);
                }
                case ArrayLiteralNode array:
                {
                    RuntimeType element = PrimitiveTypes.Any;
                    foreach (AstNode? item in array.Elements)
                    {
                        if (item is null) continue;
                        element = item is SpreadElementNode spread
                            ? InferType(spread.Argument) is ArrayRuntimeType arr ? arr.ElementType : PrimitiveTypes.Any
                            : InferType(item);
                        break;
                    }
                    return new ArrayRuntimeType(element);
                }
                case SpreadElementNode spread:
                    return InferType(spread.Argument);
                case AsExpressionNode asExpression:
                    return SafeConvert(asExpression.Type);
                case NonNullExpressionNode nonNull:
                    return StripNullUndefined(InferType(nonNull.Expression));
                case SequenceExpressionNode sequence:
                    return sequence.Expressions.Count > 0 ? InferType(sequence.Expressions[^1]) : PrimitiveTypes.Void;
                case AwaitExpressionNode awaitExpression:
                    return UnwrapPromise(InferType(awaitExpression.Argument));
                case YieldExpressionNode yieldExpr:
                    return yieldExpr.Argument is not null ? InferType(yieldExpr.Argument) : PrimitiveTypes.Void;
                case ArrowFunctionExpressionNode arrow:
                    return BuildFunctionType(arrow.Parameters, arrow.ReturnType);
                case FunctionExpressionNode function:
                    return BuildFunctionType(function.Parameters, function.ReturnType);
                case JsxExpressionContainerNode container:
                    return container.Expression is not null ? InferType(container.Expression) : PrimitiveTypes.Void;
                default:
                    return PrimitiveTypes.Any;
            }
        }

        /// <summary>Await unwrapping (TR-032): Promise&lt;T&gt; yields T, unions unwrap
        /// per constituent, anything else (including any) passes through unchanged.</summary>
        private static RuntimeType UnwrapPromise(RuntimeType type) => type switch
        {
            PromiseRuntimeType promise => promise.ValueType,
            UnionRuntimeType union => union.Constituents.Select(UnwrapPromise)
                .Aggregate((acc, next) => MakeUnion(acc, next)),
            _ => type,
        };

        private RuntimeType InferMember(MemberExpressionNode member)
        {
            RuntimeType objectType = InferType(member.Object);
            if (member.IsComputed && member.Property is not null)
            {
                if (objectType is ArrayRuntimeType array) return array.ElementType;
                if (objectType is TupleRuntimeType tuple
                    && member.Property is LiteralNode { LiteralKind: LiteralKind.Numeric } index
                    && int.TryParse(index.Text, out int i) && (uint)i < (uint)tuple.Elements.Count)
                    return tuple.Elements[i];
                if (objectType is PrimitiveRuntimeType { PrimitiveKind: PrimitiveKind.String }) return PrimitiveTypes.String;
                if (objectType is ObjectRuntimeType obj && member.Property is LiteralNode { LiteralKind: LiteralKind.String } key)
                    return obj.GetField(Unquote(key.Text))?.Type ?? PrimitiveTypes.Any;
                return PrimitiveTypes.Any;
            }
            string? name = member.PropertyName;
            return objectType switch
            {
                ObjectRuntimeType obj => obj.GetField(name ?? "")?.Type ?? PrimitiveTypes.Any,
                ArrayRuntimeType => name == "length" ? PrimitiveTypes.Number : PrimitiveTypes.Any,
                TupleRuntimeType => name == "length" ? PrimitiveTypes.Number : PrimitiveTypes.Any,
                PrimitiveRuntimeType { PrimitiveKind: PrimitiveKind.String } => name == "length" ? PrimitiveTypes.Number : PrimitiveTypes.Any,
                _ => PrimitiveTypes.Any,
            };
        }

        private RuntimeType InferBinary(BinaryExpressionNode binary)
        {
            RuntimeType left = InferType(binary.Left);
            RuntimeType right = InferType(binary.Right);
            return binary.Operator switch
            {
                TokenKind.EqualsEquals or TokenKind.NotEquals or TokenKind.StrictEquals or TokenKind.StrictNotEquals
                    or TokenKind.LessThan or TokenKind.GreaterThan or TokenKind.LessThanOrEqual
                    or TokenKind.GreaterThanOrEqual or TokenKind.KeywordInstanceOf or TokenKind.KeywordIn
                    => PrimitiveTypes.Boolean,
                TokenKind.Plus when IsString(left) && IsString(right) => PrimitiveTypes.String,
                TokenKind.NullCoalescing => InferNullCoalescing(left, right),
                TokenKind.LogicAnd or TokenKind.LogicOr =>
                    TypeEquals(left, right) ? left : MakeUnion(left, right),
                _ => IsBigInt(left) || IsBigInt(right) ? PrimitiveTypes.BigInt
                    : IsNumberLike(left) && IsNumberLike(right) ? PrimitiveTypes.Number : PrimitiveTypes.Any,
            };
        }

        private static RuntimeType InferNullCoalescing(RuntimeType left, RuntimeType right)
        {
            RuntimeType stripped = StripNullUndefined(left);
            if (stripped is PrimitiveRuntimeType { PrimitiveKind: PrimitiveKind.Never }) return right;
            return TypeEquals(stripped, right) ? stripped : MakeUnion(stripped, right);
        }

        private static RuntimeType StripNullUndefined(RuntimeType type) => type switch
        {
            PrimitiveRuntimeType { PrimitiveKind: PrimitiveKind.Null or PrimitiveKind.Undefined } => PrimitiveTypes.Never,
            LiteralRuntimeType { LiteralKind: LiteralKind.Null } => PrimitiveTypes.Never,
            UnionRuntimeType union => StripFromUnion(union),
            _ => type,
        };

        private static RuntimeType StripFromUnion(UnionRuntimeType union)
        {
            var kept = union.Constituents.Where(c => StripNullUndefined(c) is not PrimitiveRuntimeType { PrimitiveKind: PrimitiveKind.Never }).ToArray();
            return kept.Length switch
            {
                0 => PrimitiveTypes.Never,
                1 => kept[0],
                _ => new UnionRuntimeType(kept),
            };
        }

        private static RuntimeType MakeUnion(RuntimeType left, RuntimeType right)
        {
            if (left is PrimitiveRuntimeType { PrimitiveKind: PrimitiveKind.Any }
                || right is PrimitiveRuntimeType { PrimitiveKind: PrimitiveKind.Any })
                return PrimitiveTypes.Any;
            var constituents = new List<RuntimeType>();
            AddConstituent(constituents, left);
            AddConstituent(constituents, right);
            return constituents.Count == 1 ? constituents[0] : new UnionRuntimeType(constituents);

            static void AddConstituent(List<RuntimeType> list, RuntimeType type)
            {
                if (type is UnionRuntimeType union)
                {
                    foreach (RuntimeType c in union.Constituents) AddConstituent(list, c);
                }
                else if (!list.Any(existing => TypeEquals(existing, type))) list.Add(type);
            }
        }

        private static bool IsBigInt(RuntimeType type) =>
            (type is PrimitiveRuntimeType { PrimitiveKind: PrimitiveKind.BigInt })
            || (type is LiteralRuntimeType { Underlying.PrimitiveKind: PrimitiveKind.BigInt });

        private static bool IsString(RuntimeType type) =>
            (type is PrimitiveRuntimeType { PrimitiveKind: PrimitiveKind.String })
            || (type is LiteralRuntimeType { Underlying.PrimitiveKind: PrimitiveKind.String });

        private static bool IsNumberLike(RuntimeType type) =>
            (type is PrimitiveRuntimeType { PrimitiveKind: PrimitiveKind.Number })
            || (type is LiteralRuntimeType { Underlying.PrimitiveKind: PrimitiveKind.Number });

        private static string KeyName(AstNode key) => key switch
        {
            IdentifierNode id => id.Name,
            LiteralNode literal => Unquote(literal.Text),
            _ => "",
        };

        private static string Unquote(string text) =>
            text.Length >= 2 && (text[0] is '"' or '\'') && text[^1] == text[0] ? text[1..^1] : text;

        // ---------- compatibility (no coercion) ----------

        internal static bool IsCompatible(RuntimeType target, RuntimeType source)
        {
            if (ReferenceEquals(target, source)) return true;

            if (target is UnionRuntimeType targetUnion)
            {
                if (source is UnionRuntimeType sourceUnion)
                    return sourceUnion.Constituents.All(c => IsCompatible(targetUnion, c));
                return targetUnion.Constituents.Any(c => IsCompatible(c, source));
            }
            if (source is UnionRuntimeType sourceUnion2)
                return sourceUnion2.Constituents.All(c => IsCompatible(target, c));

            if (target is IntersectionRuntimeType targetIntersection)
                return targetIntersection.Constituents.All(c => IsCompatible(c, source));
            if (source is IntersectionRuntimeType sourceIntersection)
                return sourceIntersection.Constituents.Any(c => IsCompatible(target, c));

            if (target is PromiseRuntimeType targetPromise)
            {
                if (source is PromiseRuntimeType sourcePromise)
                    return IsCompatible(targetPromise.ValueType, sourcePromise.ValueType);
                return source is PrimitiveRuntimeType { PrimitiveKind: PrimitiveKind.Any };
            }
            if (source is PromiseRuntimeType)
                return target is PrimitiveRuntimeType { PrimitiveKind: PrimitiveKind.Any or PrimitiveKind.Unknown };

            if (target is LiteralRuntimeType targetLiteral)
                return source is LiteralRuntimeType sourceLiteral
                    && sourceLiteral.LiteralKind == targetLiteral.LiteralKind
                    && sourceLiteral.Text == targetLiteral.Text;
            if (source is LiteralRuntimeType sourceLiteral2)
                return IsCompatible(target, sourceLiteral2.Underlying);

            if (target is PrimitiveRuntimeType targetPrimitive)
            {
                if (targetPrimitive.PrimitiveKind is PrimitiveKind.Any or PrimitiveKind.Unknown) return true;
                if (source is PrimitiveRuntimeType sourcePrimitive)
                {
                    if (sourcePrimitive.PrimitiveKind == PrimitiveKind.Any)
                        return targetPrimitive.PrimitiveKind != PrimitiveKind.Never;
                    if (sourcePrimitive.PrimitiveKind == PrimitiveKind.Unknown) return false;
                    if (targetPrimitive.PrimitiveKind == PrimitiveKind.Never)
                        return sourcePrimitive.PrimitiveKind == PrimitiveKind.Never;
                    if (targetPrimitive.PrimitiveKind == PrimitiveKind.Void)
                        return sourcePrimitive.PrimitiveKind is PrimitiveKind.Void or PrimitiveKind.Undefined;
                    if (targetPrimitive.PrimitiveKind == PrimitiveKind.Object) return false;
                    return targetPrimitive.PrimitiveKind == sourcePrimitive.PrimitiveKind;
                }
                if (targetPrimitive.PrimitiveKind == PrimitiveKind.Object)
                    return source.Kind is RuntimeTypeKind.Object or RuntimeTypeKind.Array
                        or RuntimeTypeKind.Tuple or RuntimeTypeKind.Function;
                return false;
            }

            if (target is ObjectRuntimeType targetObject)
            {
                if (source is not ObjectRuntimeType sourceObject) return targetObject.Fields.Count == 0;
                return targetObject.Fields.All(field =>
                    sourceObject.GetField(field.Name) is { } sourceField
                    && IsCompatible(field.Type, sourceField.Type));
            }

            if (target is ArrayRuntimeType targetArray)
            {
                return source switch
                {
                    ArrayRuntimeType sourceArray => IsCompatible(targetArray.ElementType, sourceArray.ElementType),
                    TupleRuntimeType sourceTuple => sourceTuple.Elements.All(e => IsCompatible(targetArray.ElementType, e)),
                    _ => false,
                };
            }

            if (target is TupleRuntimeType targetTuple)
            {
                return source is TupleRuntimeType sourceTuple
                    && sourceTuple.Elements.Count == targetTuple.Elements.Count
                    && targetTuple.Elements.Zip(sourceTuple.Elements).All(pair => IsCompatible(pair.First, pair.Second));
            }

            if (target is FunctionRuntimeType targetFunction)
            {
                if (source is not FunctionRuntimeType sourceFunction) return false;
                if (sourceFunction.Parameters.Count > targetFunction.Parameters.Count) return false;
                if (!IsCompatible(targetFunction.ReturnType, sourceFunction.ReturnType)) return false;
                // Bivariant parameter acceptance (face-value simplification of strictFunctionTypes).
                for (int i = 0; i < sourceFunction.Parameters.Count; i++)
                {
                    RuntimeType targetParam = targetFunction.Parameters[i];
                    RuntimeType sourceParam = sourceFunction.Parameters[i];
                    if (!IsCompatible(targetParam, sourceParam) && !IsCompatible(sourceParam, targetParam))
                        return false;
                }
                return true;
            }

            return false;
        }

        internal static bool TypeEquals(RuntimeType left, RuntimeType right)
        {
            if (ReferenceEquals(left, right)) return true;
            return (left, right) switch
            {
                (PrimitiveRuntimeType a, PrimitiveRuntimeType b) => a.PrimitiveKind == b.PrimitiveKind,
                (LiteralRuntimeType a, LiteralRuntimeType b) => a.LiteralKind == b.LiteralKind && a.Text == b.Text,
                (ArrayRuntimeType a, ArrayRuntimeType b) => TypeEquals(a.ElementType, b.ElementType),
                (TupleRuntimeType a, TupleRuntimeType b) =>
                    a.Elements.Count == b.Elements.Count && a.Elements.Zip(b.Elements).All(p => TypeEquals(p.First, p.Second)),
                (UnionRuntimeType a, UnionRuntimeType b) =>
                    a.Constituents.Count == b.Constituents.Count && a.Constituents.Zip(b.Constituents).All(p => TypeEquals(p.First, p.Second)),
                (PromiseRuntimeType a, PromiseRuntimeType b) => TypeEquals(a.ValueType, b.ValueType),
                (FunctionRuntimeType a, FunctionRuntimeType b) =>
                    a.Parameters.Count == b.Parameters.Count
                    && a.Parameters.Zip(b.Parameters).All(p => TypeEquals(p.First, p.Second))
                    && TypeEquals(a.ReturnType, b.ReturnType),
                (ObjectRuntimeType a, ObjectRuntimeType b) =>
                    a.Fields.Count == b.Fields.Count
                    && a.Fields.Zip(b.Fields).All(p => p.First.Name == p.Second.Name && TypeEquals(p.First.Type, p.Second.Type)),
                _ => false,
            };
        }

        internal static string Describe(RuntimeType type) => type switch
        {
            PrimitiveRuntimeType primitive => primitive.Name,
            LiteralRuntimeType literal => $"{literal.Text} ({literal.Underlying.Name})",
            ArrayRuntimeType array => Describe(array.ElementType) + "[]",
            TupleRuntimeType tuple => "[" + string.Join(", ", tuple.Elements.Select(Describe)) + "]",
            UnionRuntimeType union => string.Join(" | ", union.Constituents.Select(Describe)),
            IntersectionRuntimeType intersection => string.Join(" & ", intersection.Constituents.Select(Describe)),
            FunctionRuntimeType => "function",
            PromiseRuntimeType promise => $"Promise<{Describe(promise.ValueType)}>",
            ObjectRuntimeType obj => "{" + string.Join(", ", obj.Fields.Select(f => f.Name + ": " + Describe(f.Type))) + "}",
            _ => type.Kind.ToString().ToLowerInvariant(),
        };
    }
}
