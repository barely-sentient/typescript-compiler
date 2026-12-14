using TypeScriptRuntime.Parsing;
using TypeScriptRuntime.Tokenisation;

namespace TypeScriptRuntime.SemanticAnalysis;

/// <summary>
/// Lexical scope resolution over a parsed program (TR-007). The walk builds
/// the scope tree and registers declarations (<c>var</c> to the nearest
/// function/global scope, <c>let</c>/<c>const</c>/classes to their block,
/// parameters/catch bindings to their own scopes), records identifier
/// references (including shorthand properties, JSX component tags, and
/// <c>typeof</c> queries), and only then resolves — so hoisted <c>var</c> and
/// function declarations resolve throughout their scope. Property names,
/// labels, and type names are not value references. Scope semantics only:
/// assignability and type checking are TR-008.
/// </summary>
public static class ScopeResolver
{
    /// <summary>Builds the scope tree for a program and resolves every identifier reference.</summary>
    /// <param name="program">The parsed program to resolve.</param>
    /// <returns>Global scope, resolved references, and unresolved-identifier diagnostics.</returns>
    public static ScopeResolution Resolve(ProgramNode program)
    {
        ArgumentNullException.ThrowIfNull(program);
        return new Walker().Run(program);
    }

    private sealed class Walker
    {
        private readonly LexicalScope _global = new(null, ScopeKind.Global);
        private readonly List<(IdentifierNode Node, LexicalScope Scope)> _pending = [];
        private readonly List<ResolvedIdentifier> _references = [];
        private readonly List<ScopeDiagnostic> _diagnostics = [];
        private readonly Dictionary<AstNode, SymbolDeclaration> _byNode = new(ReferenceEqualityComparer.Instance);
        private readonly HashSet<SymbolDeclaration> _temporalDecls = [];
        private readonly HashSet<IdentifierNode> _selfInitializerRefs = [];

        // Ambient Node.js globals (TR-022): declared in the global scope when the
        // program does not declare them itself (user declarations shadow them).
        // "fs" is deliberately absent since TR-060: it is a bundled stdlib
        // module; the linker injects the import for ambient-style bare `fs`
        // references in driver-compiled programs (ModuleLinker.Visit).
        private static readonly string[] AmbientGlobals =
        [
            "console", "process", "os", "path", "Buffer", "Promise", "Object",
            "Error", "TypeError", "RangeError",
            "setTimeout", "clearTimeout", "setInterval", "clearInterval",
            "require", "__dirname", "__filename",
        ];

        public ScopeResolution Run(ProgramNode program)
        {
            Visit(program, _global);
            foreach (string name in AmbientGlobals)
            {
                if (!_global.Declarations.ContainsKey(name))
                    _global.Declare(new SymbolDeclaration(name, DeclarationKind.Variable, program, _global));
            }
            foreach (var (node, scope) in _pending)
            {
                SymbolDeclaration? declaration = scope.Resolve(node.Name);
                if (declaration is not null)
                {
                    _references.Add(new ResolvedIdentifier(node, scope, declaration));
                    _byNode[node] = declaration;
                    // Temporal dead zone (TR-031-B): a let/const reference lexically
                    // before its declaration in the same scope chain (not deferred
                    // inside a nested function) is an error.
                    if (_temporalDecls.Contains(declaration)
                        && !CrossesFunctionBoundary(scope, declaration.Scope)
                        && (node.Token.Start < declaration.Node.Token.Start || _selfInitializerRefs.Contains(node)))
                    {
                        _diagnostics.Add(new ScopeDiagnostic(node,
                            $"Cannot access '{node.Name}' before its declaration (temporal dead zone) at line {node.Token.Line}, column {node.Token.Column} (offset {node.Token.Start})."));
                    }
                }
                else
                {
                    _diagnostics.Add(new ScopeDiagnostic(node,
                        $"Unresolved identifier '{node.Name}' at line {node.Token.Line}, column {node.Token.Column} (offset {node.Token.Start})."));
                }
            }
            return new ScopeResolution(_global, _references, _diagnostics, _byNode);
        }

        private void Record(IdentifierNode node, LexicalScope scope) => _pending.Add((node, scope));

        private SymbolDeclaration Declare(LexicalScope scope, string name, DeclarationKind kind, AstNode node, bool isTemporal = false)
        {
            var declaration = new SymbolDeclaration(name, kind, node, scope);
            if (scope.Declarations.TryGetValue(name, out var existing))
            {
                // Redeclaration (TR-031-A). First declaration wins for resolution.
                if (IsRedeclaration(existing, kind, isTemporal) && node is IdentifierNode identifier)
                {
                    _diagnostics.Add(new ScopeDiagnostic(identifier,
                        $"Cannot redeclare '{name}' in this scope (previous declaration at line {existing.Node.Token.Line}, column {existing.Node.Token.Column})."));
                }
                return existing;
            }
            scope.Declare(declaration);
            if (isTemporal) _temporalDecls.Add(declaration);
            return declaration;
        }

        private bool IsRedeclaration(SymbolDeclaration existing, DeclarationKind kind, bool isTemporal)
        {
            if (isTemporal || _temporalDecls.Contains(existing)) return true;
            if (kind is DeclarationKind.Class or DeclarationKind.ImportBinding) return true;
            if (existing.Kind is DeclarationKind.Class or DeclarationKind.ImportBinding) return true;
            if (kind == DeclarationKind.Parameter && existing.Kind == DeclarationKind.Parameter) return true;
            return false;
        }

        private static bool CrossesFunctionBoundary(LexicalScope from, LexicalScope to)
        {
            for (LexicalScope? current = from; current is not null && current != to; current = current.Parent)
                if (current.Kind == ScopeKind.Function) return true;
            return false;
        }

        private LexicalScope NearestFunctionScope(LexicalScope scope)
        {
            for (LexicalScope? current = scope; current is not null; current = current.Parent)
                if (current.Kind is ScopeKind.Function or ScopeKind.Global) return current;
            return _global;
        }

        private void Visit(AstNode node, LexicalScope scope)
        {
            if (node is TypeNode typeNode)
            {
                VisitType(typeNode, scope);
                return;
            }

            switch (node)
            {
                case ProgramNode program:
                    foreach (AstNode statement in program.Statements) Visit(statement, scope);
                    break;
                case BlockNode block:
                {
                    var child = scope.CreateChild(ScopeKind.Block);
                    foreach (AstNode statement in block.Statements) Visit(statement, child);
                    break;
                }
                case VariableDeclarationNode variable:
                    VisitVariableDeclaration(variable, scope);
                    break;
                case FunctionDeclarationNode function:
                    foreach (AstNode decorator in function.Decorators) Visit(decorator, scope);
                    if (function.Name is not null) Declare(scope, function.Name, DeclarationKind.Function, function);
                    VisitFunctionCore(function.Parameters, function.ReturnType, function.Body,
                        scope.CreateChild(ScopeKind.Function));
                    break;
                case FunctionExpressionNode function:
                {
                    var functionScope = scope.CreateChild(ScopeKind.Function);
                    if (function.Name is not null) Declare(functionScope, function.Name, DeclarationKind.Function, function);
                    VisitFunctionCore(function.Parameters, function.ReturnType, function.Body, functionScope);
                    break;
                }
                case ArrowFunctionExpressionNode arrow:
                    VisitFunctionCore(arrow.Parameters, arrow.ReturnType, arrow.Body,
                        scope.CreateChild(ScopeKind.Function));
                    break;
                case ClassDeclarationNode klass:
                    if (klass.Name is not null) Declare(scope, klass.Name, DeclarationKind.Class, klass);
                    VisitClass(klass.Decorators, klass.BaseType, klass.Interfaces, klass.Members, klass.Name, klass, scope);
                    break;
                case ClassExpressionNode klass:
                    VisitClass([], klass.BaseType, klass.Interfaces, klass.Members, klass.Name, klass, scope);
                    break;
                case MethodDefinitionNode method:
                    VisitMethodLike(method.Parameters, method.ReturnType, method.Body, scope);
                    break;
                case ConstructorDefinitionNode ctor:
                    VisitMethodLike(ctor.Parameters, null, ctor.Body, scope);
                    break;
                case PropertyDefinitionNode property:
                    if (property.ComputedName is not null) Visit(property.ComputedName, scope);
                    if (property.Initializer is not null) Visit(property.Initializer, scope);
                    break;
                case InterfaceDeclarationNode iface:
                    Declare(scope, iface.Name, DeclarationKind.Interface, iface);
                    foreach (AstNode member in iface.Members) VisitTypeChild(member, scope);
                    foreach (TypeNode heritage in iface.HeritageTypes) VisitType(heritage, scope);
                    break;
                case TypeAliasDeclarationNode alias:
                    Declare(scope, alias.Name, DeclarationKind.TypeAlias, alias);
                    VisitType(alias.Type, scope);
                    break;
                case EnumDeclarationNode enumDecl:
                    Declare(scope, enumDecl.Name, DeclarationKind.Enum, enumDecl);
                    foreach (EnumMemberNode member in enumDecl.Members)
                        if (member.Initializer is not null) Visit(member.Initializer, scope);
                    break;
                case NamespaceDeclarationNode ns:
                    Declare(scope, ns.Name.Split('.')[0], DeclarationKind.Namespace, ns);
                    Visit(ns.Body, scope);
                    break;
                case ImportDeclarationNode import:
                    if (import.DefaultName is not null) Declare(scope, import.DefaultName, DeclarationKind.ImportBinding, import);
                    if (import.NamespaceName is not null) Declare(scope, import.NamespaceName, DeclarationKind.ImportBinding, import);
                    foreach (ImportSpecifierNode specifier in import.Specifiers)
                        Declare(scope, specifier.LocalName, DeclarationKind.ImportBinding, specifier);
                    break;
                case ExportNamedDeclarationNode exportNamed:
                    if (exportNamed.Declaration is not null) Visit(exportNamed.Declaration, scope);
                    break;
                case ExportDefaultDeclarationNode exportDefault:
                    if (exportDefault.Declaration is not null) Visit(exportDefault.Declaration, scope);
                    else if (exportDefault.Expression is not null) Visit(exportDefault.Expression, scope);
                    break;
                case ExportAllDeclarationNode:
                    break;
                case CatchClauseNode catchClause:
                {
                    var catchScope = scope.CreateChild(ScopeKind.Catch);
                    if (catchClause.Parameter is not null)
                    {
                        DeclarePattern(catchClause.Parameter.Name, catchScope, DeclarationKind.CatchParameter, catchScope);
                        if (catchClause.Parameter.Type is not null) VisitType(catchClause.Parameter.Type, scope);
                    }
                    Visit(catchClause.Body, catchScope);
                    break;
                }
                case ForStatementNode forStatement:
                {
                    var loopScope = scope.CreateChild(ScopeKind.Block);
                    if (forStatement.Initializer is not null) Visit(forStatement.Initializer, loopScope);
                    if (forStatement.Condition is not null) Visit(forStatement.Condition, loopScope);
                    if (forStatement.Increment is not null) Visit(forStatement.Increment, loopScope);
                    Visit(forStatement.Body, loopScope);
                    break;
                }
                case ForOfStatementNode forOf:
                    VisitForEach(forOf.Left, forOf.Right, forOf.Body, scope);
                    break;
                case ForInStatementNode forIn:
                    VisitForEach(forIn.Left, forIn.Right, forIn.Body, scope);
                    break;
                case SwitchStatementNode switchStatement:
                {
                    Visit(switchStatement.Discriminant, scope);
                    var switchScope = scope.CreateChild(ScopeKind.Block);
                    foreach (SwitchCaseNode switchCase in switchStatement.Cases)
                    {
                        if (switchCase.Test is not null) Visit(switchCase.Test, switchScope);
                        foreach (AstNode statement in switchCase.Statements) Visit(statement, switchScope);
                    }
                    break;
                }
                case PropertyAssignmentNode propertyAssignment:
                    if (propertyAssignment.IsComputed) Visit(propertyAssignment.Key, scope);
                    Visit(propertyAssignment.Value, scope);
                    break;
                case ShorthandPropertyNode shorthand:
                    Record(shorthand.Identifier, scope);
                    break;
                case MethodPropertyNode methodProperty:
                    if (methodProperty.ComputedName is not null) Visit(methodProperty.ComputedName, scope);
                    VisitMethodLike(methodProperty.Parameters, methodProperty.ReturnType, methodProperty.Body, scope);
                    break;
                case AsExpressionNode asExpression:
                    Visit(asExpression.Expression, scope);
                    VisitType(asExpression.Type, scope);
                    break;
                case JsxElementNode jsx:
                    RecordJsxTag(jsx, scope);
                    foreach (AstNode child in jsx.Children) Visit(child, scope);
                    break;
                case IdentifierNode identifier:
                    Record(identifier, scope);
                    break;
                case ParameterNode parameter:
                    if (parameter.Type is not null) VisitType(parameter.Type, scope);
                    if (parameter.Initializer is not null) Visit(parameter.Initializer, scope);
                    break;
                default:
                    foreach (AstNode child in node.Children) Visit(child, scope);
                    break;
            }
        }

        private void VisitForEach(AstNode left, AstNode right, AstNode body, LexicalScope scope)
        {
            var loopScope = scope.CreateChild(ScopeKind.Block);
            Visit(left, loopScope);
            Visit(right, loopScope);
            Visit(body, loopScope);
        }

        private void VisitVariableDeclaration(VariableDeclarationNode declaration, LexicalScope scope)
        {
            bool isVar = declaration.DeclarationKind == TokenKind.KeywordVar;
            LexicalScope declarationScope = isVar ? NearestFunctionScope(scope) : scope;
            foreach (VariableDeclaratorNode declarator in declaration.Declarations)
            {
                var patternIds = new HashSet<IdentifierNode>();
                CollectIdentifiers(declarator.Name, patternIds);
                DeclarePattern(declarator.Name, declarationScope, DeclarationKind.Variable, scope, isTemporal: !isVar);
                if (declarator.Type is not null) VisitType(declarator.Type, scope);
                if (declarator.Initializer is not null)
                {
                    int before = _pending.Count;
                    Visit(declarator.Initializer, scope);
                    // References to the just-declared names from their own
                    // initializer are TDZ violations regardless of offset (TR-031-B).
                    for (int i = before; i < _pending.Count; i++)
                    {
                        var (refNode, refScope) = _pending[i];
                        if (refScope.Resolve(refNode.Name) is { Node: IdentifierNode declId } && patternIds.Contains(declId))
                            _selfInitializerRefs.Add(refNode);
                    }
                }
            }
        }

        private static void CollectIdentifiers(AstNode node, HashSet<IdentifierNode> into)
        {
            if (node is IdentifierNode identifier) into.Add(identifier);
            foreach (AstNode child in node.Children) CollectIdentifiers(child, into);
        }

        private void DeclarePattern(AstNode pattern, LexicalScope declarationScope, DeclarationKind kind, LexicalScope visitScope, bool isTemporal = false)
        {
            switch (pattern)
            {
                case IdentifierNode identifier:
                    Declare(declarationScope, identifier.Name, kind, identifier, isTemporal);
                    break;
                case ObjectPatternNode objectPattern:
                    foreach (AstNode property in objectPattern.Properties)
                    {
                        switch (property)
                        {
                            case BindingPropertyNode binding:
                                if (binding.Key is not null) Visit(binding.Key, visitScope);
                                DeclarePattern(binding.Value, declarationScope, kind, visitScope, isTemporal);
                                if (binding.Initializer is not null) Visit(binding.Initializer, visitScope);
                                break;
                            case RestElementNode rest:
                                DeclarePattern(rest.Argument, declarationScope, kind, visitScope, isTemporal);
                                break;
                        }
                    }
                    break;
                case ArrayPatternNode arrayPattern:
                    foreach (AstNode? element in arrayPattern.Elements)
                        if (element is not null) DeclarePattern(element, declarationScope, kind, visitScope, isTemporal);
                    break;
                case AssignmentPatternNode assignment:
                    DeclarePattern(assignment.Left, declarationScope, kind, visitScope, isTemporal);
                    Visit(assignment.Right, visitScope);
                    break;
                case RestElementNode rest:
                    DeclarePattern(rest.Argument, declarationScope, kind, visitScope, isTemporal);
                    break;
            }
        }

        private void VisitFunctionCore(
            IReadOnlyList<ParameterNode> parameters, TypeNode? returnType, AstNode? body, LexicalScope functionScope)
        {
            foreach (ParameterNode parameter in parameters)
            {
                DeclarePattern(parameter.Name, functionScope, DeclarationKind.Parameter, functionScope);
                if (parameter.Type is not null) VisitType(parameter.Type, functionScope);
                if (parameter.Initializer is not null) Visit(parameter.Initializer, functionScope);
                foreach (AstNode decorator in parameter.Decorators) Visit(decorator, functionScope);
            }
            if (returnType is not null) VisitType(returnType, functionScope);
            if (body is BlockNode block)
            {
                foreach (AstNode statement in block.Statements) Visit(statement, functionScope);
            }
            else if (body is not null) Visit(body, functionScope);
        }

        private void VisitMethodLike(
            IReadOnlyList<ParameterNode> parameters, TypeNode? returnType, AstNode? body, LexicalScope enclosingScope) =>
            VisitFunctionCore(parameters, returnType, body, enclosingScope.CreateChild(ScopeKind.Function));

        private void VisitClass(
            IReadOnlyList<AstNode> decorators, AstNode? baseType, IReadOnlyList<TypeNode> interfaces,
            IReadOnlyList<AstNode> members, string? name, AstNode classNode, LexicalScope scope)
        {
            foreach (AstNode decorator in decorators) Visit(decorator, scope);
            if (baseType is not null)
            {
                if (baseType is TypeNode type) VisitType(type, scope);
                else Visit(baseType, scope);
            }
            foreach (TypeNode iface in interfaces) VisitType(iface, scope);

            var classScope = scope.CreateChild(ScopeKind.Class);
            if (name is not null) Declare(classScope, name, DeclarationKind.Class, classNode);
            foreach (AstNode member in members) VisitClassMember(member, classScope);
        }

        private void VisitClassMember(AstNode member, LexicalScope classScope)
        {
            switch (member)
            {
                case MethodDefinitionNode method:
                    foreach (AstNode decorator in method.Decorators) Visit(decorator, classScope);
                    if (method.ComputedName is not null) Visit(method.ComputedName, classScope);
                    VisitMethodLike(method.Parameters, method.ReturnType, method.Body, classScope);
                    break;
                case ConstructorDefinitionNode ctor:
                    foreach (AstNode decorator in ctor.Decorators) Visit(decorator, classScope);
                    VisitMethodLike(ctor.Parameters, null, ctor.Body, classScope);
                    break;
                case PropertyDefinitionNode property:
                    foreach (AstNode decorator in property.Decorators) Visit(decorator, classScope);
                    if (property.ComputedName is not null) Visit(property.ComputedName, classScope);
                    if (property.Initializer is not null) Visit(property.Initializer, classScope);
                    break;
                case StaticBlockNode staticBlock:
                    Visit(staticBlock.Body, classScope);
                    break;
                default:
                    Visit(member, classScope);
                    break;
            }
        }

        private void RecordJsxTag(JsxElementNode element, LexicalScope scope)
        {
            string tag = element.TagName;
            bool isComponentReference = tag.Length > 0 && (char.IsUpper(tag[0]) || tag.Contains('.'));
            if (isComponentReference)
                Record(new IdentifierNode(element.NameToken, tag.Split('.')[0]), scope);
        }

        private void VisitType(TypeNode type, LexicalScope scope)
        {
            if (type is TypeQueryNode query)
            {
                Record(new IdentifierNode(query.Token, query.Name.Split('.')[0]), scope);
                foreach (AstNode child in query.Children) VisitTypeChild(child, scope);
                return;
            }
            foreach (AstNode child in type.Children) VisitTypeChild(child, scope);
        }

        private void VisitTypeChild(AstNode node, LexicalScope scope)
        {
            switch (node)
            {
                case TypeQueryNode query:
                    Record(new IdentifierNode(query.Token, query.Name.Split('.')[0]), scope);
                    foreach (AstNode child in query.Children) VisitTypeChild(child, scope);
                    break;
                case ParameterNode parameter:
                    if (parameter.Type is not null) VisitType(parameter.Type, scope);
                    break;
                case IndexSignatureNode indexSignature:
                    if (indexSignature.Parameter.Type is not null) VisitType(indexSignature.Parameter.Type, scope);
                    VisitType(indexSignature.Type, scope);
                    break;
                case TypeNode type:
                    VisitType(type, scope);
                    break;
                default:
                    foreach (AstNode child in node.Children) VisitTypeChild(child, scope);
                    break;
            }
        }
    }
}
