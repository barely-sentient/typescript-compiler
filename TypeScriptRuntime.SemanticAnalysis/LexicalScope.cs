using TypeScriptRuntime.Parsing;

namespace TypeScriptRuntime.SemanticAnalysis;

/// <summary>Kind of lexical scope (TR-007).</summary>
public enum ScopeKind { Global, Function, Block, Catch, Class }

/// <summary>Kind of a resolved declaration.</summary>
public enum DeclarationKind
{
    Variable, Parameter, Function, Class, Interface, TypeAlias, Enum,
    Namespace, ImportBinding, CatchParameter,
}

/// <summary>One declared name: where it is declared and in which scope.</summary>
public sealed class SymbolDeclaration(string name, DeclarationKind kind, AstNode node, LexicalScope scope)
{
    public string Name { get; } = name;
    public DeclarationKind Kind { get; } = kind;

    /// <summary>The declaring node (pattern identifier, function/class node, import specifier node…).</summary>
    public AstNode Node { get; } = node;

    public LexicalScope Scope { get; } = scope;
}

/// <summary>
/// One lexical scope with its own declarations and a link to the enclosing
/// scope. Resolution walks outward to the nearest enclosing declaration
/// (TR-007-A/C); absence at the global scope is unresolved (TR-007-B).
/// </summary>
public sealed class LexicalScope(LexicalScope? parent, ScopeKind kind)
{
    private readonly Dictionary<string, SymbolDeclaration> _declarations = new(StringComparer.Ordinal);
    private readonly List<LexicalScope> _children = [];

    public LexicalScope? Parent { get; } = parent;
    public ScopeKind Kind { get; } = kind;

    /// <summary>Child scopes created directly under this scope.</summary>
    public IReadOnlyList<LexicalScope> Children => _children;

    /// <summary>Create and register a child scope (used by the resolver walker).</summary>
    public LexicalScope CreateChild(ScopeKind childKind)
    {
        var child = new LexicalScope(this, childKind);
        _children.Add(child);
        return child;
    }

    /// <summary>Declarations made directly in this scope.</summary>
    public IReadOnlyDictionary<string, SymbolDeclaration> Declarations => _declarations;

    /// <summary>Declare a name in this scope. First declaration wins; redeclaration
    /// diagnostics are a later semantic concern (TR-008).</summary>
    internal bool Declare(SymbolDeclaration declaration) => _declarations.TryAdd(declaration.Name, declaration);

    /// <summary>Nearest enclosing declaration of <paramref name="name"/>, if any.</summary>
    public SymbolDeclaration? Resolve(string name)
    {
        for (LexicalScope? scope = this; scope is not null; scope = scope.Parent)
            if (scope._declarations.TryGetValue(name, out var declaration))
                return declaration;
        return null;
    }

    public bool TryResolve(string name, out SymbolDeclaration? declaration)
    {
        declaration = Resolve(name);
        return declaration is not null;
    }
}

/// <summary>One recorded identifier reference and the scope it occurred in.</summary>
public sealed record ResolvedIdentifier(IdentifierNode Node, LexicalScope Scope, SymbolDeclaration Declaration);

/// <summary>A diagnostic for an identifier with no enclosing declaration (TR-007-B).</summary>
public sealed class ScopeDiagnostic(IdentifierNode node, string message)
{
    public IdentifierNode Node { get; } = node;
    public string Message { get; } = message;
    public int Offset => Node.Token.Start;
    public int Line => Node.Token.Line;
    public int Column => Node.Token.Column;
}

/// <summary>Result of scope resolution over a whole program (TR-007).</summary>
public sealed class ScopeResolution
{
    private readonly Dictionary<AstNode, SymbolDeclaration> _byNode = new(ReferenceEqualityComparer.Instance);

    internal ScopeResolution(
        LexicalScope globalScope,
        List<ResolvedIdentifier> references,
        List<ScopeDiagnostic> diagnostics,
        Dictionary<AstNode, SymbolDeclaration> byNode)
    {
        GlobalScope = globalScope;
        References = references;
        Diagnostics = diagnostics;
        _byNode = byNode;
    }

    public LexicalScope GlobalScope { get; }

    /// <summary>Every resolved identifier reference, in encounter order.</summary>
    public IReadOnlyList<ResolvedIdentifier> References { get; }

    /// <summary>One diagnostic per unresolved identifier reference.</summary>
    public IReadOnlyList<ScopeDiagnostic> Diagnostics { get; }

    /// <summary>The declaration a reference node resolved to, if it was recorded and resolved.</summary>
    public bool TryResolve(IdentifierNode node, out SymbolDeclaration? declaration) =>
        _byNode.TryGetValue(node, out declaration);
}
