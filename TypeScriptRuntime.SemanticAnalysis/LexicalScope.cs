using TypeScriptRuntime.Parsing;

namespace TypeScriptRuntime.SemanticAnalysis;

/// <summary>Kind of lexical scope (TR-007).</summary>
public enum ScopeKind
{
    /// <summary>The program-level scope.</summary>
    Global,
    /// <summary>A function/arrow/method body scope.</summary>
    Function,
    /// <summary>A braced block scope.</summary>
    Block,
    /// <summary>A catch clause's binding scope.</summary>
    Catch,
    /// <summary>A class body scope.</summary>
    Class,
}

/// <summary>Kind of a resolved declaration.</summary>
public enum DeclarationKind
{
    /// <summary>A <c>var</c>/<c>let</c>/<c>const</c> binding.</summary>
    Variable,
    /// <summary>A formal parameter.</summary>
    Parameter,
    /// <summary>A function declaration.</summary>
    Function,
    /// <summary>A class declaration.</summary>
    Class,
    /// <summary>An interface declaration.</summary>
    Interface,
    /// <summary>A <c>type X = …</c> alias.</summary>
    TypeAlias,
    /// <summary>An enum declaration.</summary>
    Enum,
    /// <summary>A namespace declaration.</summary>
    Namespace,
    /// <summary>An imported binding (default, namespace, or named).</summary>
    ImportBinding,
    /// <summary>A catch-clause parameter.</summary>
    CatchParameter,
}

/// <summary>One declared name: where it is declared and in which scope.</summary>
/// <param name="name">The declared name.</param>
/// <param name="kind">What kind of declaration this is.</param>
/// <param name="node">The declaring AST node.</param>
/// <param name="scope">The scope that owns the declaration.</param>
public sealed class SymbolDeclaration(string name, DeclarationKind kind, AstNode node, LexicalScope scope)
{
    /// <summary>The declared name.</summary>
    public string Name { get; } = name;
    /// <summary>What kind of declaration this is.</summary>
    public DeclarationKind Kind { get; } = kind;

    /// <summary>The declaring node (pattern identifier, function/class node, import specifier node…).</summary>
    public AstNode Node { get; } = node;

    /// <summary>The scope that owns the declaration.</summary>
    public LexicalScope Scope { get; } = scope;
}

/// <summary>
/// One lexical scope with its own declarations and a link to the enclosing
/// scope. Resolution walks outward to the nearest enclosing declaration
/// (TR-007-A/C); absence at the global scope is unresolved (TR-007-B).
/// </summary>
/// <param name="parent">Enclosing scope, or null for the global scope.</param>
/// <param name="kind">What sort of scope this is.</param>
public sealed class LexicalScope(LexicalScope? parent, ScopeKind kind)
{
    private readonly Dictionary<string, SymbolDeclaration> _declarations = new(StringComparer.Ordinal);
    private readonly List<LexicalScope> _children = [];

    /// <summary>Enclosing scope, or null at the global scope.</summary>
    public LexicalScope? Parent { get; } = parent;
    /// <summary>What sort of scope this is.</summary>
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

    /// <summary>Try-resolve form of <see cref="Resolve"/>.</summary>
    /// <param name="name">The name to resolve.</param>
    /// <param name="declaration">The nearest enclosing declaration, when found.</param>
    /// <returns>True when a declaration was found.</returns>
    public bool TryResolve(string name, out SymbolDeclaration? declaration)
    {
        declaration = Resolve(name);
        return declaration is not null;
    }
}

/// <summary>One recorded identifier reference and the scope it occurred in.</summary>
/// <param name="Node">The identifier use site.</param>
/// <param name="Scope">The scope the reference occurred in.</param>
/// <param name="Declaration">The declaration it resolved to.</param>
public sealed record ResolvedIdentifier(IdentifierNode Node, LexicalScope Scope, SymbolDeclaration Declaration);

/// <summary>A diagnostic for an identifier with no enclosing declaration (TR-007-B).</summary>
/// <param name="node">The unresolved identifier.</param>
/// <param name="message">Why resolution failed.</param>
public sealed class ScopeDiagnostic(IdentifierNode node, string message)
{
    /// <summary>The unresolved identifier.</summary>
    public IdentifierNode Node { get; } = node;
    /// <summary>Why resolution failed.</summary>
    public string Message { get; } = message;
    /// <summary>0-based offset of the identifier.</summary>
    public int Offset => Node.Token.Start;
    /// <summary>1-based line of the identifier.</summary>
    public int Line => Node.Token.Line;
    /// <summary>1-based column of the identifier.</summary>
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

    /// <summary>The program-level scope; every other scope chains to it.</summary>
    public LexicalScope GlobalScope { get; }

    /// <summary>Every resolved identifier reference, in encounter order.</summary>
    public IReadOnlyList<ResolvedIdentifier> References { get; }

    /// <summary>One diagnostic per unresolved identifier reference.</summary>
    public IReadOnlyList<ScopeDiagnostic> Diagnostics { get; }

    /// <summary>The declaration a reference node resolved to, if it was recorded and resolved.</summary>
    public bool TryResolve(IdentifierNode node, out SymbolDeclaration? declaration) =>
        _byNode.TryGetValue(node, out declaration);
}
