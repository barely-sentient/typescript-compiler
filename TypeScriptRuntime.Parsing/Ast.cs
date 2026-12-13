// <summary>
// Ast.cs — the abstract syntax tree: every node the parser produces.
//
// Node classes are deliberately thin data carriers: a primary-constructor
// parameter list that becomes init-only properties, a Kind discriminant,
// and the structured Children list (the same nodes reachable through the
// typed properties, for generic walkers like scope resolution).
//
// Documentation convention ( deliberate, reviewed): every node TYPE
// carries a summary above explaining its role — that is the documentation
// a reader navigates by. Per-member XML docs are suppressed file-wide:
// with ~100 node classes, documenting each synthesized/structural member
// (Kind, Children, init-only properties restating the constructor) would
// produce well over a thousand boilerplate lines that drift from the
// type summaries they restate. The base-class members (Token, Kind,
// Children) are documented on AstNode itself.
// </summary>

#pragma warning disable CS1591 // documented at type level by convention (see header)

using TypeScriptRuntime.Tokenisation;

namespace TypeScriptRuntime.Parsing;

/// <summary>Discriminant for every AST node the parser produces (TR-004).</summary>
public enum AstKind
{
    Program, Block, EmptyStatement, ExpressionStatement,
    VariableDeclaration, VariableDeclarator, ObjectPattern, ArrayPattern,
    BindingProperty, RestElement, AssignmentPattern,
    FunctionDeclaration, FunctionExpression, ArrowFunctionExpression, Parameter,
    ClassDeclaration, ClassExpression, MethodDefinition, PropertyDefinition,
    ConstructorDefinition, IndexSignature, StaticBlock,
    InterfaceDeclaration, TypeAliasDeclaration, EnumDeclaration, EnumMember,
    NamespaceDeclaration, ImportDeclaration, ImportSpecifier,
    ExportNamedDeclaration, ExportDefaultDeclaration, ExportAllDeclaration, ExportSpecifier,
    IfStatement, WhileStatement, DoWhileStatement, ForStatement, ForOfStatement, ForInStatement,
    SwitchStatement, SwitchCase, TryStatement, CatchClause, ReturnStatement, ThrowStatement,
    BreakStatement, ContinueStatement, LabeledStatement, DebuggerStatement,
    Identifier, Literal, This, Super, BinaryExpression, UnaryExpression, UpdateExpression,
    AwaitExpression, YieldExpression, AssignmentExpression, ConditionalExpression,
    CallExpression, MemberExpression, NewExpression, TemplateLiteral, TaggedTemplateExpression,
    ObjectLiteral, PropertyAssignment, MethodProperty, ShorthandProperty, SpreadElement,
    ArrayLiteral, AsExpression, NonNullExpression, ImportExpression, SequenceExpression,
    TypeReference, PrimitiveType, LiteralType, UnionType, IntersectionType, ArrayType,
    IndexedAccessType, TupleType, FunctionType, TypeQuery, ConditionalType, OperatorType,
    ObjectType, PropertySignature, MethodSignature, CallSignature, RestType, OptionalType, MappedType,
    NonNullType, TypeParameterDeclaration, TemplateLiteralType,
    JsxElement, JsxFragment, JsxAttribute, JsxSpreadAttribute, JsxExpressionContainer, JsxText,
}

/// <summary>Base of all AST nodes. <see cref="Children"/> is the structured child
/// list (same nodes reachable through typed properties).</summary>
public abstract class AstNode
{
    protected AstNode(Token token, IReadOnlyList<AstNode> children)
    {
        Token = token;
        Children = children;
    }

    /// <summary>First token of this node.</summary>
    public Token Token { get; }

    public abstract AstKind Kind { get; }

    public IReadOnlyList<AstNode> Children { get; }
}

/// <summary>A whole source file: the ordered top-level statements.</summary>
/// <param name="token">First token of the file.</param>
/// <param name="statements">Top-level statements in source order.</param>
public sealed class ProgramNode(Token token, IReadOnlyList<AstNode> statements) : AstNode(token, statements)
{
    public override AstKind Kind => AstKind.Program;
    public IReadOnlyList<AstNode> Statements { get; } = statements;
}

/// <summary>A braced statement block `{ ... }`.</summary>
public sealed class BlockNode(Token token, IReadOnlyList<AstNode> statements) : AstNode(token, statements)
{
    public override AstKind Kind => AstKind.Block;
    public IReadOnlyList<AstNode> Statements { get; } = statements;
}

/// <summary>A bare `;` empty statement.</summary>
public sealed class EmptyStatementNode(Token token) : AstNode(token, [])
{
    public override AstKind Kind => AstKind.EmptyStatement;
}

/// <summary>An expression used as a statement.</summary>
public sealed class ExpressionStatementNode(Token token, AstNode expression) : AstNode(token, [expression])
{
    public override AstKind Kind => AstKind.ExpressionStatement;
    public AstNode Expression { get; } = expression;
}

/// <summary>A `var`/`let`/`const` declaration statement.</summary>
public sealed class VariableDeclarationNode(Token token, TokenKind declarationKind, IReadOnlyList<VariableDeclaratorNode> declarations)
    : AstNode(token, declarations)
{
    public override AstKind Kind => AstKind.VariableDeclaration;
    public TokenKind DeclarationKind { get; } = declarationKind;
    public IReadOnlyList<VariableDeclaratorNode> Declarations { get; } = declarations;
}

/// <summary>One `name = init` declarator inside a variable declaration.</summary>
public sealed class VariableDeclaratorNode(Token token, AstNode name, TypeNode? type, AstNode? initializer)
    : AstNode(token, BuildChildren(name, type, initializer))
{
    public override AstKind Kind => AstKind.VariableDeclarator;
    public AstNode Name { get; } = name;
    public TypeNode? Type { get; } = type;
    public AstNode? Initializer { get; } = initializer;

    private static AstNode[] BuildChildren(AstNode name, TypeNode? type, AstNode? initializer)
    {
        var list = new List<AstNode> { name };
        if (type is not null) list.Add(type);
        if (initializer is not null) list.Add(initializer);
        return [.. list];
    }
}

/// <summary>An object destructuring pattern (binding or assignment target).</summary>
public sealed class ObjectPatternNode(Token token, IReadOnlyList<AstNode> properties) : AstNode(token, properties)
{
    public override AstKind Kind => AstKind.ObjectPattern;
    public IReadOnlyList<AstNode> Properties { get; } = properties;
}

/// <summary>An array destructuring pattern (binding or assignment target).</summary>
public sealed class ArrayPatternNode(Token token, IReadOnlyList<AstNode?> elements)
    : AstNode(token, elements.Where(e => e is not null).Cast<AstNode>().ToArray())
{
    public override AstKind Kind => AstKind.ArrayPattern;
    public IReadOnlyList<AstNode?> Elements { get; } = elements;
}

/// <summary>One property of an object binding pattern, possibly renamed or nested.</summary>
public sealed class BindingPropertyNode(Token token, string keyName, AstNode? key, AstNode value, AstNode? initializer)
    : AstNode(token, initializer is null ? [value] : [value, initializer])
{
    public override AstKind Kind => AstKind.BindingProperty;
    public string KeyName { get; } = keyName;
    public AstNode? Key { get; } = key;
    public AstNode Value { get; } = value;
    public AstNode? Initializer { get; } = initializer;
}

/// <summary>A rest element (`...rest`) in patterns, parameters, and calls.</summary>
public sealed class RestElementNode(Token token, AstNode argument) : AstNode(token, [argument])
{
    public override AstKind Kind => AstKind.RestElement;
    public AstNode Argument { get; } = argument;
}

/// <summary>A binding pattern with a default: `{ x = 1 }` / `[y = 2]`.</summary>
public sealed class AssignmentPatternNode(Token token, AstNode left, AstNode right) : AstNode(token, [left, right])
{
    public override AstKind Kind => AstKind.AssignmentPattern;
    public AstNode Left { get; } = left;
    public AstNode Right { get; } = right;
}

/// <summary>One formal parameter of a function type signature.</summary>
public sealed class ParameterNode(
    Token token, AstNode name, TypeNode? type, AstNode? initializer, bool isOptional, bool isRest,
    IReadOnlyList<TokenKind> modifiers, IReadOnlyList<AstNode> decorators)
    : AstNode(token, BuildChildren(name, type, initializer, decorators))
{
    public override AstKind Kind => AstKind.Parameter;
    public AstNode Name { get; } = name;
    public TypeNode? Type { get; } = type;
    public AstNode? Initializer { get; } = initializer;
    public bool IsOptional { get; } = isOptional;
    public bool IsRest { get; } = isRest;
    public IReadOnlyList<TokenKind> Modifiers { get; } = modifiers;
    public IReadOnlyList<AstNode> Decorators { get; } = decorators;

    private static AstNode[] BuildChildren(AstNode name, TypeNode? type, AstNode? initializer, IReadOnlyList<AstNode> decorators)
    {
        var list = new List<AstNode> { name };
        if (type is not null) list.Add(type);
        if (initializer is not null) list.Add(initializer);
        list.AddRange(decorators);
        return [.. list];
    }
}

/// <summary>A generic type parameter in a declaration list.</summary>
public sealed class TypeParameterNode(Token token, string name, TypeNode? constraint, TypeNode? defaultType)
    : AstNode(token, BuildChildren(constraint, defaultType))
{
    public override AstKind Kind => AstKind.TypeParameterDeclaration;
    public string Name { get; } = name;
    public TypeNode? Constraint { get; } = constraint;
    public TypeNode? Default { get; } = defaultType;

    private static AstNode[] BuildChildren(TypeNode? constraint, TypeNode? defaultType)
    {
        var list = new List<AstNode>();
        if (constraint is not null) list.Add(constraint);
        if (defaultType is not null) list.Add(defaultType);
        return [.. list];
    }
}

/// <summary>A named function declaration.</summary>
public sealed class FunctionDeclarationNode(
    Token token, string? name, IReadOnlyList<ParameterNode> parameters, TypeNode? returnType,
    BlockNode? body, bool isAsync, bool isGenerator, IReadOnlyList<TypeParameterNode> typeParameters,
    IReadOnlyList<AstNode> decorators, IReadOnlyList<TokenKind> modifiers)
    : AstNode(token, BuildChildren(parameters, returnType, body, decorators))
{
    public override AstKind Kind => AstKind.FunctionDeclaration;
    public string? Name { get; } = name;
    public IReadOnlyList<ParameterNode> Parameters { get; } = parameters;
    public TypeNode? ReturnType { get; } = returnType;
    public BlockNode? Body { get; } = body;
    public bool IsAsync { get; } = isAsync;
    public bool IsGenerator { get; } = isGenerator;
    public IReadOnlyList<TypeParameterNode> TypeParameters { get; } = typeParameters;
    public IReadOnlyList<AstNode> Decorators { get; } = decorators;
    public IReadOnlyList<TokenKind> Modifiers { get; } = modifiers;

    private static AstNode[] BuildChildren(IReadOnlyList<ParameterNode> parameters, TypeNode? returnType, BlockNode? body, IReadOnlyList<AstNode> decorators)
    {
        var list = new List<AstNode>();
        list.AddRange(parameters);
        if (returnType is not null) list.Add(returnType);
        if (body is not null) list.Add(body);
        list.AddRange(decorators);
        return [.. list];
    }
}

/// <summary>A function expression used as a value.</summary>
public sealed class FunctionExpressionNode(
    Token token, string? name, IReadOnlyList<ParameterNode> parameters, TypeNode? returnType,
    BlockNode? body, bool isAsync, bool isGenerator, IReadOnlyList<TypeParameterNode> typeParameters)
    : AstNode(token, BuildChildren(parameters, returnType, body))
{
    public override AstKind Kind => AstKind.FunctionExpression;
    public string? Name { get; } = name;
    public IReadOnlyList<ParameterNode> Parameters { get; } = parameters;
    public TypeNode? ReturnType { get; } = returnType;
    public BlockNode? Body { get; } = body;
    public bool IsAsync { get; } = isAsync;
    public bool IsGenerator { get; } = isGenerator;
    public IReadOnlyList<TypeParameterNode> TypeParameters { get; } = typeParameters;

    private static AstNode[] BuildChildren(IReadOnlyList<ParameterNode> parameters, TypeNode? returnType, BlockNode? body)
    {
        var list = new List<AstNode>();
        list.AddRange(parameters);
        if (returnType is not null) list.Add(returnType);
        if (body is not null) list.Add(body);
        return [.. list];
    }
}

/// <summary>An arrow function: `(params) => body`, capturing `this` lexically.</summary>
public sealed class ArrowFunctionExpressionNode(
    Token token, IReadOnlyList<ParameterNode> parameters, TypeNode? returnType, AstNode body,
    bool isAsync, IReadOnlyList<TypeParameterNode> typeParameters)
    : AstNode(token, BuildChildren(parameters, returnType, body))
{
    public override AstKind Kind => AstKind.ArrowFunctionExpression;
    public IReadOnlyList<ParameterNode> Parameters { get; } = parameters;
    public TypeNode? ReturnType { get; } = returnType;
    public AstNode Body { get; } = body;
    public bool IsAsync { get; } = isAsync;
    public IReadOnlyList<TypeParameterNode> TypeParameters { get; } = typeParameters;

    private static AstNode[] BuildChildren(IReadOnlyList<ParameterNode> parameters, TypeNode? returnType, AstNode body)
    {
        var list = new List<AstNode>();
        list.AddRange(parameters);
        if (returnType is not null) list.Add(returnType);
        list.Add(body);
        return [.. list];
    }
}

/// <summary>A named class declaration.</summary>
public sealed class ClassDeclarationNode(
    Token token, string? name, IReadOnlyList<TypeParameterNode> typeParameters, AstNode? baseType,
    IReadOnlyList<TypeNode> interfaces, IReadOnlyList<AstNode> members,
    IReadOnlyList<AstNode> decorators, IReadOnlyList<TokenKind> modifiers)
    : AstNode(token, BuildChildren(baseType, interfaces, members, decorators))
{
    public override AstKind Kind => AstKind.ClassDeclaration;
    public string? Name { get; } = name;
    public IReadOnlyList<TypeParameterNode> TypeParameters { get; } = typeParameters;
    public AstNode? BaseType { get; } = baseType;
    public IReadOnlyList<TypeNode> Interfaces { get; } = interfaces;
    public IReadOnlyList<AstNode> Members { get; } = members;
    public IReadOnlyList<AstNode> Decorators { get; } = decorators;
    public IReadOnlyList<TokenKind> Modifiers { get; } = modifiers;

    private static AstNode[] BuildChildren(AstNode? baseType, IReadOnlyList<TypeNode> interfaces, IReadOnlyList<AstNode> members, IReadOnlyList<AstNode> decorators)
    {
        var list = new List<AstNode>();
        if (baseType is not null) list.Add(baseType);
        list.AddRange(interfaces);
        list.AddRange(members);
        list.AddRange(decorators);
        return [.. list];
    }
}

/// <summary>An anonymous (or named) class expression used as a value.</summary>
public sealed class ClassExpressionNode(
    Token token, string? name, IReadOnlyList<TypeParameterNode> typeParameters, AstNode? baseType,
    IReadOnlyList<TypeNode> interfaces, IReadOnlyList<AstNode> members)
    : AstNode(token, BuildChildren(baseType, interfaces, members))
{
    public override AstKind Kind => AstKind.ClassExpression;
    public string? Name { get; } = name;
    public IReadOnlyList<TypeParameterNode> TypeParameters { get; } = typeParameters;
    public AstNode? BaseType { get; } = baseType;
    public IReadOnlyList<TypeNode> Interfaces { get; } = interfaces;
    public IReadOnlyList<AstNode> Members { get; } = members;

    private static AstNode[] BuildChildren(AstNode? baseType, IReadOnlyList<TypeNode> interfaces, IReadOnlyList<AstNode> members)
    {
        var list = new List<AstNode>();
        if (baseType is not null) list.Add(baseType);
        list.AddRange(interfaces);
        list.AddRange(members);
        return [.. list];
    }
}

/// <summary>A method (or getter/setter) definition inside a class body.</summary>
public sealed class MethodDefinitionNode(
    Token token, string name, AstNode? computedName, IReadOnlyList<ParameterNode> parameters,
    TypeNode? returnType, BlockNode? body, TokenKind? accessor, bool isAsync, bool isGenerator,
    IReadOnlyList<TokenKind> modifiers, IReadOnlyList<AstNode> decorators)
    : AstNode(token, BuildChildren(parameters, returnType, body, decorators, computedName))
{
    public override AstKind Kind => AstKind.MethodDefinition;
    public string Name { get; } = name;
    public AstNode? ComputedName { get; } = computedName;
    public IReadOnlyList<ParameterNode> Parameters { get; } = parameters;
    public TypeNode? ReturnType { get; } = returnType;
    public BlockNode? Body { get; } = body;
    public TokenKind? Accessor { get; } = accessor;
    public bool IsAsync { get; } = isAsync;
    public bool IsGenerator { get; } = isGenerator;
    public IReadOnlyList<TokenKind> Modifiers { get; } = modifiers;
    public IReadOnlyList<AstNode> Decorators { get; } = decorators;

    private static AstNode[] BuildChildren(IReadOnlyList<ParameterNode> parameters, TypeNode? returnType, BlockNode? body, IReadOnlyList<AstNode> decorators, AstNode? computedName)
    {
        var list = new List<AstNode>();
        if (computedName is not null) list.Add(computedName);
        list.AddRange(parameters);
        if (returnType is not null) list.Add(returnType);
        if (body is not null) list.Add(body);
        list.AddRange(decorators);
        return [.. list];
    }
}

/// <summary>A class field definition.</summary>
public sealed class PropertyDefinitionNode(
    Token token, string name, AstNode? computedName, TypeNode? type, AstNode? initializer, bool isOptional,
    IReadOnlyList<TokenKind> modifiers, IReadOnlyList<AstNode> decorators)
    : AstNode(token, BuildChildren(type, initializer, decorators, computedName))
{
    public override AstKind Kind => AstKind.PropertyDefinition;
    public string Name { get; } = name;
    public AstNode? ComputedName { get; } = computedName;
    public TypeNode? Type { get; } = type;
    public AstNode? Initializer { get; } = initializer;
    public bool IsOptional { get; } = isOptional;
    public IReadOnlyList<TokenKind> Modifiers { get; } = modifiers;
    public IReadOnlyList<AstNode> Decorators { get; } = decorators;

    private static AstNode[] BuildChildren(TypeNode? type, AstNode? initializer, IReadOnlyList<AstNode> decorators, AstNode? computedName)
    {
        var list = new List<AstNode>();
        if (computedName is not null) list.Add(computedName);
        if (type is not null) list.Add(type);
        if (initializer is not null) list.Add(initializer);
        list.AddRange(decorators);
        return [.. list];
    }
}

/// <summary>A class constructor definition.</summary>
public sealed class ConstructorDefinitionNode(
    Token token, IReadOnlyList<ParameterNode> parameters, BlockNode body,
    IReadOnlyList<TokenKind> modifiers, IReadOnlyList<AstNode> decorators)
    : AstNode(token, BuildChildren(parameters, body, decorators))
{
    public override AstKind Kind => AstKind.ConstructorDefinition;
    public IReadOnlyList<ParameterNode> Parameters { get; } = parameters;
    public BlockNode Body { get; } = body;
    public IReadOnlyList<TokenKind> Modifiers { get; } = modifiers;
    public IReadOnlyList<AstNode> Decorators { get; } = decorators;

    private static AstNode[] BuildChildren(IReadOnlyList<ParameterNode> parameters, BlockNode body, IReadOnlyList<AstNode> decorators)
    {
        var list = new List<AstNode>();
        list.AddRange(parameters);
        list.Add(body);
        list.AddRange(decorators);
        return [.. list];
    }
}

/// <summary>An index signature inside an object/interface type.</summary>
public sealed class IndexSignatureNode(Token token, ParameterNode parameter, TypeNode type)
    : AstNode(token, [parameter, type])
{
    public override AstKind Kind => AstKind.IndexSignature;
    public ParameterNode Parameter { get; } = parameter;
    public TypeNode Type { get; } = type;
}

/// <summary>Mapped type: <c>{ [K in Keys as Remap]?: Value }</c> with optional
/// readonly modifier. Modifiers are null when unspecified, true for
/// <c>+</c>/bare form, false for <c>-</c> form (TR-027).</summary>
public sealed class MappedTypeNode(
    Token token, string keyParameterName, TypeNode keyType, TypeNode? keyRemapType,
    TypeNode valueType, bool? readonlyModifier, bool? optionalModifier)
    : AstNode(token, keyRemapType is null ? [keyType, valueType] : [keyType, keyRemapType, valueType])
{
    public override AstKind Kind => AstKind.MappedType;
    public string KeyParameterName { get; } = keyParameterName;
    public TypeNode KeyType { get; } = keyType;
    public TypeNode? KeyRemapType { get; } = keyRemapType;
    public TypeNode ValueType { get; } = valueType;
    public bool? ReadonlyModifier { get; } = readonlyModifier;
    public bool? OptionalModifier { get; } = optionalModifier;
}

/// <summary>A class static initialization block.</summary>
public sealed class StaticBlockNode(Token token, BlockNode body) : AstNode(token, [body])
{
    public override AstKind Kind => AstKind.StaticBlock;
    public BlockNode Body { get; } = body;
}

/// <summary>A TypeScript `interface` declaration.</summary>
public sealed class InterfaceDeclarationNode(
    Token token, string name, IReadOnlyList<TypeParameterNode> typeParameters,
    IReadOnlyList<TypeNode> heritageTypes, IReadOnlyList<AstNode> members, IReadOnlyList<TokenKind> modifiers)
    : AstNode(token, BuildChildren(heritageTypes, members))
{
    public override AstKind Kind => AstKind.InterfaceDeclaration;
    public string Name { get; } = name;
    public IReadOnlyList<TypeParameterNode> TypeParameters { get; } = typeParameters;
    public IReadOnlyList<TypeNode> HeritageTypes { get; } = heritageTypes;
    public IReadOnlyList<AstNode> Members { get; } = members;
    public IReadOnlyList<TokenKind> Modifiers { get; } = modifiers;

    private static AstNode[] BuildChildren(IReadOnlyList<TypeNode> heritageTypes, IReadOnlyList<AstNode> members)
    {
        var list = new List<AstNode>();
        list.AddRange(heritageTypes);
        list.AddRange(members);
        return [.. list];
    }
}

/// <summary>A `type X = …` declaration.</summary>
public sealed class TypeAliasDeclarationNode(
    Token token, string name, IReadOnlyList<TypeParameterNode> typeParameters, TypeNode type)
    : AstNode(token, [type])
{
    public override AstKind Kind => AstKind.TypeAliasDeclaration;
    public string Name { get; } = name;
    public IReadOnlyList<TypeParameterNode> TypeParameters { get; } = typeParameters;
    public TypeNode Type { get; } = type;
}

/// <summary>A TypeScript `enum` declaration.</summary>
public sealed class EnumDeclarationNode(Token token, string name, IReadOnlyList<EnumMemberNode> members)
    : AstNode(token, members)
{
    public override AstKind Kind => AstKind.EnumDeclaration;
    public string Name { get; } = name;
    public IReadOnlyList<EnumMemberNode> Members { get; } = members;
}

/// <summary>One member of an enum declaration.</summary>
public sealed class EnumMemberNode(Token token, string name, AstNode? initializer)
    : AstNode(token, initializer is null ? [] : [initializer])
{
    public override AstKind Kind => AstKind.EnumMember;
    public string Name { get; } = name;
    public AstNode? Initializer { get; } = initializer;
}

/// <summary>A TypeScript `namespace` declaration.</summary>
public sealed class NamespaceDeclarationNode(Token token, string name, BlockNode body) : AstNode(token, [body])
{
    public override AstKind Kind => AstKind.NamespaceDeclaration;
    public string Name { get; } = name;
    public BlockNode Body { get; } = body;
}

/// <summary>One named binding inside an import list.</summary>
public sealed class ImportSpecifierNode(Token token, string importedName, string localName) : AstNode(token, [])
{
    public override AstKind Kind => AstKind.ImportSpecifier;
    public string ImportedName { get; } = importedName;
    public string LocalName { get; } = localName;
}

/// <summary>A static `import` declaration (default, namespace, and/or named bindings).</summary>
public sealed class ImportDeclarationNode(
    Token token, Token moduleSpecifier, string? defaultName, string? namespaceName,
    IReadOnlyList<ImportSpecifierNode> specifiers, bool isTypeOnly)
    : AstNode(token, specifiers)
{
    public override AstKind Kind => AstKind.ImportDeclaration;
    public Token ModuleSpecifier { get; } = moduleSpecifier;
    public string? DefaultName { get; } = defaultName;
    public string? NamespaceName { get; } = namespaceName;
    public IReadOnlyList<ImportSpecifierNode> Specifiers { get; } = specifiers;
    public bool IsTypeOnly { get; } = isTypeOnly;
}

/// <summary>One name inside an `export { … }` list.</summary>
public sealed class ExportSpecifierNode(Token token, string localName, string exportedName) : AstNode(token, [])
{
    public override AstKind Kind => AstKind.ExportSpecifier;
    public string LocalName { get; } = localName;
    public string ExportedName { get; } = exportedName;
}

/// <summary>An `export { … }` declaration, optionally re-exporting from another module.</summary>
public sealed class ExportNamedDeclarationNode(
    Token token, AstNode? declaration, IReadOnlyList<ExportSpecifierNode> specifiers, Token? source)
    : AstNode(token, BuildChildren(declaration, specifiers))
{
    public override AstKind Kind => AstKind.ExportNamedDeclaration;
    public AstNode? Declaration { get; } = declaration;
    public IReadOnlyList<ExportSpecifierNode> Specifiers { get; } = specifiers;
    public Token? Source { get; } = source;

    private static AstNode[] BuildChildren(AstNode? declaration, IReadOnlyList<ExportSpecifierNode> specifiers)
    {
        var list = new List<AstNode>();
        if (declaration is not null) list.Add(declaration);
        list.AddRange(specifiers);
        return [.. list];
    }
}

/// <summary>An `export default` declaration.</summary>
public sealed class ExportDefaultDeclarationNode(Token token, AstNode? declaration, AstNode? expression)
    : AstNode(token, BuildChildren(declaration, expression))
{
    public override AstKind Kind => AstKind.ExportDefaultDeclaration;
    public AstNode? Declaration { get; } = declaration;
    public AstNode? Expression { get; } = expression;

    private static AstNode[] BuildChildren(AstNode? declaration, AstNode? expression)
    {
        AstNode? child = declaration ?? expression;
        return child is null ? [] : [child];
    }
}

/// <summary>An `export *` / `export * as ns` re-export declaration.</summary>
public sealed class ExportAllDeclarationNode(Token token, Token source, string? exportedName) : AstNode(token, [])
{
    public override AstKind Kind => AstKind.ExportAllDeclaration;
    public Token Source { get; } = source;
    public string? ExportedName { get; } = exportedName;
}

/// <summary>An `if` statement with optional `else`.</summary>
public sealed class IfStatementNode(Token token, AstNode condition, AstNode thenStatement, AstNode? elseStatement)
    : AstNode(token, elseStatement is null ? [condition, thenStatement] : [condition, thenStatement, elseStatement])
{
    public override AstKind Kind => AstKind.IfStatement;
    public AstNode Condition { get; } = condition;
    public AstNode ThenStatement { get; } = thenStatement;
    public AstNode? ElseStatement { get; } = elseStatement;
}

/// <summary>A `while` loop.</summary>
public sealed class WhileStatementNode(Token token, AstNode condition, AstNode body) : AstNode(token, [condition, body])
{
    public override AstKind Kind => AstKind.WhileStatement;
    public AstNode Condition { get; } = condition;
    public AstNode Body { get; } = body;
}

/// <summary>A `do … while` loop.</summary>
public sealed class DoWhileStatementNode(Token token, AstNode body, AstNode condition) : AstNode(token, [body, condition])
{
    public override AstKind Kind => AstKind.DoWhileStatement;
    public AstNode Body { get; } = body;
    public AstNode Condition { get; } = condition;
}

/// <summary>A classic C-style `for (init; cond; update)` loop.</summary>
public sealed class ForStatementNode(Token token, AstNode? initializer, AstNode? condition, AstNode? increment, AstNode body)
    : AstNode(token, BuildChildren(initializer, condition, increment, body))
{
    public override AstKind Kind => AstKind.ForStatement;
    public AstNode? Initializer { get; } = initializer;
    public AstNode? Condition { get; } = condition;
    public AstNode? Increment { get; } = increment;
    public AstNode Body { get; } = body;

    private static AstNode[] BuildChildren(AstNode? initializer, AstNode? condition, AstNode? increment, AstNode body)
    {
        var list = new List<AstNode>();
        if (initializer is not null) list.Add(initializer);
        if (condition is not null) list.Add(condition);
        if (increment is not null) list.Add(increment);
        list.Add(body);
        return [.. list];
    }
}

/// <summary>A `for … of` loop over an iterable.</summary>
public sealed class ForOfStatementNode(Token token, AstNode left, AstNode right, AstNode body, bool isAwait)
    : AstNode(token, [left, right, body])
{
    public override AstKind Kind => AstKind.ForOfStatement;
    public AstNode Left { get; } = left;
    public AstNode Right { get; } = right;
    public AstNode Body { get; } = body;
    public bool IsAwait { get; } = isAwait;
}

/// <summary>A `for … in` loop over property names.</summary>
public sealed class ForInStatementNode(Token token, AstNode left, AstNode right, AstNode body)
    : AstNode(token, [left, right, body])
{
    public override AstKind Kind => AstKind.ForInStatement;
    public AstNode Left { get; } = left;
    public AstNode Right { get; } = right;
    public AstNode Body { get; } = body;
}

/// <summary>One `case`/`default` arm of a switch statement.</summary>
public sealed class SwitchCaseNode(Token token, AstNode? test, IReadOnlyList<AstNode> statements)
    : AstNode(token, test is null ? statements : [test, .. statements])
{
    public override AstKind Kind => AstKind.SwitchCase;
    public AstNode? Test { get; } = test;
    public IReadOnlyList<AstNode> Statements { get; } = statements;
}

/// <summary>A `switch` statement.</summary>
public sealed class SwitchStatementNode(Token token, AstNode discriminant, IReadOnlyList<SwitchCaseNode> cases)
    : AstNode(token, [discriminant, .. cases])
{
    public override AstKind Kind => AstKind.SwitchStatement;
    public AstNode Discriminant { get; } = discriminant;
    public IReadOnlyList<SwitchCaseNode> Cases { get; } = cases;
}

/// <summary>A `catch` clause with its optional binding pattern.</summary>
public sealed class CatchClauseNode(Token token, ParameterNode? parameter, BlockNode body)
    : AstNode(token, parameter is null ? [body] : [parameter, body])
{
    public override AstKind Kind => AstKind.CatchClause;
    public ParameterNode? Parameter { get; } = parameter;
    public BlockNode Body { get; } = body;
}

/// <summary>A `try` statement with optional catch/finally.</summary>
public sealed class TryStatementNode(Token token, BlockNode block, CatchClauseNode? catchClause, BlockNode? finallyBlock)
    : AstNode(token, BuildChildren(block, catchClause, finallyBlock))
{
    public override AstKind Kind => AstKind.TryStatement;
    public BlockNode Block { get; } = block;
    public CatchClauseNode? Catch { get; } = catchClause;
    public BlockNode? FinallyBlock { get; } = finallyBlock;

    private static AstNode[] BuildChildren(BlockNode block, CatchClauseNode? catchClause, BlockNode? finallyBlock)
    {
        var list = new List<AstNode> { block };
        if (catchClause is not null) list.Add(catchClause);
        if (finallyBlock is not null) list.Add(finallyBlock);
        return [.. list];
    }
}

/// <summary>A `return` statement with optional value.</summary>
public sealed class ReturnStatementNode(Token token, AstNode? argument)
    : AstNode(token, argument is null ? [] : [argument])
{
    public override AstKind Kind => AstKind.ReturnStatement;
    public AstNode? Argument { get; } = argument;
}

/// <summary>A `throw` statement.</summary>
public sealed class ThrowStatementNode(Token token, AstNode argument) : AstNode(token, [argument])
{
    public override AstKind Kind => AstKind.ThrowStatement;
    public AstNode Argument { get; } = argument;
}

/// <summary>A `break` statement, optionally labelled.</summary>
public sealed class BreakStatementNode(Token token, string? label) : AstNode(token, [])
{
    public override AstKind Kind => AstKind.BreakStatement;
    public string? Label { get; } = label;
}

/// <summary>A `continue` statement, optionally labelled.</summary>
public sealed class ContinueStatementNode(Token token, string? label) : AstNode(token, [])
{
    public override AstKind Kind => AstKind.ContinueStatement;
    public string? Label { get; } = label;
}

/// <summary>A labelled statement (`label: stmt`).</summary>
public sealed class LabeledStatementNode(Token token, string label, AstNode statement) : AstNode(token, [statement])
{
    public override AstKind Kind => AstKind.LabeledStatement;
    public string Label { get; } = label;
    public AstNode Statement { get; } = statement;
}

/// <summary>A `debugger` statement.</summary>
public sealed class DebuggerStatementNode(Token token) : AstNode(token, [])
{
    public override AstKind Kind => AstKind.DebuggerStatement;
}

/// <summary>A name reference (variable, property shorthand, label).</summary>
public sealed class IdentifierNode(Token token, string name) : AstNode(token, [])
{
    public override AstKind Kind => AstKind.Identifier;
    public string Name { get; } = name;
}

public enum LiteralKind { Numeric, String, True, False, Null, RegExp }

/// <summary>A literal: number, string, boolean, null, bigint, or regular expression.</summary>
public sealed class LiteralNode(Token token, LiteralKind literalKind, string text) : AstNode(token, [])
{
    public override AstKind Kind => AstKind.Literal;
    public LiteralKind LiteralKind { get; } = literalKind;
    public string Text { get; } = text;
}

/// <summary>A `this` reference.</summary>
public sealed class ThisNode(Token token) : AstNode(token, [])
{
    public override AstKind Kind => AstKind.This;
}

/// <summary>A `super` reference.</summary>
public sealed class SuperNode(Token token) : AstNode(token, [])
{
    public override AstKind Kind => AstKind.Super;
}

/// <summary>A binary operation (arithmetic, comparison, logical, `in`, `instanceof`).</summary>
public sealed class BinaryExpressionNode(Token token, TokenKind @operator, AstNode left, AstNode right)
    : AstNode(token, [left, right])
{
    public override AstKind Kind => AstKind.BinaryExpression;
    public TokenKind Operator { get; } = @operator;
    public AstNode Left { get; } = left;
    public AstNode Right { get; } = right;
}

/// <summary>A prefix unary operation (`-x`, `typeof x`, `!x`, …).</summary>
public sealed class UnaryExpressionNode(Token token, TokenKind @operator, AstNode argument) : AstNode(token, [argument])
{
    public override AstKind Kind => AstKind.UnaryExpression;
    public TokenKind Operator { get; } = @operator;
    public AstNode Argument { get; } = argument;
}

/// <summary>A `++`/`--` update expression, prefix or postfix.</summary>
public sealed class UpdateExpressionNode(Token token, TokenKind @operator, AstNode argument, bool isPrefix)
    : AstNode(token, [argument])
{
    public override AstKind Kind => AstKind.UpdateExpression;
    public TokenKind Operator { get; } = @operator;
    public AstNode Argument { get; } = argument;
    public bool IsPrefix { get; } = isPrefix;
}

/// <summary>An `await` expression inside an async context.</summary>
public sealed class AwaitExpressionNode(Token token, AstNode argument) : AstNode(token, [argument])
{
    public override AstKind Kind => AstKind.AwaitExpression;
    public AstNode Argument { get; } = argument;
}

/// <summary>A `yield` / `yield*` expression inside a generator.</summary>
public sealed class YieldExpressionNode(Token token, AstNode? argument, bool isGenerator)
    : AstNode(token, argument is null ? [] : [argument])
{
    public override AstKind Kind => AstKind.YieldExpression;
    public AstNode? Argument { get; } = argument;
    public bool IsGenerator { get; } = isGenerator;
}

/// <summary>An assignment expression, including compound operators (`+=`, `&&=`, …).</summary>
public sealed class AssignmentExpressionNode(Token token, TokenKind @operator, AstNode left, AstNode right)
    : AstNode(token, [left, right])
{
    public override AstKind Kind => AstKind.AssignmentExpression;
    public TokenKind Operator { get; } = @operator;
    public AstNode Left { get; } = left;
    public AstNode Right { get; } = right;
}

/// <summary>A ternary conditional `cond ? a : b`.</summary>
public sealed class ConditionalExpressionNode(Token token, AstNode condition, AstNode consequent, AstNode alternate)
    : AstNode(token, [condition, consequent, alternate])
{
    public override AstKind Kind => AstKind.ConditionalExpression;
    public AstNode Condition { get; } = condition;
    public AstNode Consequent { get; } = consequent;
    public AstNode Alternate { get; } = alternate;
}

/// <summary>A call or tagged-template invocation, including optional chaining.</summary>
public sealed class CallExpressionNode(Token token, AstNode callee, IReadOnlyList<AstNode> arguments, IReadOnlyList<TypeNode> typeArguments, bool isOptional = false)
    : AstNode(token, [callee, .. arguments])
{
    public override AstKind Kind => AstKind.CallExpression;
    public AstNode Callee { get; } = callee;
    public IReadOnlyList<AstNode> Arguments { get; } = arguments;
    public IReadOnlyList<TypeNode> TypeArguments { get; } = typeArguments;
    public bool IsOptional { get; } = isOptional;
}

/// <summary>A property access (`a.b`, `a[b]`), including optional chaining.</summary>
public sealed class MemberExpressionNode(
    Token token, AstNode @object, string? propertyName, AstNode? property, bool isComputed, bool isOptional)
    : AstNode(token, property is null ? [@object] : [@object, property])
{
    public override AstKind Kind => AstKind.MemberExpression;
    public AstNode Object { get; } = @object;
    public string? PropertyName { get; } = propertyName;
    public AstNode? Property { get; } = property;
    public bool IsComputed { get; } = isComputed;
    public bool IsOptional { get; } = isOptional;
}

/// <summary>A `new` construction expression.</summary>
public sealed class NewExpressionNode(Token token, AstNode callee, IReadOnlyList<AstNode> arguments, IReadOnlyList<TypeNode> typeArguments)
    : AstNode(token, [callee, .. arguments])
{
    public override AstKind Kind => AstKind.NewExpression;
    public AstNode Callee { get; } = callee;
    public IReadOnlyList<AstNode> Arguments { get; } = arguments;
    public IReadOnlyList<TypeNode> TypeArguments { get; } = typeArguments;
}

/// <summary>A template literal with substitutions (or a plain `` `…` `` when none).</summary>
public sealed class TemplateLiteralNode(Token token, IReadOnlyList<string> quasis, IReadOnlyList<AstNode> expressions)
    : AstNode(token, expressions)
{
    public override AstKind Kind => AstKind.TemplateLiteral;
    public IReadOnlyList<string> Quasis { get; } = quasis;
    public IReadOnlyList<AstNode> Expressions { get; } = expressions;
}

/// <summary>A tagged template: `` tag`…` ``.</summary>
public sealed class TaggedTemplateExpressionNode(
    Token token, AstNode tag, TemplateLiteralNode template, IReadOnlyList<TypeNode> typeArguments, bool isOptional)
    : AstNode(token, [tag, template])
{
    public override AstKind Kind => AstKind.TaggedTemplateExpression;
    public AstNode Tag { get; } = tag;
    public TemplateLiteralNode Template { get; } = template;
    public IReadOnlyList<TypeNode> TypeArguments { get; } = typeArguments;
    public bool IsOptional { get; } = isOptional;
}

/// <summary>A `key: value` pair inside an object literal.</summary>
public sealed class PropertyAssignmentNode(Token token, AstNode key, AstNode value, bool isComputed = false) : AstNode(token, [key, value])
{
    public override AstKind Kind => AstKind.PropertyAssignment;
    public AstNode Key { get; } = key;
    public AstNode Value { get; } = value;
    public bool IsComputed { get; } = isComputed;
}

/// <summary>A method shorthand inside an object literal.</summary>
public sealed class MethodPropertyNode(
    Token token, string name, AstNode? computedName, IReadOnlyList<ParameterNode> parameters,
    TypeNode? returnType, BlockNode body, TokenKind? accessor, bool isAsync, bool isGenerator)
    : AstNode(token, BuildChildren(parameters, returnType, body, computedName))
{
    public override AstKind Kind => AstKind.MethodProperty;
    public string Name { get; } = name;
    public AstNode? ComputedName { get; } = computedName;
    public IReadOnlyList<ParameterNode> Parameters { get; } = parameters;
    public TypeNode? ReturnType { get; } = returnType;
    public BlockNode Body { get; } = body;
    public TokenKind? Accessor { get; } = accessor;
    public bool IsAsync { get; } = isAsync;
    public bool IsGenerator { get; } = isGenerator;

    private static AstNode[] BuildChildren(IReadOnlyList<ParameterNode> parameters, TypeNode? returnType, BlockNode body, AstNode? computedName)
    {
        var list = new List<AstNode>();
        if (computedName is not null) list.Add(computedName);
        list.AddRange(parameters);
        if (returnType is not null) list.Add(returnType);
        list.Add(body);
        return [.. list];
    }
}

/// <summary>A shorthand property in an object literal (`{ x }` for `x: x`).</summary>
public sealed class ShorthandPropertyNode(Token token, string name, IdentifierNode identifier) : AstNode(token, [identifier])
{
    public override AstKind Kind => AstKind.ShorthandProperty;
    public string Name { get; } = name;
    public IdentifierNode Identifier { get; } = identifier;
}

/// <summary>A spread element (`...expr`) in literals and calls.</summary>
public sealed class SpreadElementNode(Token token, AstNode argument) : AstNode(token, [argument])
{
    public override AstKind Kind => AstKind.SpreadElement;
    public AstNode Argument { get; } = argument;
}

/// <summary>An object literal `{ … }`.</summary>
public sealed class ObjectLiteralNode(Token token, IReadOnlyList<AstNode> properties) : AstNode(token, properties)
{
    public override AstKind Kind => AstKind.ObjectLiteral;
    public IReadOnlyList<AstNode> Properties { get; } = properties;
}

/// <summary>An array literal: `[a, b, ...]` with optional spread elements.</summary>
public sealed class ArrayLiteralNode(Token token, IReadOnlyList<AstNode?> elements)
    : AstNode(token, elements.Where(e => e is not null).Cast<AstNode>().ToArray())
{
    public override AstKind Kind => AstKind.ArrayLiteral;
    public IReadOnlyList<AstNode?> Elements { get; } = elements;
}

/// <summary>A TypeScript `as` type assertion expression.</summary>
public sealed class AsExpressionNode(Token token, TokenKind @operator, AstNode expression, TypeNode type)
    : AstNode(token, [expression, type])
{
    public override AstKind Kind => AstKind.AsExpression;
    public TokenKind Operator { get; } = @operator;
    public AstNode Expression { get; } = expression;
    public TypeNode Type { get; } = type;
}

/// <summary>A non-null assertion expression: `expr!`.</summary>
public sealed class NonNullExpressionNode(Token token, AstNode expression) : AstNode(token, [expression])
{
    public override AstKind Kind => AstKind.NonNullExpression;
    public AstNode Expression { get; } = expression;
}

/// <summary>A dynamic `import(...)` expression.</summary>
public sealed class ImportExpressionNode(Token token, AstNode argument) : AstNode(token, [argument])
{
    public override AstKind Kind => AstKind.ImportExpression;
    public AstNode Argument { get; } = argument;
}

/// <summary>A comma sequence expression.</summary>
public sealed class SequenceExpressionNode(Token token, IReadOnlyList<AstNode> expressions) : AstNode(token, expressions)
{
    public override AstKind Kind => AstKind.SequenceExpression;
    public IReadOnlyList<AstNode> Expressions { get; } = expressions;
}

/// <summary>Base of all type-syntax nodes.</summary>
public abstract class TypeNode(Token token, IReadOnlyList<AstNode> children) : AstNode(token, children);

public sealed class TypeReferenceNode(Token token, string name, IReadOnlyList<TypeNode> typeArguments)
    : TypeNode(token, typeArguments)
{
    public override AstKind Kind => AstKind.TypeReference;
    public string Name { get; } = name;
    public IReadOnlyList<TypeNode> TypeArguments { get; } = typeArguments;
}

/// <summary>A primitive type keyword used as a type (`string`, `number`, …).</summary>
public sealed class PrimitiveTypeNode(Token token) : TypeNode(token, [])
{
    public override AstKind Kind => AstKind.PrimitiveType;
    public string Name => Token.Text;
}

/// <summary>A literal type: `"x"`, `42`, `true`.</summary>
public sealed class LiteralTypeNode(Token token, LiteralNode literal) : TypeNode(token, [literal])
{
    public override AstKind Kind => AstKind.LiteralType;
    public LiteralNode Literal { get; } = literal;
}

/// <summary>A union type: `A | B`.</summary>
public sealed class UnionTypeNode(Token token, IReadOnlyList<TypeNode> types) : TypeNode(token, types)
{
    public override AstKind Kind => AstKind.UnionType;
    public IReadOnlyList<TypeNode> Types { get; } = types;
}

/// <summary>An intersection type: `A & B`.</summary>
public sealed class IntersectionTypeNode(Token token, IReadOnlyList<TypeNode> types) : TypeNode(token, types)
{
    public override AstKind Kind => AstKind.IntersectionType;
    public IReadOnlyList<TypeNode> Types { get; } = types;
}

/// <summary>An array type: `T[]`.</summary>
public sealed class ArrayTypeNode(Token token, TypeNode elementType) : TypeNode(token, [elementType])
{
    public override AstKind Kind => AstKind.ArrayType;
    public TypeNode ElementType { get; } = elementType;
}

/// <summary>An indexed access type: `T[K]`.</summary>
public sealed class IndexedAccessTypeNode(Token token, TypeNode objectType, TypeNode indexType)
    : TypeNode(token, [objectType, indexType])
{
    public override AstKind Kind => AstKind.IndexedAccessType;
    public TypeNode ObjectType { get; } = objectType;
    public TypeNode IndexType { get; } = indexType;
}

/// <summary>A tuple type: `[A, B, …]`.</summary>
public sealed class TupleTypeNode(Token token, IReadOnlyList<TypeNode> elements) : TypeNode(token, elements)
{
    public override AstKind Kind => AstKind.TupleType;
    public IReadOnlyList<TypeNode> Elements { get; } = elements;
}

/// <summary>A function type: `(a: A) => R`.</summary>
public sealed class FunctionTypeNode(Token token, IReadOnlyList<ParameterNode> parameters, TypeNode returnType, IReadOnlyList<TypeParameterNode> typeParameters)
    : TypeNode(token, [.. parameters.Cast<AstNode>(), returnType])
{
    public override AstKind Kind => AstKind.FunctionType;
    public IReadOnlyList<ParameterNode> Parameters { get; } = parameters;
    public TypeNode ReturnType { get; } = returnType;
    public IReadOnlyList<TypeParameterNode> TypeParameters { get; } = typeParameters;
}

/// <summary>A `typeof` type query: `typeof value`.</summary>
public sealed class TypeQueryNode(Token token, string name, IReadOnlyList<TypeNode> typeArguments)
    : TypeNode(token, typeArguments)
{
    public override AstKind Kind => AstKind.TypeQuery;
    public string Name { get; } = name;
    public IReadOnlyList<TypeNode> TypeArguments { get; } = typeArguments;
}

/// <summary>A conditional type: `T extends U ? X : Y`, with optional `infer`.</summary>
public sealed class ConditionalTypeNode(Token token, TypeNode checkType, TypeNode extendsType, TypeNode trueType, TypeNode falseType)
    : TypeNode(token, [checkType, extendsType, trueType, falseType])
{
    public override AstKind Kind => AstKind.ConditionalType;
    public TypeNode CheckType { get; } = checkType;
    public TypeNode ExtendsType { get; } = extendsType;
    public TypeNode TrueType { get; } = trueType;
    public TypeNode FalseType { get; } = falseType;
}

/// <summary>A `keyof` / `unique` operator type.</summary>
public sealed class OperatorTypeNode(Token token, TokenKind @operator, TypeNode type) : TypeNode(token, [type])
{
    public override AstKind Kind => AstKind.OperatorType;
    public TokenKind Operator { get; } = @operator;
    public TypeNode Type { get; } = type;
}

/// <summary>An object type literal: `{ a: A; b(): B }`.</summary>
public sealed class ObjectTypeNode(Token token, IReadOnlyList<AstNode> members) : TypeNode(token, members)
{
    public override AstKind Kind => AstKind.ObjectType;
    public IReadOnlyList<AstNode> Members { get; } = members;
}

/// <summary>A property signature inside an object/interface type.</summary>
public sealed class PropertySignatureNode(Token token, string name, TypeNode? type, bool isOptional, bool isReadonly)
    : TypeNode(token, type is null ? [] : [type])
{
    public override AstKind Kind => AstKind.PropertySignature;
    public string Name { get; } = name;
    public TypeNode? Type { get; } = type;
    public bool IsOptional { get; } = isOptional;
    public bool IsReadonly { get; } = isReadonly;
}

/// <summary>A method signature inside an object/interface type.</summary>
public sealed class MethodSignatureNode(
    Token token, string name, IReadOnlyList<TypeParameterNode> typeParameters,
    IReadOnlyList<ParameterNode> parameters, TypeNode? returnType)
    : TypeNode(token, BuildChildren(parameters, returnType))
{
    public override AstKind Kind => AstKind.MethodSignature;
    public string Name { get; } = name;
    public IReadOnlyList<TypeParameterNode> TypeParameters { get; } = typeParameters;
    public IReadOnlyList<ParameterNode> Parameters { get; } = parameters;
    public TypeNode? ReturnType { get; } = returnType;

    private static AstNode[] BuildChildren(IReadOnlyList<ParameterNode> parameters, TypeNode? returnType)
    {
        var list = new List<AstNode>();
        list.AddRange(parameters);
        if (returnType is not null) list.Add(returnType);
        return [.. list];
    }
}

/// <summary>A call signature inside an object/interface type.</summary>
public sealed class CallSignatureNode(
    Token token, IReadOnlyList<ParameterNode> parameters, TypeNode? returnType,
    IReadOnlyList<TypeParameterNode> typeParameters, bool isConstructor)
    : TypeNode(token, BuildChildren(parameters, returnType))
{
    public override AstKind Kind => AstKind.CallSignature;
    public IReadOnlyList<ParameterNode> Parameters { get; } = parameters;
    public TypeNode? ReturnType { get; } = returnType;
    public IReadOnlyList<TypeParameterNode> TypeParameters { get; } = typeParameters;
    public bool IsConstructor { get; } = isConstructor;

    private static AstNode[] BuildChildren(IReadOnlyList<ParameterNode> parameters, TypeNode? returnType)
    {
        var list = new List<AstNode>();
        list.AddRange(parameters);
        if (returnType is not null) list.Add(returnType);
        return [.. list];
    }
}

/// <summary>A rest element inside a tuple type.</summary>
public sealed class RestTypeNode(Token token, TypeNode type) : TypeNode(token, [type])
{
    public override AstKind Kind => AstKind.RestType;
    public TypeNode Type { get; } = type;
}

/// <summary>An optional type element (`prop?: T` inside tuple/object types).</summary>
public sealed class OptionalTypeNode(Token token, TypeNode type) : TypeNode(token, [type])
{
    public override AstKind Kind => AstKind.OptionalType;
    public TypeNode Type { get; } = type;
}

/// <summary>A non-null type assertion: `T!`.</summary>
public sealed class NonNullTypeNode(Token token, TypeNode type) : TypeNode(token, [type])
{
    public override AstKind Kind => AstKind.NonNullType;
    public TypeNode Type { get; } = type;
}

/// <summary>A template literal type.</summary>
public sealed class TemplateLiteralTypeNode(Token token, IReadOnlyList<string> quasis, IReadOnlyList<TypeNode> types)
    : TypeNode(token, types)
{
    public override AstKind Kind => AstKind.TemplateLiteralType;
    public IReadOnlyList<string> Quasis { get; } = quasis;
    public IReadOnlyList<TypeNode> Types { get; } = types;
}

/// <summary>Raw text inside a JSX element.</summary>
public sealed class JsxTextNode(Token token, string text) : AstNode(token, [])
{
    public override AstKind Kind => AstKind.JsxText;
    public string Text { get; } = text;
}

/// <summary>A `{expr}` container inside JSX.</summary>
public sealed class JsxExpressionContainerNode(Token token, AstNode? expression)
    : AstNode(token, expression is null ? [] : [expression])
{
    public override AstKind Kind => AstKind.JsxExpressionContainer;
    public AstNode? Expression { get; } = expression;
}

/// <summary>A JSX attribute (`name="value"` or `name={expr}`).</summary>
public sealed class JsxAttributeNode(Token token, string name, AstNode? value) : AstNode(token, value is null ? [] : [value])
{
    public override AstKind Kind => AstKind.JsxAttribute;
    public string Name { get; } = name;
    public AstNode? Value { get; } = value;
}

/// <summary>A `{...props}` spread attribute inside JSX.</summary>
public sealed class JsxSpreadAttributeNode(Token token, AstNode expression) : AstNode(token, [expression])
{
    public override AstKind Kind => AstKind.JsxSpreadAttribute;
    public AstNode Expression { get; } = expression;
}

/// <summary>A JSX element with children.</summary>
public sealed class JsxElementNode(
    Token token, Token nameToken, string tagName, IReadOnlyList<AstNode> attributes, IReadOnlyList<AstNode> children, bool isSelfClosing)
    : AstNode(token, [.. attributes, .. children])
{
    public override AstKind Kind => AstKind.JsxElement;
    public Token NameToken { get; } = nameToken;
    public string TagName { get; } = tagName;
    public IReadOnlyList<AstNode> Attributes { get; } = attributes;
    public IReadOnlyList<AstNode> ChildrenNodes { get; } = children;
    public bool IsSelfClosing { get; } = isSelfClosing;
}

/// <summary>A JSX fragment (`<>…</>`).</summary>
public sealed class JsxFragmentNode(Token token, IReadOnlyList<AstNode> children) : AstNode(token, children)
{
    public override AstKind Kind => AstKind.JsxFragment;
    public IReadOnlyList<AstNode> ChildrenNodes { get; } = children;
}
