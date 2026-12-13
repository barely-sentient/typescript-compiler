using TypeScriptRuntime.Tokenisation;

namespace TypeScriptRuntime.Parsing;

/// <summary>Entry points for parsing token arrays into an AST (TR-004).
/// Successive calls on a thread reuse pooled parser/registry/interner/token
/// buffers instead of allocating new token arrays per parse (TR-005-B); returned
/// AST nodes keep their own token references, so reuse is transparent.</summary>
public static class AstParser
{
    [ThreadStatic] private static Parser? _cachedParser;
    [ThreadStatic] private static List<Token>? _tokenBuffer;
    [ThreadStatic] private static TokenInterner? _interner;
    [ThreadStatic] private static TokenRegistry? _registry;

    /// <summary>Tokenise then parse <paramref name="source"/>.</summary>
    public static ProgramNode Parse(string source)
    {
        var buffer = _tokenBuffer ??= [];
        var interner = _interner ??= new TokenInterner();
        interner.Reset();
        var registry = _registry ??= TokenRegistry.CreateDefault();
        var tokens = Tokeniser.Tokenise(source, registry, interner, buffer);
        return Parse(tokens);
    }

    /// <summary>Parse a token array (must end with EndOfFile, as <see cref="Tokeniser"/> produces).</summary>
    public static ProgramNode Parse(IReadOnlyList<Token> tokens)
    {
        var parser = _cachedParser;
        if (parser is null)
        {
            parser = new Parser(tokens);
            _cachedParser = parser;
        }
        else parser.Reset(tokens);
        return parser.ParseProgram();
    }
}

/// <summary>
/// Recursive-descent / Pratt parser for TypeScript + JSX token streams (TR-004).
/// Owns grammar structure only: statements, expressions, types, and JSX nesting.
/// Does not own tokenisation (TR-001) or semantic analysis (TR-007/008).
/// Token-array buffers are reused across parses (TR-005). Invalid input throws
/// <see cref="ParseDiagnosticException"/> at the offending token.
/// </summary>
public sealed class Parser
{
    private static readonly Token[] EmptySource = [new(TokenKind.EndOfFile, "", -1, 0, 1, 1)];

    private IReadOnlyList<Token> _source;
    private List<Token>? _mutable;
    private int _index;

    /// <summary>Creates a parser over a token stream (an empty stream parses as an empty program).</summary>
    /// <param name="tokens">Tokens to parse, in source order; retained without copying.</param>
    public Parser(IReadOnlyList<Token> tokens)
    {
        _source = tokens.Count == 0 ? EmptySource : tokens;
    }

    /// <summary>The token sequence being parsed. This is the caller's own list
    /// (no copy) unless a &gt;&gt;-split was needed, in which case a mutable copy is used.</summary>
    public IReadOnlyList<Token> Tokens => _mutable ?? _source;

    /// <summary>Reset this parser for a new token array, reusing the instance (TR-005-B).</summary>
    public void Reset(IReadOnlyList<Token> tokens)
    {
        _source = tokens.Count == 0 ? EmptySource : tokens;
        _mutable = null;
        _index = 0;
        _pendingTypeArguments.Clear();
    }

    private int TokenCount => _mutable?.Count ?? _source.Count;
    private Token TokenAt(int index) => _mutable is not null ? _mutable[index] : _source[index];

    private Token Current => TokenAt(_index);
    private bool Eof => Current.Kind == TokenKind.EndOfFile;
    private Token PeekAt(int ahead) => TokenAt(Math.Min(_index + ahead, TokenCount - 1));
    private Token Previous => TokenAt(_index - 1);

    private Token Advance()
    {
        Token token = Current;
        if (!Eof) _index++;
        return token;
    }

    private bool Is(TokenKind kind) => Current.Kind == kind;
    private bool Match(TokenKind kind)
    {
        if (!Is(kind)) return false;
        Advance();
        return true;
    }

    private Token Expect(TokenKind kind, string context)
    {
        if (!Is(kind))
            throw new ParseDiagnosticException($"expected {kind} ({context}) but found {Describe(Current)}", Current);
        return Advance();
    }

    private static string Describe(Token token) =>
        token.Kind == TokenKind.EndOfFile ? "end of input" : $"'{token.Text}' ({token.Kind})";

    private void ConsumeSemicolon(string context)
    {
        if (Match(TokenKind.Semicolon)) return;
        if (Is(TokenKind.RightBrace) || Eof) return; // automatic semicolon insertion before } / EOF
        throw new ParseDiagnosticException($"expected ';' ({context}) but found {Describe(Current)}", Current);
    }

    // Contextual keywords may be used as binding/member names; hard reserved
    // keywords may only be property names. The scanner emits Keyword* tokens
    // for all of them (TR-001); name acceptance is a parser decision.
    private static readonly HashSet<TokenKind> ContextualNameKinds =
    [
        TokenKind.KeywordAsync, TokenKind.KeywordOf, TokenKind.KeywordGet, TokenKind.KeywordSet,
        TokenKind.KeywordConstructor, TokenKind.KeywordOverride, TokenKind.KeywordOut,
        TokenKind.KeywordAccessor, TokenKind.KeywordAssert, TokenKind.KeywordIntrinsic,
        TokenKind.KeywordAny, TokenKind.KeywordUnknown, TokenKind.KeywordNever,
        TokenKind.KeywordString, TokenKind.KeywordNumber, TokenKind.KeywordBoolean,
        TokenKind.KeywordObject, TokenKind.KeywordSymbol, TokenKind.KeywordBigInt,
        TokenKind.KeywordUndefined, TokenKind.KeywordUnique, TokenKind.KeywordGlobal,
        TokenKind.KeywordModule, TokenKind.KeywordRequire, TokenKind.KeywordAs,
        TokenKind.KeywordFrom, TokenKind.KeywordType, TokenKind.KeywordIs,
        TokenKind.KeywordKeyOf, TokenKind.KeywordInfer, TokenKind.KeywordSatisfies,
        TokenKind.KeywordReadonly, TokenKind.KeywordAbstract, TokenKind.KeywordDeclare,
        TokenKind.KeywordAsserts, TokenKind.KeywordNamespace,
    ];

    private bool CurrentIsName(bool allowReservedKeywords = false) =>
        Current.Kind == TokenKind.Identifier
        || ContextualNameKinds.Contains(Current.Kind)
        || (allowReservedKeywords && Current.Kind.ToString().StartsWith("Keyword", StringComparison.Ordinal));

    private IdentifierNode ParseName(bool allowReservedKeywords = false)
    {
        if (!CurrentIsName(allowReservedKeywords))
            throw new ParseDiagnosticException($"expected identifier but found {Describe(Current)}", Current);
        Token token = Advance();
        return new IdentifierNode(token, token.Text);
    }

    private bool TryParseName(out IdentifierNode node)
    {
        if (!CurrentIsName())
        {
            node = null!;
            return false;
        }
        node = ParseName();
        return true;
    }

    /// <summary>Consume a property/key name token (any identifier, keyword, or literal name).</summary>
    private Token ParseKeyToken()
    {
        if (Current.Kind is TokenKind.Identifier or TokenKind.StringLiteral or TokenKind.NumericLiteral
            || Current.Kind.ToString().StartsWith("Keyword", StringComparison.Ordinal))
            return Advance();
        throw new ParseDiagnosticException($"expected property name but found {Describe(Current)}", Current);
    }

    private static readonly List<AstNode> EmptyDecorators = [];
    private static readonly List<TokenKind> EmptyModifiers = [];

    private List<AstNode> ParseDecorators()
    {
        if (!Is(TokenKind.At)) return EmptyDecorators;
        var decorators = new List<AstNode>();
        while (Is(TokenKind.At))
        {
            Advance();
            decorators.Add(ParseLeftHandSide());
        }
        return decorators;
    }

    private List<TokenKind> ParseModifiers(params TokenKind[] allowed)
    {
        if (!allowed.Contains(Current.Kind)) return EmptyModifiers;
        var modifiers = new List<TokenKind>();
        while (allowed.Contains(Current.Kind))
            modifiers.Add(Advance().Kind);
        return modifiers;
    }

    /// <summary>Parses the whole stream into a <see cref="ProgramNode"/> of top-level statements.</summary>
    /// <returns>The program node; throws <see cref="ParseDiagnosticException"/> on invalid input.</returns>
    public ProgramNode ParseProgram()
    {
        var statements = new List<AstNode>();
        while (!Eof) statements.Add(ParseStatement());
        Token token = TokenCount > 0 ? TokenAt(0) : Current;
        return new ProgramNode(token, statements);
    }

    private AstNode ParseStatement()
    {
        var decorators = ParseDecorators();
        if (Is(TokenKind.KeywordExport)) return ParseExport(decorators);
        if (Is(TokenKind.KeywordDeclare))
        {
            Advance();
            return ParseStatementCore(decorators);
        }
        return ParseStatementCore(decorators);
    }

    private AstNode ParseStatementCore(List<AstNode> decorators)
    {
        Token token = Current;
        switch (Current.Kind)
        {
            case TokenKind.Semicolon:
                Advance();
                return new EmptyStatementNode(token);
            case TokenKind.LeftBrace:
                return ParseBlock();
            case TokenKind.KeywordVar or TokenKind.KeywordLet or TokenKind.KeywordConst:
                return ParseVariableDeclarationStatement();
            case TokenKind.KeywordFunction:
                return ParseFunctionDeclaration(isAsync: false, decorators, []);
            case TokenKind.KeywordAsync when PeekAt(1).Kind == TokenKind.KeywordFunction:
                return ParseFunctionDeclaration(isAsync: true, decorators, []);
            case TokenKind.KeywordClass:
                return ParseClassDeclaration(decorators, []);
            case TokenKind.KeywordAbstract when PeekAt(1).Kind is TokenKind.KeywordClass or TokenKind.KeywordInterface:
                var modifiers = ParseModifiers(TokenKind.KeywordAbstract);
                return Is(TokenKind.KeywordClass)
                    ? ParseClassDeclaration(decorators, modifiers)
                    : ParseInterfaceDeclaration(modifiers);
            case TokenKind.KeywordInterface:
                return ParseInterfaceDeclaration([]);
            case TokenKind.KeywordType when IsTypeAliasStart():
                return ParseTypeAliasDeclaration();
            case TokenKind.KeywordEnum when CurrentIsNameAt(1):
                return ParseEnumDeclaration();
            case TokenKind.KeywordNamespace or TokenKind.KeywordModule when CurrentIsNameAt(1) || PeekAt(1).Kind == TokenKind.StringLiteral:
                return ParseNamespaceDeclaration();
            case TokenKind.KeywordImport when PeekAt(1).Kind != TokenKind.LeftParen:
                return ParseImportDeclaration();
            case TokenKind.KeywordIf:
                return ParseIfStatement();
            case TokenKind.KeywordWhile:
                return ParseWhileStatement();
            case TokenKind.KeywordDo:
                return ParseDoWhileStatement();
            case TokenKind.KeywordFor:
                return ParseForStatement();
            case TokenKind.KeywordSwitch:
                return ParseSwitchStatement();
            case TokenKind.KeywordTry:
                return ParseTryStatement();
            case TokenKind.KeywordReturn:
                return ParseReturnStatement();
            case TokenKind.KeywordThrow:
                return ParseThrowStatement();
            case TokenKind.KeywordBreak:
            {
                Advance();
                string? label = ParseOptionalLabel(token);
                ConsumeSemicolon("break statement");
                return new BreakStatementNode(token, label);
            }
            case TokenKind.KeywordContinue:
            {
                Advance();
                string? label = ParseOptionalLabel(token);
                ConsumeSemicolon("continue statement");
                return new ContinueStatementNode(token, label);
            }
            case TokenKind.KeywordDebugger:
                Advance();
                ConsumeSemicolon("debugger statement");
                return new DebuggerStatementNode(token);
            default:
                if (decorators.Count > 0)
                    throw new ParseDiagnosticException("decorator must precede a class or function declaration", Current);
                if (CurrentIsName() && PeekAt(1).Kind == TokenKind.Colon)
                {
                    string label = Advance().Text;
                    Advance(); // ':'
                    AstNode statement = ParseStatement();
                    return new LabeledStatementNode(token, label, statement);
                }
                AstNode expression = ParseExpression(allowComma: true);
                ConsumeSemicolon("expression statement");
                return new ExpressionStatementNode(expression.Token, expression);
        }
    }

    private bool CurrentIsNameAt(int ahead)
    {
        TokenKind kind = PeekAt(ahead).Kind;
        return kind == TokenKind.Identifier || ContextualNameKinds.Contains(kind);
    }

    private bool IsTypeAliasStart() =>
        CurrentIsNameAt(1) && PeekAt(2).Kind is TokenKind.Assign or TokenKind.LessThan;

    private string? ParseOptionalLabel(Token keywordToken)
    {
        // No line terminator allowed between break/continue and its label.
        if (CurrentIsName() && Current.Line == keywordToken.Line)
            return Advance().Text;
        return null;
    }

    private BlockNode ParseBlock()
    {
        Token open = Expect(TokenKind.LeftBrace, "block");
        var statements = new List<AstNode>();
        while (!Is(TokenKind.RightBrace) && !Eof) statements.Add(ParseStatement());
        Expect(TokenKind.RightBrace, "block");
        return new BlockNode(open, statements);
    }

    private AstNode ParseVariableDeclarationStatement()
    {
        Token token = Advance(); // var / let / const
        var declarations = ParseDeclarators();
        ConsumeSemicolon("variable declaration");
        return new VariableDeclarationNode(token, token.Kind, declarations);
    }

    private List<VariableDeclaratorNode> ParseDeclarators()
    {
        var declarations = new List<VariableDeclaratorNode>();
        do
        {
            AstNode pattern = ParseBindingPattern();
            TypeNode? type = null;
            if (Match(TokenKind.Colon)) type = ParseType();
            AstNode? initializer = null;
            if (Match(TokenKind.Assign)) initializer = ParseAssignment();
            declarations.Add(new VariableDeclaratorNode(pattern.Token, pattern, type, initializer));
        } while (Match(TokenKind.Comma));
        return declarations;
    }

    private AstNode ParseBindingPattern()
    {
        if (Is(TokenKind.LeftBrace)) return ParseObjectPattern();
        if (Is(TokenKind.LeftBracket)) return ParseArrayPattern();
        return ParseName();
    }

    private ObjectPatternNode ParseObjectPattern()
    {
        Token open = Expect(TokenKind.LeftBrace, "object pattern");
        var properties = new List<AstNode>();
        while (!Is(TokenKind.RightBrace) && !Eof)
        {
            if (Is(TokenKind.Ellipsis))
            {
                Token rest = Advance();
                properties.Add(new RestElementNode(rest, ParseBindingPattern()));
            }
            else
            {
                AstNode? key = null;
                string keyName;
                Token keyToken = Current;
                if (Match(TokenKind.LeftBracket))
                {
                    key = ParseAssignment();
                    Expect(TokenKind.RightBracket, "computed property name");
                    keyName = key is IdentifierNode id ? id.Name : "";
                }
                else
                {
                    keyToken = ParseKeyToken();
                    keyName = keyToken.Text;
                }
                AstNode value;
                if (Match(TokenKind.Colon)) value = ParseBindingPattern();
                else value = new IdentifierNode(keyToken, keyName);
                AstNode? initializer = null;
                if (Match(TokenKind.Assign)) initializer = ParseAssignment();
                properties.Add(new BindingPropertyNode(keyToken, keyName, key, value, initializer));
            }
            if (!Match(TokenKind.Comma)) break;
        }
        Expect(TokenKind.RightBrace, "object pattern");
        return new ObjectPatternNode(open, properties);
    }

    private ArrayPatternNode ParseArrayPattern()
    {
        Token open = Expect(TokenKind.LeftBracket, "array pattern");
        var elements = new List<AstNode?>();
        while (!Is(TokenKind.RightBracket) && !Eof)
        {
            if (Is(TokenKind.Comma))
            {
                elements.Add(null);
                Advance();
                continue;
            }
            if (Is(TokenKind.Ellipsis))
            {
                Token rest = Advance();
                elements.Add(new RestElementNode(rest, ParseBindingPattern()));
            }
            else
            {
                AstNode pattern = ParseBindingPattern();
                if (Match(TokenKind.Assign))
                    pattern = new AssignmentPatternNode(pattern.Token, pattern, ParseAssignment());
                elements.Add(pattern);
            }
            if (!Match(TokenKind.Comma)) break;
        }
        Expect(TokenKind.RightBracket, "array pattern");
        return new ArrayPatternNode(open, elements);
    }

    private FunctionDeclarationNode ParseFunctionDeclaration(bool isAsync, List<AstNode> decorators, List<TokenKind> modifiers)
    {
        var (token, name, typeParameters, parameters, returnType, body, isGenerator) =
            ParseFunctionTail(isAsync, requireName: false);
        return new FunctionDeclarationNode(token, name, parameters, returnType, body, isAsync, isGenerator, typeParameters, decorators, modifiers);
    }

    private (Token Token, string? Name, IReadOnlyList<TypeParameterNode> TypeParameters, IReadOnlyList<ParameterNode> Parameters, TypeNode? ReturnType, BlockNode? Body, bool IsGenerator)
        ParseFunctionTail(bool isAsync, bool requireName)
    {
        Token token = Current;
        if (isAsync) Advance(); // async
        Expect(TokenKind.KeywordFunction, "function");
        bool isGenerator = Match(TokenKind.Star);
        string? name = null;
        if (CurrentIsName()) name = ParseName().Name;
        else if (requireName) throw new ParseDiagnosticException($"expected function name but found {Describe(Current)}", Current);
        var typeParameters = Is(TokenKind.LessThan) ? ParseTypeParameters() : [];
        var parameters = ParseParameterList();
        TypeNode? returnType = null;
        if (Match(TokenKind.Colon)) returnType = ParseType();
        BlockNode? body = null;
        if (Is(TokenKind.LeftBrace)) body = ParseBlock();
        else Match(TokenKind.Semicolon); // overload / ambient signature
        return (token, name, typeParameters, parameters, returnType, body, isGenerator);
    }

    private List<ParameterNode> ParseParameterList()
    {
        Expect(TokenKind.LeftParen, "parameter list");
        var parameters = new List<ParameterNode>();
        while (!Is(TokenKind.RightParen) && !Eof)
        {
            var decorators = ParseDecorators();
            var modifiers = ParseModifiers(
                TokenKind.KeywordPublic, TokenKind.KeywordPrivate, TokenKind.KeywordProtected,
                TokenKind.KeywordReadonly, TokenKind.KeywordOverride);
            bool isRest = Match(TokenKind.Ellipsis);
            AstNode name = ParseBindingPattern();
            bool isOptional = Match(TokenKind.Question);
            TypeNode? type = null;
            if (Match(TokenKind.Colon)) type = ParseType();
            AstNode? initializer = null;
            if (Match(TokenKind.Assign)) initializer = ParseAssignment();
            parameters.Add(new ParameterNode(name.Token, name, type, initializer, isOptional, isRest, modifiers, decorators));
            if (!Match(TokenKind.Comma)) break;
        }
        Expect(TokenKind.RightParen, "parameter list");
        return parameters;
    }

    private IfStatementNode ParseIfStatement()
    {
        Token token = Advance();
        Expect(TokenKind.LeftParen, "if condition");
        AstNode condition = ParseExpression(allowComma: true);
        Expect(TokenKind.RightParen, "if condition");
        AstNode thenStatement = ParseStatement();
        AstNode? elseStatement = Match(TokenKind.KeywordElse) ? ParseStatement() : null;
        return new IfStatementNode(token, condition, thenStatement, elseStatement);
    }

    private WhileStatementNode ParseWhileStatement()
    {
        Token token = Advance();
        Expect(TokenKind.LeftParen, "while condition");
        AstNode condition = ParseExpression(allowComma: true);
        Expect(TokenKind.RightParen, "while condition");
        return new WhileStatementNode(token, condition, ParseStatement());
    }

    private DoWhileStatementNode ParseDoWhileStatement()
    {
        Token token = Advance();
        AstNode body = ParseStatement();
        Expect(TokenKind.KeywordWhile, "do-while");
        Expect(TokenKind.LeftParen, "do-while condition");
        AstNode condition = ParseExpression(allowComma: true);
        Expect(TokenKind.RightParen, "do-while condition");
        ConsumeSemicolon("do-while statement");
        return new DoWhileStatementNode(token, body, condition);
    }

    private AstNode ParseForStatement()
    {
        Token token = Advance(); // for
        bool isAwait = Match(TokenKind.KeywordAwait);
        Expect(TokenKind.LeftParen, "for initializer");

        if (Match(TokenKind.Semicolon))
            return ParseClassicFor(token, initializer: null);

        if (Current.Kind is TokenKind.KeywordVar or TokenKind.KeywordLet or TokenKind.KeywordConst)
        {
            Token declarationToken = Advance();
            var declarations = ParseDeclarators();
            var declaration = new VariableDeclarationNode(declarationToken, declarationToken.Kind, declarations);
            if (Is(TokenKind.KeywordOf) || Is(TokenKind.KeywordIn))
            {
                bool isOf = Is(TokenKind.KeywordOf);
                Token opToken = Advance();
                if (declarations.Count != 1 || declarations[0].Initializer is not null)
                    throw new ParseDiagnosticException("for-of/for-in declaration must have a single binding without initializer", opToken);
                AstNode right = ParseAssignment();
                Expect(TokenKind.RightParen, "for-of/for-in");
                AstNode body = ParseStatement();
                return isOf
                    ? new ForOfStatementNode(token, declaration, right, body, isAwait)
                    : new ForInStatementNode(token, declaration, right, body);
            }
            Expect(TokenKind.Semicolon, "classic for initializer");
            return ParseClassicFor(token, declaration);
        }

        AstNode expression = ParseExpression(allowComma: true, allowIn: false);
        if (Is(TokenKind.KeywordOf) || Is(TokenKind.KeywordIn))
        {
            bool isOf = Is(TokenKind.KeywordOf);
            Advance();
            AstNode right = ParseAssignment();
            Expect(TokenKind.RightParen, "for-of/for-in");
            AstNode body = ParseStatement();
            return isOf
                ? new ForOfStatementNode(token, expression, right, body, isAwait)
                : new ForInStatementNode(token, expression, right, body);
        }
        Expect(TokenKind.Semicolon, "classic for initializer");
        return ParseClassicFor(token, expression);
    }

    private ForStatementNode ParseClassicFor(Token token, AstNode? initializer)
    {
        AstNode? condition = Is(TokenKind.Semicolon) ? null : ParseExpression(allowComma: true);
        Expect(TokenKind.Semicolon, "classic for condition");
        AstNode? increment = Is(TokenKind.RightParen) ? null : ParseExpression(allowComma: true);
        Expect(TokenKind.RightParen, "classic for");
        AstNode body = ParseStatement();
        return new ForStatementNode(token, initializer, condition, increment, body);
    }

    private SwitchStatementNode ParseSwitchStatement()
    {
        Token token = Advance();
        Expect(TokenKind.LeftParen, "switch discriminant");
        AstNode discriminant = ParseExpression(allowComma: true);
        Expect(TokenKind.RightParen, "switch discriminant");
        Expect(TokenKind.LeftBrace, "switch body");
        var cases = new List<SwitchCaseNode>();
        while (!Is(TokenKind.RightBrace) && !Eof)
        {
            Token caseToken = Current;
            AstNode? test;
            if (Match(TokenKind.KeywordCase)) test = ParseAssignment();
            else if (Match(TokenKind.KeywordDefault)) test = null;
            else throw new ParseDiagnosticException($"expected 'case' or 'default' but found {Describe(Current)}", Current);
            Expect(TokenKind.Colon, "switch case");
            var statements = new List<AstNode>();
            while (!Is(TokenKind.KeywordCase) && !Is(TokenKind.KeywordDefault) && !Is(TokenKind.RightBrace) && !Eof)
                statements.Add(ParseStatement());
            cases.Add(new SwitchCaseNode(caseToken, test, statements));
        }
        Expect(TokenKind.RightBrace, "switch body");
        return new SwitchStatementNode(token, discriminant, cases);
    }

    private TryStatementNode ParseTryStatement()
    {
        Token token = Advance();
        BlockNode block = ParseBlock();
        CatchClauseNode? catchClause = null;
        if (Match(TokenKind.KeywordCatch))
        {
            Token catchToken = Previous;
            ParameterNode? parameter = null;
            if (Match(TokenKind.LeftParen))
            {
                AstNode pattern = ParseBindingPattern();
                TypeNode? type = null;
                if (Match(TokenKind.Colon)) type = ParseType();
                parameter = new ParameterNode(pattern.Token, pattern, type, null, isOptional: false, isRest: false, [], []);
                Expect(TokenKind.RightParen, "catch parameter");
            }
            catchClause = new CatchClauseNode(catchToken, parameter, ParseBlock());
        }
        BlockNode? finallyBlock = Match(TokenKind.KeywordFinally) ? ParseBlock() : null;
        if (catchClause is null && finallyBlock is null)
            throw new ParseDiagnosticException("try statement requires a catch or finally block", Current);
        return new TryStatementNode(token, block, catchClause, finallyBlock);
    }

    private ReturnStatementNode ParseReturnStatement()
    {
        Token token = Advance();
        AstNode? argument = null;
        // ASI: no argument if a line terminator, ';', '}' or EOF follows (checked via token lines).
        if (!Is(TokenKind.Semicolon) && !Is(TokenKind.RightBrace) && !Eof && Current.Line == token.Line)
            argument = ParseExpression(allowComma: true);
        ConsumeSemicolon("return statement");
        return new ReturnStatementNode(token, argument);
    }

    private ThrowStatementNode ParseThrowStatement()
    {
        Token token = Advance();
        if (Eof || Current.Line != token.Line)
            throw new ParseDiagnosticException("expected expression after 'throw'", Current);
        AstNode argument = ParseExpression(allowComma: true);
        ConsumeSemicolon("throw statement");
        return new ThrowStatementNode(token, argument);
    }

    private ClassDeclarationNode ParseClassDeclaration(List<AstNode> decorators, List<TokenKind> modifiers)
    {
        var (token, name, typeParameters, baseType, interfaces, members) = ParseClassCommon();
        return new ClassDeclarationNode(token, name, typeParameters, baseType, interfaces, members, decorators, modifiers);
    }

    private ClassExpressionNode ParseClassExpression()
    {
        var (token, name, typeParameters, baseType, interfaces, members) = ParseClassCommon();
        return new ClassExpressionNode(token, name, typeParameters, baseType, interfaces, members);
    }

    private (Token Token, string? Name, IReadOnlyList<TypeParameterNode> TypeParameters, AstNode? BaseType, IReadOnlyList<TypeNode> Interfaces, IReadOnlyList<AstNode> Members)
        ParseClassCommon()
    {
        Token token = Expect(TokenKind.KeywordClass, "class");
        string? name = CurrentIsName() ? ParseName().Name : null;
        var typeParameters = Is(TokenKind.LessThan) ? ParseTypeParameters() : [];

        AstNode? baseType = null;
        if (Match(TokenKind.KeywordExtends))
        {
            if (CurrentIsName())
            {
                Token baseToken = Current;
                string dotted = ParseQualifiedName();
                IReadOnlyList<TypeNode> typeArguments = Is(TokenKind.LessThan) ? ParseTypeArgumentList() : [];
                baseType = new TypeReferenceNode(baseToken, dotted, typeArguments);
            }
            else baseType = ParseLeftHandSide();
        }

        var interfaces = new List<TypeNode>();
        if (Match(TokenKind.KeywordImplements))
        {
            do { interfaces.Add(ParseType()); } while (Match(TokenKind.Comma));
        }

        Expect(TokenKind.LeftBrace, "class body");
        var members = new List<AstNode>();
        while (!Is(TokenKind.RightBrace) && !Eof) members.Add(ParseClassMember());
        Expect(TokenKind.RightBrace, "class body");
        return (token, name, typeParameters, baseType, interfaces, members);
    }

    private string ParseQualifiedName()
    {
        string name = ParseName(allowReservedKeywords: true).Name;
        while (Match(TokenKind.Dot))
            name += "." + ParseName(allowReservedKeywords: true).Name;
        return name;
    }

    private AstNode ParseClassMember()
    {
        var decorators = ParseDecorators();

        if (Is(TokenKind.KeywordStatic) && PeekAt(1).Kind == TokenKind.LeftBrace)
        {
            Token staticToken = Advance();
            return new StaticBlockNode(staticToken, ParseBlock());
        }

        var modifiers = ParseModifiers(
            TokenKind.KeywordStatic, TokenKind.KeywordPublic, TokenKind.KeywordPrivate,
            TokenKind.KeywordProtected, TokenKind.KeywordReadonly, TokenKind.KeywordAbstract,
            TokenKind.KeywordOverride, TokenKind.KeywordAccessor);

        bool isAsync = false;
        if (Is(TokenKind.KeywordAsync) && PeekAt(1).Kind != TokenKind.LeftParen)
        {
            Advance();
            isAsync = true;
            if (ReferenceEquals(modifiers, EmptyModifiers)) modifiers = [TokenKind.KeywordAsync];
            else modifiers.Add(TokenKind.KeywordAsync);
        }
        bool isGenerator = Match(TokenKind.Star);

        TokenKind? accessor = null;
        if ((Is(TokenKind.KeywordGet) || Is(TokenKind.KeywordSet))
            && PeekAt(1).Kind is TokenKind.Identifier or TokenKind.StringLiteral or TokenKind.LeftBracket
            || (Is(TokenKind.KeywordGet) || Is(TokenKind.KeywordSet)) && ContextualNameKinds.Contains(PeekAt(1).Kind))
        {
            accessor = Advance().Kind;
        }

        if (Is(TokenKind.KeywordConstructor) && PeekAt(1).Kind == TokenKind.LeftParen)
        {
            Token ctorToken = Advance();
            var ctorParams = ParseParameterList();
            BlockNode ctorBody = Is(TokenKind.LeftBrace) ? ParseBlock() : new BlockNode(ctorToken, []);
            Match(TokenKind.Semicolon);
            return new ConstructorDefinitionNode(ctorToken, ctorParams, ctorBody, modifiers, decorators);
        }

        if (Is(TokenKind.LeftBracket))
        {
            Token open = Advance();
            // Index signature: [name: string]: T
            int save = _index;
            try
            {
                AstNode paramName = ParseName();
                if (Match(TokenKind.Colon))
                {
                    TypeNode paramType = ParseType();
                    Expect(TokenKind.RightBracket, "index signature");
                    Expect(TokenKind.Colon, "index signature");
                    var param = new ParameterNode(paramName.Token, paramName, paramType, null, false, false, [], []);
                    TypeNode memberType = ParseType();
                    Match(TokenKind.Semicolon);
                    return new IndexSignatureNode(open, param, memberType);
                }
            }
            catch (ParseDiagnosticException) { /* fall through to computed member */ }
            _index = save;
        }

        Token nameToken = Current;
        string name;
        AstNode? computedName = null;
        if (Match(TokenKind.LeftBracket))
        {
            computedName = ParseAssignment();
            Expect(TokenKind.RightBracket, "computed member name");
            name = computedName is IdentifierNode id ? id.Name : "";
        }
        else name = ParseKeyToken().Text;

        if (Is(TokenKind.LeftParen))
        {
            var parameters = ParseParameterList();
            TypeNode? returnType = null;
            if (Match(TokenKind.Colon)) returnType = ParseType();
            BlockNode? body = null;
            if (Is(TokenKind.LeftBrace)) body = ParseBlock();
            else Match(TokenKind.Semicolon);
            return new MethodDefinitionNode(nameToken, name, computedName, parameters, returnType, body, accessor, isAsync, isGenerator, modifiers, decorators);
        }

        bool isOptional = Match(TokenKind.Question);
        TypeNode? propertyType = null;
        if (Match(TokenKind.Colon)) propertyType = ParseType();
        AstNode? propertyInitializer = null;
        if (Match(TokenKind.Assign)) propertyInitializer = ParseAssignment();
        Match(TokenKind.Semicolon);
        return new PropertyDefinitionNode(nameToken, name, computedName, propertyType, propertyInitializer, isOptional, modifiers, decorators);
    }

    private InterfaceDeclarationNode ParseInterfaceDeclaration(List<TokenKind> modifiers)
    {
        Token token = Expect(TokenKind.KeywordInterface, "interface");
        string name = ParseName().Name;
        var typeParameters = Is(TokenKind.LessThan) ? ParseTypeParameters() : [];
        var heritage = new List<TypeNode>();
        if (Match(TokenKind.KeywordExtends))
        {
            do { heritage.Add(ParseType()); } while (Match(TokenKind.Comma));
        }
        Expect(TokenKind.LeftBrace, "interface body");
        var members = ParseObjectTypeMembers();
        Expect(TokenKind.RightBrace, "interface body");
        return new InterfaceDeclarationNode(token, name, typeParameters, heritage, members, modifiers);
    }

    private List<AstNode> ParseObjectTypeMembers()
    {
        var members = new List<AstNode>();
        while (!Is(TokenKind.RightBrace) && !Eof)
        {
            if (Match(TokenKind.Semicolon) || Match(TokenKind.Comma)) continue;
            bool? mappedReadonly = null;
            if (Is(TokenKind.Plus) && PeekAt(1).Kind == TokenKind.KeywordReadonly) { Advance(); Advance(); mappedReadonly = true; }
            else if (Is(TokenKind.Minus) && PeekAt(1).Kind == TokenKind.KeywordReadonly) { Advance(); Advance(); mappedReadonly = false; }
            bool isReadonly = mappedReadonly == true || Match(TokenKind.KeywordReadonly);
            if (mappedReadonly is null && isReadonly) mappedReadonly = true;
            Token memberToken = Current;

            if (Is(TokenKind.LeftBracket))
            {
                Advance();
                AstNode paramName = ParseName();
                if (Is(TokenKind.KeywordIn))
                {
                    Advance();
                    TypeNode keyType = ParseType();
                    TypeNode? keyRemap = null;
                    if (Match(TokenKind.KeywordAs)) keyRemap = ParseType();
                    Expect(TokenKind.RightBracket, "mapped type");
                    bool? optionalModifier = null;
                    if (Match(TokenKind.Plus)) { Expect(TokenKind.Question, "mapped type optional modifier"); optionalModifier = true; }
                    else if (Match(TokenKind.Minus)) { Expect(TokenKind.Question, "mapped type optional modifier"); optionalModifier = false; }
                    else if (Match(TokenKind.Question)) optionalModifier = true;
                    Expect(TokenKind.Colon, "mapped type value");
                    string keyName = paramName is IdentifierNode identifierName ? identifierName.Name : paramName.Token.Text;
                    members.Add(new MappedTypeNode(memberToken, keyName, keyType, keyRemap, ParseType(), mappedReadonly, optionalModifier));
                }
                else
                {
                    Expect(TokenKind.Colon, "index signature parameter");
                    TypeNode paramType = ParseType();
                    Expect(TokenKind.RightBracket, "index signature");
                    Expect(TokenKind.Colon, "index signature type");
                    var param = new ParameterNode(paramName.Token, paramName, paramType, null, false, false, [], []);
                    var indexSig = new IndexSignatureNode(memberToken, param, ParseType());
                    members.Add(indexSig);
                }
            }
            else if (Is(TokenKind.KeywordNew) && PeekAt(1).Kind == TokenKind.LeftParen)
            {
                Advance();
                var tp = Is(TokenKind.LessThan) ? ParseTypeParameters() : [];
                var ps = ParseParameterList();
                TypeNode? rt = Match(TokenKind.Colon) ? ParseType() : null;
                members.Add(new CallSignatureNode(memberToken, ps, rt, tp, isConstructor: true));
            }
            else if (Is(TokenKind.LeftParen))
            {
                var ps = ParseParameterList();
                TypeNode? rt = Match(TokenKind.Colon) ? ParseType() : null;
                members.Add(new CallSignatureNode(memberToken, ps, rt, [], isConstructor: false));
            }
            else
            {
                string name;
                if (Match(TokenKind.LeftBracket))
                {
                    ParseAssignment();
                    Expect(TokenKind.RightBracket, "computed type member name");
                    name = "";
                }
                else name = ParseKeyToken().Text;
                var tp = Is(TokenKind.LessThan) ? ParseTypeParameters() : [];
                bool isOptional = Match(TokenKind.Question);
                if (Is(TokenKind.LeftParen))
                {
                    var ps = ParseParameterList();
                    TypeNode? rt = Match(TokenKind.Colon) ? ParseType() : null;
                    members.Add(new MethodSignatureNode(memberToken, name, tp, ps, rt));
                }
                else
                {
                    TypeNode? type = null;
                    if (Match(TokenKind.Colon)) type = ParseType();
                    members.Add(new PropertySignatureNode(memberToken, name, type, isOptional, isReadonly));
                }
            }
            Match(TokenKind.Semicolon);
            Match(TokenKind.Comma);
        }
        return members;
    }

    private TypeAliasDeclarationNode ParseTypeAliasDeclaration()
    {
        Token token = Expect(TokenKind.KeywordType, "type alias");
        string name = ParseName().Name;
        var typeParameters = Is(TokenKind.LessThan) ? ParseTypeParameters() : [];
        Expect(TokenKind.Assign, "type alias");
        TypeNode type = ParseType();
        ConsumeSemicolon("type alias declaration");
        return new TypeAliasDeclarationNode(token, name, typeParameters, type);
    }

    private EnumDeclarationNode ParseEnumDeclaration()
    {
        Token token = Expect(TokenKind.KeywordEnum, "enum");
        string name = ParseName().Name;
        Expect(TokenKind.LeftBrace, "enum body");
        var members = new List<EnumMemberNode>();
        while (!Is(TokenKind.RightBrace) && !Eof)
        {
            Token memberToken = ParseKeyToken();
            string memberName = memberToken.Kind == TokenKind.StringLiteral ? Unquote(memberToken.Text) : memberToken.Text;
            AstNode? initializer = null;
            if (Match(TokenKind.Assign)) initializer = ParseAssignment();
            members.Add(new EnumMemberNode(memberToken, memberName, initializer));
            if (!Match(TokenKind.Comma)) break;
        }
        Expect(TokenKind.RightBrace, "enum body");
        return new EnumDeclarationNode(token, name, members);
    }

    private NamespaceDeclarationNode ParseNamespaceDeclaration()
    {
        Token token = Advance(); // namespace / module
        string name;
        if (Is(TokenKind.StringLiteral)) name = Unquote(Advance().Text);
        else name = ParseQualifiedName();
        Expect(TokenKind.LeftBrace, "namespace body");
        var statements = new List<AstNode>();
        while (!Is(TokenKind.RightBrace) && !Eof) statements.Add(ParseStatement());
        Expect(TokenKind.RightBrace, "namespace body");
        return new NamespaceDeclarationNode(token, name, new BlockNode(token, statements));
    }

    private ImportDeclarationNode ParseImportDeclaration()
    {
        Token token = Expect(TokenKind.KeywordImport, "import");
        bool isTypeOnly = Match(TokenKind.KeywordType);
        string? defaultName = null;
        string? namespaceName = null;
        var specifiers = new List<ImportSpecifierNode>();

        if (Is(TokenKind.StringLiteral))
        {
            Token specifier = Advance();
            ConsumeSemicolon("import declaration");
            return new ImportDeclarationNode(token, specifier, null, null, specifiers, isTypeOnly);
        }

        if (CurrentIsName() && !Is(TokenKind.LeftBrace) && !Is(TokenKind.Star))
        {
            defaultName = ParseName().Name;
            Match(TokenKind.Comma);
        }

        if (Match(TokenKind.Star))
        {
            Expect(TokenKind.KeywordAs, "namespace import");
            namespaceName = ParseName().Name;
        }
        else if (Match(TokenKind.LeftBrace))
        {
            while (!Is(TokenKind.RightBrace) && !Eof)
            {
                Token specToken = Current;
                string imported = Is(TokenKind.StringLiteral) ? Unquote(Advance().Text) : ParseName(allowReservedKeywords: true).Name;
                string local = imported;
                if (Match(TokenKind.KeywordAs)) local = ParseName(allowReservedKeywords: true).Name;
                specifiers.Add(new ImportSpecifierNode(specToken, imported, local));
                if (!Match(TokenKind.Comma)) break;
            }
            Expect(TokenKind.RightBrace, "import specifiers");
        }

        Expect(TokenKind.KeywordFrom, "import source");
        Token source = Expect(TokenKind.StringLiteral, "import source");
        SkipImportAssertions();
        ConsumeSemicolon("import declaration");
        return new ImportDeclarationNode(token, source, defaultName, namespaceName, specifiers, isTypeOnly);
    }

    private AstNode ParseExport(List<AstNode> decorators)
    {
        Token token = Advance(); // export
        if (Match(TokenKind.KeywordDefault))
        {
            if (Is(TokenKind.KeywordClass) || Is(TokenKind.KeywordFunction)
                || (Is(TokenKind.KeywordAsync) && PeekAt(1).Kind == TokenKind.KeywordFunction)
                || Is(TokenKind.KeywordInterface) || Is(TokenKind.KeywordAbstract))
            {
                AstNode declaration = ParseStatementCore(decorators);
                return new ExportDefaultDeclarationNode(token, declaration, null);
            }
            AstNode expression = ParseAssignment();
            ConsumeSemicolon("export default");
            return new ExportDefaultDeclarationNode(token, null, expression);
        }

        if (Match(TokenKind.Star))
        {
            string? exportedName = null;
            if (Match(TokenKind.KeywordAs))
                exportedName = Is(TokenKind.StringLiteral) ? Unquote(Advance().Text) : ParseName().Name;
            Expect(TokenKind.KeywordFrom, "export * source");
            Token source = Expect(TokenKind.StringLiteral, "export * source");
            SkipImportAssertions();
            ConsumeSemicolon("export * declaration");
            return new ExportAllDeclarationNode(token, source, exportedName);
        }

        if (Match(TokenKind.LeftBrace))
        {
            var specifiers = new List<ExportSpecifierNode>();
            while (!Is(TokenKind.RightBrace) && !Eof)
            {
                Token specToken = Current;
                string local = ParseKeyToken().Text;
                if (Current.Kind == TokenKind.StringLiteral) local = Unquote(local);
                string exported = local;
                if (Match(TokenKind.KeywordAs))
                {
                    exported = ParseKeyToken().Text;
                    if (specToken.Kind == TokenKind.StringLiteral) { /* exported may itself be a string */ }
                }
                specifiers.Add(new ExportSpecifierNode(specToken, local, exported));
                if (!Match(TokenKind.Comma)) break;
            }
            Expect(TokenKind.RightBrace, "export specifiers");
            Token? source = null;
            if (Match(TokenKind.KeywordFrom)) source = Expect(TokenKind.StringLiteral, "export source");
            SkipImportAssertions();
            ConsumeSemicolon("export declaration");
            return new ExportNamedDeclarationNode(token, null, specifiers, source);
        }

        AstNode declarationNode = ParseStatementCore(decorators);
        return new ExportNamedDeclarationNode(token, declarationNode, [], null);
    }

    private void SkipImportAssertions()
    {
        if (!Is(TokenKind.KeywordWith) && !Is(TokenKind.KeywordAssert)) return;
        Advance();
        if (!Match(TokenKind.LeftBrace)) return;
        int depth = 1;
        while (depth > 0 && !Eof)
        {
            if (Match(TokenKind.LeftBrace)) depth++;
            else if (Match(TokenKind.RightBrace)) depth--;
            else Advance();
        }
    }

    private static string Unquote(string text) =>
        text.Length >= 2 && (text[0] is '"' or '\'') && text[^1] == text[0]
            ? text[1..^1]
            : text;

    // ---------------- Expressions ----------------

    private AstNode ParseExpression(bool allowComma, bool allowIn = true)
    {
        AstNode first = ParseAssignment(allowIn);
        if (!allowComma) return first;
        var expressions = new List<AstNode> { first };
        while (Match(TokenKind.Comma)) expressions.Add(ParseAssignment(allowIn));
        return expressions.Count == 1 ? first : new SequenceExpressionNode(first.Token, expressions);
    }

    private static readonly HashSet<TokenKind> AssignmentOperators =
    [
        TokenKind.Assign, TokenKind.PlusAssign, TokenKind.MinusAssign, TokenKind.StarAssign,
        TokenKind.SlashAssign, TokenKind.PercentAssign, TokenKind.StarStarAssign,
        TokenKind.ShiftLeftAssign, TokenKind.ShiftRightAssign, TokenKind.ShiftRightUnsignedAssign,
        TokenKind.BitAndAssign, TokenKind.BitOrAssign, TokenKind.BitXorAssign,
        TokenKind.LogicAndAssign, TokenKind.LogicOrAssign, TokenKind.NullCoalescingAssign,
    ];

    private AstNode ParseAssignment(bool allowIn = true)
    {
        if (Is(TokenKind.LessThan) && IsGenericArrowStart()) return ParseGenericArrow();

        if (Is(TokenKind.KeywordAsync))
        {
            if (CurrentIsNameAt(1) && PeekAt(2).Kind == TokenKind.Arrow) return ParseAsyncSingleIdentifierArrow();
            AstNode? asyncArrow = TryParseAsyncParenArrow();
            if (asyncArrow is not null) return asyncArrow;
        }
        else if (Is(TokenKind.LeftParen))
        {
            AstNode? arrow = TryParseParenArrow(isAsync: false, []);
            if (arrow is not null) return arrow;
        }
        else if (CurrentIsName() && PeekAt(1).Kind == TokenKind.Arrow)
        {
            return ParseSingleIdentifierArrow(isAsync: false);
        }

        if (Is(TokenKind.KeywordYield))
        {
            Token yieldToken = Advance();
            bool isGenerator = Match(TokenKind.Star);
            AstNode? argument = CanStartExpression(Current) ? ParseAssignment(allowIn) : null;
            return new YieldExpressionNode(yieldToken, argument, isGenerator);
        }

        AstNode left = ParseConditional(allowIn);

        while (Is(TokenKind.KeywordAs) || Is(TokenKind.KeywordSatisfies))
        {
            Token op = Advance();
            TypeNode type = ParseType();
            left = new AsExpressionNode(left.Token, op.Kind, left, type);
        }

        if (AssignmentOperators.Contains(Current.Kind))
        {
            Token op = Advance();
            AstNode right = ParseAssignment(allowIn);
            return new AssignmentExpressionNode(left.Token, op.Kind, left, right);
        }
        return left;
    }

    private bool CanStartExpression(Token token) => token.Kind is not
        (TokenKind.Semicolon or TokenKind.Comma or TokenKind.RightParen or TokenKind.RightBracket
         or TokenKind.RightBrace or TokenKind.Colon or TokenKind.Question or TokenKind.Arrow
         or TokenKind.Assign or TokenKind.EndOfFile or TokenKind.KeywordCase
         or TokenKind.KeywordDefault or TokenKind.KeywordElse or TokenKind.KeywordIn
         or TokenKind.KeywordOf or TokenKind.KeywordInstanceOf);

    private AstNode ParseConditional(bool allowIn)
    {
        AstNode condition = ParseBinary(0, allowIn);
        if (!Match(TokenKind.Question)) return condition;
        AstNode consequent = ParseAssignment();
        Expect(TokenKind.Colon, "conditional expression");
        AstNode alternate = ParseAssignment(allowIn);
        return new ConditionalExpressionNode(condition.Token, condition, consequent, alternate);
    }

    private bool TryGetPrecedence(TokenKind kind, bool allowIn, out int precedence, out bool rightAssociative)
    {
        rightAssociative = false;
        switch (kind)
        {
            case TokenKind.NullCoalescing: precedence = 3; return true;
            case TokenKind.LogicOr: precedence = 4; return true;
            case TokenKind.LogicAnd: precedence = 5; return true;
            case TokenKind.BitOr: precedence = 6; return true;
            case TokenKind.BitXor: precedence = 7; return true;
            case TokenKind.BitAnd: precedence = 8; return true;
            case TokenKind.EqualsEquals or TokenKind.NotEquals or TokenKind.StrictEquals or TokenKind.StrictNotEquals:
                precedence = 9; return true;
            case TokenKind.LessThan or TokenKind.GreaterThan or TokenKind.LessThanOrEqual
                 or TokenKind.GreaterThanOrEqual or TokenKind.KeywordInstanceOf:
                precedence = 10; return true;
            case TokenKind.KeywordIn when allowIn: precedence = 10; return true;
            case TokenKind.ShiftLeft or TokenKind.ShiftRight or TokenKind.ShiftRightUnsigned:
                precedence = 11; return true;
            case TokenKind.Plus or TokenKind.Minus: precedence = 12; return true;
            case TokenKind.Star or TokenKind.Slash or TokenKind.Percent: precedence = 13; return true;
            case TokenKind.StarStar: precedence = 14; rightAssociative = true; return true;
            default: precedence = 0; return false;
        }
    }

    private AstNode ParseBinary(int minimumPrecedence, bool allowIn)
    {
        AstNode left = ParseUnary();
        while (TryGetPrecedence(Current.Kind, allowIn, out int precedence, out bool rightAssociative))
        {
            if (precedence < minimumPrecedence) break;
            Token op = Advance();
            AstNode right = ParseBinary(rightAssociative ? precedence : precedence + 1, allowIn);
            left = new BinaryExpressionNode(left.Token, op.Kind, left, right);
        }
        return left;
    }

    private AstNode ParseUnary()
    {
        Token token = Current;
        switch (Current.Kind)
        {
            case TokenKind.Not or TokenKind.BitNot or TokenKind.Plus or TokenKind.Minus
                 or TokenKind.KeywordTypeOf or TokenKind.KeywordVoid or TokenKind.KeywordDelete:
                Advance();
                return new UnaryExpressionNode(token, token.Kind, ParseUnary());
            case TokenKind.PlusPlus or TokenKind.MinusMinus:
                Advance();
                return new UpdateExpressionNode(token, token.Kind, ParseUnary(), isPrefix: true);
            case TokenKind.KeywordAwait:
                Advance();
                return new AwaitExpressionNode(token, ParseUnary());
            default:
                return ParseCallMemberChain();
        }
    }

    private AstNode ParseLeftHandSide() => ParseCallMemberChain();

    private AstNode ParseCallMemberChain()
    {
        AstNode expression = Is(TokenKind.KeywordNew) ? ParseNewExpression() : ParsePrimary();
        return ParseSuffixes(expression, allowCalls: true);
    }

    private List<TypeNode> _pendingTypeArguments = [];

    private AstNode ParseNewExpression()
    {
        Token token = Advance(); // new
        AstNode callee = ParsePrimary();
        callee = ParseSuffixes(callee, allowCalls: false);
        IReadOnlyList<TypeNode> typeArguments = _pendingTypeArguments.Count == 0 ? [] : [.. _pendingTypeArguments];
        _pendingTypeArguments.Clear();
        var arguments = Is(TokenKind.LeftParen) ? ParseArgumentList() : new List<AstNode>();
        var newNode = new NewExpressionNode(token, callee, arguments, typeArguments);
        return ParseSuffixes(newNode, allowCalls: true);
    }

    private AstNode ParseSuffixes(AstNode expression, bool allowCalls)
    {
        while (true)
        {
            if (Match(TokenKind.Dot))
            {
                Token nameToken = ParseKeyToken();
                expression = new MemberExpressionNode(expression.Token, expression, nameToken.Text, null, isComputed: false, isOptional: false);
                continue;
            }
            if (Match(TokenKind.QuestionDot))
            {
                if (Match(TokenKind.LeftBracket))
                {
                    AstNode index = ParseExpression(allowComma: true);
                    Expect(TokenKind.RightBracket, "optional computed member");
                    expression = new MemberExpressionNode(expression.Token, expression, null, index, isComputed: true, isOptional: true);
                }
                else if (Is(TokenKind.LeftParen))
                {
                    if (!allowCalls) break;
                    var args = ParseArgumentList();
                    expression = new CallExpressionNode(expression.Token, expression, args, [], isOptional: true);
                }
                else if (Is(TokenKind.TemplateHead) || Is(TokenKind.TemplateTail))
                {
                    var template = ParseTemplateLiteral();
                    expression = new TaggedTemplateExpressionNode(expression.Token, expression, template, [], isOptional: true);
                }
                else
                {
                    Token nameToken = ParseKeyToken();
                    expression = new MemberExpressionNode(expression.Token, expression, nameToken.Text, null, isComputed: false, isOptional: true);
                }
                continue;
            }
            if (Match(TokenKind.LeftBracket))
            {
                AstNode index = ParseExpression(allowComma: true);
                Expect(TokenKind.RightBracket, "computed member");
                expression = new MemberExpressionNode(expression.Token, expression, null, index, isComputed: true, isOptional: false);
                continue;
            }
            if (allowCalls && Is(TokenKind.LeftParen))
            {
                var args = ParseArgumentList();
                expression = new CallExpressionNode(expression.Token, expression, args, []);
                continue;
            }
            if (Is(TokenKind.TemplateHead) || Is(TokenKind.TemplateTail))
            {
                var template = ParseTemplateLiteral();
                expression = new TaggedTemplateExpressionNode(expression.Token, expression, template, [], isOptional: false);
                continue;
            }
            if (Is(TokenKind.LessThan) && TryParseGenericSuffix(expression, allowCalls, out AstNode? genericResult))
            {
                if (genericResult is null) break; // new-expression callee: type args recorded, '(' is new's
                expression = genericResult;
                continue;
            }
            if (Is(TokenKind.Not) && PeekAt(1).Kind != TokenKind.Assign)
            {
                // Postfix non-null assertion (TS). '!=' is a distinct token, never seen here.
                Token notToken = Advance();
                expression = new NonNullExpressionNode(expression.Token, expression);
                _ = notToken;
                continue;
            }
            if (Is(TokenKind.PlusPlus) || Is(TokenKind.MinusMinus))
            {
                Token op = Advance();
                expression = new UpdateExpressionNode(expression.Token, op.Kind, expression, isPrefix: false);
                continue;
            }
            break;
        }
        return expression;
    }

    private bool TryParseGenericSuffix(AstNode callee, bool allowCalls, out AstNode? result)
    {
        result = null;
        int save = _index;
        try
        {
            var typeArguments = ParseTypeArgumentList();
            if (Is(TokenKind.LeftParen))
            {
                if (!allowCalls)
                {
                    _pendingTypeArguments.Clear();
                    _pendingTypeArguments.AddRange(typeArguments);
                    return true; // result stays callee; caller (new) reads pending args and breaks via false-ish path below
                }
                var args = ParseArgumentList();
                result = new CallExpressionNode(callee.Token, callee, args, typeArguments);
                return true;
            }
            if (Is(TokenKind.TemplateHead) || Is(TokenKind.TemplateTail))
            {
                var template = ParseTemplateLiteral();
                result = new TaggedTemplateExpressionNode(callee.Token, callee, template, typeArguments, isOptional: false);
                return true;
            }
            _index = save;
            return false;
        }
        catch (ParseDiagnosticException)
        {
            _index = save;
            return false;
        }
    }

    private List<AstNode> ParseArgumentList()
    {
        Expect(TokenKind.LeftParen, "argument list");
        var arguments = new List<AstNode>();
        while (!Is(TokenKind.RightParen) && !Eof)
        {
            if (Is(TokenKind.Ellipsis))
            {
                Token spread = Advance();
                arguments.Add(new SpreadElementNode(spread, ParseAssignment()));
            }
            else arguments.Add(ParseAssignment());
            if (!Match(TokenKind.Comma)) break;
        }
        Expect(TokenKind.RightParen, "argument list");
        return arguments;
    }

    private AstNode ParsePrimary()
    {
        Token token = Current;
        switch (Current.Kind)
        {
            case TokenKind.KeywordAsync when PeekAt(1).Kind == TokenKind.KeywordFunction:
                return ParseFunctionExpression(isAsync: true);
            case TokenKind.KeywordFunction:
                return ParseFunctionExpression(isAsync: false);
            case TokenKind.KeywordClass:
                return ParseClassExpression();
            case TokenKind.KeywordImport when PeekAt(1).Kind == TokenKind.LeftParen:
            {
                Advance();
                Expect(TokenKind.LeftParen, "dynamic import");
                AstNode argument = ParseAssignment();
                Expect(TokenKind.RightParen, "dynamic import");
                return new ImportExpressionNode(token, argument);
            }
            case TokenKind.NumericLiteral:
                Advance();
                return new LiteralNode(token, LiteralKind.Numeric, token.Text);
            case TokenKind.StringLiteral:
                Advance();
                return new LiteralNode(token, LiteralKind.String, token.Text);
            case TokenKind.RegularExpressionLiteral:
                Advance();
                return new LiteralNode(token, LiteralKind.RegExp, token.Text);
            case TokenKind.KeywordTrue:
                Advance();
                return new LiteralNode(token, LiteralKind.True, token.Text);
            case TokenKind.KeywordFalse:
                Advance();
                return new LiteralNode(token, LiteralKind.False, token.Text);
            case TokenKind.KeywordNull:
                Advance();
                return new LiteralNode(token, LiteralKind.Null, token.Text);
            case TokenKind.TemplateHead or TokenKind.TemplateTail:
                return ParseTemplateLiteral();
            case TokenKind.KeywordThis:
                Advance();
                return new ThisNode(token);
            case TokenKind.KeywordSuper:
                Advance();
                return new SuperNode(token);
            case TokenKind.LeftParen:
            {
                Advance();
                AstNode inner = ParseExpression(allowComma: true);
                Expect(TokenKind.RightParen, "parenthesized expression");
                return inner;
            }
            case TokenKind.LeftBracket:
                return ParseArrayLiteral();
            case TokenKind.LeftBrace:
                return ParseObjectLiteral();
            case TokenKind.LessThan:
                return ParseJsxElementOrFragment();
            default:
                if (CurrentIsName()) return ParseName();
                throw new ParseDiagnosticException($"expected expression but found {Describe(Current)}", Current);
        }
    }

    private FunctionExpressionNode ParseFunctionExpression(bool isAsync)
    {
        Token token = Current;
        if (isAsync) Advance();
        Expect(TokenKind.KeywordFunction, "function expression");
        bool isGenerator = Match(TokenKind.Star);
        string? name = CurrentIsName() ? ParseName().Name : null;
        var typeParameters = Is(TokenKind.LessThan) ? ParseTypeParameters() : [];
        var parameters = ParseParameterList();
        TypeNode? returnType = null;
        if (Match(TokenKind.Colon)) returnType = ParseType();
        BlockNode body = ParseBlock();
        return new FunctionExpressionNode(token, name, parameters, returnType, body, isAsync, isGenerator, typeParameters);
    }

    private TemplateLiteralNode ParseTemplateLiteral()
    {
        Token token = Current;
        if (Is(TokenKind.TemplateTail))
        {
            Advance();
            return new TemplateLiteralNode(token, [token.Text], []);
        }

        var quasis = new List<string>();
        var expressions = new List<AstNode>();
        while (true)
        {
            // Current is TemplateHead (first) or TemplateMiddle (subsequent).
            Token segment = Advance();
            quasis.Add(segment.Text);
            expressions.Add(ParseAssignment());
            Expect(TokenKind.RightBrace, "template substitution");
            if (Is(TokenKind.TemplateTail))
            {
                quasis.Add(Advance().Text);
                break;
            }
            if (!Is(TokenKind.TemplateMiddle))
                throw new ParseDiagnosticException($"expected template continuation but found {Describe(Current)}", Current);
        }
        return new TemplateLiteralNode(token, quasis, expressions);
    }

    private ArrayLiteralNode ParseArrayLiteral()
    {
        Token open = Expect(TokenKind.LeftBracket, "array literal");
        var elements = new List<AstNode?>();
        while (!Is(TokenKind.RightBracket) && !Eof)
        {
            if (Is(TokenKind.Comma))
            {
                elements.Add(null);
                Advance();
                continue;
            }
            if (Is(TokenKind.Ellipsis))
            {
                Token spread = Advance();
                elements.Add(new SpreadElementNode(spread, ParseAssignment()));
            }
            else elements.Add(ParseAssignment());
            if (!Match(TokenKind.Comma)) break;
        }
        Expect(TokenKind.RightBracket, "array literal");
        return new ArrayLiteralNode(open, elements);
    }

    private ObjectLiteralNode ParseObjectLiteral()
    {
        Token open = Expect(TokenKind.LeftBrace, "object literal");
        var properties = new List<AstNode>();
        while (!Is(TokenKind.RightBrace) && !Eof)
        {
            properties.Add(ParseObjectProperty());
            if (!Match(TokenKind.Comma)) break;
        }
        Expect(TokenKind.RightBrace, "object literal");
        return new ObjectLiteralNode(open, properties);
    }

    private AstNode ParseObjectProperty()
    {
        if (Is(TokenKind.Ellipsis))
        {
            Token spread = Advance();
            return new SpreadElementNode(spread, ParseAssignment());
        }

        TokenKind? accessor = null;
        if ((Is(TokenKind.KeywordGet) || Is(TokenKind.KeywordSet))
            && (CurrentIsNameAt(1) || PeekAt(1).Kind is TokenKind.StringLiteral or TokenKind.LeftBracket or TokenKind.NumericLiteral))
            accessor = Advance().Kind;

        bool isAsync = false;
        if (accessor is null && Is(TokenKind.KeywordAsync)
            && (CurrentIsNameAt(1) || PeekAt(1).Kind is TokenKind.Star or TokenKind.StringLiteral or TokenKind.LeftBracket))
        {
            Advance();
            isAsync = true;
        }
        bool isGenerator = Match(TokenKind.Star);

        Token keyToken = Current;
        AstNode? computedName = null;
        string name;
        if (Match(TokenKind.LeftBracket))
        {
            computedName = ParseAssignment();
            Expect(TokenKind.RightBracket, "computed property name");
            name = computedName is IdentifierNode id ? id.Name : "";
        }
        else name = ParseKeyToken().Text;

        if (Is(TokenKind.LeftParen))
        {
            var parameters = ParseParameterList();
            TypeNode? returnType = null;
            if (Match(TokenKind.Colon)) returnType = ParseType();
            return new MethodPropertyNode(keyToken, name, computedName, parameters, returnType, ParseBlock(), accessor, isAsync, isGenerator);
        }

        if (accessor is not null || isAsync || isGenerator)
            throw new ParseDiagnosticException("expected method body after accessor/async/generator property name '('", Current);

        if (Match(TokenKind.Colon))
        {
            AstNode value = ParseAssignment();
            return new PropertyAssignmentNode(keyToken, KeyNode(keyToken, computedName), value, isComputed: computedName is not null);
        }
        if (Is(TokenKind.Comma) || Is(TokenKind.RightBrace))
            return new ShorthandPropertyNode(keyToken, name, new IdentifierNode(keyToken, name));
        throw new ParseDiagnosticException($"expected ':' or ',' in object literal but found {Describe(Current)}", Current);
    }

    private static AstNode KeyNode(Token keyToken, AstNode? computedName)
    {
        if (computedName is not null) return computedName;
        return keyToken.Kind switch
        {
            TokenKind.StringLiteral => new LiteralNode(keyToken, LiteralKind.String, keyToken.Text),
            TokenKind.NumericLiteral => new LiteralNode(keyToken, LiteralKind.Numeric, keyToken.Text),
            _ => new IdentifierNode(keyToken, keyToken.Text),
        };
    }

    private bool IsGenericArrowStart()
    {
        bool sawComma = false, sawName = false;
        for (int i = _index + 1; i < TokenCount; i++)
        {
            TokenKind kind = TokenAt(i).Kind;
            if (kind == TokenKind.Comma) { sawComma = true; continue; }
            if (kind == TokenKind.GreaterThan) return sawComma && sawName;
            if (kind == TokenKind.Identifier || kind.ToString().StartsWith("Keyword", StringComparison.Ordinal))
            {
                sawName = true;
                continue;
            }
            return false;
        }
        return false;
    }

    private AstNode ParseGenericArrow()
    {
        Token token = Current; // '<'
        var typeParameters = ParseTypeParameters();
        var parameters = ParseParameterList();
        TypeNode? returnType = null;
        if (Match(TokenKind.Colon)) returnType = ParseType();
        Expect(TokenKind.Arrow, "arrow function");
        AstNode body = Is(TokenKind.LeftBrace) ? ParseBlock() : ParseAssignment();
        return new ArrowFunctionExpressionNode(token, parameters, returnType, body, isAsync: false, typeParameters);
    }

    private AstNode ParseSingleIdentifierArrow(bool isAsync)
    {
        Token nameToken = Current;
        IdentifierNode name = ParseName();
        var parameter = new ParameterNode(nameToken, name, null, null, isOptional: false, isRest: false, [], []);
        Expect(TokenKind.Arrow, "arrow function");
        AstNode body = Is(TokenKind.LeftBrace) ? ParseBlock() : ParseAssignment();
        return new ArrowFunctionExpressionNode(nameToken, [parameter], null, body, isAsync, []);
    }

    private AstNode ParseAsyncSingleIdentifierArrow()
    {
        Token asyncToken = Advance();
        AstNode arrow = ParseSingleIdentifierArrow(isAsync: true);
        _ = asyncToken;
        return arrow;
    }

    private AstNode? TryParseParenArrow(bool isAsync, IReadOnlyList<TypeParameterNode> typeParameters)
    {
        int save = _index;
        try
        {
            return ParseParenArrowTail(Current, isAsync, typeParameters);
        }
        catch (ParseDiagnosticException)
        {
            _index = save;
            return null;
        }
    }

    private AstNode? TryParseAsyncParenArrow()
    {
        int save = _index;
        Token asyncToken = Current;
        Advance();
        try
        {
            return ParseParenArrowTail(asyncToken, isAsync: true, []);
        }
        catch (ParseDiagnosticException)
        {
            _index = save;
            return null;
        }
    }

    private AstNode ParseParenArrowTail(Token token, bool isAsync, IReadOnlyList<TypeParameterNode> typeParameters)
    {
        var parameters = ParseParameterList();
        TypeNode? returnType = null;
        if (Match(TokenKind.Colon)) returnType = ParseType();
        if (!Is(TokenKind.Arrow)) throw new ParseDiagnosticException("expected '=>' in arrow function", Current);
        Advance();
        AstNode body = Is(TokenKind.LeftBrace) ? ParseBlock() : ParseAssignment();
        return new ArrowFunctionExpressionNode(token, parameters, returnType, body, isAsync, typeParameters);
    }

    // ---------------- Types ----------------

    private bool IsGreaterThanAhead() => Current.Kind is
        TokenKind.GreaterThan or TokenKind.ShiftRight or TokenKind.ShiftRightUnsigned
        or TokenKind.GreaterThanOrEqual or TokenKind.ShiftRightAssign or TokenKind.ShiftRightUnsignedAssign;

    /// <summary>Consume one '&gt;', splitting a compound shift token (>>, >>>, >=…) if needed.
    /// Synthetic remainder tokens carry InternedId -1 (parser-split, not interned).</summary>
    private void ExpectGreaterThan(string context)
    {
        if (Is(TokenKind.GreaterThan)) { Advance(); return; }
        if (Current.Kind is TokenKind.ShiftRight or TokenKind.ShiftRightUnsigned
            or TokenKind.GreaterThanOrEqual or TokenKind.ShiftRightAssign or TokenKind.ShiftRightUnsignedAssign)
        {
            Token t = Current;
            string rest = t.Text[1..];
            TokenKind restKind = rest switch
            {
                ">" => TokenKind.GreaterThan,
                ">>" => TokenKind.ShiftRight,
                ">=" => TokenKind.GreaterThanOrEqual,
                ">>=" => TokenKind.ShiftRightAssign,
                _ => throw new ParseDiagnosticException($"expected '>' ({context}) but found {Describe(Current)}", Current),
            };
            _mutable ??= [.. _source];
            _mutable[_index] = new Token(TokenKind.GreaterThan, ">", -1, t.Start, t.Line, t.Column);
            _mutable.Insert(_index + 1, new Token(restKind, rest, -1, t.Start + 1, t.Line, t.Column + 1));
            Advance();
            return;
        }
        throw new ParseDiagnosticException($"expected '>' ({context}) but found {Describe(Current)}", Current);
    }

    private IReadOnlyList<TypeParameterNode> ParseTypeParameters() => ParseTypeParametersAfterOpen();

    private IReadOnlyList<TypeParameterNode> ParseTypeParametersAfterOpen()
    {
        Expect(TokenKind.LessThan, "type parameter list");
        var parameters = new List<TypeParameterNode>();
        while (!IsGreaterThanAhead() && !Eof)
        {
            Token nameToken = Current;
            string name = ParseName().Name;
            TypeNode? constraint = null;
            if (Match(TokenKind.KeywordExtends)) constraint = ParseType();
            TypeNode? defaultType = null;
            if (Match(TokenKind.Assign)) defaultType = ParseType();
            parameters.Add(new TypeParameterNode(nameToken, name, constraint, defaultType));
            if (!Match(TokenKind.Comma)) break;
        }
        ExpectGreaterThan("type parameter list");
        return parameters;
    }

    private IReadOnlyList<TypeNode> ParseTypeArgumentList()
    {
        Expect(TokenKind.LessThan, "type argument list");
        var types = new List<TypeNode>();
        do { types.Add(ParseType()); } while (Match(TokenKind.Comma));
        ExpectGreaterThan("type argument list");
        return types;
    }

    private TypeNode ParseType()
    {
        TypeNode type = ParseUnionType();
        if (Match(TokenKind.KeywordExtends))
        {
            TypeNode extendsType = ParseType();
            Expect(TokenKind.Question, "conditional type");
            TypeNode trueType = ParseType();
            Expect(TokenKind.Colon, "conditional type");
            TypeNode falseType = ParseType();
            return new ConditionalTypeNode(type.Token, type, extendsType, trueType, falseType);
        }
        return type;
    }

    private TypeNode ParseUnionType()
    {
        Match(TokenKind.BitOr); // leading '|'
        var first = ParseIntersectionType();
        if (!Is(TokenKind.BitOr)) return first;
        var types = new List<TypeNode> { first };
        while (Match(TokenKind.BitOr)) types.Add(ParseIntersectionType());
        return new UnionTypeNode(first.Token, types);
    }

    private TypeNode ParseIntersectionType()
    {
        var first = ParsePostfixType();
        if (!Is(TokenKind.BitAnd)) return first;
        var types = new List<TypeNode> { first };
        while (Match(TokenKind.BitAnd)) types.Add(ParsePostfixType());
        return new IntersectionTypeNode(first.Token, types);
    }

    private TypeNode ParsePostfixType()
    {
        TypeNode type = ParsePrimaryType();
        while (true)
        {
            if (Match(TokenKind.LeftBracket))
            {
                if (Match(TokenKind.RightBracket))
                {
                    type = new ArrayTypeNode(type.Token, type);
                }
                else
                {
                    TypeNode index = ParseType();
                    Expect(TokenKind.RightBracket, "indexed access type");
                    type = new IndexedAccessTypeNode(type.Token, type, index);
                }
                continue;
            }
            if (Match(TokenKind.Not))
            {
                type = new NonNullTypeNode(type.Token, type);
                continue;
            }
            break;
        }
        return type;
    }

    private TemplateLiteralTypeNode ParseTemplateLiteralType()
    {
        Token token = Current;
        if (Is(TokenKind.TemplateTail))
        {
            Advance();
            return new TemplateLiteralTypeNode(token, [token.Text], []);
        }

        var quasis = new List<string>();
        var types = new List<TypeNode>();
        while (true)
        {
            Token segment = Advance(); // TemplateHead / TemplateMiddle
            quasis.Add(segment.Text);
            types.Add(ParseType());
            Expect(TokenKind.RightBrace, "template literal type substitution");
            if (Is(TokenKind.TemplateTail))
            {
                quasis.Add(Advance().Text);
                break;
            }
            if (!Is(TokenKind.TemplateMiddle))
                throw new ParseDiagnosticException($"expected template continuation but found {Describe(Current)}", Current);
        }
        return new TemplateLiteralTypeNode(token, quasis, types);
    }

    private static bool IsPrimitiveTypeKeyword(TokenKind kind) => kind is
        TokenKind.KeywordString or TokenKind.KeywordNumber or TokenKind.KeywordBoolean
        or TokenKind.KeywordAny or TokenKind.KeywordUnknown or TokenKind.KeywordNever
        or TokenKind.KeywordVoid or TokenKind.KeywordObject or TokenKind.KeywordSymbol
        or TokenKind.KeywordBigInt;

    /// <summary>Parameter list in a function <em>type</em>: a bare primitive keyword
    /// (e.g. the boolean in <c>(boolean) =&gt; void</c>) is that parameter's type.</summary>
    private List<ParameterNode> ParseFunctionTypeParameterList()
    {
        Expect(TokenKind.LeftParen, "function type parameter list");
        var parameters = new List<ParameterNode>();
        while (!Is(TokenKind.RightParen) && !Eof)
        {
            bool isRest = Match(TokenKind.Ellipsis);
            AstNode name = ParseBindingPattern();
            bool isOptional = Match(TokenKind.Question);
            TypeNode? type = null;
            if (Match(TokenKind.Colon)) type = ParseType();
            else if (name is IdentifierNode { Token.Kind: var kind } && IsPrimitiveTypeKeyword(kind))
                type = new PrimitiveTypeNode(name.Token);
            AstNode? initializer = null;
            if (Match(TokenKind.Assign)) initializer = ParseAssignment();
            parameters.Add(new ParameterNode(name.Token, name, type, initializer, isOptional, isRest, [], []));
            if (!Match(TokenKind.Comma)) break;
        }
        Expect(TokenKind.RightParen, "function type parameter list");
        return parameters;
    }

    private TypeNode ParsePrimaryType()
    {
        Token token = Current;
        switch (Current.Kind)
        {
            case TokenKind.LeftParen:
            {
                int save = _index;
                try
                {
                    var parameters = ParseFunctionTypeParameterList();
                    if (!Is(TokenKind.Colon) && !Is(TokenKind.Arrow)) throw new ParseDiagnosticException("not a function type", Current);
                    Advance(); // ':' (signature-style) or '=>' (function-type style)
                    TypeNode returnType = ParseType();
                    return new FunctionTypeNode(token, parameters, returnType, []);
                }
                catch (ParseDiagnosticException)
                {
                    _index = save;
                }
                Advance(); // '('
                TypeNode inner = ParseType();
                Expect(TokenKind.RightParen, "parenthesized type");
                return inner;
            }
            case TokenKind.LessThan:
            {
                var typeParameters = ParseTypeParameters();
                var parameters = ParseFunctionTypeParameterList();
                if (!Match(TokenKind.Colon) && !Match(TokenKind.Arrow))
                    throw new ParseDiagnosticException($"expected '=>' in function type but found {Describe(Current)}", Current);
                return new FunctionTypeNode(token, parameters, ParseType(), typeParameters);
            }
            case TokenKind.LeftBracket:
            {
                Advance();
                var elements = new List<TypeNode>();
                while (!Is(TokenKind.RightBracket) && !Eof)
                {
                    TypeNode element;
                    if (Is(TokenKind.Ellipsis))
                    {
                        Token rest = Advance();
                        element = new RestTypeNode(rest, ParseType());
                    }
                    else
                    {
                        element = ParseType();
                        if (Match(TokenKind.Question)) element = new OptionalTypeNode(element.Token, element);
                    }
                    elements.Add(element);
                    if (!Match(TokenKind.Comma)) break;
                }
                Expect(TokenKind.RightBracket, "tuple type");
                return new TupleTypeNode(token, elements);
            }
            case TokenKind.LeftBrace:
            {
                Advance();
                var members = ParseObjectTypeMembers();
                Expect(TokenKind.RightBrace, "object type");
                return new ObjectTypeNode(token, members);
            }
            case TokenKind.TemplateHead or TokenKind.TemplateTail:
                return ParseTemplateLiteralType();
            case TokenKind.KeywordKeyOf or TokenKind.KeywordInfer or TokenKind.KeywordUnique:
            {
                Advance();
                return new OperatorTypeNode(token, token.Kind, ParsePostfixType());
            }
            case TokenKind.KeywordReadonly:
            {
                Advance();
                return new OperatorTypeNode(token, token.Kind, ParsePrimaryType());
            }
            case TokenKind.KeywordTypeOf:
            {
                Advance();
                string name = ParseQualifiedName();
                var typeArguments = Is(TokenKind.LessThan) ? ParseTypeArgumentList() : [];
                return new TypeQueryNode(token, name, typeArguments);
            }
            case TokenKind.KeywordString or TokenKind.KeywordNumber or TokenKind.KeywordBoolean
                 or TokenKind.KeywordAny or TokenKind.KeywordUnknown or TokenKind.KeywordNever
                 or TokenKind.KeywordVoid or TokenKind.KeywordObject or TokenKind.KeywordSymbol
                 or TokenKind.KeywordBigInt:
                Advance();
                return new PrimitiveTypeNode(token);
            case TokenKind.KeywordNull or TokenKind.KeywordUndefined or TokenKind.KeywordTrue or TokenKind.KeywordFalse:
            {
                Advance();
                var literalKind = token.Kind switch
                {
                    TokenKind.KeywordTrue => LiteralKind.True,
                    TokenKind.KeywordFalse => LiteralKind.False,
                    _ => LiteralKind.Null,
                };
                return new LiteralTypeNode(token, new LiteralNode(token, literalKind, token.Text));
            }
            case TokenKind.StringLiteral:
                Advance();
                return new LiteralTypeNode(token, new LiteralNode(token, LiteralKind.String, token.Text));
            case TokenKind.NumericLiteral:
                Advance();
                return new LiteralTypeNode(token, new LiteralNode(token, LiteralKind.Numeric, token.Text));
            case TokenKind.Minus when PeekAt(1).Kind == TokenKind.NumericLiteral:
            {
                Advance();
                Token number = Advance();
                var synthetic = new Token(number.Kind, "-" + number.Text, -1, token.Start, token.Line, token.Column);
                return new LiteralTypeNode(token, new LiteralNode(synthetic, LiteralKind.Numeric, synthetic.Text));
            }
            default:
                if (CurrentIsName(allowReservedKeywords: true))
                {
                    string name = ParseQualifiedName();
                    var typeArguments = Is(TokenKind.LessThan) ? ParseTypeArgumentList() : [];
                    return new TypeReferenceNode(token, name, typeArguments);
                }
                throw new ParseDiagnosticException($"expected type but found {Describe(Current)}", Current);
        }
    }

    // ---------------- JSX ----------------

    private AstNode ParseJsxElementOrFragment()
    {
        Token open = Expect(TokenKind.LessThan, "JSX element");

        if (Match(TokenKind.GreaterThan))
        {
            var fragmentChildren = ParseJsxChildren(expectedTagName: null);
            return new JsxFragmentNode(open, fragmentChildren);
        }

        Token nameToken = ParseKeyToken();
        string tagName = nameToken.Text;
        var attributes = new List<AstNode>();
        bool isSelfClosing = false;

        while (true)
        {
            if (Eof) throw new ParseDiagnosticException($"unterminated JSX element <{tagName}>", Current);
            if (Is(TokenKind.Slash) && PeekAt(1).Kind == TokenKind.GreaterThan)
            {
                Advance();
                Advance();
                isSelfClosing = true;
                break;
            }
            if (Match(TokenKind.GreaterThan)) break;

            if (Is(TokenKind.LeftBrace))
            {
                Token brace = Advance();
                Match(TokenKind.Ellipsis);
                AstNode spreadExpression = ParseAssignment();
                Expect(TokenKind.RightBrace, "JSX spread attribute");
                attributes.Add(new JsxSpreadAttributeNode(brace, spreadExpression));
                continue;
            }

            Token attrToken = ParseKeyToken();
            AstNode? value = null;
            if (Match(TokenKind.Assign))
            {
                if (Is(TokenKind.StringLiteral))
                {
                    Token lit = Advance();
                    value = new LiteralNode(lit, LiteralKind.String, lit.Text);
                }
                else if (Is(TokenKind.LeftBrace))
                {
                    value = ParseJsxExpressionContainer();
                }
                else throw new ParseDiagnosticException($"expected JSX attribute value but found {Describe(Current)}", Current);
            }
            attributes.Add(new JsxAttributeNode(attrToken, attrToken.Text, value));
        }

        IReadOnlyList<AstNode> children = isSelfClosing ? [] : ParseJsxChildren(tagName);
        return new JsxElementNode(open, nameToken, tagName, attributes, children, isSelfClosing);
    }

    private JsxExpressionContainerNode ParseJsxExpressionContainer()
    {
        Token open = Expect(TokenKind.LeftBrace, "JSX expression container");
        AstNode? expression = Is(TokenKind.RightBrace) ? null : ParseExpression(allowComma: true);
        Expect(TokenKind.RightBrace, "JSX expression container");
        return new JsxExpressionContainerNode(open, expression);
    }

    private List<AstNode> ParseJsxChildren(string? expectedTagName)
    {
        var children = new List<AstNode>();
        while (true)
        {
            if (Eof)
                throw new ParseDiagnosticException(
                    expectedTagName is null ? "unterminated JSX fragment" : $"unterminated JSX element <{expectedTagName}>",
                    Current);
            if (Is(TokenKind.JsxText))
            {
                Token text = Advance();
                children.Add(new JsxTextNode(text, text.Text));
                continue;
            }
            if (Is(TokenKind.LeftBrace))
            {
                children.Add(ParseJsxExpressionContainer());
                continue;
            }
            if (Is(TokenKind.LessThan))
            {
                if (PeekAt(1).Kind == TokenKind.Slash)
                {
                    Advance(); // '<'
                    Advance(); // '/'
                    if (Match(TokenKind.GreaterThan))
                    {
                        if (expectedTagName is not null)
                            throw new ParseDiagnosticException($"expected closing tag </{expectedTagName}> but found </>", Previous);
                        return children;
                    }
                    Token closingName = ParseKeyToken();
                    if (expectedTagName is null)
                        throw new ParseDiagnosticException($"unexpected closing tag </{closingName.Text}>", closingName);
                    if (closingName.Text != expectedTagName)
                        throw new ParseDiagnosticException($"expected closing tag </{expectedTagName}> but found </{closingName.Text}>", closingName);
                    Expect(TokenKind.GreaterThan, "JSX closing tag");
                    return children;
                }
                children.Add(ParseJsxElementOrFragment());
                continue;
            }
            throw new ParseDiagnosticException($"unexpected token in JSX children: {Describe(Current)}", Current);
        }
    }
}
