using System.Text.RegularExpressions;

namespace TypeScriptRuntime.Tokenisation;

/// <summary>How a token kind is produced by the scanner.</summary>
public enum TokenDefinitionShape
{
    /// <summary>Matched by exact word text (keywords).</summary>
    Keyword,
    /// <summary>Matched by exact literal text, longest first (punctuators/operators).</summary>
    Punctuator,
    /// <summary>Produced by a built-in scanner mode (identifiers, literals, templates, JSX text, EOF).</summary>
    BuiltIn,
    /// <summary>Matched by a caller-supplied regular expression, anchored at the scan position.</summary>
    Pattern,
}

/// <summary>One declarative token definition in a <see cref="TokenRegistry"/>.</summary>
public sealed record TokenDefinition(
    TokenKind Kind,
    TokenDefinitionShape Shape,
    string? Literal = null,
    Regex? Pattern = null,
    string? Name = null);

/// <summary>
/// Declarative registry of token definitions consumed by <see cref="Tokeniser"/>
/// (TR-003). <see cref="CreateDefault"/> enumerates every supported
/// <see cref="TokenKind"/> exactly once; callers may additionally register
/// keyword aliases, punctuator literals, or regex patterns at runtime and the
/// scanner will honour them without any scanner-code change. Owns definitions
/// only — not scanning mechanics (TR-001) or ID interning (TR-002).
/// </summary>
public sealed class TokenRegistry
{
    private static readonly TimeSpan PatternTimeout = TimeSpan.FromSeconds(1);

    private readonly List<TokenDefinition> _definitions = [];
    private readonly Dictionary<string, TokenKind> _keywords = new(StringComparer.Ordinal);
    private readonly List<(string Text, TokenKind Kind)> _punctuators = []; // kept longest-first
    private readonly List<TokenDefinition> _patterns = []; // registration order

    /// <summary>All definitions, in registration order.</summary>
    public IReadOnlyList<TokenDefinition> Definitions => _definitions.AsReadOnly();

    /// <summary>A registry containing only definitions added after construction.</summary>
    public TokenRegistry()
    {
    }

    /// <summary>The default declarative registry: every supported token kind, exactly once.</summary>
    public static TokenRegistry CreateDefault()
    {
        var registry = new TokenRegistry();

        foreach (var (word, kind) in DefaultKeywords) registry.RegisterKeyword(word, kind);
        foreach (var (text, kind) in DefaultPunctuators) registry.RegisterPunctuator(text, kind);
        foreach (var kind in BuiltInKinds)
            registry._definitions.Add(new TokenDefinition(kind, TokenDefinitionShape.BuiltIn));

        return registry;
    }

    /// <summary>Register (or replace) a keyword word definition.</summary>
    public void RegisterKeyword(string word, TokenKind kind)
    {
        ArgumentException.ThrowIfNullOrEmpty(word);
        _definitions.RemoveAll(d => d.Shape == TokenDefinitionShape.Keyword && d.Literal == word);
        _keywords[word] = kind;
        _definitions.Add(new TokenDefinition(kind, TokenDefinitionShape.Keyword, Literal: word));
    }

    /// <summary>Register (or replace) a punctuator literal definition.</summary>
    public void RegisterPunctuator(string text, TokenKind kind)
    {
        ArgumentException.ThrowIfNullOrEmpty(text);
        _definitions.RemoveAll(d => d.Shape == TokenDefinitionShape.Punctuator && d.Literal == text);
        _punctuators.RemoveAll(p => p.Text == text);
        _punctuators.Add((text, kind));
        _punctuators.Sort((a, b) => b.Text.Length.CompareTo(a.Text.Length)); // longest first; LINQ-free stable enough for distinct literals
        _definitions.Add(new TokenDefinition(kind, TokenDefinitionShape.Punctuator, Literal: text));
    }

    /// <summary>Register a regex pattern definition, matched anchored at the scan position
    /// in registration order before built-in identifier/literal scanning.</summary>
    public void RegisterPattern(string name, TokenKind kind, string regexPattern)
    {
        ArgumentException.ThrowIfNullOrEmpty(name);
        ArgumentException.ThrowIfNullOrEmpty(regexPattern);
        var definition = new TokenDefinition(
            kind, TokenDefinitionShape.Pattern,
            Pattern: new Regex(regexPattern, RegexOptions.None, PatternTimeout),
            Name: name);
        _definitions.Add(definition);
        _patterns.Add(definition);
    }

    internal bool TryGetKeyword(string text, out TokenKind kind) => TryGetKeyword(text.AsSpan(), out kind);

    internal bool TryGetKeyword(ReadOnlySpan<char> text, out TokenKind kind) =>
        _keywords.GetAlternateLookup<ReadOnlySpan<char>>().TryGetValue(text, out kind);

    internal bool TryMatchPunctuator(ReadOnlySpan<char> remaining, out TokenKind kind, out int length)
    {
        foreach (var (text, candidate) in _punctuators)
        {
            if (remaining.StartsWith(text.AsSpan()))
            {
                kind = candidate;
                length = text.Length;
                return true;
            }
        }
        kind = default;
        length = 0;
        return false;
    }

    internal bool TryMatchPattern(string source, int position, out TokenKind kind, out int length)
    {
        foreach (var definition in _patterns)
        {
            Match match = definition.Pattern!.Match(source, position);
            if (match.Success && match.Index == position && match.Length > 0)
            {
                kind = definition.Kind;
                length = match.Length;
                return true;
            }
        }
        kind = default;
        length = 0;
        return false;
    }

    private static readonly TokenKind[] BuiltInKinds =
    [
        TokenKind.EndOfFile, TokenKind.Identifier, TokenKind.NumericLiteral, TokenKind.StringLiteral,
        TokenKind.TemplateHead, TokenKind.TemplateMiddle, TokenKind.TemplateTail,
        TokenKind.RegularExpressionLiteral, TokenKind.JsxText,
    ];

    private static readonly (string Word, TokenKind Kind)[] DefaultKeywords =
    [
        ("break", TokenKind.KeywordBreak), ("case", TokenKind.KeywordCase),
        ("catch", TokenKind.KeywordCatch), ("class", TokenKind.KeywordClass),
        ("const", TokenKind.KeywordConst), ("continue", TokenKind.KeywordContinue),
        ("debugger", TokenKind.KeywordDebugger), ("default", TokenKind.KeywordDefault),
        ("delete", TokenKind.KeywordDelete), ("do", TokenKind.KeywordDo),
        ("else", TokenKind.KeywordElse), ("export", TokenKind.KeywordExport),
        ("extends", TokenKind.KeywordExtends), ("false", TokenKind.KeywordFalse),
        ("finally", TokenKind.KeywordFinally), ("for", TokenKind.KeywordFor),
        ("function", TokenKind.KeywordFunction), ("if", TokenKind.KeywordIf),
        ("import", TokenKind.KeywordImport), ("in", TokenKind.KeywordIn),
        ("instanceof", TokenKind.KeywordInstanceOf), ("new", TokenKind.KeywordNew),
        ("null", TokenKind.KeywordNull), ("return", TokenKind.KeywordReturn),
        ("super", TokenKind.KeywordSuper), ("switch", TokenKind.KeywordSwitch),
        ("this", TokenKind.KeywordThis), ("throw", TokenKind.KeywordThrow),
        ("true", TokenKind.KeywordTrue), ("try", TokenKind.KeywordTry),
        ("typeof", TokenKind.KeywordTypeOf), ("var", TokenKind.KeywordVar),
        ("void", TokenKind.KeywordVoid), ("while", TokenKind.KeywordWhile),
        ("with", TokenKind.KeywordWith), ("let", TokenKind.KeywordLet),
        ("static", TokenKind.KeywordStatic), ("yield", TokenKind.KeywordYield),
        ("await", TokenKind.KeywordAwait), ("abstract", TokenKind.KeywordAbstract),
        ("as", TokenKind.KeywordAs), ("asserts", TokenKind.KeywordAsserts),
        ("declare", TokenKind.KeywordDeclare), ("enum", TokenKind.KeywordEnum),
        ("from", TokenKind.KeywordFrom), ("implements", TokenKind.KeywordImplements),
        ("infer", TokenKind.KeywordInfer), ("interface", TokenKind.KeywordInterface),
        ("is", TokenKind.KeywordIs), ("keyof", TokenKind.KeywordKeyOf),
        ("namespace", TokenKind.KeywordNamespace), ("package", TokenKind.KeywordPackage),
        ("private", TokenKind.KeywordPrivate), ("protected", TokenKind.KeywordProtected),
        ("public", TokenKind.KeywordPublic), ("readonly", TokenKind.KeywordReadonly),
        ("satisfies", TokenKind.KeywordSatisfies), ("type", TokenKind.KeywordType),
        ("async", TokenKind.KeywordAsync), ("of", TokenKind.KeywordOf),
        ("get", TokenKind.KeywordGet), ("set", TokenKind.KeywordSet),
        ("constructor", TokenKind.KeywordConstructor), ("override", TokenKind.KeywordOverride),
        ("out", TokenKind.KeywordOut), ("accessor", TokenKind.KeywordAccessor),
        ("assert", TokenKind.KeywordAssert), ("intrinsic", TokenKind.KeywordIntrinsic),
        ("any", TokenKind.KeywordAny), ("unknown", TokenKind.KeywordUnknown),
        ("never", TokenKind.KeywordNever), ("string", TokenKind.KeywordString),
        ("number", TokenKind.KeywordNumber), ("boolean", TokenKind.KeywordBoolean),
        ("object", TokenKind.KeywordObject), ("symbol", TokenKind.KeywordSymbol),
        ("bigint", TokenKind.KeywordBigInt), ("undefined", TokenKind.KeywordUndefined),
        ("unique", TokenKind.KeywordUnique), ("global", TokenKind.KeywordGlobal),
        ("module", TokenKind.KeywordModule), ("require", TokenKind.KeywordRequire),
    ];

    private static readonly (string Text, TokenKind Kind)[] DefaultPunctuators =
    [
        ("{", TokenKind.LeftBrace), ("}", TokenKind.RightBrace),
        ("(", TokenKind.LeftParen), (")", TokenKind.RightParen),
        ("[", TokenKind.LeftBracket), ("]", TokenKind.RightBracket),
        (".", TokenKind.Dot), ("...", TokenKind.Ellipsis),
        (";", TokenKind.Semicolon), (",", TokenKind.Comma),
        ("<", TokenKind.LessThan), (">", TokenKind.GreaterThan),
        ("<=", TokenKind.LessThanOrEqual), (">=", TokenKind.GreaterThanOrEqual),
        ("<<", TokenKind.ShiftLeft), (">>", TokenKind.ShiftRight),
        (">>>", TokenKind.ShiftRightUnsigned),
        ("==", TokenKind.EqualsEquals), ("!=", TokenKind.NotEquals),
        ("===", TokenKind.StrictEquals), ("!==", TokenKind.StrictNotEquals),
        ("+", TokenKind.Plus), ("-", TokenKind.Minus),
        ("*", TokenKind.Star), ("/", TokenKind.Slash), ("%", TokenKind.Percent),
        ("**", TokenKind.StarStar), ("++", TokenKind.PlusPlus), ("--", TokenKind.MinusMinus),
        ("&", TokenKind.BitAnd), ("|", TokenKind.BitOr), ("^", TokenKind.BitXor),
        ("!", TokenKind.Not), ("~", TokenKind.BitNot),
        ("&&", TokenKind.LogicAnd), ("||", TokenKind.LogicOr),
        ("??", TokenKind.NullCoalescing), ("?", TokenKind.Question), (":", TokenKind.Colon),
        ("=", TokenKind.Assign), ("+=", TokenKind.PlusAssign), ("-=", TokenKind.MinusAssign),
        ("*=", TokenKind.StarAssign), ("/=", TokenKind.SlashAssign), ("%=", TokenKind.PercentAssign),
        ("**=", TokenKind.StarStarAssign), ("<<=", TokenKind.ShiftLeftAssign),
        (">>=", TokenKind.ShiftRightAssign), (">>>=", TokenKind.ShiftRightUnsignedAssign),
        ("&=", TokenKind.BitAndAssign), ("|=", TokenKind.BitOrAssign), ("^=", TokenKind.BitXorAssign),
        ("&&=", TokenKind.LogicAndAssign), ("||=", TokenKind.LogicOrAssign),
        ("??=", TokenKind.NullCoalescingAssign), ("=>", TokenKind.Arrow),
        ("?.", TokenKind.QuestionDot), ("@", TokenKind.At),
    ];
}
