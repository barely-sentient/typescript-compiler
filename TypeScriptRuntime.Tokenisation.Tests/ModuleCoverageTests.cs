using Specman.Testing;
using TypeScriptRuntime.Tokenisation;

namespace TypeScriptRuntime.Tokenisation.Tests;

/// <summary>Systematic module coverage for TR-001/TR-002: every keyword word,
/// every punctuator/operator kind, token source-partition invariants, and
/// interner distinctness over empty/Unicode texts.</summary>
public class ModuleCoverageTests
{
    [Fact]
    [SpecificationTest("TR-001-A")]
    public void EveryKeywordWordTokenisesToItsKeywordKind()
    {
        (string Word, TokenKind Kind)[] keywords =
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

        // The sweep is complete only if it covers every Keyword* enum member.
        int keywordKindCount = Enum.GetValues<TokenKind>().Count(k => k.ToString().StartsWith("Keyword", StringComparison.Ordinal));
        Assert.Equal(keywordKindCount, keywords.Length);
        Assert.Equal(keywordKindCount, keywords.Select(k => k.Kind).Distinct().Count());

        foreach (var (word, expected) in keywords)
        {
            var tokens = Tokeniser.Tokenise(word);
            Assert.True(
                tokens.Count == 2 && tokens[0].Kind == expected && tokens[0].Text == word && tokens[1].Kind == TokenKind.EndOfFile,
                $"keyword '{word}': expected single {expected} + EndOfFile, got [{string.Join(", ", tokens.Select(t => t.Kind))}]");
        }
    }

    [Fact]
    [SpecificationTest("TR-001-A")]
    public void EveryPunctuatorAndOperatorTokenisesToItsKind()
    {
        (string Text, TokenKind Kind)[] punctuators =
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

        Assert.Equal(punctuators.Length, punctuators.Select(p => p.Kind).Distinct().Count());

        foreach (var (text, expected) in punctuators)
        {
            Token token = text == "@"
                ? Tokeniser.Tokenise("@dec")[0]
                : Tokeniser.Tokenise($"a {text} b")[1];
            Assert.True(
                token.Kind == expected && token.Text == text,
                $"punctuator '{text}': expected {expected} with text '{text}', got {token.Kind} with text '{token.Text}'");
        }
    }

    [Fact]
    [SpecificationTest("TR-001-A")]
    public void TokensPartitionSourceWithExactTextsAndPositions()
    {
        string[] sources =
        [
            "const s = `a ${b} c`; // comment\nlet r = /x[/]y/g;",
            "const el = <div className=\"x\">Hi {name}</div>;",
            "interface P { x: number } function f<T>(v: T) { return v; }",
            "class C { #v = 1; private m(): number { return this.#v; } }",
        ];

        foreach (string source in sources)
        {
            var tokens = Tokeniser.Tokenise(source);
            Assert.Equal(TokenKind.EndOfFile, tokens[^1].Kind);
            Assert.Equal(source.Length, tokens[^1].Start);

            int previousEnd = 0;
            foreach (var token in tokens.Take(tokens.Count - 1))
            {
                Assert.True(token.Start >= previousEnd, $"token '{token.Text}' overlaps previous token in: {source}");
                Assert.Equal(token.Text, source[token.Start..token.End]);
                Assert.True(token.Line >= 1 && token.Column >= 1, $"token '{token.Text}' has non-positive position in: {source}");
                previousEnd = token.End;
            }
        }
    }

    [Fact]
    [SpecificationTest("TR-001-A")]
    public void EmptyAndWhitespaceOnlySourcesYieldSingleEndOfFile()
    {
        var empty = Tokeniser.Tokenise("");
        Assert.Single(empty);
        Assert.Equal(TokenKind.EndOfFile, empty[0].Kind);
        Assert.Equal("", empty[0].Text);
        Assert.Equal(0, empty[0].Start);

        var whitespace = Tokeniser.Tokenise(" \t\n");
        Assert.Single(whitespace);
        Assert.Equal(TokenKind.EndOfFile, whitespace[0].Kind);
        Assert.Equal(3, whitespace[0].Start);
        Assert.Equal(2, whitespace[0].Line);
    }

    [Fact]
    [SpecificationTest("TR-002-B")]
    public void InternerDistinguishesEmptyWhitespaceAndUnicodeForms()
    {
        var interner = new TokenInterner();

        Assert.NotEqual(interner.Intern(""), interner.Intern(" "));
        Assert.NotEqual(interner.Intern("caf\u00E9"), interner.Intern("cafe\u0301")); // composed vs decomposed
        Assert.Equal(interner.Intern("caf\u00E9"), interner.Intern("caf\u00E9"));
        Assert.Equal(4, interner.Count); // "", " ", composed, decomposed
    }
}
