using Specman.Testing;
using TypeScriptRuntime.Tokenisation;

namespace TypeScriptRuntime.Tokenisation.Tests;

public class RegistryTests
{
    [Fact]
    [SpecificationTest("TR-003-A")]
    public void DefaultRegistryEnumeratesEveryTokenKindExactlyOnce()
    {
        var registry = TokenRegistry.CreateDefault();
        var definedKinds = registry.Definitions.Select(d => d.Kind).ToArray();
        var enumKinds = Enum.GetValues<TokenKind>();

        Assert.Equal(enumKinds.Length, definedKinds.Length);
        Assert.Equal(enumKinds.Length, definedKinds.Distinct().Count());
        Assert.Equal(
            enumKinds.OrderBy(k => (int)k).ToArray(),
            definedKinds.OrderBy(k => (int)k).ToArray());
    }

    [Fact]
    [SpecificationTest("TR-003-A")]
    public void DefaultRegistryCoversEveryKeywordAndPunctuatorKind()
    {
        var registry = TokenRegistry.CreateDefault();
        var enumKinds = Enum.GetValues<TokenKind>();

        var keywordKinds = enumKinds.Where(k => k.ToString().StartsWith("Keyword", StringComparison.Ordinal)).ToHashSet();
        var builtInKinds = new HashSet<TokenKind>
        {
            TokenKind.EndOfFile, TokenKind.Identifier, TokenKind.NumericLiteral, TokenKind.StringLiteral,
            TokenKind.TemplateHead, TokenKind.TemplateMiddle, TokenKind.TemplateTail,
            TokenKind.RegularExpressionLiteral, TokenKind.JsxText,
        };
        var punctuatorKinds = enumKinds.Where(k => !keywordKinds.Contains(k) && !builtInKinds.Contains(k)).ToHashSet();

        var definedKeywordKinds = registry.Definitions
            .Where(d => d.Shape == TokenDefinitionShape.Keyword).Select(d => d.Kind).ToHashSet();
        var definedPunctuatorKinds = registry.Definitions
            .Where(d => d.Shape == TokenDefinitionShape.Punctuator).Select(d => d.Kind).ToHashSet();
        var definedBuiltInKinds = registry.Definitions
            .Where(d => d.Shape == TokenDefinitionShape.BuiltIn).Select(d => d.Kind).ToHashSet();

        Assert.Equal(keywordKinds, definedKeywordKinds);
        Assert.Equal(punctuatorKinds, definedPunctuatorKinds);
        Assert.Equal(builtInKinds, definedBuiltInKinds);
        // Every keyword/punctuator definition carries its literal word/text.
        Assert.All(registry.Definitions.Where(d => d.Shape is TokenDefinitionShape.Keyword or TokenDefinitionShape.Punctuator),
            d => Assert.False(string.IsNullOrEmpty(d.Literal), $"definition for {d.Kind} has no literal"));
    }

    [Fact]
    [SpecificationTest("TR-003-B")]
    public void RegisteringKeywordAliasEnablesTokenisationWithoutScannerChanges()
    {
        // Contrast: the default registry knows no "fn" keyword.
        Assert.Equal(TokenKind.Identifier, Tokeniser.Tokenise("fn")[0].Kind);

        var registry = TokenRegistry.CreateDefault();
        registry.RegisterKeyword("fn", TokenKind.KeywordFunction);

        var kinds = Tokeniser.Tokenise("fn f() { return 1; }", registry)
            .Select(t => t.Kind).ToArray();
        Assert.Equal(
            [TokenKind.KeywordFunction, TokenKind.Identifier, TokenKind.LeftParen, TokenKind.RightParen,
             TokenKind.LeftBrace, TokenKind.KeywordReturn, TokenKind.NumericLiteral, TokenKind.Semicolon,
             TokenKind.RightBrace, TokenKind.EndOfFile],
            kinds);
    }

    [Fact]
    [SpecificationTest("TR-003-B")]
    public void RegisteringPunctuatorPatternEnablesTokenisationWithoutScannerChanges()
    {
        Assert.Equal(
            [TokenKind.Identifier, TokenKind.BitNot, TokenKind.BitNot, TokenKind.GreaterThan, TokenKind.Identifier, TokenKind.EndOfFile],
            Tokeniser.Tokenise("a ~~> b").Select(t => t.Kind).ToArray());

        var registry = TokenRegistry.CreateDefault();
        registry.RegisterPunctuator("~~>", TokenKind.Arrow);

        var tokens = Tokeniser.Tokenise("a ~~> b", registry);
        Assert.Equal(
            [TokenKind.Identifier, TokenKind.Arrow, TokenKind.Identifier, TokenKind.EndOfFile],
            tokens.Select(t => t.Kind).ToArray());
        Assert.Equal("~~>", tokens[1].Text);
    }

    [Fact]
    [SpecificationTest("TR-003-B")]
    public void RegisteringRegexPatternEnablesTokenisationWithoutScannerChanges()
    {
        // Contrast: default registry reads "#FF00AA" as a private identifier name.
        var defaultToken = Tokeniser.Tokenise("let c = #FF00AA;")[3];
        Assert.Equal(TokenKind.Identifier, defaultToken.Kind);
        Assert.Equal("#FF00AA", defaultToken.Text);

        var registry = TokenRegistry.CreateDefault();
        registry.RegisterPattern("hex-colour", TokenKind.NumericLiteral, "#[0-9A-Fa-f]{6}");

        var tokens = Tokeniser.Tokenise("let c = #FF00AA;", registry);
        Assert.Equal(TokenKind.NumericLiteral, tokens[3].Kind);
        Assert.Equal("#FF00AA", tokens[3].Text);
    }
}
