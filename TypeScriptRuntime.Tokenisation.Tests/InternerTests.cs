using Specman.Testing;
using TypeScriptRuntime.Tokenisation;

namespace TypeScriptRuntime.Tokenisation.Tests;

public class InternerTests
{
    [Fact]
    [SpecificationTest("TR-002-A")]
    public void RepeatedIdenticalTextYieldsSameIntegerId()
    {
        var interner = new TokenInterner();

        int first = interner.Intern("let");
        int second = interner.Intern("let");

        Assert.Equal(first, second);
        Assert.Equal(1, interner.Count);
    }

    [Fact]
    [SpecificationTest("TR-002-A")]
    public void RepeatedTokenTextInStreamSharesInternedId()
    {
        var tokens = Tokeniser.Tokenise("let a = 1; let b = 2;");

        var letIds = tokens.Where(t => t.Text == "let").Select(t => t.InternedId).ToArray();
        var assignIds = tokens.Where(t => t.Text == "=").Select(t => t.InternedId).ToArray();
        Assert.Equal(2, letIds.Length);
        Assert.Equal(letIds[0], letIds[1]);
        Assert.Equal(assignIds[0], assignIds[1]);
    }

    [Fact]
    [SpecificationTest("TR-002-A")]
    public void SharedInternerKeepsIdsStableAcrossTokenisations()
    {
        var interner = new TokenInterner();
        var first = Tokeniser.Tokenise("let x = 1;", interner);
        var second = Tokeniser.Tokenise("let y = 1;", interner);

        Assert.Equal(first[0].InternedId, second[0].InternedId); // "let"
        Assert.Equal(first[2].InternedId, second[2].InternedId); // "="
        Assert.Equal(first[3].InternedId, second[3].InternedId); // "1"
        Assert.NotEqual(first[1].InternedId, second[1].InternedId); // "x" vs "y"
    }

    [Fact]
    [SpecificationTest("TR-002-B")]
    public void DistinctTextYieldsDistinctIntegerId()
    {
        var interner = new TokenInterner();

        int alpha = interner.Intern("alpha");
        int beta = interner.Intern("beta");
        int gamma = interner.Intern("gamma");

        Assert.NotEqual(alpha, beta);
        Assert.NotEqual(beta, gamma);
        Assert.NotEqual(alpha, gamma);
        Assert.Equal(3, interner.Count);
    }

    [Fact]
    [SpecificationTest("TR-002-B")]
    public void DistinctTokenTextsInStreamHaveDistinctIds()
    {
        var tokens = Tokeniser.Tokenise("alpha beta gamma");
        var byText = tokens.Take(3).ToDictionary(t => t.Text, t => t.InternedId);

        Assert.Equal(3, byText.Values.Distinct().Count());
        // Case matters: "Let" is a different text from "let".
        var interner = new TokenInterner();
        Assert.NotEqual(interner.Intern("let"), interner.Intern("Let"));
    }

    [Fact]
    [SpecificationTest("TR-002-C")]
    public void InternTableContainsExactlyOneEntryPerDistinctText()
    {
        var interner = new TokenInterner();
        string[] corpus = ["let", "x", "=", "1", ";", "let", "x", "y", "=", "2", ";"];

        foreach (string text in corpus) interner.Intern(text);

        string[] distinct = corpus.Distinct().ToArray();
        Assert.Equal(distinct.Length, interner.Count);
        Assert.Equal(distinct.OrderBy(t => t, StringComparer.Ordinal).ToArray(),
                     interner.Entries.OrderBy(t => t, StringComparer.Ordinal).ToArray());
        foreach (string text in distinct)
        {
            Assert.True(interner.TryGetId(text, out int id));
            Assert.Equal(text, interner.GetText(id));
            Assert.Equal(text, interner.Entries[id]);
        }
        Assert.Equal(distinct.Length, distinct.Select(t => interner.Intern(t)).Distinct().Count());
    }

    [Fact]
    [SpecificationTest("TR-002-C")]
    public void TokeniserCorpusInternsEachDistinctTextOnce()
    {
        var interner = new TokenInterner();
        var tokens = Tokeniser.Tokenise("let x = 1; let x = 2;", interner);

        int distinctTexts = tokens.Select(t => t.Text).Distinct().Count();
        Assert.Equal(distinctTexts, interner.Count);
        foreach (var token in tokens)
            Assert.Equal(token.Text, interner.GetText(token.InternedId));
        Assert.Throws<ArgumentOutOfRangeException>(() => interner.GetText(interner.Count));
        Assert.Throws<ArgumentOutOfRangeException>(() => interner.GetText(-1));
    }
}
