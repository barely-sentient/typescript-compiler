using Specman.Testing;
using TypeScriptRuntime.Parsing;
using TypeScriptRuntime.SemanticAnalysis;

namespace TypeScriptRuntime.SemanticAnalysis.Tests;

public class ScopeResolverTests
{
    private static ScopeResolution Resolve(string source) =>
        ScopeResolver.Resolve(AstParser.Parse(source));

    private static ResolvedIdentifier[] ReferencesNamed(ScopeResolution resolution, string name) =>
        resolution.References.Where(r => r.Node.Name == name).ToArray();

    [Fact]
    [SpecificationTest("TR-007-A")]
    public void IdentifierResolvesToNearestEnclosingDeclaration()
    {
        var resolution = Resolve("""
            const x = 1;
            function f() { const y = x; { const z = x; } return y; }
            """);

        var outer = resolution.GlobalScope.Declarations["x"];
        var refs = ReferencesNamed(resolution, "x");
        Assert.Equal(2, refs.Length);
        Assert.All(refs, r => Assert.Same(outer, r.Declaration));
        Assert.Equal([ScopeKind.Function, ScopeKind.Block], refs.Select(r => r.Scope.Kind).ToArray());
        Assert.True(resolution.TryResolve(refs[0].Node, out var decl));
        Assert.Same(outer, decl);
        Assert.Empty(resolution.Diagnostics);
    }

    [Fact]
    [SpecificationTest("TR-007-A")]
    public void HoistedVarAndFunctionResolveThroughoutScope()
    {
        var resolution = Resolve("""
            const r = g();
            function f() { { var y = 1; } return y + g(); }
            function g() { return 1; }
            """);

        var gRefs = ReferencesNamed(resolution, "g");
        Assert.Equal(2, gRefs.Length);
        Assert.All(gRefs, r => Assert.Equal(DeclarationKind.Function, r.Declaration.Kind));

        var yRef = Assert.Single(ReferencesNamed(resolution, "y"));
        Assert.Equal(DeclarationKind.Variable, yRef.Declaration.Kind);
        Assert.Equal(ScopeKind.Function, yRef.Declaration.Scope.Kind);
        Assert.Empty(resolution.Diagnostics);
    }

    [Fact]
    [SpecificationTest("TR-007-A")]
    public void ParametersImportsCatchBindingsAndTypeofQueriesResolve()
    {
        var resolution = Resolve("""
            import def, { named as alias } from "./m";
            const shadow = 1;
            function f(shadow: number) { return shadow; }
            try { mayThrow(); } catch (e: unknown) { touch(e); }
            type T = typeof def;
            const total = def + alias;
            """);

        var shadowRef = Assert.Single(ReferencesNamed(resolution, "shadow"));
        Assert.Equal(DeclarationKind.Parameter, shadowRef.Declaration.Kind);
        Assert.NotEqual(resolution.GlobalScope.Declarations["shadow"].Node.Token.Start, shadowRef.Declaration.Node.Token.Start);

        var catchRef = Assert.Single(ReferencesNamed(resolution, "e"));
        Assert.Equal(DeclarationKind.CatchParameter, catchRef.Declaration.Kind);

        var defRefs = ReferencesNamed(resolution, "def");
        Assert.Equal(2, defRefs.Length); // typeof def + def in total
        Assert.All(defRefs, r => Assert.Equal(DeclarationKind.ImportBinding, r.Declaration.Kind));
        Assert.All(ReferencesNamed(resolution, "alias"),
            r => Assert.Equal(DeclarationKind.ImportBinding, r.Declaration.Kind));

        Assert.Equal(["mayThrow", "touch"], resolution.Diagnostics.Select(d => d.Node.Name).ToArray());
    }

    [Fact]
    [SpecificationTest("TR-007-A")]
    public void ComponentTagsAndShorthandPropertiesResolve()
    {
        var resolution = Resolve("""
            function Thing() {}
            const Comp = Thing;
            const a = <div><Comp /></div>;
            const b = { Comp };
            """);

        Assert.Empty(resolution.Diagnostics);
        var compRefs = ReferencesNamed(resolution, "Comp");
        Assert.Equal(2, compRefs.Length); // JSX tag + shorthand property
        Assert.All(compRefs, r => Assert.Equal(DeclarationKind.Variable, r.Declaration.Kind));
    }

    [Fact]
    [SpecificationTest("TR-007-B")]
    public void UnresolvedIdentifiersProducePositionedDiagnostics()
    {
        var resolution = Resolve("""
            function f() { return missing + alsoMissing; }
            { const hidden = 1; }
            hidden;
            """);

        Assert.Equal(
            ["missing", "alsoMissing", "hidden"],
            resolution.Diagnostics.Select(d => d.Node.Name).ToArray());
        var first = resolution.Diagnostics[0];
        Assert.Equal(1, first.Line);
        Assert.Contains("missing", first.Message);
        Assert.Contains("line 1", first.Message);
        // "hidden" is block-scoped: the later use is outside its block.
        Assert.Equal(3, resolution.Diagnostics[2].Line);
    }

    [Fact]
    [SpecificationTest("TR-007-B")]
    public void PropertyNamesLabelsAndTypeNamesAreNotValueReferences()
    {
        var resolution = Resolve("""
            const items = [];
            const obj = { value: 1 };
            const out = obj.value;
            outer: for (const item of items) { if (item) break outer; }
            type Shape = { size: number };
            function f(): Shape { return obj; }
            """);

        Assert.Empty(resolution.Diagnostics);
        Assert.DoesNotContain(resolution.References, r => r.Node.Name is "value" or "outer" or "Shape" or "size");
        Assert.All(ReferencesNamed(resolution, "item"),
            r => Assert.Equal(DeclarationKind.Variable, r.Declaration.Kind));
    }

    [Fact]
    [SpecificationTest("TR-007-C")]
    public void ShadowedNameResolvesToInnerDeclaration()
    {
        var resolution = Resolve("""
            const v = 1;
            function f() { const v = 2; return v; }
            const w = v;
            """);

        var outer = resolution.GlobalScope.Declarations["v"];
        var refs = ReferencesNamed(resolution, "v");
        Assert.Equal(2, refs.Length);

        var innerRef = refs.Single(r => r.Scope.Kind == ScopeKind.Function);
        Assert.NotSame(outer, innerRef.Declaration);
        Assert.NotEqual(outer.Node.Token.Start, innerRef.Declaration.Node.Token.Start);

        var outerRef = refs.Single(r => r.Scope.Kind == ScopeKind.Global);
        Assert.Same(outer, outerRef.Declaration);
    }

    [Fact]
    [SpecificationTest("TR-007-C")]
    public void BlockAndParameterShadowsResolveToInnerDeclarations()
    {
        var resolution = Resolve("""
            let v = 1;
            { let v = 2; use(v); }
            function g(v: number) { return v; }
            """);

        var outer = resolution.GlobalScope.Declarations["v"];
        var refs = ReferencesNamed(resolution, "v");
        Assert.Equal(2, refs.Length);
        Assert.All(refs, r => Assert.NotSame(outer, r.Declaration));

        var blockRef = refs.Single(r => r.Declaration.Kind == DeclarationKind.Variable);
        Assert.Equal(ScopeKind.Block, blockRef.Declaration.Scope.Kind);
        var paramRef = refs.Single(r => r.Declaration.Kind == DeclarationKind.Parameter);
        Assert.Equal(ScopeKind.Function, paramRef.Declaration.Scope.Kind);
        Assert.Equal(["use"], resolution.Diagnostics.Select(d => d.Node.Name).ToArray());
    }

    [Fact]
    [SpecificationTest("TR-022-A")]
    public void AmbientNodeGlobalsResolveWithoutImports()
    {
        var resolution = Resolve("""
            function f() { return console.log(process.pid) + os.platform().length + missing; }
            """);

        // console/process resolve ambiently. `os` (like `fs`, TR-060) is no
        // longer an ambient global: the linker injects a stdlib import for
        // unresolved bare `os` (TR-066), so at this layer it diagnoses like
        // any unknown name. Compiler-level bare-os coverage: TR-022-B.
        Assert.Equal(["os", "missing"], resolution.Diagnostics.Select(d => d.Node.Name).ToArray());
        Assert.All(ReferencesNamed(resolution, "console"),
            r => Assert.Equal(DeclarationKind.Variable, r.Declaration.Kind));
        Assert.All(ReferencesNamed(resolution, "process"),
            r => Assert.Equal(DeclarationKind.Variable, r.Declaration.Kind));
    }

    [Fact]
    [SpecificationTest("TR-022-A")]
    public void UserDeclarationShadowsAmbientNodeGlobal()
    {
        var resolution = Resolve("""
            const process = { pid: 1 };
            function f() { return process.pid; }
            """);

        var refs = ReferencesNamed(resolution, "process");
        Assert.Single(refs);
        Assert.Same(resolution.GlobalScope.Declarations["process"], refs[0].Declaration);
        Assert.NotEqual(0, refs[0].Declaration.Node.Token.Start); // user declaration, not the ambient program node
        Assert.Empty(resolution.Diagnostics);
    }

    [Fact]
    [SpecificationTest("TR-031-A")]
    public void RedeclaringLetConstInSameScopeDiagnoses()
    {
        var resolution = Resolve("""
            let x = 1;
            let x = 2;
            const y = 1;
            var y = 2;
            """);

        Assert.Equal(2, resolution.Diagnostics.Count);
        Assert.All(resolution.Diagnostics, d => Assert.Contains("Cannot redeclare", d.Message));
        Assert.Equal(["x", "y"], resolution.Diagnostics.Select(d => d.Node.Name).ToArray());
    }

    [Fact]
    [SpecificationTest("TR-031-A")]
    public void VarAndFunctionRedeclarationsStayLegal()
    {
        var resolution = Resolve("""
            var a = 1;
            var a = 2;
            function f() { return 1; }
            function f() { return 2; }
            { let b = 1; }
            { let b = 2; }
            """);

        Assert.Empty(resolution.Diagnostics);
    }

    [Fact]
    [SpecificationTest("TR-031-B")]
    public void ReferencingLetConstBeforeDeclarationDiagnoses()
    {
        var resolution = Resolve("""
            const r = later;
            const later = 1;
            let s = t;
            let t = 2;
            """);

        Assert.Equal(2, resolution.Diagnostics.Count);
        Assert.All(resolution.Diagnostics, d => Assert.Contains("temporal dead zone", d.Message));
        Assert.Equal(["later", "t"], resolution.Diagnostics.Select(d => d.Node.Name).ToArray());
    }

    [Fact]
    [SpecificationTest("TR-031-B")]
    public void SelfInitializerReferenceDiagnoses()
    {
        var resolution = Resolve("let x = x;");

        var diagnostic = Assert.Single(resolution.Diagnostics);
        Assert.Contains("temporal dead zone", diagnostic.Message);
    }

    [Fact]
    [SpecificationTest("TR-031-B")]
    public void DeferredAndVarReferencesBeforeDeclarationStayLegal()
    {
        var resolution = Resolve("""
            function f() { return later; }
            const r = v;
            const later = 1;
            var v = 2;
            """);

        Assert.Empty(resolution.Diagnostics);
    }
}
