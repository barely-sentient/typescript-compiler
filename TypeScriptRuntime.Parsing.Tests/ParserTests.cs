using Specman.Testing;
using TypeScriptRuntime.Parsing;
using TypeScriptRuntime.Tokenisation;

namespace TypeScriptRuntime.Parsing.Tests;

public class ParserTypeScriptCorpusTests
{
    [Fact]
    [SpecificationTest("TR-004-A")]
    public void VariableDeclarationsWithTypesAndPrecedence()
    {
        var program = AstParser.Parse("""
            const total: number = 1 + 2 * 3;
            let name = "x";
            var flag = true;
            """);

        Assert.Equal(3, program.Statements.Count);
        var first = Assert.IsType<VariableDeclarationNode>(program.Statements[0]);
        Assert.Equal(TokenKind.KeywordConst, first.DeclarationKind);
        var declarator = Assert.Single(first.Declarations);
        Assert.Equal("total", Assert.IsType<IdentifierNode>(declarator.Name).Name);
        Assert.Equal("number", Assert.IsType<PrimitiveTypeNode>(declarator.Type).Name);
        var init = Assert.IsType<BinaryExpressionNode>(declarator.Initializer);
        Assert.Equal(TokenKind.Plus, init.Operator);
        Assert.Equal("1", Assert.IsType<LiteralNode>(init.Left).Text);
        var product = Assert.IsType<BinaryExpressionNode>(init.Right);
        Assert.Equal(TokenKind.Star, product.Operator);
        Assert.Equal(TokenKind.KeywordLet, Assert.IsType<VariableDeclarationNode>(program.Statements[1]).DeclarationKind);
        Assert.Equal(TokenKind.KeywordVar, Assert.IsType<VariableDeclarationNode>(program.Statements[2]).DeclarationKind);
    }

    [Fact]
    [SpecificationTest("TR-004-A")]
    public void FunctionsControlFlowAndLoops()
    {
        var program = AstParser.Parse("""
            function f(a: number, b = 2): number {
              if (a > b) { return a; } else { return b; }
            }
            for (const item of items) { total += item; }
            for (let i = 0; i < 3; i++) { }
            while (ready) { break; }
            """);

        Assert.Equal(
            [AstKind.FunctionDeclaration, AstKind.ForOfStatement, AstKind.ForStatement, AstKind.WhileStatement],
            program.Statements.Select(s => s.Kind).ToArray());

        var function = Assert.IsType<FunctionDeclarationNode>(program.Statements[0]);
        Assert.Equal("f", function.Name);
        Assert.Equal(2, function.Parameters.Count);
        Assert.NotNull(function.Parameters[1].Initializer);
        Assert.Equal("number", Assert.IsType<PrimitiveTypeNode>(function.ReturnType).Name);
        var ifStatement = Assert.IsType<IfStatementNode>(function.Body!.Statements[0]);
        Assert.Equal(TokenKind.GreaterThan, Assert.IsType<BinaryExpressionNode>(ifStatement.Condition).Operator);
        Assert.IsType<BlockNode>(ifStatement.ThenStatement);
        Assert.IsType<BlockNode>(ifStatement.ElseStatement);

        var forOf = Assert.IsType<ForOfStatementNode>(program.Statements[1]);
        Assert.IsType<VariableDeclarationNode>(forOf.Left);
        Assert.Equal("items", Assert.IsType<IdentifierNode>(forOf.Right).Name);

        var forStatement = Assert.IsType<ForStatementNode>(program.Statements[2]);
        Assert.IsType<VariableDeclarationNode>(forStatement.Initializer);
        Assert.NotNull(forStatement.Condition);
        var increment = Assert.IsType<UpdateExpressionNode>(forStatement.Increment);
        Assert.False(increment.IsPrefix);
        Assert.Equal(TokenKind.PlusPlus, increment.Operator);
    }

    [Fact]
    [SpecificationTest("TR-004-A")]
    public void ClassesInterfacesTypeAliasesAndEnums()
    {
        var program = AstParser.Parse("""
            interface Shape { area(): number; label?: string; }
            type Pair<T> = [T, T];
            enum Colour { Red, Green = 2 }
            class Point extends Base implements Shape {
              constructor(private x: number) { this.x = x; }
              area(): number { return 1; }
              label?: string;
            }
            """);

        Assert.Equal(
            [AstKind.InterfaceDeclaration, AstKind.TypeAliasDeclaration, AstKind.EnumDeclaration, AstKind.ClassDeclaration],
            program.Statements.Select(s => s.Kind).ToArray());

        var iface = Assert.IsType<InterfaceDeclarationNode>(program.Statements[0]);
        Assert.Equal([AstKind.MethodSignature, AstKind.PropertySignature], iface.Members.Select(m => m.Kind).ToArray());

        var alias = Assert.IsType<TypeAliasDeclarationNode>(program.Statements[1]);
        var tuple = Assert.IsType<TupleTypeNode>(alias.Type);
        Assert.Equal(2, tuple.Elements.Count);
        Assert.All(tuple.Elements, e => Assert.Equal("T", Assert.IsType<TypeReferenceNode>(e).Name));

        var enumDecl = Assert.IsType<EnumDeclarationNode>(program.Statements[2]);
        Assert.Equal(["Red", "Green"], enumDecl.Members.Select(m => m.Name).ToArray());
        Assert.Equal("2", Assert.IsType<LiteralNode>(enumDecl.Members[1].Initializer).Text);

        var klass = Assert.IsType<ClassDeclarationNode>(program.Statements[3]);
        Assert.Equal("Point", klass.Name);
        Assert.Equal("Base", Assert.IsType<TypeReferenceNode>(klass.BaseType).Name);
        Assert.Equal("Shape", Assert.IsType<TypeReferenceNode>(Assert.Single(klass.Interfaces)).Name);
        Assert.Equal(
            [AstKind.ConstructorDefinition, AstKind.MethodDefinition, AstKind.PropertyDefinition],
            klass.Members.Select(m => m.Kind).ToArray());
        var ctor = Assert.IsType<ConstructorDefinitionNode>(klass.Members[0]);
        Assert.Contains(TokenKind.KeywordPrivate, Assert.Single(ctor.Parameters).Modifiers);
        var property = Assert.IsType<PropertyDefinitionNode>(klass.Members[2]);
        Assert.True(property.IsOptional);
        Assert.Equal("string", Assert.IsType<PrimitiveTypeNode>(property.Type).Name);
    }

    [Fact]
    [SpecificationTest("TR-004-A")]
    public void ArrowAsyncGenericAndTemplateExpressions()
    {
        var program = AstParser.Parse("""
            const id = <T,>(value: T): T => value;
            const render = async (name: string) => `hi ${name} and ${id(1)}`;
            const plain = `plain`;
            const tagged = tag`x${y}`;
            """);

        var statements = program.Statements.Cast<VariableDeclarationNode>().ToArray();
        var genericArrow = Assert.IsType<ArrowFunctionExpressionNode>(Assert.Single(statements[0].Declarations).Initializer);
        Assert.Equal("T", Assert.Single(genericArrow.TypeParameters).Name);
        Assert.Equal("value", Assert.IsType<IdentifierNode>(genericArrow.Body).Name);

        var asyncArrow = Assert.IsType<ArrowFunctionExpressionNode>(Assert.Single(statements[1].Declarations).Initializer);
        Assert.True(asyncArrow.IsAsync);
        var template = Assert.IsType<TemplateLiteralNode>(asyncArrow.Body);
        Assert.Equal(["`hi ${", " and ${", "`"], template.Quasis.ToArray());
        Assert.Equal(2, template.Expressions.Count);
        Assert.IsType<CallExpressionNode>(template.Expressions[1]);

        var plainTemplate = Assert.IsType<TemplateLiteralNode>(Assert.Single(statements[2].Declarations).Initializer);
        Assert.Empty(plainTemplate.Expressions);
        Assert.Equal(["`plain`"], plainTemplate.Quasis.ToArray());

        var tagged = Assert.IsType<TaggedTemplateExpressionNode>(Assert.Single(statements[3].Declarations).Initializer);
        Assert.Equal("tag", Assert.IsType<IdentifierNode>(tagged.Tag).Name);
        Assert.Single(tagged.Template.Expressions);
    }

    [Fact]
    [SpecificationTest("TR-004-A")]
    public void ObjectsArraysDestructuringCallsAndNew()
    {
        var program = AstParser.Parse("""
            const obj = { a: 1, b, ["c"]: 3, method(x) { return x; }, get val() { return 1; }, ...rest };
            const { a, b: renamed = 2, ...others } = obj;
            const arr = [1, , ...rest];
            const r = obj.method?.(1) ?? fallback;
            const made = new Thing(1, ...args);
            """);

        var statements = program.Statements.Cast<VariableDeclarationNode>().ToArray();

        var obj = Assert.IsType<ObjectLiteralNode>(Assert.Single(statements[0].Declarations).Initializer);
        Assert.Equal(
            [AstKind.PropertyAssignment, AstKind.ShorthandProperty, AstKind.PropertyAssignment,
             AstKind.MethodProperty, AstKind.MethodProperty, AstKind.SpreadElement],
            obj.Properties.Select(p => p.Kind).ToArray());
        Assert.Equal(TokenKind.KeywordGet, Assert.IsType<MethodPropertyNode>(obj.Properties[4]).Accessor);

        var pattern = Assert.IsType<ObjectPatternNode>(Assert.Single(statements[1].Declarations).Name);
        Assert.Equal(
            [AstKind.BindingProperty, AstKind.BindingProperty, AstKind.RestElement],
            pattern.Properties.Select(p => p.Kind).ToArray());
        Assert.NotNull(Assert.IsType<BindingPropertyNode>(pattern.Properties[1]).Initializer);

        var arr = Assert.IsType<ArrayLiteralNode>(Assert.Single(statements[2].Declarations).Initializer);
        Assert.Equal(3, arr.Elements.Count);
        Assert.Null(arr.Elements[1]);
        Assert.IsType<SpreadElementNode>(arr.Elements[2]);

        var fallbackExpr = Assert.IsType<BinaryExpressionNode>(Assert.Single(statements[3].Declarations).Initializer);
        Assert.Equal(TokenKind.NullCoalescing, fallbackExpr.Operator);
        var call = Assert.IsType<CallExpressionNode>(fallbackExpr.Left);
        Assert.True(call.IsOptional);
        Assert.Equal("method", Assert.IsType<MemberExpressionNode>(call.Callee).PropertyName);

        var made = Assert.IsType<NewExpressionNode>(Assert.Single(statements[4].Declarations).Initializer);
        Assert.Equal("Thing", Assert.IsType<IdentifierNode>(made.Callee).Name);
        Assert.IsType<SpreadElementNode>(made.Arguments[1]);
    }

    [Fact]
    [SpecificationTest("TR-004-A")]
    public void AssignmentsConditionalsAndSequences()
    {
        var program = AstParser.Parse("""
            let x = 1;
            x += 2;
            x = flag ? x : 0;
            const pair = (a, b);
            """);

        var assignment = Assert.IsType<AssignmentExpressionNode>(
            Assert.IsType<ExpressionStatementNode>(program.Statements[1]).Expression);
        Assert.Equal(TokenKind.PlusAssign, assignment.Operator);

        var conditional = Assert.IsType<AssignmentExpressionNode>(
            Assert.IsType<ExpressionStatementNode>(program.Statements[2]).Expression);
        Assert.IsType<ConditionalExpressionNode>(conditional.Right);

        var pairDecl = Assert.IsType<VariableDeclarationNode>(program.Statements[3]);
        Assert.IsType<SequenceExpressionNode>(Assert.Single(pairDecl.Declarations).Initializer);
    }

    [Fact]
    [SpecificationTest("TR-004-A")]
    public void TemplateLiteralTypesInAliasesAndAnnotations()
    {
        var program = AstParser.Parse("""
            type EventName = `user:${string}`;
            type Path = `${Prefix}/${"id"}`;
            const label: `id-${number}` = `id-1`;
            const plain: `literal` = `x`;
            """);

        var alias1 = Assert.IsType<TypeAliasDeclarationNode>(program.Statements[0]);
        var template1 = Assert.IsType<TemplateLiteralTypeNode>(alias1.Type);
        Assert.Equal(["`user:${", "`"], template1.Quasis.ToArray());
        Assert.Equal("string", Assert.IsType<PrimitiveTypeNode>(Assert.Single(template1.Types)).Name);

        var alias2 = Assert.IsType<TypeAliasDeclarationNode>(program.Statements[1]);
        var template2 = Assert.IsType<TemplateLiteralTypeNode>(alias2.Type);
        Assert.Equal(2, template2.Types.Count);
        Assert.Equal("Prefix", Assert.IsType<TypeReferenceNode>(template2.Types[0]).Name);
        Assert.Equal(AstKind.LiteralType, template2.Types[1].Kind);

        var annotated = Assert.IsType<VariableDeclarationNode>(program.Statements[2]);
        var declared = Assert.Single(annotated.Declarations);
        var template3 = Assert.IsType<TemplateLiteralTypeNode>(declared.Type);
        Assert.Equal("number", Assert.IsType<PrimitiveTypeNode>(Assert.Single(template3.Types)).Name);
        Assert.IsType<TemplateLiteralNode>(declared.Initializer);

        var plainDecl = Assert.Single(Assert.IsType<VariableDeclarationNode>(program.Statements[3]).Declarations);
        var plainTemplate = Assert.IsType<TemplateLiteralTypeNode>(plainDecl.Type);
        Assert.Empty(plainTemplate.Types);
        Assert.Equal(["`literal`"], plainTemplate.Quasis.ToArray());
    }

    [Fact]
    [SpecificationTest("TR-004-A")]
    public void ImportsExportsSwitchAndTry()
    {
        var program = AstParser.Parse("""
            import def, { named as alias, other } from "./mod";
            import * as ns from "./ns";
            export const answer: number = 42;
            export function greet() { return "hi"; }
            export default answer;
            switch (answer) { case 42: throw new Error("x"); default: break; }
            try { mayThrow(); } catch (e: unknown) { handle(e); } finally { done(); }
            """);

        Assert.Equal(
            [AstKind.ImportDeclaration, AstKind.ImportDeclaration, AstKind.ExportNamedDeclaration,
             AstKind.ExportNamedDeclaration, AstKind.ExportDefaultDeclaration, AstKind.SwitchStatement, AstKind.TryStatement],
            program.Statements.Select(s => s.Kind).ToArray());

        var import1 = Assert.IsType<ImportDeclarationNode>(program.Statements[0]);
        Assert.Equal("def", import1.DefaultName);
        Assert.Equal([("named", "alias"), ("other", "other")],
            import1.Specifiers.Select(s => (s.ImportedName, s.LocalName)).ToArray());
        Assert.Equal("\"./mod\"", import1.ModuleSpecifier.Text);
        Assert.Equal("ns", Assert.IsType<ImportDeclarationNode>(program.Statements[1]).NamespaceName);

        var exportDefault = Assert.IsType<ExportDefaultDeclarationNode>(program.Statements[4]);
        Assert.Equal("answer", Assert.IsType<IdentifierNode>(exportDefault.Expression).Name);

        var switchStmt = Assert.IsType<SwitchStatementNode>(program.Statements[5]);
        Assert.Equal(2, switchStmt.Cases.Count);
        Assert.Equal("42", Assert.IsType<LiteralNode>(switchStmt.Cases[0].Test).Text);
        Assert.IsType<ThrowStatementNode>(Assert.Single(switchStmt.Cases[0].Statements));
        Assert.Null(switchStmt.Cases[1].Test);

        var tryStmt = Assert.IsType<TryStatementNode>(program.Statements[6]);
        var catchParameter = tryStmt.Catch!.Parameter;
        Assert.NotNull(catchParameter);
        Assert.Equal("e", Assert.IsType<IdentifierNode>(catchParameter.Name).Name);
        Assert.Equal("unknown", Assert.IsType<PrimitiveTypeNode>(catchParameter.Type).Name);
        Assert.NotNull(tryStmt.FinallyBlock);
    }
}

public class ParserJsxCorpusTests
{
    [Fact]
    [SpecificationTest("TR-004-B")]
    public void JsxElementAttributesChildrenAndNesting()
    {
        var program = AstParser.Parse("const el = <div className=\"box\" id={id} hidden>Hello {name}<span>!</span></div>;");
        var declaration = Assert.IsType<VariableDeclarationNode>(Assert.Single(program.Statements));
        var element = Assert.IsType<JsxElementNode>(Assert.Single(declaration.Declarations).Initializer);

        Assert.Equal("div", element.TagName);
        Assert.False(element.IsSelfClosing);
        Assert.Equal(
            [AstKind.JsxAttribute, AstKind.JsxAttribute, AstKind.JsxAttribute],
            element.Attributes.Select(a => a.Kind).ToArray());
        var classAttr = Assert.IsType<JsxAttributeNode>(element.Attributes[0]);
        Assert.Equal("className", classAttr.Name);
        Assert.Equal("\"box\"", Assert.IsType<LiteralNode>(classAttr.Value).Text);
        var idAttr = Assert.IsType<JsxAttributeNode>(element.Attributes[1]);
        Assert.Equal("id", Assert.IsType<IdentifierNode>(Assert.IsType<JsxExpressionContainerNode>(idAttr.Value).Expression).Name);
        Assert.Null(Assert.IsType<JsxAttributeNode>(element.Attributes[2]).Value);

        Assert.Equal(
            [AstKind.JsxText, AstKind.JsxExpressionContainer, AstKind.JsxElement],
            element.ChildrenNodes.Select(c => c.Kind).ToArray());
        Assert.Equal("Hello ", Assert.IsType<JsxTextNode>(element.ChildrenNodes[0]).Text);
        var span = Assert.IsType<JsxElementNode>(element.ChildrenNodes[2]);
        Assert.Equal("!", Assert.IsType<JsxTextNode>(Assert.Single(span.ChildrenNodes)).Text);
    }

    [Fact]
    [SpecificationTest("TR-004-B")]
    public void JsxFragmentSelfClosingSpreadAndExpressionChildren()
    {
        var program = AstParser.Parse("const view = <><Comp enabled {...props} />{items.map((item) => <li key={item}>{item}</li>)}</>;");
        var declaration = Assert.IsType<VariableDeclarationNode>(Assert.Single(program.Statements));
        var fragment = Assert.IsType<JsxFragmentNode>(Assert.Single(declaration.Declarations).Initializer);

        Assert.Equal([AstKind.JsxElement, AstKind.JsxExpressionContainer],
            fragment.ChildrenNodes.Select(c => c.Kind).ToArray());
        var comp = Assert.IsType<JsxElementNode>(fragment.ChildrenNodes[0]);
        Assert.True(comp.IsSelfClosing);
        Assert.Equal([AstKind.JsxAttribute, AstKind.JsxSpreadAttribute],
            comp.Attributes.Select(a => a.Kind).ToArray());

        var container = Assert.IsType<JsxExpressionContainerNode>(fragment.ChildrenNodes[1]);
        var mapCall = Assert.IsType<CallExpressionNode>(container.Expression);
        var arrow = Assert.IsType<ArrowFunctionExpressionNode>(Assert.Single(mapCall.Arguments));
        var li = Assert.IsType<JsxElementNode>(arrow.Body);
        Assert.Equal("li", li.TagName);
    }

    [Fact]
    [SpecificationTest("TR-004-B")]
    public void JsxConditionalBranchesAndMemberTagNames()
    {
        var program = AstParser.Parse("const chosen = flag ? <ns.Panel /> : <span>fallback</span>;");
        var declaration = Assert.IsType<VariableDeclarationNode>(Assert.Single(program.Statements));
        var conditional = Assert.IsType<ConditionalExpressionNode>(Assert.Single(declaration.Declarations).Initializer);

        var consequent = Assert.IsType<JsxElementNode>(conditional.Consequent);
        Assert.Equal("ns.Panel", consequent.TagName);
        Assert.True(consequent.IsSelfClosing);
        Assert.Equal("span", Assert.IsType<JsxElementNode>(conditional.Alternate).TagName);
    }
}

public class ParserDiagnosticTests
{
    [Fact]
    [SpecificationTest("TR-004-C")]
    public void MissingExpressionDiagnosticNamesOffendingTokenPosition()
    {
        var ex = Assert.Throws<ParseDiagnosticException>(() => AstParser.Parse("const x = ;"));

        Assert.Equal(TokenKind.Semicolon, ex.Token.Kind);
        Assert.Equal(10, ex.Offset);
        Assert.Equal(1, ex.Line);
        Assert.Equal(11, ex.Column);
        Assert.Contains("expected expression", ex.Message);
        Assert.Contains("line 1", ex.Message);
        Assert.Contains("column 11", ex.Message);
    }

    [Fact]
    [SpecificationTest("TR-004-C")]
    public void UnclosedBlockDiagnosticAtEndOfInput()
    {
        var ex = Assert.Throws<ParseDiagnosticException>(() => AstParser.Parse("function f() { return 1;"));

        Assert.Equal(TokenKind.EndOfFile, ex.Token.Kind);
        Assert.Contains("RightBrace", ex.Message);
    }

    [Fact]
    [SpecificationTest("TR-004-C")]
    public void DeclaratorMissingNameDiagnosticAtEqualsToken()
    {
        var ex = Assert.Throws<ParseDiagnosticException>(() => AstParser.Parse("const = 1;"));

        Assert.Equal(TokenKind.Assign, ex.Token.Kind);
        Assert.Equal(6, ex.Offset);
        Assert.Equal(7, ex.Column);
    }

    [Fact]
    [SpecificationTest("TR-004-C")]
    public void MismatchedJsxClosingTagDiagnosticNamesBothTags()
    {
        var ex = Assert.Throws<ParseDiagnosticException>(() => AstParser.Parse("const e = <div></span>;"));

        Assert.Equal("span", ex.Token.Text);
        Assert.Contains("</div>", ex.Message);
        Assert.Contains("</span>", ex.Message);
    }
}
