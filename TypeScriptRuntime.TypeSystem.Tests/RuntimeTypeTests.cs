using Specman.Testing;
using TypeScriptRuntime.Parsing;
using TypeScriptRuntime.TypeSystem;

namespace TypeScriptRuntime.TypeSystem.Tests;

public class RuntimeTypeTests
{
    private static RuntimeType ConvertAlias(string source, ParsedTypeConverter? converter = null)
    {
        var program = AstParser.Parse(source);
        var alias = Assert.IsType<TypeAliasDeclarationNode>(Assert.Single(program.Statements));
        return (converter ?? new ParsedTypeConverter()).Convert(alias.Type);
    }

    [Fact]
    [SpecificationTest("TR-006-A")]
    public void EveryPrimitiveHasDefinedRuntimeSizeAndAlignment()
    {
        (PrimitiveKind Kind, PrimitiveRuntimeType Type, int Size, int Alignment)[] table =
        [
            (PrimitiveKind.Number, PrimitiveTypes.Number, 8, 8),
            (PrimitiveKind.String, PrimitiveTypes.String, 8, 8),
            (PrimitiveKind.Boolean, PrimitiveTypes.Boolean, 1, 1),
            (PrimitiveKind.BigInt, PrimitiveTypes.BigInt, 8, 8),
            (PrimitiveKind.Symbol, PrimitiveTypes.Symbol, 8, 8),
            (PrimitiveKind.Any, PrimitiveTypes.Any, 16, 8),
            (PrimitiveKind.Unknown, PrimitiveTypes.Unknown, 16, 8),
            (PrimitiveKind.Object, PrimitiveTypes.Object, 8, 8),
            (PrimitiveKind.Null, PrimitiveTypes.Null, 8, 8),
            (PrimitiveKind.Undefined, PrimitiveTypes.Undefined, 8, 8),
            (PrimitiveKind.Void, PrimitiveTypes.Void, 0, 1),
            (PrimitiveKind.Never, PrimitiveTypes.Never, 0, 1),
        ];

        Assert.Equal(Enum.GetValues<PrimitiveKind>().Length, table.Length);
        foreach (var (kind, type, size, alignment) in table)
        {
            Assert.Equal(kind, type.PrimitiveKind);
            Assert.Equal(size, type.Size);
            Assert.Equal(alignment, type.Alignment);
            Assert.True(type.IsPrimitive);
            Assert.Equal(RuntimeTypeKind.Primitive, type.Kind);
        }
    }

    [Fact]
    [SpecificationTest("TR-006-A")]
    public void ParsedPrimitiveKeywordsConvertToDefinedSizes()
    {
        var program = AstParser.Parse("""
            type A = number; type B = string; type C = boolean; type D = bigint;
            type E = symbol; type F = any; type G = unknown; type H = object;
            type I = void; type J = never; type K = null; type L = undefined;
            """);
        var converter = new ParsedTypeConverter();
        var converted = program.Statements
            .Cast<TypeAliasDeclarationNode>()
            .Select(a => converter.Convert(a.Type))
            .ToArray();

        Assert.Equal(
            [PrimitiveKind.Number, PrimitiveKind.String, PrimitiveKind.Boolean, PrimitiveKind.BigInt,
             PrimitiveKind.Symbol, PrimitiveKind.Any, PrimitiveKind.Unknown, PrimitiveKind.Object,
             PrimitiveKind.Void, PrimitiveKind.Never],
            converted.Take(10).Cast<PrimitiveRuntimeType>().Select(p => p.PrimitiveKind).ToArray());
        Assert.Equal([8, 8, 1, 8, 8, 16, 16, 8, 0, 0], converted.Take(10).Select(t => t.Size).ToArray());
        Assert.Equal(PrimitiveKind.Null, Assert.IsType<LiteralRuntimeType>(converted[10]).Underlying.PrimitiveKind);
        Assert.Equal(PrimitiveKind.Undefined, Assert.IsType<LiteralRuntimeType>(converted[11]).Underlying.PrimitiveKind);
    }

    [Fact]
    [SpecificationTest("TR-006-B")]
    public void ObjectFieldOffsetsFollowAlignmentLayout()
    {
        var obj = new ObjectRuntimeType(
        [
            ("a", PrimitiveTypes.Boolean),
            ("b", PrimitiveTypes.Number),
            ("c", PrimitiveTypes.Boolean),
            ("d", PrimitiveTypes.String),
        ]);

        Assert.Equal(["a", "b", "c", "d"], obj.Fields.Select(f => f.Name).ToArray());
        Assert.Equal([0, 8, 16, 24], obj.Fields.Select(f => f.Offset).ToArray());
        Assert.Equal(32, obj.Size);
        Assert.Equal(8, obj.Alignment);
        Assert.Equal(8, obj.GetFieldOffset("b"));
        Assert.Equal(1, obj.GetField("a")!.Size);
        Assert.Throws<ArgumentException>(() => obj.GetFieldOffset("missing"));
        Assert.Throws<ArgumentException>(() => new ObjectRuntimeType(
        [
            ("x", PrimitiveTypes.Number),
            ("x", PrimitiveTypes.String),
        ]));
    }

    [Fact]
    [SpecificationTest("TR-006-B")]
    public void ParsedObjectTypeConvertsToLaidOutObject()
    {
        var runtime = ConvertAlias("type P = { a: boolean; b: number; c: boolean; greet(): string; };");

        var obj = Assert.IsType<ObjectRuntimeType>(runtime);
        Assert.Equal(RuntimeTypeKind.Object, obj.Kind);
        Assert.Equal(["a", "b", "c", "greet"], obj.Fields.Select(f => f.Name).ToArray());
        Assert.Equal([0, 8, 16, 24], obj.Fields.Select(f => f.Offset).ToArray());
        Assert.Equal(32, obj.Size);
        Assert.Equal(RuntimeTypeKind.Function, obj.GetField("greet")!.Type.Kind);
    }

    [Fact]
    [SpecificationTest("TR-006-B")]
    public void TupleOffsetsFollowAlignmentLayout()
    {
        var tuple = new TupleRuntimeType([PrimitiveTypes.Boolean, PrimitiveTypes.Number, PrimitiveTypes.String]);

        Assert.Equal([0, 8, 16], tuple.ElementOffsets.ToArray());
        Assert.Equal(24, tuple.Size);
        Assert.Equal(8, tuple.GetElementOffset(1));
        Assert.Throws<ArgumentOutOfRangeException>(() => tuple.GetElementOffset(3));
    }

    [Fact]
    [SpecificationTest("TR-006-C")]
    public void CompositeTypesRecordTheirConstituents()
    {
        var array = new ArrayRuntimeType(PrimitiveTypes.Number);
        Assert.Same(PrimitiveTypes.Number, array.ElementType);
        Assert.Equal(8, array.ElementSize);
        Assert.Equal(8, array.Size);

        var tuple = new TupleRuntimeType([PrimitiveTypes.String, PrimitiveTypes.Boolean]);
        Assert.Equal([PrimitiveTypes.String, PrimitiveTypes.Boolean], tuple.Elements.ToArray());

        var function = new FunctionRuntimeType([PrimitiveTypes.Number, PrimitiveTypes.String], PrimitiveTypes.Boolean);
        Assert.Equal([PrimitiveTypes.Number, PrimitiveTypes.String], function.Parameters.ToArray());
        Assert.Same(PrimitiveTypes.Boolean, function.ReturnType);

        var union = new UnionRuntimeType([PrimitiveTypes.Number, PrimitiveTypes.String, PrimitiveTypes.Null]);
        Assert.Equal(3, union.Constituents.Count);
        Assert.Equal(8, union.Size);

        var left = new ObjectRuntimeType([("a", PrimitiveTypes.Boolean)]);
        var right = new ObjectRuntimeType([("b", PrimitiveTypes.Number)]);
        var intersection = new IntersectionRuntimeType([left, right]);
        Assert.Equal([left, right], intersection.Constituents.ToArray());
        Assert.NotNull(intersection.MergedObject);
        Assert.Equal(["a", "b"], intersection.MergedObject!.Fields.Select(f => f.Name).ToArray());
        Assert.Equal([0, 8], intersection.MergedObject.Fields.Select(f => f.Offset).ToArray());
        Assert.Equal(16, intersection.Size);

        var literal = new LiteralRuntimeType(LiteralKind.String, "\"answer\"");
        Assert.Same(PrimitiveTypes.String, literal.Underlying);
        Assert.Equal(8, literal.Size);
    }

    [Fact]
    [SpecificationTest("TR-006-C")]
    public void ParsedCompositeTypesConvertWithConstituents()
    {
        var union = Assert.IsType<UnionRuntimeType>(ConvertAlias("type U = number | string[];"));
        Assert.Equal(PrimitiveKind.Number, Assert.IsType<PrimitiveRuntimeType>(union.Constituents[0]).PrimitiveKind);
        var array = Assert.IsType<ArrayRuntimeType>(union.Constituents[1]);
        Assert.Equal(PrimitiveKind.String, Assert.IsType<PrimitiveRuntimeType>(array.ElementType).PrimitiveKind);

        var function = Assert.IsType<FunctionRuntimeType>(ConvertAlias("type F = (boolean) => void;"));
        Assert.Equal(PrimitiveKind.Boolean, Assert.IsType<PrimitiveRuntimeType>(Assert.Single(function.Parameters)).PrimitiveKind);
        Assert.Equal(PrimitiveKind.Void, Assert.IsType<PrimitiveRuntimeType>(function.ReturnType).PrimitiveKind);

        var tuple = Assert.IsType<TupleRuntimeType>(ConvertAlias("type T = [string, boolean];"));
        Assert.Equal([0, 8], tuple.ElementOffsets.ToArray());
        Assert.Equal(16, tuple.Size);
    }

    [Fact]
    [SpecificationTest("TR-006-C")]
    public void UnresolvedNamedTypeFailsLoudlyAndResolverSuppliesIt()
    {
        var ex = Assert.Throws<InvalidOperationException>(() => ConvertAlias("type S = Shape;"));
        Assert.Contains("Shape", ex.Message);

        var shape = new ObjectRuntimeType([("area", PrimitiveTypes.Number)]);
        var converter = new ParsedTypeConverter(name => name == "Shape" ? shape : null);
        Assert.Same(shape, ConvertAlias("type S = Shape;", converter));
    }

    [Fact]
    [SpecificationTest("TR-027-A")]
    public void MappedTypeOverConcreteUnionConvertsToObjectWithMappedFields()
    {
        var converted = ConvertAlias("type M = { [K in \"a\" | \"bb\"]: number };");

        var obj = Assert.IsType<ObjectRuntimeType>(converted);
        Assert.Equal(["a", "bb"], obj.Fields.Select(f => f.Name).ToArray());
        Assert.All(obj.Fields, f => Assert.Same(PrimitiveTypes.Number, f.Type));
        Assert.Equal(16, obj.Size); // two number fields at offsets 0 and 8
    }

    [Fact]
    [SpecificationTest("TR-027-A")]
    public void MappedTypeSubstitutesKeyParameterInValueType()
    {
        var program = AstParser.Parse("""
            type Shape = { width: number; height: string };
            type M = { [K in "width" | "height"]: Shape[K] };
            """);
        var alias = Assert.IsType<TypeAliasDeclarationNode>(program.Statements[^1]);
        var converted = new ParsedTypeConverter(name => name == "Shape"
            ? new ObjectRuntimeType([("width", PrimitiveTypes.Number), ("height", PrimitiveTypes.String)])
            : null).Convert(alias.Type);

        var obj = Assert.IsType<ObjectRuntimeType>(converted);
        Assert.Equal(["width", "height"], obj.Fields.Select(f => f.Name).ToArray());
        Assert.Same(PrimitiveTypes.Number, obj.GetField("width")!.Type);
        Assert.Same(PrimitiveTypes.String, obj.GetField("height")!.Type);
    }

    [Fact]
    [SpecificationTest("TR-027-B")]
    public void MappedTypeModifiersAreRetainedOnConvertedFields()
    {
        var converted = ConvertAlias("type M = { +readonly [K in \"x\"]?: boolean; -readonly [J in \"y\"]: string };");

        var obj = Assert.IsType<ObjectRuntimeType>(converted);
        var x = obj.GetField("x");
        Assert.NotNull(x);
        Assert.True(x.IsReadonly);
        Assert.True(x.IsOptional);
        var y = obj.GetField("y");
        Assert.NotNull(y);
        Assert.False(y.IsReadonly);
        Assert.False(y.IsOptional);
    }

    [Fact]
    [SpecificationTest("TR-027-A")]
    public void MappedTypeWithoutConcreteKeysFailsLoudly()
    {
        var ex = Assert.Throws<NotSupportedException>(() => ConvertAlias("type M = { [K in string]: number };"));
        Assert.Contains("Mapped type", ex.Message);
    }

    [Fact]
    [SpecificationTest("TR-028-A")]
    public void ConditionalTypeSelectsBranchOverConcreteTypes()
    {
        Assert.Same(PrimitiveTypes.Number, ConvertAlias("type A = \"x\" extends string ? number : boolean;"));
        Assert.Same(PrimitiveTypes.Boolean, ConvertAlias("type B = number extends string ? number : boolean;"));
        Assert.Same(PrimitiveTypes.String, ConvertAlias("type C = { a: number } extends { a: number } ? string : boolean;"));
        Assert.Same(PrimitiveTypes.Boolean, ConvertAlias("type D = { a: number } extends { b: string } ? string : boolean;"));
    }

    [Fact]
    [SpecificationTest("TR-028-A")]
    public void ConditionalTypeBindsInferInExtendsPattern()
    {
        Assert.Same(PrimitiveTypes.String, ConvertAlias("type E = string[] extends (infer U)[] ? U : boolean;"));
        Assert.Same(PrimitiveTypes.Boolean, ConvertAlias("type F = number extends (infer U)[] ? U : boolean;"));
        Assert.Same(PrimitiveTypes.Number, ConvertAlias("type G = number[] extends Array<infer U> ? U : boolean;"));
    }

    [Fact]
    [SpecificationTest("TR-028-B")]
    public void KeyofConvertsToUnionOfMemberNameLiterals()
    {
        var converted = ConvertAlias("type K = keyof { a: number; b: string };");

        var union = Assert.IsType<UnionRuntimeType>(converted);
        Assert.Equal(["\"a\"", "\"b\""],
            union.Constituents.Cast<LiteralRuntimeType>().Select(l => l.Text).ToArray());
    }

    [Fact]
    [SpecificationTest("TR-028-C")]
    public void TypeofQueryConvertsToReferencedValueType()
    {
        var converter = new ParsedTypeConverter(null,
            name => name == "answer" ? PrimitiveTypes.Number : null);

        Assert.Same(PrimitiveTypes.Number, ConvertAlias("type T = typeof answer;", converter));
        var ex = Assert.Throws<InvalidOperationException>(() => ConvertAlias("type U = typeof missing;", converter));
        Assert.Contains("missing", ex.Message);
    }

    [Fact]
    [SpecificationTest("TR-032-A")]
    public void PromiseTypeConvertsToPromiseRuntimeType()
    {
        var converted = ConvertAlias("type P = Promise<number>;");

        var promise = Assert.IsType<PromiseRuntimeType>(converted);
        Assert.Same(PrimitiveTypes.Number, promise.ValueType);
        Assert.Equal(8, promise.Size);
        Assert.True(promise.IsReferenceType);
    }
}
