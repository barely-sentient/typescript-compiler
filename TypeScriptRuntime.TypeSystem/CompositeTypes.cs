using TypeScriptRuntime.Parsing;

namespace TypeScriptRuntime.TypeSystem;

/// <summary>An array type: a reference (8 bytes) to elements of <see cref="ElementType"/> (TR-006-C).</summary>
public sealed class ArrayRuntimeType(RuntimeType elementType) : RuntimeType
{
    public RuntimeType ElementType { get; } = elementType ?? throw new ArgumentNullException(nameof(elementType));
    public int ElementSize => ElementType.Size;
    public override int Size => 8;
    public override int Alignment => 8;
    public override RuntimeTypeKind Kind => RuntimeTypeKind.Array;
    public override bool IsReferenceType => true;
}

/// <summary>A tuple type: fixed elements laid out like an anonymous struct (TR-006-B/C).</summary>
public sealed class TupleRuntimeType : RuntimeType
{
    private readonly int[] _offsets;

    public TupleRuntimeType(IReadOnlyList<RuntimeType> elements)
    {
        ArgumentNullException.ThrowIfNull(elements);
        (Size, Alignment, _offsets) = LayoutCalculator.Compute(elements);
        Elements = elements;
    }

    public IReadOnlyList<RuntimeType> Elements { get; }
    public override int Size { get; }
    public override int Alignment { get; }
    public override RuntimeTypeKind Kind => RuntimeTypeKind.Tuple;

    /// <exception cref="ArgumentOutOfRangeException">Index outside the tuple.</exception>
    public int GetElementOffset(int index)
    {
        if ((uint)index >= (uint)_offsets.Length)
            throw new ArgumentOutOfRangeException(nameof(index), index, "Tuple element index out of range.");
        return _offsets[index];
    }

    public IReadOnlyList<int> ElementOffsets => _offsets;
}

/// <summary>A function type: a single pointer-sized callable (TR-006-C retains
/// parameter and return constituents).</summary>
public sealed class FunctionRuntimeType(IReadOnlyList<RuntimeType> parameters, RuntimeType returnType) : RuntimeType
{
    public IReadOnlyList<RuntimeType> Parameters { get; } = parameters ?? throw new ArgumentNullException(nameof(parameters));
    public RuntimeType ReturnType { get; } = returnType ?? throw new ArgumentNullException(nameof(returnType));
    public override int Size => 8;
    public override int Alignment => 8;
    public override RuntimeTypeKind Kind => RuntimeTypeKind.Function;
    public override bool IsReferenceType => true;
}

/// <summary>A union type recording its constituents (TR-006-C). Runtime size is
/// the largest constituent (alignment likewise); tagging is a later concern.</summary>
public sealed class UnionRuntimeType(IReadOnlyList<RuntimeType> constituents) : RuntimeType
{
    public IReadOnlyList<RuntimeType> Constituents { get; } =
        constituents.Count > 0 ? constituents : throw new ArgumentException("Union needs at least one constituent.", nameof(constituents));
    public override int Size => Constituents.Max(c => c.Size);
    public override int Alignment => Constituents.Max(c => c.Alignment);
    public override RuntimeTypeKind Kind => RuntimeTypeKind.Union;
}

/// <summary>An intersection type recording its constituents (TR-006-C). When every
/// constituent is an object type, fields are merged (first occurrence wins) and
/// layout is computed over the merged fields; otherwise size/alignment are the maxima.</summary>
public sealed class IntersectionRuntimeType : RuntimeType
{
    public IntersectionRuntimeType(IReadOnlyList<RuntimeType> constituents)
    {
        ArgumentNullException.ThrowIfNull(constituents);
        if (constituents.Count == 0)
            throw new ArgumentException("Intersection needs at least one constituent.", nameof(constituents));
        Constituents = constituents;

        if (constituents.All(c => c is ObjectRuntimeType))
        {
            var merged = new List<FieldLayout>();
            var seen = new HashSet<string>(StringComparer.Ordinal);
            foreach (var objectType in constituents.Cast<ObjectRuntimeType>())
            foreach (var field in objectType.Fields)
                if (seen.Add(field.Name)) merged.Add(field);
            MergedObject = new ObjectRuntimeType(merged.Select(f => (f.Name, f.Type, f.IsReadonly, f.IsOptional)).ToArray());
            Size = MergedObject.Size;
            Alignment = MergedObject.Alignment;
        }
        else
        {
            MergedObject = null;
            Size = constituents.Max(c => c.Size);
            Alignment = constituents.Max(c => c.Alignment);
        }
    }

    public IReadOnlyList<RuntimeType> Constituents { get; }

    /// <summary>The merged object layout when all constituents are object types; otherwise null.</summary>
    public ObjectRuntimeType? MergedObject { get; }

    public override int Size { get; }
    public override int Alignment { get; }
    public override RuntimeTypeKind Kind => RuntimeTypeKind.Intersection;
}

/// <summary>A literal type (e.g. <c>42</c>, <c>"x"</c>, <c>true</c>, <c>null</c>) with
/// the primitive type it is a subtype of (TR-006-C).</summary>
public sealed class LiteralRuntimeType : RuntimeType
{
    public LiteralRuntimeType(LiteralKind literalKind, string text, bool isUndefinedLiteral = false)
    {
        LiteralKind = literalKind;
        Text = text ?? throw new ArgumentNullException(nameof(text));
        Underlying = (literalKind, isUndefinedLiteral) switch
        {
            (LiteralKind.Numeric, _) => PrimitiveTypes.Number,
            (LiteralKind.String, _) => PrimitiveTypes.String,
            (LiteralKind.True or LiteralKind.False, _) => PrimitiveTypes.Boolean,
            (LiteralKind.RegExp, _) => PrimitiveTypes.Object,
            (_, true) => PrimitiveTypes.Undefined,
            _ => PrimitiveTypes.Null,
        };
    }

    public LiteralKind LiteralKind { get; }
    public string Text { get; }
    public PrimitiveRuntimeType Underlying { get; }
    public override int Size => Underlying.Size;
    public override int Alignment => Underlying.Alignment;
    public override RuntimeTypeKind Kind => RuntimeTypeKind.Literal;
}

/// <summary>A promise of <see cref="ValueType"/> (TR-032): a reference (8 bytes)
/// whose awaited value has the wrapped type.</summary>
public sealed class PromiseRuntimeType(RuntimeType valueType) : RuntimeType
{
    public RuntimeType ValueType { get; } = valueType ?? throw new ArgumentNullException(nameof(valueType));
    public override int Size => 8;
    public override int Alignment => 8;
    public override RuntimeTypeKind Kind => RuntimeTypeKind.Promise;
    public override bool IsReferenceType => true;
}
