using TypeScriptRuntime.Parsing;

namespace TypeScriptRuntime.TypeSystem;

/// <summary>An array type: a reference (8 bytes) to elements of <see cref="ElementType"/> (TR-006-C).</summary>
/// <param name="elementType">The element type.</param>
public sealed class ArrayRuntimeType(RuntimeType elementType) : RuntimeType
{
    /// <summary>The element type.</summary>
    public RuntimeType ElementType { get; } = elementType ?? throw new ArgumentNullException(nameof(elementType));
    /// <summary>Stride in bytes between consecutive elements.</summary>
    public int ElementSize => ElementType.Size;
    /// <inheritdoc />
    public override int Size => 8;
    /// <inheritdoc />
    public override int Alignment => 8;
    /// <inheritdoc />
    public override RuntimeTypeKind Kind => RuntimeTypeKind.Array;
    /// <inheritdoc />
    public override bool IsReferenceType => true;
}

/// <summary>A tuple type: fixed elements laid out like an anonymous struct (TR-006-B/C).</summary>
public sealed class TupleRuntimeType : RuntimeType
{
    private readonly int[] _offsets;

    /// <summary>Creates a tuple type and lays out its elements sequentially.</summary>
    /// <param name="elements">Element types in order.</param>
    public TupleRuntimeType(IReadOnlyList<RuntimeType> elements)
    {
        ArgumentNullException.ThrowIfNull(elements);
        (Size, Alignment, _offsets) = LayoutCalculator.Compute(elements);
        Elements = elements;
    }

    /// <summary>Element types in order.</summary>
    public IReadOnlyList<RuntimeType> Elements { get; }
    /// <inheritdoc />
    public override int Size { get; }
    /// <inheritdoc />
    public override int Alignment { get; }
    /// <inheritdoc />
    public override RuntimeTypeKind Kind => RuntimeTypeKind.Tuple;

    /// <summary>Byte offset of element <paramref name="index"/> in the tuple layout.</summary>
    /// <param name="index">Element position.</param>
    /// <exception cref="ArgumentOutOfRangeException">Index outside the tuple.</exception>
    public int GetElementOffset(int index)
    {
        if ((uint)index >= (uint)_offsets.Length)
            throw new ArgumentOutOfRangeException(nameof(index), index, "Tuple element index out of range.");
        return _offsets[index];
    }

    /// <summary>Byte offset of every element, in order.</summary>
    public IReadOnlyList<int> ElementOffsets => _offsets;
}

/// <summary>A function type: a single pointer-sized callable (TR-006-C retains
/// parameter and return constituents).</summary>
/// <param name="parameters">Parameter types in order.</param>
/// <param name="returnType">The return type.</param>
public sealed class FunctionRuntimeType(IReadOnlyList<RuntimeType> parameters, RuntimeType returnType) : RuntimeType
{
    /// <summary>Parameter types in order.</summary>
    public IReadOnlyList<RuntimeType> Parameters { get; } = parameters ?? throw new ArgumentNullException(nameof(parameters));
    /// <summary>The return type.</summary>
    public RuntimeType ReturnType { get; } = returnType ?? throw new ArgumentNullException(nameof(returnType));
    /// <inheritdoc />
    public override int Size => 8;
    /// <inheritdoc />
    public override int Alignment => 8;
    /// <inheritdoc />
    public override RuntimeTypeKind Kind => RuntimeTypeKind.Function;
    /// <inheritdoc />
    public override bool IsReferenceType => true;
}

/// <summary>A union type recording its constituents (TR-006-C). Runtime size is
/// the largest constituent (alignment likewise); tagging is a later concern.</summary>
/// <param name="constituents">Member types (at least one required).</param>
public sealed class UnionRuntimeType(IReadOnlyList<RuntimeType> constituents) : RuntimeType
{
    /// <summary>Member types.</summary>
    public IReadOnlyList<RuntimeType> Constituents { get; } =
        constituents.Count > 0 ? constituents : throw new ArgumentException("Union needs at least one constituent.", nameof(constituents));
    /// <inheritdoc />
    public override int Size => Constituents.Max(c => c.Size);
    /// <inheritdoc />
    public override int Alignment => Constituents.Max(c => c.Alignment);
    /// <inheritdoc />
    public override RuntimeTypeKind Kind => RuntimeTypeKind.Union;
}

/// <summary>An intersection type recording its constituents (TR-006-C). When every
/// constituent is an object type, fields are merged (first occurrence wins) and
/// layout is computed over the merged fields; otherwise size/alignment are the maxima.</summary>
public sealed class IntersectionRuntimeType : RuntimeType
{
    /// <summary>Creates an intersection, merging object constituents when possible.</summary>
    /// <param name="constituents">Member types (at least one required).</param>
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

    /// <summary>Member types.</summary>
    public IReadOnlyList<RuntimeType> Constituents { get; }

    /// <summary>The merged object layout when all constituents are object types; otherwise null.</summary>
    public ObjectRuntimeType? MergedObject { get; }

    /// <inheritdoc />
    public override int Size { get; }
    /// <inheritdoc />
    public override int Alignment { get; }
    /// <inheritdoc />
    public override RuntimeTypeKind Kind => RuntimeTypeKind.Intersection;
}

/// <summary>A literal type (e.g. <c>42</c>, <c>"x"</c>, <c>true</c>, <c>null</c>) with
/// the primitive type it is a subtype of (TR-006-C).</summary>
public sealed class LiteralRuntimeType : RuntimeType
{
    /// <summary>Creates a literal type and resolves its underlying primitive.</summary>
    /// <param name="literalKind">Which literal form this is.</param>
    /// <param name="text">The literal's source text (for diagnostics/identity).</param>
    /// <param name="isUndefinedLiteral">True for the bare <c>undefined</c> literal.</param>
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

    /// <summary>Which literal form this is.</summary>
    public LiteralKind LiteralKind { get; }
    /// <summary>The literal's source text.</summary>
    public string Text { get; }
    /// <summary>The primitive type this literal is a subtype of.</summary>
    public PrimitiveRuntimeType Underlying { get; }
    /// <inheritdoc />
    public override int Size => Underlying.Size;
    /// <inheritdoc />
    public override int Alignment => Underlying.Alignment;
    /// <inheritdoc />
    public override RuntimeTypeKind Kind => RuntimeTypeKind.Literal;
}

/// <summary>A promise of <see cref="ValueType"/> (TR-032): a reference (8 bytes)
/// whose awaited value has the wrapped type.</summary>
/// <param name="valueType">The fulfilled-value type.</param>
public sealed class PromiseRuntimeType(RuntimeType valueType) : RuntimeType
{
    /// <summary>The fulfilled-value type.</summary>
    public RuntimeType ValueType { get; } = valueType ?? throw new ArgumentNullException(nameof(valueType));
    /// <inheritdoc />
    public override int Size => 8;
    /// <inheritdoc />
    public override int Alignment => 8;
    /// <inheritdoc />
    public override RuntimeTypeKind Kind => RuntimeTypeKind.Promise;
    /// <inheritdoc />
    public override bool IsReferenceType => true;
}
