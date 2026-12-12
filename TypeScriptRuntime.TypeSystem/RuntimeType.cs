namespace TypeScriptRuntime.TypeSystem;

/// <summary>Category of a runtime type representation (TR-006).</summary>
public enum RuntimeTypeKind
{
    Primitive, Object, Array, Tuple, Function, Union, Intersection, Literal, Promise,
}

/// <summary>Base of the runtime-usable type system (TR-006). Every type has a
/// defined byte <see cref="Size"/> and <see cref="Alignment"/> so downstream
/// IR lowering (TR-009) and code generation (TR-012) never guess layout.
/// Semantic questions (assignability, scopes) are TR-007/TR-008, not here.</summary>
public abstract class RuntimeType
{
    /// <summary>Size in bytes of a value of this type.</summary>
    public abstract int Size { get; }

    /// <summary>Required alignment in bytes (power of two, >= 1).</summary>
    public abstract int Alignment { get; }

    public abstract RuntimeTypeKind Kind { get; }

    public virtual bool IsPrimitive => false;
    public virtual bool IsReferenceType => false;

    internal static int AlignUp(int value, int alignment) =>
        alignment <= 1 ? value : (value + alignment - 1) / alignment * alignment;
}

/// <summary>Sequential struct layout: each field aligned to its type, tail padded
/// to the maximum field alignment. Shared by objects and tuples.</summary>
internal static class LayoutCalculator
{
    public static (int Size, int Alignment, int[] Offsets) Compute(IReadOnlyList<RuntimeType> fields)
    {
        var offsets = new int[fields.Count];
        int offset = 0;
        int maxAlignment = 1;
        for (int i = 0; i < fields.Count; i++)
        {
            RuntimeType field = fields[i];
            int alignment = Math.Max(1, field.Alignment);
            maxAlignment = Math.Max(maxAlignment, alignment);
            offset = RuntimeType.AlignUp(offset, alignment);
            offsets[i] = offset;
            offset += field.Size;
        }
        return (RuntimeType.AlignUp(offset, maxAlignment), maxAlignment, offsets);
    }
}

/// <summary>The primitive kinds of the runtime type system.</summary>
public enum PrimitiveKind
{
    Number, String, Boolean, BigInt, Symbol, Any, Unknown, Object, Null, Undefined, Void, Never,
}

/// <summary>A primitive runtime type with a defined size/alignment (TR-006-A).
/// Layout choices: number is f64 (8/8); string/bigint/symbol/object/null/
/// undefined are pointer-sized references (8/8); boolean is 1/1; any/unknown
/// are tagged values (8 payload + 8 tag = 16/8); void/never are uninhabited
/// or value-less (0/1).</summary>
public sealed class PrimitiveRuntimeType : RuntimeType
{
    public PrimitiveRuntimeType(PrimitiveKind primitiveKind, int size, int alignment)
    {
        if (size < 0) throw new ArgumentOutOfRangeException(nameof(size), "Primitive size cannot be negative.");
        if (alignment < 1 || (alignment & (alignment - 1)) != 0)
            throw new ArgumentOutOfRangeException(nameof(alignment), "Alignment must be a power of two >= 1.");
        PrimitiveKind = primitiveKind;
        Size = size;
        Alignment = alignment;
    }

    public PrimitiveKind PrimitiveKind { get; }
    public override int Size { get; }
    public override int Alignment { get; }
    public override RuntimeTypeKind Kind => RuntimeTypeKind.Primitive;
    public override bool IsPrimitive => true;
    public override bool IsReferenceType =>
        PrimitiveKind is PrimitiveKind.String or PrimitiveKind.BigInt or PrimitiveKind.Symbol
            or PrimitiveKind.Object or PrimitiveKind.Null or PrimitiveKind.Undefined;

    /// <summary>The TypeScript keyword naming this primitive (e.g. "number").</summary>
    public string Name => PrimitiveKind.ToString().ToLowerInvariant();
}

/// <summary>Canonical primitive instances with their defined runtime sizes (TR-006-A).</summary>
public static class PrimitiveTypes
{
    public static PrimitiveRuntimeType Number { get; } = new(PrimitiveKind.Number, size: 8, alignment: 8);
    public static PrimitiveRuntimeType String { get; } = new(PrimitiveKind.String, size: 8, alignment: 8);
    public static PrimitiveRuntimeType Boolean { get; } = new(PrimitiveKind.Boolean, size: 1, alignment: 1);
    public static PrimitiveRuntimeType BigInt { get; } = new(PrimitiveKind.BigInt, size: 8, alignment: 8);
    public static PrimitiveRuntimeType Symbol { get; } = new(PrimitiveKind.Symbol, size: 8, alignment: 8);
    public static PrimitiveRuntimeType Any { get; } = new(PrimitiveKind.Any, size: 16, alignment: 8);
    public static PrimitiveRuntimeType Unknown { get; } = new(PrimitiveKind.Unknown, size: 16, alignment: 8);
    public static PrimitiveRuntimeType Object { get; } = new(PrimitiveKind.Object, size: 8, alignment: 8);
    public static PrimitiveRuntimeType Null { get; } = new(PrimitiveKind.Null, size: 8, alignment: 8);
    public static PrimitiveRuntimeType Undefined { get; } = new(PrimitiveKind.Undefined, size: 8, alignment: 8);
    public static PrimitiveRuntimeType Void { get; } = new(PrimitiveKind.Void, size: 0, alignment: 1);
    public static PrimitiveRuntimeType Never { get; } = new(PrimitiveKind.Never, size: 0, alignment: 1);
}
