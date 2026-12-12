using TypeScriptRuntime.Parsing;
using TypeScriptRuntime.Tokenisation;

namespace TypeScriptRuntime.TypeSystem;

/// <summary>
/// Converts parsed AST type nodes (TR-004) into runtime types (TR-006).
/// Named (reference) types resolve through the optional resolver delegate —
/// scope resolution proper is TR-007; unresolved names fail loudly instead of
/// inventing a layout. Conditional/operator/query types need semantic
/// evaluation (TR-007/008) and are rejected explicitly.
/// </summary>
public sealed class ParsedTypeConverter(Func<string, RuntimeType?>? resolveNamedType = null)
{
    public RuntimeType Convert(TypeNode type)
    {
        ArgumentNullException.ThrowIfNull(type);
        return type switch
        {
            PrimitiveTypeNode primitive => FromPrimitiveToken(primitive.Token.Kind),
            LiteralTypeNode literal => FromLiteral(literal.Literal),
            TypeReferenceNode reference => resolveNamedType?.Invoke(reference.Name)
                ?? throw new InvalidOperationException(
                    $"Cannot convert unresolved type name '{reference.Name}' to a runtime type; supply a resolver."),
            ArrayTypeNode array => new ArrayRuntimeType(Convert(array.ElementType)),
            TupleTypeNode tuple => new TupleRuntimeType(tuple.Elements.Select(Convert).ToArray()),
            UnionTypeNode union => new UnionRuntimeType(union.Types.Select(Convert).ToArray()),
            IntersectionTypeNode intersection => new IntersectionRuntimeType(intersection.Types.Select(Convert).ToArray()),
            FunctionTypeNode function => new FunctionRuntimeType(
                function.Parameters.Select(p => p.Type is null ? PrimitiveTypes.Any : Convert(p.Type)).ToArray(),
                Convert(function.ReturnType)),
            ObjectTypeNode objectType => ConvertObjectType(objectType),
            IndexedAccessTypeNode indexed => ConvertIndexedAccess(indexed),
            TemplateLiteralTypeNode => PrimitiveTypes.String,
            NonNullTypeNode nonNull => Convert(nonNull.Type),
            RestTypeNode rest => Convert(rest.Type),
            OptionalTypeNode optional => Convert(optional.Type),
            _ => throw new NotSupportedException(
                $"AST type kind {type.Kind} needs semantic evaluation before runtime layout (later TR)."),
        };
    }

    private static PrimitiveRuntimeType FromPrimitiveToken(TokenKind kind) => kind switch
    {
        TokenKind.KeywordNumber => PrimitiveTypes.Number,
        TokenKind.KeywordString => PrimitiveTypes.String,
        TokenKind.KeywordBoolean => PrimitiveTypes.Boolean,
        TokenKind.KeywordBigInt => PrimitiveTypes.BigInt,
        TokenKind.KeywordSymbol => PrimitiveTypes.Symbol,
        TokenKind.KeywordAny => PrimitiveTypes.Any,
        TokenKind.KeywordUnknown => PrimitiveTypes.Unknown,
        TokenKind.KeywordObject => PrimitiveTypes.Object,
        TokenKind.KeywordVoid => PrimitiveTypes.Void,
        TokenKind.KeywordNever => PrimitiveTypes.Never,
        TokenKind.KeywordNull => PrimitiveTypes.Null,
        TokenKind.KeywordUndefined => PrimitiveTypes.Undefined,
        _ => throw new NotSupportedException($"'{kind}' is not a primitive type keyword."),
    };

    private static LiteralRuntimeType FromLiteral(LiteralNode literal) =>
        literal.LiteralKind == LiteralKind.Null && literal.Text == "undefined"
            ? new LiteralRuntimeType(literal.LiteralKind, literal.Text, isUndefinedLiteral: true)
            : new LiteralRuntimeType(literal.LiteralKind, literal.Text);

    private ObjectRuntimeType ConvertObjectType(ObjectTypeNode objectType)
    {
        var fields = new List<(string Name, RuntimeType Type, bool IsReadonly, bool IsOptional)>();
        foreach (AstNode member in objectType.Members)
        {
            switch (member)
            {
                case PropertySignatureNode property:
                    fields.Add((property.Name,
                        property.Type is null ? PrimitiveTypes.Any : Convert(property.Type),
                        property.IsReadonly, property.IsOptional));
                    break;
                case MethodSignatureNode method:
                    fields.Add((method.Name, new FunctionRuntimeType(
                        method.Parameters.Select(p => p.Type is null ? PrimitiveTypes.Any : Convert(p.Type)).ToArray(),
                        method.ReturnType is null ? PrimitiveTypes.Void : Convert(method.ReturnType)),
                        false, false));
                    break;
                case MappedTypeNode mapped:
                    foreach (FieldLayout field in ConvertMappedType(mapped).Fields)
                        fields.Add((field.Name, field.Type, field.IsReadonly, field.IsOptional));
                    break;
                default:
                    throw new NotSupportedException(
                        $"Object type member kind {member.Kind} has no fixed field layout.");
            }
        }
        return new ObjectRuntimeType(fields);
    }

    /// <summary>Evaluate a mapped type over a concrete key union (TR-027): one field per
    /// string-literal key, with the key parameter substituted in the value and remap
    /// types, and readonly/optional modifiers retained on every generated field.</summary>
    private ObjectRuntimeType ConvertMappedType(MappedTypeNode mapped)
    {
        RuntimeType keys = Convert(mapped.KeyType);
        IReadOnlyList<RuntimeType> keyTypes = keys switch
        {
            UnionRuntimeType union => union.Constituents,
            LiteralRuntimeType literal => [literal],
            _ => throw new NotSupportedException(
                $"Mapped type keys of kind {keys.Kind} do not evaluate to a fixed field layout; a concrete string-literal union is required."),
        };
        bool isReadonly = mapped.ReadonlyModifier ?? false;
        bool isOptional = mapped.OptionalModifier ?? false;
        var fields = new List<(string Name, RuntimeType Type, bool IsReadonly, bool IsOptional)>();
        foreach (RuntimeType keyType in keyTypes)
        {
            if (keyType is not LiteralRuntimeType literal || literal.LiteralKind != LiteralKind.String)
                throw new NotSupportedException(
                    $"Mapped type keys must be string literals, got {keyType.Kind} key '{keyType}'.");
            string keyName = Unquote(literal.Text);
            RuntimeType ConvertWithKey(TypeNode type) =>
                new ParsedTypeConverter(name => name == mapped.KeyParameterName
                    ? keyType
                    : resolveNamedType?.Invoke(name)).Convert(type);
            if (mapped.KeyRemapType is not null)
            {
                RuntimeType remapped = ConvertWithKey(mapped.KeyRemapType);
                if (remapped is not LiteralRuntimeType remappedLiteral || remappedLiteral.LiteralKind != LiteralKind.String)
                    throw new NotSupportedException(
                        $"Mapped type key remapping must evaluate to a string literal, got {remapped.Kind}.");
                keyName = Unquote(remappedLiteral.Text);
            }
            fields.Add((keyName, ConvertWithKey(mapped.ValueType), isReadonly, isOptional));
        }
        return new ObjectRuntimeType(fields);
    }

    private RuntimeType ConvertIndexedAccess(IndexedAccessTypeNode indexed)
    {
        RuntimeType objectType = Convert(indexed.ObjectType);
        if (objectType is ObjectRuntimeType obj)
        {
            string? fieldName = indexed.IndexType switch
            {
                LiteralTypeNode { Literal.LiteralKind: LiteralKind.String } literalType => Unquote(literalType.Literal.Text),
                // Key-parameter references inside mapped types resolve via the scoped resolver (TR-027).
                TypeReferenceNode reference when resolveNamedType?.Invoke(reference.Name) is LiteralRuntimeType { LiteralKind: LiteralKind.String } resolved => Unquote(resolved.Text),
                _ => null,
            };
            if (fieldName is not null)
                return obj.GetField(fieldName)?.Type
                    ?? throw new InvalidOperationException($"Indexed access '{fieldName}' names no field of the object type.");
        }
        throw new NotSupportedException(
            $"Indexed access on runtime kind {objectType.Kind} is not evaluable in the converter; semantic analysis (TR-008) decides it.");
    }

    private static string Unquote(string text) =>
        text.Length >= 2 && (text[0] is '"' or '\'') && text[^1] == text[0] ? text[1..^1] : text;
}
