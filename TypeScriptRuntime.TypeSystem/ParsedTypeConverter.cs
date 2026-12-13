using TypeScriptRuntime.Parsing;
using TypeScriptRuntime.Tokenisation;

namespace TypeScriptRuntime.TypeSystem;

/// <summary>
/// Converts parsed AST type nodes (TR-004) into runtime types (TR-006).
/// Named (reference) types resolve through the optional resolver delegate —
/// scope resolution proper is TR-007; unresolved names fail loudly instead of
/// inventing a layout. Conditional, keyof/infer operator and typeof query
/// types evaluate over concrete inputs (TR-028); non-concrete forms (keyof on
/// arrays, infer outside an extends pattern) fail loudly.
/// </summary>
/// <param name="resolveNamedType">Resolves a referenced type name, or returns null (loud failure).</param>
/// <param name="resolveValueType">Resolves a <c>typeof</c> query's value name to its type, or returns null.</param>
public sealed class ParsedTypeConverter(
    Func<string, RuntimeType?>? resolveNamedType = null,
    Func<string, RuntimeType?>? resolveValueType = null)
{
    /// <summary>Converts one parsed type node into its runtime type.</summary>
    /// <param name="type">The type-syntax node to convert.</param>
    /// <returns>The runtime type with defined size/alignment.</returns>
    public RuntimeType Convert(TypeNode type)
    {
        ArgumentNullException.ThrowIfNull(type);
        return type switch
        {
            PrimitiveTypeNode primitive => FromPrimitiveToken(primitive.Token.Kind),
            LiteralTypeNode literal => FromLiteral(literal.Literal),
            TypeReferenceNode reference => ConvertTypeReference(reference),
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
            ConditionalTypeNode conditional => ConvertConditional(conditional),
            OperatorTypeNode operatorType => ConvertOperator(operatorType),
            TypeQueryNode query => ConvertTypeQuery(query),
            _ => throw new NotSupportedException(
                $"AST type kind {type.Kind} needs semantic evaluation before runtime layout (later TR)."),
        };
    }

    private RuntimeType ConvertTypeReference(TypeReferenceNode reference)
    {
        // Builtin Promise<T> unless the host defines its own Promise type (TR-032).
        if (reference.Name == "Promise" && resolveNamedType?.Invoke("Promise") is null)
        {
            if (reference.TypeArguments.Count != 1)
                throw new InvalidOperationException(
                    $"Promise requires exactly one type argument but got {reference.TypeArguments.Count}.");
            return new PromiseRuntimeType(Convert(reference.TypeArguments[0]));
        }
        return resolveNamedType?.Invoke(reference.Name)
            ?? throw new InvalidOperationException(
                $"Cannot convert unresolved type name '{reference.Name}' to a runtime type; supply a resolver.");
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

    // ---------- conditional / operator / query evaluation (TR-028) ----------

    private RuntimeType ConvertTypeQuery(TypeQueryNode query) =>
        resolveValueType?.Invoke(query.Name)
        ?? throw new InvalidOperationException(
            $"typeof query '{query.Name}' has no registered value type; supply a value-type resolver to the converter.");

    private RuntimeType ConvertOperator(OperatorTypeNode operatorType) => operatorType.Operator switch
    {
        TokenKind.KeywordKeyOf => ConvertKeyOf(Convert(operatorType.Type)),
        TokenKind.KeywordInfer => throw new NotSupportedException(
            "'infer' is only evaluable inside the extends pattern of a conditional type."),
        TokenKind.KeywordReadonly => throw new NotSupportedException(
            "The 'readonly' operator type has no distinct runtime layout in this slice."),
        TokenKind.KeywordUnique => throw new NotSupportedException(
            "The 'unique' operator type has no distinct runtime layout in this slice."),
        _ => throw new NotSupportedException($"Operator type '{operatorType.Operator}' is not evaluable."),
    };

    private static RuntimeType ConvertKeyOf(RuntimeType subject) => subject switch
    {
        ObjectRuntimeType obj => LiteralUnion(obj.Fields.Select(f => f.Name)),
        TupleRuntimeType tuple => LiteralUnion(
            Enumerable.Range(0, tuple.Elements.Count).Select(i => i.ToString(System.Globalization.CultureInfo.InvariantCulture))
                .Append("length")),
        IntersectionRuntimeType { MergedObject: { } merged } => ConvertKeyOf(merged),
        _ => throw new NotSupportedException(
            $"keyof on runtime kind {subject.Kind} does not evaluate to a fixed literal union."),
    };

    private static RuntimeType LiteralUnion(IEnumerable<string> names)
    {
        var literals = names
            .Select(name => (RuntimeType)new LiteralRuntimeType(LiteralKind.String, $"\"{name}\""))
            .ToArray();
        return literals.Length switch
        {
            0 => PrimitiveTypes.Never,
            1 => literals[0],
            _ => new UnionRuntimeType(literals),
        };
    }

    private RuntimeType ConvertConditional(ConditionalTypeNode conditional)
    {
        var inferNames = new HashSet<string>(StringComparer.Ordinal);
        CollectInferNames(conditional.ExtendsType, inferNames);
        RuntimeType checkType = Convert(conditional.CheckType);
        if (inferNames.Count > 0)
        {
            var bindings = new Dictionary<string, RuntimeType>(StringComparer.Ordinal);
            bool matched = MatchExtendsPattern(conditional.ExtendsType, checkType, bindings);
            RuntimeType ConvertBranch(TypeNode branch) => new ParsedTypeConverter(
                name => bindings.TryGetValue(name, out var bound) ? bound : resolveNamedType?.Invoke(name),
                resolveValueType).Convert(branch);
            return matched ? ConvertBranch(conditional.TrueType) : ConvertBranch(conditional.FalseType);
        }
        if (checkType is PrimitiveRuntimeType { PrimitiveKind: PrimitiveKind.Never })
            return PrimitiveTypes.Never;
        RuntimeType targetType = Convert(conditional.ExtendsType);
        if (IsAny(checkType) || IsAny(targetType))
        {
            RuntimeType trueType = Convert(conditional.TrueType);
            RuntimeType falseType = Convert(conditional.FalseType);
            return ReferenceEquals(trueType, falseType)
                ? trueType
                : new UnionRuntimeType([trueType, falseType]);
        }
        return TypeExtends(checkType, targetType) ? Convert(conditional.TrueType) : Convert(conditional.FalseType);
    }

    private static bool IsAny(RuntimeType type) =>
        type is PrimitiveRuntimeType { PrimitiveKind: PrimitiveKind.Any };

    private static void CollectInferNames(TypeNode node, HashSet<string> names)
    {
        if (node is OperatorTypeNode { Operator: TokenKind.KeywordInfer, Type: TypeReferenceNode reference })
            names.Add(reference.Name);
        foreach (AstNode child in node.Children)
            if (child is TypeNode typeChild)
                CollectInferNames(typeChild, names);
    }

    private bool MatchExtendsPattern(TypeNode pattern, RuntimeType subject, Dictionary<string, RuntimeType> bindings)
    {
        switch (pattern)
        {
            case OperatorTypeNode { Operator: TokenKind.KeywordInfer, Type: TypeReferenceNode reference }:
                bindings[reference.Name] = subject;
                return true;
            case TypeReferenceNode { Name: "Array", TypeArguments.Count: 1 } arrayReference:
                return subject is ArrayRuntimeType arrayRefSubject
                    && MatchExtendsPattern(arrayReference.TypeArguments[0], arrayRefSubject.ElementType, bindings);
            case ArrayTypeNode arrayPattern:
                return subject is ArrayRuntimeType arraySubject
                    && MatchExtendsPattern(arrayPattern.ElementType, arraySubject.ElementType, bindings);
            case TupleTypeNode tuplePattern:
            {
                if (subject is not TupleRuntimeType tupleSubject
                    || tupleSubject.Elements.Count != tuplePattern.Elements.Count)
                    return false;
                for (int i = 0; i < tuplePattern.Elements.Count; i++)
                    if (!MatchExtendsPattern(tuplePattern.Elements[i], tupleSubject.Elements[i], bindings))
                        return false;
                return true;
            }
            case ObjectTypeNode objectPattern:
            {
                if (subject is not ObjectRuntimeType objectSubject) return false;
                foreach (AstNode member in objectPattern.Members)
                {
                    switch (member)
                    {
                        case PropertySignatureNode property:
                            if (objectSubject.GetField(property.Name) is not { } field) return false;
                            if (property.Type is not null
                                && !MatchExtendsPattern(property.Type, field.Type, bindings))
                                return false;
                            break;
                        case MethodSignatureNode:
                            break; // method shapes fall back to the structural extends check below
                        case MappedTypeNode:
                            return TypeExtends(subject, Convert(pattern));
                        default:
                            return TypeExtends(subject, Convert(pattern));
                    }
                }
                return true;
            }
            case UnionTypeNode unionPattern:
            {
                foreach (TypeNode alternative in unionPattern.Types)
                {
                    var trial = new Dictionary<string, RuntimeType>(bindings, StringComparer.Ordinal);
                    if (MatchExtendsPattern(alternative, subject, trial))
                    {
                        bindings.Clear();
                        foreach ((string name, RuntimeType bound) in trial) bindings[name] = bound;
                        return true;
                    }
                }
                return false;
            }
            case IntersectionTypeNode intersectionPattern:
            {
                foreach (TypeNode constituent in intersectionPattern.Types)
                    if (!MatchExtendsPattern(constituent, subject, bindings))
                        return false;
                return true;
            }
            default:
            {
                RuntimeType converted = new ParsedTypeConverter(
                    name => bindings.TryGetValue(name, out var bound) ? bound : resolveNamedType?.Invoke(name),
                    resolveValueType).Convert(pattern);
                return TypeExtends(subject, converted);
            }
        }
    }

    /// <summary>Structural <c>extends</c> (assignability) over concrete runtime types.</summary>
    private static bool TypeExtends(RuntimeType subject, RuntimeType target)
    {
        if (ReferenceEquals(subject, target)) return true;
        if (target is PrimitiveRuntimeType { PrimitiveKind: PrimitiveKind.Unknown or PrimitiveKind.Any }) return true;
        if (subject is PrimitiveRuntimeType { PrimitiveKind: PrimitiveKind.Never }) return true;
        if (subject is UnionRuntimeType subjectUnion)
            return subjectUnion.Constituents.All(c => TypeExtends(c, target));
        if (target is UnionRuntimeType targetUnion)
            return targetUnion.Constituents.Any(c => TypeExtends(subject, c));
        if (subject is LiteralRuntimeType literal)
        {
            if (target is LiteralRuntimeType targetLiteral)
                return literal.LiteralKind == targetLiteral.LiteralKind
                    && string.Equals(literal.Text, targetLiteral.Text, StringComparison.Ordinal);
            return TypeExtends(literal.Underlying, target);
        }
        if (target is PrimitiveRuntimeType targetPrimitive)
        {
            if (targetPrimitive.PrimitiveKind == PrimitiveKind.Object)
                return subject is ObjectRuntimeType or ArrayRuntimeType or TupleRuntimeType or FunctionRuntimeType
                    || subject is IntersectionRuntimeType { MergedObject: not null };
            return subject is PrimitiveRuntimeType subjectPrimitive
                && subjectPrimitive.PrimitiveKind == targetPrimitive.PrimitiveKind;
        }
        if (subject is IntersectionRuntimeType { MergedObject: { } subjectMerged })
            return TypeExtends(subjectMerged, target);
        if (target is IntersectionRuntimeType { MergedObject: { } targetMerged })
            return TypeExtends(subject, targetMerged);
        if (subject is ObjectRuntimeType subjectObject && target is ObjectRuntimeType targetObject)
            return targetObject.Fields.All(targetField =>
                subjectObject.GetField(targetField.Name) is { } subjectField
                && TypeExtends(subjectField.Type, targetField.Type));
        if (subject is ArrayRuntimeType subjectArray && target is ArrayRuntimeType targetArray)
            return TypeExtends(subjectArray.ElementType, targetArray.ElementType);
        if (subject is TupleRuntimeType subjectTuple && target is TupleRuntimeType targetTuple)
            return subjectTuple.Elements.Count == targetTuple.Elements.Count
                && subjectTuple.Elements.Zip(targetTuple.Elements).All(pair => TypeExtends(pair.First, pair.Second));
        if (subject is TupleRuntimeType tupleToArray && target is ArrayRuntimeType arrayTarget)
            return tupleToArray.Elements.All(e => TypeExtends(e, arrayTarget.ElementType));
        if (subject is FunctionRuntimeType subjectFunction && target is FunctionRuntimeType targetFunction)
            return subjectFunction.Parameters.Count <= targetFunction.Parameters.Count
                && TypeExtends(subjectFunction.ReturnType, targetFunction.ReturnType)
                && subjectFunction.Parameters.Zip(targetFunction.Parameters).All(pair =>
                    TypeExtends(pair.First, pair.Second) || TypeExtends(pair.Second, pair.First));
        return false;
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
