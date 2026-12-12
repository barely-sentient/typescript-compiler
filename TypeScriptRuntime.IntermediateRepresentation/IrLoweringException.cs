using TypeScriptRuntime.Parsing;

namespace TypeScriptRuntime.IntermediateRepresentation;

/// <summary>IR lowering failure at an unsupported or unresolved AST node.</summary>
public sealed class IrLoweringException(AstNode node, string message)
    : Exception($"IR lowering failed at line {node.Token.Line}, column {node.Token.Column} (offset {node.Token.Start}): {message}")
{
    public AstNode Node { get; } = node;
}
