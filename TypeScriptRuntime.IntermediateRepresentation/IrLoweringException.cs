using TypeScriptRuntime.Parsing;

namespace TypeScriptRuntime.IntermediateRepresentation;

/// <summary>IR lowering failure at an unsupported or unresolved AST node.</summary>
/// <param name="node">The AST node that could not be lowered.</param>
/// <param name="message">Why lowering failed.</param>
public sealed class IrLoweringException(AstNode node, string message)
    : Exception($"IR lowering failed at line {node.Token.Line}, column {node.Token.Column} (offset {node.Token.Start}): {message}")
{
    /// <summary>The AST node that could not be lowered.</summary>
    public AstNode Node { get; } = node;
}
