using TypeScriptRuntime.Parsing;

namespace TypeScriptRuntime.IntermediateRepresentation;

/// <summary>
/// Function discovery (pipeline pass 2): assigns a unique IR function name to
/// every function-like AST node — declarations, expressions, arrows assigned
/// to variables, class constructors/methods, and object-literal methods —
/// and records synthetic default constructors for classes without one.
/// </summary>
internal static class FunctionDiscovery
{
    private sealed record Ctx(string? ClassName, string? ConstructorName);

    public static void Run(IrLoweringContext context)
    {
        var walker = new Walker(context);
        walker.Walk(context.Program, new Ctx(null, null), []);
    }

    private sealed class Walker(IrLoweringContext _context)
    {
        private readonly HashSet<string> _usedNames = new(StringComparer.Ordinal);
        private int _anon;

        private string Unique(string desired)
        {
            if (_usedNames.Add(desired)) return desired;
            int i = 1;
            string candidate;
            do { candidate = $"{desired}${i++}"; } while (!_usedNames.Add(candidate));
            return candidate;
        }

        private string Anon(string prefix = "$anon") => Unique($"{prefix}{++_anon}");

        public void Walk(AstNode node, Ctx ctx, HashSet<AstNode> skip)
        {
            switch (node)
            {
                case ClassDeclarationNode klass:
                    WalkClass(klass, klass.Name, klass.Members, klass.BaseType, ctx, skip);
                    return;
                case ClassExpressionNode klass:
                    WalkClass(klass, klass.Name, klass.Members, klass.BaseType, ctx, skip);
                    return;
                case FunctionDeclarationNode function:
                    // Body-less declarations (declare / overload signatures) are not
                    // IR functions: `declare function Sleep(...)` is an extern (TR-015),
                    // resolved to a native pointer at code generation, not lowered here.
                    if (!skip.Contains(function) && function.Body is not null)
                        _context.FunctionNames[function] = Unique(function.Name ?? Anon());
                    break;
                case FunctionExpressionNode function:
                    if (!skip.Contains(function))
                        _context.FunctionNames[function] = Anon();
                    break;
                case ArrowFunctionExpressionNode arrow:
                    if (!skip.Contains(arrow))
                        _context.FunctionNames[arrow] = Anon();
                    break;
                case MethodPropertyNode method:
                    if (!skip.Contains(method))
                        _context.FunctionNames[method] = Anon(string.IsNullOrEmpty(method.Name) ? "$anonMethod" : $"$method_{method.Name}_");
                    break;
                case VariableDeclaratorNode declarator:
                    if (declarator.Initializer is ArrowFunctionExpressionNode or FunctionExpressionNode)
                    {
                        AstNode initializer = declarator.Initializer;
                        string name = declarator.Name is IdentifierNode id ? Unique(id.Name) : Anon();
                        _context.FunctionNames[initializer] = name;
                        _context.FunctionNames[declarator.Name] = name;
                        skip.Add(initializer);
                    }
                    break;
            }

            foreach (AstNode child in node.Children) Walk(child, ctx, skip);
        }

        private void WalkClass(
            AstNode classNode, string? classNameRaw, IReadOnlyList<AstNode> members, AstNode? baseType,
            Ctx outer, HashSet<AstNode> skip)
        {
            string className = string.IsNullOrEmpty(classNameRaw) ? Anon("$anonClass") : classNameRaw;
            string constructorName = Unique(className);
            _context.FunctionNames[classNode] = constructorName;
            bool hasConstructor = members.Any(m => m is ConstructorDefinitionNode);
            if (!hasConstructor) _context.SyntheticConstructors.Add(constructorName);

            var inner = new Ctx(className, constructorName);
            if (baseType is not null) Walk(baseType, outer, skip);
            foreach (AstNode member in members)
            {
                switch (member)
                {
                    case MethodDefinitionNode method:
                        _context.FunctionNames[method] = Unique($"{className}.{method.Name}");
                        WalkChildren(method, inner, skip);
                        break;
                    case ConstructorDefinitionNode ctor:
                        _context.FunctionNames[ctor] = constructorName;
                        WalkChildren(ctor, inner, skip);
                        break;
                    default:
                        Walk(member, inner, skip);
                        break;
                }
            }
            // Decorators on the class node itself (children other than members/base).
            foreach (AstNode child in classNode.Children)
            {
                if (child == baseType || members.Contains(child)) continue;
                Walk(child, outer, skip);
            }
        }

        private void WalkChildren(AstNode node, Ctx ctx, HashSet<AstNode> skip)
        {
            foreach (AstNode child in node.Children) Walk(child, ctx, skip);
        }
    }
}
