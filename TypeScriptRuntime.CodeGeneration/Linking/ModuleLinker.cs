using TypeScriptRuntime.IntermediateRepresentation;
using TypeScriptRuntime.Parsing;

namespace TypeScriptRuntime.CodeGeneration;

/// <summary>
/// Multi-file module linker (TR-047): loads an entry TypeScript file plus its
/// relative imports (depth-first, cycles tolerated), lowers each module
/// separately, renames every IR function with a per-module prefix, resolves
/// import bindings to the exporters' renamed functions, and merges everything
/// behind a synthetic $main that runs each dependency's top-level statements
/// (post-order) before the entry module's.
/// </summary>
public static class ModuleLinker
{
    private sealed class LoadedModule(string path, ProgramNode program, IrLoweringContext context)
    {
        public string Path { get; } = path;
        public ProgramNode Program { get; } = program;
        public IrLoweringContext Context { get; } = context;

        /// <summary>Exported name → (owning module index, pre-rename IR name).</summary>
        public Dictionary<string, (int ModuleIndex, string IrName)> Exports { get; } = new(StringComparer.Ordinal);

        /// <summary>Exported const name → (owning module index, pre-rename env
        /// slot) for values shared through the global env (residual cleanup).</summary>
        public Dictionary<string, (int ModuleIndex, string Slot)> Values { get; } = new(StringComparer.Ordinal);

        /// <summary>Exported class name → (owning module index, pre-rename IR
        /// constructor name, pre-rename prototype cell slot) (residual cleanup).</summary>
        public Dictionary<string, (int ModuleIndex, string IrName, string Slot, string[] Fields)> Classes { get; } = new(StringComparer.Ordinal);

        /// <summary>Relative imports found in this module: (declaration, resolved absolute path).</summary>
        public List<(ImportDeclarationNode Import, string ResolvedPath)> Imports { get; } = [];
    }

    /// <summary>Links an entry TypeScript file (plus relative, stdlib, and node_modules imports) into one IR module.</summary>
    /// <param name="entryPath">Path to the entry .ts file.</param>
    public static IrModule Link(string entryPath) => LinkCore(entryPath, null);

    /// <summary>Link an in-memory entry source (stdlib modules still resolve
    /// by specifier from embedded resources; relative and node_modules
    /// imports resolve against <paramref name="baseDirectory"/>).</summary>
    public static IrModule LinkText(string source, string? baseDirectory = null) =>
        LinkCore(baseDirectory is null ? "<entry>" : Path.Combine(Path.GetFullPath(baseDirectory), "<entry>.ts"), source);

    private static IrModule LinkCore(string entryPath, string? entrySource)
    {
        var modules = new List<LoadedModule>();
        var indexByPath = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
        var stateByIndex = new Dictionary<int, int>(); // 1 = visiting, 2 = done
        var executionOrder = new List<int>();

        int Visit(string path, string? sourceOverride = null)
        {
            string full = sourceOverride is not null || path.StartsWith("<stdlib:", StringComparison.Ordinal)
                ? path
                : Path.GetFullPath(path);
            if (indexByPath.TryGetValue(full, out int existing))
                return existing;
            int index = modules.Count;
            indexByPath[full] = index;
            if (sourceOverride is null && !File.Exists(full))
                throw new InvalidOperationException($"Module file not found: '{full}'.");
            string sourceText = sourceOverride ?? File.ReadAllText(full);
            var program = AstParser.Parse(sourceText);
            var context = new IrLoweringContext(program);
            new ScopeResolutionPass().Execute(context);
            // Ambient `fs` (pre-TR-060 convenience surface): a program
            // referencing bare `fs` without importing it gets an injected
            // namespace import of the stdlib fs module, so bare `fs.` code
            // keeps working while the implementation lives in TypeScript
            // (TR-060). Real Node apps import explicitly; the injection
            // only fires for otherwise-unresolved `fs` identifiers.
            string ambientPrefix = "";
            if (UsesAmbientName(program, context, "fs")) ambientPrefix += "import * as fs from 'fs';\n";
            if (UsesAmbientName(program, context, "os")) ambientPrefix += "import * as os from 'os';\n";
            if (UsesAmbientName(program, context, "path")) ambientPrefix += "import * as path from 'path';\n";
            if (ambientPrefix.Length > 0)
            {
                program = AstParser.Parse(ambientPrefix + sourceText);
                context = new IrLoweringContext(program);
                new ScopeResolutionPass().Execute(context);
            }
            new FunctionDiscoveryPass().Execute(context);
            var module = new LoadedModule(full, program, context);
            modules.Add(module);
            stateByIndex[index] = 1;
            foreach (AstNode statement in program.Statements)
            {
                string? specifier = statement switch
                {
                    ImportDeclarationNode import when !import.IsTypeOnly => Unquote(import.ModuleSpecifier.Text),
                    ExportAllDeclarationNode exportAll => Unquote(exportAll.Source.Text),
                    ExportNamedDeclarationNode { Source: { } source } => Unquote(source.Text),
                    _ => null,
                };
                if (specifier is null) continue;
                // Bare-specifier resolution order (ADR-0002):
                //   1. stdlib embedded resources (http, node:http, ...)
                //   2. node_modules walk-up from the importing file
                //   3. built-in names handled by the lowerer (skipped here)
                // Stdlib modules are resolved from embedded TypeScript
                // sources (layered SDK, ADR-0001) instead of the filesystem.
                string sdkKey = specifier.StartsWith("node:", StringComparison.Ordinal) ? specifier[5..] : specifier;
                if (StdlibSources.TryGetSource(sdkKey, out string? sdkSource))
                {
                    string pseudo = $"<stdlib:{sdkKey}>";
                    if (statement is ImportDeclarationNode sdkImport)
                        module.Imports.Add((sdkImport, pseudo));
                    Visit(pseudo, sdkSource);
                    continue;
                }
                if (!IsRelativeSpecifier(specifier))
                {
                    // Only real user files participate in node_modules
                    // walk-up: stdlib pseudo-modules must keep resolving
                    // their imports through stdlib/built-ins above, never
                    // through a stray package in the build directory.
                    if (!full.StartsWith("<stdlib:", StringComparison.Ordinal)
                        && TryResolveNodeModule(full, specifier, out string? packageEntry))
                    {
                        if (statement is ImportDeclarationNode nmImport)
                            module.Imports.Add((nmImport, packageEntry));
                        Visit(packageEntry);
                    }
                    continue;
                }
                // Stdlib-internal relative imports (http.ts importing
                // ./http-shared.ts, https.ts likewise): resolved inside the
                // embedded stdlib, keyed by base name without extension.
                if (full.StartsWith("<stdlib:", StringComparison.Ordinal) && IsRelativeSpecifier(specifier))
                {
                    string sharedName = Path.GetFileNameWithoutExtension(specifier);
                    if (StdlibSources.TryGetSource(sharedName, out string? sharedSource))
                    {
                        string pseudo = $"<stdlib:{sharedName}>";
                        if (statement is ImportDeclarationNode sharedImport)
                            module.Imports.Add((sharedImport, pseudo));
                        Visit(pseudo, sharedSource);
                        continue;
                    }
                }
                string resolved = ResolveSibling(full, specifier);
                if (statement is ImportDeclarationNode importDecl)
                    module.Imports.Add((importDecl, resolved));
                int depIndex = Visit(resolved);
                if (!stateByIndex.ContainsKey(depIndex) || stateByIndex[depIndex] == 1)
                {
                    // back-edge handled by Visit's own bookkeeping; nothing to do
                }
                _ = depIndex;
            }
            stateByIndex[index] = 2;
            executionOrder.Add(index);
            return index;
        }

        int entryIndex = Visit(entryPath, entrySource);
        _ = entryIndex;

        // Fixpoint: re-export and export-all chains may need several passes
        // before every module's exports are complete (residual cleanup).
        for (int pass = 0; pass <= modules.Count; pass++)
        {
            int before = modules.Sum(m => m.Exports.Count + m.Values.Count + m.Classes.Count);
            foreach (LoadedModule module in modules)
                CollectExports(module, modules, indexByPath);
            if (modules.Sum(m => m.Exports.Count + m.Values.Count + m.Classes.Count) == before) break;
        }

        // Owned exported slots are renamed with the module prefix in each
        // module's own lowering, and exported consts are forced heap-backed
        // so importers can read them from the global env (residual cleanup).
        for (int i = 0; i < modules.Count; i++)
        {
            LoadedModule owner = modules[i];
            foreach ((_, (int ownerIndex, string slot0)) in owner.Values)
            {
                if (ownerIndex != i) continue;
                string renamed = $"m{i}${slot0}";
                owner.Context.SlotRenames[slot0] = renamed;
                owner.Context.ForcedHeapSlots.Add(renamed);
            }
            foreach ((_, (int ownerIndex, string _, string slot0, string[] _)) in owner.Classes)
            {
                if (ownerIndex != i) continue;
                owner.Context.SlotRenames[slot0] = $"m{i}${slot0}";
            }
        }

        // Linked modules share one calling convention: if any module needs
        // heap closures, callbacks crossing module boundaries (e.g. user
        // http.get callbacks invoked from the SDK module) must be closure
        // objects everywhere, never legacy raw code pointers.
        if (modules.Count > 1)
            foreach (LoadedModule forced in modules)
                forced.Context.ForceClosures = true;

        var pipeline = new IrLoweringPipeline();
        var lowered = new List<IrModule>();
        for (int i = 0; i < modules.Count; i++)
        {
            LoadedModule module = modules[i];
            foreach ((ImportDeclarationNode import, string resolvedPath) in module.Imports)
            {
                int targetIndex = indexByPath[KeyFor(resolvedPath)];
                LoadedModule target = modules[targetIndex];
                Dictionary<string, (int ModuleIndex, string IrName)> targetExports = target.Exports;
                string Final(string exported)
                {
                    if (!targetExports.TryGetValue(exported, out var found))
                        throw new InvalidOperationException(
                            $"Module '{resolvedPath}' does not export '{exported}' (imported by '{module.Path}').");
                    return $"m{found.ModuleIndex}${found.IrName}";
                }
                // Classes first (they also appear in Exports): importers get
                // constructor-object materialization like local classes.
                // Then functions, then shared const values (residual cleanup).
                void Bind(string localName, string exported)
                {
                    if (target.Classes.TryGetValue(exported, out var klass))
                    {
                        module.Context.ExternalClasses[localName] =
                            ($"m{klass.ModuleIndex}${klass.IrName}", $"m{klass.ModuleIndex}${klass.Slot}", klass.Fields);
                    }
                    else if (targetExports.ContainsKey(exported))
                    {
                        module.Context.ExternalBindings[localName] = Final(exported);
                    }
                    else if (target.Values.TryGetValue(exported, out var value))
                    {
                        module.Context.ExternalValues[localName] = $"m{value.ModuleIndex}${value.Slot}";
                    }
                    else
                    {
                        throw new InvalidOperationException(
                            $"Module '{resolvedPath}' does not export '{exported}' (imported by '{module.Path}').");
                    }
                }
                if (import.DefaultName is not null)
                    Bind(import.DefaultName, "default");
                if (import.NamespaceName is not null)
                {
                    var entries = targetExports
                        .Where(kv => kv.Key != "default")
                        .Select(kv => (ExportedName: kv.Key, IrName: $"m{kv.Value.ModuleIndex}${kv.Value.IrName}", ValueSlot: (string?)null))
                        .ToList();
                    foreach ((string exportedName, (int ownerIndex, string slot0)) in target.Values)
                    {
                        if (exportedName == "default" || entries.Any(e => e.ExportedName == exportedName)) continue;
                        entries.Add((exportedName, "", $"m{ownerIndex}${slot0}"));
                    }
                    module.Context.ExternalNamespaces[import.NamespaceName] = entries;
                }
                foreach (ImportSpecifierNode specifier in import.Specifiers)
                    Bind(specifier.LocalName, specifier.ImportedName);
            }
            lowered.Add(pipeline.Lower(module.Program, module.Context));
        }

        var merged = new List<IrFunction>();
        var driverCalls = new List<IrInstruction>();
        foreach (int idx in executionOrder)
            driverCalls.Add(new IrInstruction { Opcode = IrOpcode.Call, Left = IrOperand.Function($"$main{idx}") });
        driverCalls.Add(new IrInstruction
        {
            Opcode = IrOpcode.Return,
            Left = IrOperand.Literal(IrConstant.Undefined()),
        });
        merged.Add(new IrFunction("$main", [], null, [new IrBasicBlock("entry", driverCalls)]));
        for (int i = 0; i < lowered.Count; i++)
        {
            var rename = new Dictionary<string, string>(StringComparer.Ordinal);
            foreach (IrFunction function in lowered[i].Functions)
                rename[function.Name] = function.Name == "$main" ? $"$main{i}" : $"m{i}${function.Name}";
            foreach (IrFunction function in lowered[i].Functions)
                merged.Add(RenameFunction(function, rename));
        }
        return new IrModule(merged);
    }

    private static IrFunction RenameFunction(IrFunction function, Dictionary<string, string> rename)
    {
        IrOperand? Rewrite(IrOperand? operand)
        {
            if (operand is { } op && op.Kind == IrOperandKind.FunctionReference && op.Name is { } name
                && rename.TryGetValue(name, out string? renamed))
                return new IrOperand(op.Kind, renamed, op.Constant);
            return operand;
        }
        IrInstruction RewriteInstruction(IrInstruction instruction) => new()
        {
            Opcode = instruction.Opcode,
            Result = instruction.Result,
            Left = Rewrite(instruction.Left),
            Right = Rewrite(instruction.Right),
            Operator = instruction.Operator,
            Name = instruction.Name,
            TargetBlock = instruction.TargetBlock,
            ElseBlock = instruction.ElseBlock,
            Arguments = instruction.Arguments
                .Select(a => new IrArgument(Rewrite(a.Operand) ?? a.Operand, a.IsSpread))
                .ToArray(),
            MethodName = instruction.MethodName,
            IsNew = instruction.IsNew,
            IsOptional = instruction.IsOptional,
            Type = instruction.Type,
            Constant = instruction.Constant,
            FieldNames = instruction.FieldNames,
            ElementCount = instruction.ElementCount,
            ObjectTypeName = instruction.ObjectTypeName,
            CalleeIsClosure = instruction.CalleeIsClosure,
        };
        return new IrFunction(
            rename[function.Name],
            function.Parameters,
            function.ReturnType,
            function.Blocks
                .Select(b => new IrBasicBlock(b.Label, b.Instructions.Select(RewriteInstruction).ToArray()) { ExceptionBlock = b.ExceptionBlock })
                .ToArray());
    }

    private static void CollectExports(
        LoadedModule module,
        List<LoadedModule> modules,
        Dictionary<string, int> indexByPath)
    {
        void AddLocal(string exportedName, string irName) =>
            module.Exports[exportedName] = (modules.IndexOf(module), irName);

        string? FindLocalIrName(string localName)
        {
            foreach ((AstNode node, string irName) in module.Context.FunctionNames)
            {
                string? candidate = node switch
                {
                    FunctionDeclarationNode f => f.Name,
                    IdentifierNode id => id.Name,
                    ClassDeclarationNode c => c.Name,
                    FunctionExpressionNode f => f.Name,
                    _ => null,
                };
                if (candidate == localName) return irName;
            }
            return null;
        }

        // Pre-rename env slot of a top-level declaration, mirroring
        // AstLowerer.SlotForDecl's name@offset formula (residual cleanup).
        string? LocalSlotOf(string localName, TypeScriptRuntime.SemanticAnalysis.DeclarationKind kind)
        {
            if (module.Context.Scopes is { } scopes
                && scopes.GlobalScope.TryResolve(localName, out var declaration)
                && declaration is not null && declaration.Kind == kind)
                return $"{declaration.Name}@{declaration.Node.Token.Start}";
            return null;
        }

        void AddValue(string exportedName, string localName)
        {
            if (LocalSlotOf(localName, TypeScriptRuntime.SemanticAnalysis.DeclarationKind.Variable) is { } slot0
                && !module.Exports.ContainsKey(exportedName))
                module.Values[exportedName] = (modules.IndexOf(module), slot0);
        }

        void AddClass(string exportedName, string localName, string irName)
        {
            if (LocalSlotOf(localName, TypeScriptRuntime.SemanticAnalysis.DeclarationKind.Class) is { } slot0)
            {
                string[] fields = [];
                if (module.Context.Scopes?.GlobalScope.TryResolve(localName, out var decl) == true && decl is not null)
                    fields = TypeScriptRuntime.IntermediateRepresentation.AstLowerer.CollectClassFieldNamesFor(decl.Node);
                module.Classes[exportedName] = (modules.IndexOf(module), irName, slot0, fields);
            }
        }

        foreach (AstNode statement in module.Program.Statements)
        {
            switch (statement)
            {
                case ExportNamedDeclarationNode named:
                    if (named.Declaration is FunctionDeclarationNode function
                        && module.Context.FunctionNames.TryGetValue(function, out string? functionIrName))
                        AddLocal(function.Name ?? "", functionIrName);
                    else if (named.Declaration is ClassDeclarationNode klass
                        && module.Context.FunctionNames.TryGetValue(klass, out string? classIrName))
                    {
                        AddLocal(klass.Name ?? "", classIrName);
                        AddClass(klass.Name ?? "", klass.Name ?? "", classIrName);
                    }
                    else if (named.Declaration is VariableDeclarationNode variables)
                    {
                        foreach (VariableDeclaratorNode declarator in variables.Declarations)
                        {
                            if (declarator.Name is IdentifierNode id
                                && module.Context.FunctionNames.TryGetValue(declarator.Name, out string? varIrName))
                                AddLocal(id.Name, varIrName);
                            else if (declarator.Name is IdentifierNode valueId)
                                AddValue(valueId.Name, valueId.Name);
                        }
                    }
                    else if (named.Source is { } source)
                    {
                        // re-export {x as y} from './other'
                        string specifier = Unquote(source.Text);
                        if (IsRelativeSpecifier(specifier)
                            && indexByPath.TryGetValue(Path.GetFullPath(ResolveSibling(module.Path, specifier)), out int targetIndex))
                        {
                            foreach (ExportSpecifierNode spec in named.Specifiers)
                            {
                                if (modules[targetIndex].Exports.TryGetValue(spec.LocalName, out var found))
                                    module.Exports[spec.ExportedName] = found;
                                if (modules[targetIndex].Values.TryGetValue(spec.LocalName, out var foundValue))
                                    module.Values[spec.ExportedName] = foundValue;
                                if (modules[targetIndex].Classes.TryGetValue(spec.LocalName, out var foundClass))
                                    module.Classes[spec.ExportedName] = foundClass;
                            }
                        }
                    }
                    else
                    {
                        foreach (ExportSpecifierNode spec in named.Specifiers)
                        {
                            if (FindLocalIrName(spec.LocalName) is { } irName)
                            {
                                AddLocal(spec.ExportedName, irName);
                                AddClass(spec.ExportedName, spec.LocalName, irName);
                            }
                            else
                            {
                                AddValue(spec.ExportedName, spec.LocalName);
                            }
                        }
                    }
                    break;
                case ExportDefaultDeclarationNode def:
                    if (def.Declaration is FunctionDeclarationNode defFunction
                        && module.Context.FunctionNames.TryGetValue(defFunction, out string? defIrName))
                        AddLocal("default", defIrName);
                    else if (def.Declaration is ClassDeclarationNode defClass
                        && module.Context.FunctionNames.TryGetValue(defClass, out string? defClassIrName))
                    {
                        AddLocal("default", defClassIrName);
                        AddClass("default", defClass.Name ?? "", defClassIrName);
                    }
                    else if (def.Expression is IdentifierNode defId
                        && FindLocalIrName(defId.Name) is { } defExprIrName)
                    {
                        AddLocal("default", defExprIrName);
                        AddClass("default", defId.Name, defExprIrName);
                    }
                    else if (def.Expression is IdentifierNode defValueId)
                        AddValue("default", defValueId.Name);
                    else if (def.Expression is not null
                        && module.Context.FunctionNames.TryGetValue(def.Expression, out string? defAnonIrName))
                        AddLocal("default", defAnonIrName);
                    break;
                case ExportAllDeclarationNode all when all.ExportedName is null:
                    {
                        string specifier = Unquote(all.Source.Text);
                        if (IsRelativeSpecifier(specifier)
                            && indexByPath.TryGetValue(Path.GetFullPath(ResolveSibling(module.Path, specifier)), out int targetIndex))
                        {
                            foreach ((string exportedName, var found) in modules[targetIndex].Exports)
                            {
                                if (exportedName != "default" && !module.Exports.ContainsKey(exportedName))
                                    module.Exports[exportedName] = found;
                            }
                            foreach ((string exportedName, var found) in modules[targetIndex].Values)
                            {
                                if (exportedName != "default" && !module.Values.ContainsKey(exportedName))
                                    module.Values[exportedName] = found;
                            }
                            foreach ((string exportedName, var found) in modules[targetIndex].Classes)
                            {
                                if (exportedName != "default" && !module.Classes.ContainsKey(exportedName))
                                    module.Classes[exportedName] = found;
                            }
                        }
                        break;
                    }
            }
        }
    }

    /// <summary>
    /// Core module names that always resolve through the lowerer's
    /// built-in providers, never through <c>node_modules</c> — the same
    /// precedence Node gives its core modules. <c>fs</c>/<c>http</c>/
    /// <c>https</c>/<c>os</c> are absent on purpose: they are bundled stdlib
    /// TypeScript (TR-060/TR-058/TR-056) resolved from embedded sources
    /// ahead of any <c>node_modules</c> package of the same name.
    /// </summary>
    private static readonly HashSet<string> CoreModuleNames = new(StringComparer.Ordinal)
    {
        "fs-primitives", "crypto-primitives", "childprocess-primitives", "dgram-primitives", "dns-primitives", "os-primitives", "process", "console", "net",
    };

    /// <summary>True when any <c>fs</c> identifier in the program is
    /// unresolved (no import or local binding — the pre-TR-060 ambient
    /// global, removed from ScopeResolver.AmbientGlobals), so
    /// <see cref="Visit"/> can inject the stdlib import (TR-060).</summary>
    private static bool UsesAmbientName(ProgramNode program, IrLoweringContext context, string name)
    {
        if (context.Scopes is not { } scopes) return false;
        return Walk(program);
        bool Walk(AstNode node)
        {
            if (node is IdentifierNode idNode && idNode.Name == name
                && !scopes.TryResolve(idNode, out _))
                return true;
            foreach (AstNode child in node.Children)
                if (Walk(child)) return true;
            return false;
        }
    }

    /// <summary>
    /// Minimal Node-like <c>node_modules</c> walk-up for a bare specifier
    /// (ADR-0002): from the importing file's directory towards the root,
    /// each level's <c>node_modules/&lt;specifier&gt;</c> is tried as a file,
    /// a <c>.ts</c> file, a package directory (<c>package.json</c>
    /// <c>"main"</c>, then <c>index.ts</c>). Scoped specifiers
    /// (<c>@scope/name</c>) map to nested directories naturally.
    /// Returns <see langword="false"/> when no package is found anywhere
    /// (the caller then keeps the legacy built-in fall-through); a package
    /// directory that exists but has no resolvable entry is an error,
    /// matching Node's fail-fast behaviour.
    /// </summary>
    private static bool TryResolveNodeModule(string fromFile, string specifier, out string? resolved)
    {
        resolved = null;
        string key = specifier.StartsWith("node:", StringComparison.Ordinal) ? specifier[5..] : specifier;
        if (CoreModuleNames.Contains(key)) return false;

        string startDir = Path.GetDirectoryName(Path.GetFullPath(fromFile)) ?? Directory.GetCurrentDirectory();
        for (string? dir = startDir; dir is not null; dir = Path.GetDirectoryName(dir))
        {
            string packagePath = Path.Combine(dir, "node_modules", key.Replace('/', Path.DirectorySeparatorChar));
            if (ResolvePackageEntry(packagePath) is { } entry)
            {
                resolved = entry;
                return true;
            }
            if (Directory.Exists(packagePath))
            {
                throw new InvalidOperationException(
                    $"Cannot resolve an entry point for package '{specifier}' at '{packagePath}' (imported from '{fromFile}'). " +
                    "Expected a .ts file, an index.ts, or a package.json \"main\" entry.");
            }
        }
        return false;
    }

    /// <summary>
    /// Resolves one package candidate path to an entry file, or
    /// <see langword="null"/> when the candidate does not exist.
    /// </summary>
    private static string? ResolvePackageEntry(string packagePath)
    {
        if (File.Exists(packagePath)) return packagePath;
        if (File.Exists(packagePath + ".ts")) return packagePath + ".ts";
        string pkgJson = Path.Combine(packagePath, "package.json");
        if (File.Exists(pkgJson) && ReadPackageMain(pkgJson) is { } main)
        {
            string mainPath = Path.GetFullPath(Path.Combine(packagePath, main.Replace('/', Path.DirectorySeparatorChar)));
            if (File.Exists(mainPath)) return mainPath;
            if (File.Exists(mainPath + ".ts")) return mainPath + ".ts";
        }
        string index = Path.Combine(packagePath, "index.ts");
        return File.Exists(index) ? index : null;
    }

    /// <summary>Reads the <c>"main"</c> field of a package.json, or null.</summary>
    private static string? ReadPackageMain(string packageJsonPath)
    {
        try
        {
            using var doc = System.Text.Json.JsonDocument.Parse(File.ReadAllText(packageJsonPath));
            return doc.RootElement.TryGetProperty("main", out var main) && main.ValueKind == System.Text.Json.JsonValueKind.String
                ? main.GetString()
                : null;
        }
        catch (System.Text.Json.JsonException)
        {
            return null;
        }
    }

    private static string KeyFor(string path) =>
        path.StartsWith("<stdlib:", StringComparison.Ordinal) || path == "<entry>"
            ? path
            : Path.GetFullPath(path);

    private static bool IsRelativeSpecifier(string specifier) =>
        specifier.StartsWith("./", StringComparison.Ordinal)
        || specifier.StartsWith("../", StringComparison.Ordinal)
        || specifier.StartsWith(".\\", StringComparison.Ordinal)
        || specifier.StartsWith("..\\", StringComparison.Ordinal)
        || specifier.StartsWith("/", StringComparison.Ordinal);

    private static string ResolveSibling(string fromFile, string specifier)
    {
        string directory = Path.GetDirectoryName(fromFile) ?? ".";
        string combined = Path.GetFullPath(Path.Combine(directory, specifier.Replace('/', Path.DirectorySeparatorChar)));
        foreach (string candidate in new[] { combined, combined + ".ts", combined + ".tsx", Path.Combine(combined, "index.ts") })
        {
            if (File.Exists(candidate)) return candidate;
        }
        throw new InvalidOperationException($"Cannot resolve module '{specifier}' imported from '{fromFile}'.");
    }

    private static string Unquote(string text) =>
        text.Length >= 2 && (text[0] is '"' or '\'') && text[^1] == text[0] ? text[1..^1] : text;
}
