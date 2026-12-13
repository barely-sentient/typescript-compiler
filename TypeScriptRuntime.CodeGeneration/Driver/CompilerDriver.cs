using TypeScriptRuntime.IntermediateRepresentation;

namespace TypeScriptRuntime.CodeGeneration;

/// <summary>
/// The CLI compiler driver (TR-013/014): owns target selection and backend
/// registration, and compiles IR modules through the selected backend.
/// Registering a new backend makes its target selectable here without any
/// driver change (TR-013-C); selecting an unregistered target fails naming
/// it (TR-013-B). Standalone executable emission goes through this driver
/// (TR-014) when the selected backend supports it.
/// </summary>
public sealed class CompilerDriver
{
    /// <summary>Creates a driver over the default registry, or a caller-supplied one.</summary>
    /// <param name="registry">Backend registry to select targets from.</param>
    public CompilerDriver(CompilationTargetRegistry? registry = null)
    {
        Registry = registry ?? CompilationTargetRegistry.CreateDefault();
    }

    /// <summary>The backend registry this driver selects targets from.</summary>
    public CompilationTargetRegistry Registry { get; }

    /// <summary>Register a backend, making its target selectable through this driver.</summary>
    public void RegisterBackend(ICompilationTargetBackend backend) => Registry.Register(backend);

    /// <summary>Select the backend for <paramref name="targetName"/> (case-insensitive).</summary>
    /// <exception cref="UnknownTargetException">No such registered target.</exception>
    public ICompilationTargetBackend SelectTarget(string targetName) => Registry.GetTarget(targetName);

    /// <summary>Select <paramref name="targetName"/>'s backend and compile <paramref name="module"/> with it.</summary>
    /// <exception cref="UnknownTargetException">No such registered target.</exception>
    public MachineCodeImage Compile(IrModule module, string targetName) =>
        SelectTarget(targetName).Compile(module);

    /// <summary>
    /// Emit a standalone executable for <paramref name="module"/> through the
    /// selected target's executable backend (TR-014; Windows PE for "windows").
    /// </summary>
    /// <exception cref="UnknownTargetException">No such registered target.</exception>
    /// <exception cref="InvalidOperationException">The selected backend cannot emit executables.</exception>
    public byte[] EmitExecutable(IrModule module, string targetName)
    {
        ICompilationTargetBackend backend = SelectTarget(targetName);
        return backend is IExecutableBackend executable
            ? executable.EmitExecutable(module)
            : throw new InvalidOperationException(
                $"Compilation target '{targetName}' (backend '{backend.GetType().Name}') does not support executable emission.");
    }

    /// <summary>Link an entry TypeScript file plus its relative imports into
    /// one IR module (TR-047).</summary>
    public IrModule CompileModule(string entryPath) => ModuleLinker.Link(entryPath);

    /// <summary>Link an in-memory entry TypeScript source (stdlib modules
    /// such as http still resolve by specifier from embedded resources;
    /// relative and node_modules imports resolve against
    /// <paramref name="baseDirectory"/>).</summary>
    public IrModule CompileModuleFromText(string source, string? baseDirectory = null) =>
        ModuleLinker.LinkText(source, baseDirectory);

    /// <summary>Compile an entry TypeScript file (with relative imports) to a
    /// standalone executable (TR-047).</summary>
    public byte[] EmitExecutableFromEntry(string entryPath, string targetName = "windows") =>
        EmitExecutable(CompileModule(entryPath), targetName);
}
