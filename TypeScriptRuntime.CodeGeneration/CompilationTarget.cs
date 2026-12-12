using TypeScriptRuntime.IntermediateRepresentation;

namespace TypeScriptRuntime.CodeGeneration;

/// <summary>Error selecting an unregistered compilation target, naming it (TR-013-B).</summary>
public sealed class UnknownTargetException(string targetName, IEnumerable<string> registeredTargets)
    : Exception($"Unknown compilation target '{targetName}'. Registered targets: {string.Join(", ", registeredTargets)}.")
{
    public string TargetName { get; } = targetName;
}

/// <summary>
/// A named compilation-target backend (TR-013). A backend lowers a complete
/// IR module to a machine-code image for its target; selecting targets is
/// the <see cref="CompilerDriver"/>'s job, not the backend's.
/// </summary>
public interface ICompilationTargetBackend
{
    string TargetName { get; }
    MachineCodeImage Compile(IrModule module);
}

/// <summary>A backend that can also emit a standalone executable image (TR-014).</summary>
public interface IExecutableBackend : ICompilationTargetBackend
{
    byte[] EmitExecutable(IrModule module);
}

/// <summary>The Windows x64 backend (TR-012's generator behind the target abstraction).</summary>
public sealed class WindowsX64Backend : IExecutableBackend
{
    private readonly WindowsX64CodeGenerator _generator = new();

    public string TargetName => "windows";

    public MachineCodeImage Compile(IrModule module) => _generator.Compile(module);

    public byte[] EmitExecutable(IrModule module) => WindowsPeEmitter.Emit(_generator.Compile(module));
}

/// <summary>
/// Registry of compilation-target backends by name (TR-013). Names compare
/// case-insensitively; registering a second backend under the same name
/// replaces the first (last registration wins).
/// </summary>
public sealed class CompilationTargetRegistry
{
    private readonly Dictionary<string, ICompilationTargetBackend> _backends = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>Registered target names (as registered, first-seen casing).</summary>
    public IEnumerable<string> TargetNames => _backends.Keys;

    /// <summary>The default registry: the Windows x64 backend under "windows".</summary>
    public static CompilationTargetRegistry CreateDefault()
    {
        var registry = new CompilationTargetRegistry();
        registry.Register(new WindowsX64Backend());
        return registry;
    }

    public void Register(ICompilationTargetBackend backend)
    {
        ArgumentNullException.ThrowIfNull(backend);
        ArgumentException.ThrowIfNullOrEmpty(backend.TargetName);
        _backends[backend.TargetName] = backend;
    }

    public bool TryGetTarget(string targetName, out ICompilationTargetBackend? backend)
    {
        ArgumentException.ThrowIfNullOrEmpty(targetName);
        return _backends.TryGetValue(targetName, out backend);
    }

    /// <exception cref="UnknownTargetException">No backend registered under that name.</exception>
    public ICompilationTargetBackend GetTarget(string targetName)
    {
        ArgumentException.ThrowIfNullOrEmpty(targetName);
        return _backends.TryGetValue(targetName, out var backend)
            ? backend
            : throw new UnknownTargetException(targetName, _backends.Keys);
    }
}
