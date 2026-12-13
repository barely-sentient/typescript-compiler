using TypeScriptRuntime.IntermediateRepresentation;

namespace TypeScriptRuntime.CodeGeneration;

/// <summary>Error selecting an unregistered compilation target, naming it (TR-013-B).</summary>
/// <param name="targetName">The unregistered target name that was requested.</param>
/// <param name="registeredTargets">Names that could have been selected instead.</param>
public sealed class UnknownTargetException(string targetName, IEnumerable<string> registeredTargets)
    : Exception($"Unknown compilation target '{targetName}'. Registered targets: {string.Join(", ", registeredTargets)}.")
{
    /// <summary>The unregistered target name that was requested.</summary>
    public string TargetName { get; } = targetName;
}

/// <summary>
/// A named compilation-target backend (TR-013). A backend lowers a complete
/// IR module to a machine-code image for its target; selecting targets is
/// the <see cref="CompilerDriver"/>'s job, not the backend's.
/// </summary>
public interface ICompilationTargetBackend
{
    /// <summary>Target name selected by (e.g. "windows", "linux").</summary>
    string TargetName { get; }
    /// <summary>Compiles a module to a machine-code image for this target.</summary>
    /// <param name="module">The module to compile.</param>
    MachineCodeImage Compile(IrModule module);
}

/// <summary>A backend that can also emit a standalone executable image (TR-014).</summary>
public interface IExecutableBackend : ICompilationTargetBackend
{
    /// <summary>Emits a standalone executable image for a module.</summary>
    /// <param name="module">The module to compile and wrap.</param>
    byte[] EmitExecutable(IrModule module);
}

/// <summary>The Windows x64 backend (TR-012's generator behind the target abstraction).</summary>
public sealed class WindowsX64Backend : IExecutableBackend
{
    private readonly WindowsX64CodeGenerator _generator;
    private readonly WindowsX64CodeGenerator _importGenerator;

    /// <summary>Creates the Windows backend (absolute-pointer or import-call mode).</summary>
    /// <param name="binder">Extern binder for in-process resolution (default: SDK catalogue).</param>
    public WindowsX64Backend(SdkExternBinder? binder = null)
    {
        _generator = new WindowsX64CodeGenerator(binder);
        _importGenerator = new WindowsX64CodeGenerator(binder, importExternCalls: true);
    }

    /// <inheritdoc />
    public string TargetName => "windows";

    /// <inheritdoc />
    public MachineCodeImage Compile(IrModule module) => _generator.Compile(module);

    /// <summary>Compile in import-call mode and emit a PE whose extern calls go through IAT slots (TR-016).</summary>
    public byte[] EmitExecutable(IrModule module) => WindowsPeEmitter.Emit(_importGenerator.Compile(module));
}

/// <summary>The Linux x64 backend (TR-049): same code generation in Linux
/// mode (extern calls route to syscall thunks) wrapped in an ELF64 image.</summary>
public sealed class LinuxX64Backend : IExecutableBackend
{
    private readonly WindowsX64CodeGenerator _generator = new(linuxTarget: true);

    /// <inheritdoc />
    public string TargetName => "linux";

    /// <inheritdoc />
    public MachineCodeImage Compile(IrModule module) => _generator.Compile(module);

    /// <inheritdoc />
    public byte[] EmitExecutable(IrModule module) => LinuxElfEmitter.Emit(_generator.Compile(module));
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

    /// <summary>The default registry: the Windows x64 backend under "windows"
    /// and the Linux x64 backend under "linux" (TR-049).</summary>
    public static CompilationTargetRegistry CreateDefault()
    {
        var registry = new CompilationTargetRegistry();
        registry.Register(new WindowsX64Backend());
        registry.Register(new LinuxX64Backend());
        return registry;
    }

    /// <summary>Registers (or replaces) the backend for its <see cref="ICompilationTargetBackend.TargetName"/>.</summary>
    /// <param name="backend">The backend to register.</param>
    public void Register(ICompilationTargetBackend backend)
    {
        ArgumentNullException.ThrowIfNull(backend);
        ArgumentException.ThrowIfNullOrEmpty(backend.TargetName);
        _backends[backend.TargetName] = backend;
    }

    /// <summary>Looks up a backend by target name (case-insensitive).</summary>
    /// <param name="targetName">The target name to find.</param>
    /// <param name="backend">The registered backend, when found.</param>
    /// <returns>True when a backend is registered under the name.</returns>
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
