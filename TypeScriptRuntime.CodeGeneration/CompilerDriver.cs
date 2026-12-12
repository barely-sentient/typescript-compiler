using TypeScriptRuntime.IntermediateRepresentation;

namespace TypeScriptRuntime.CodeGeneration;

/// <summary>
/// The CLI compiler driver (TR-013/014): owns target selection and backend
/// registration, and compiles IR modules through the selected backend.
/// Registering a new backend makes its target selectable here without any
/// driver change (TR-013-C); selecting an unregistered target fails naming
/// it (TR-013-B). Executable emission is added by TR-014 on this same driver.
/// </summary>
public sealed class CompilerDriver
{
    public CompilerDriver(CompilationTargetRegistry? registry = null)
    {
        Registry = registry ?? CompilationTargetRegistry.CreateDefault();
    }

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
}
