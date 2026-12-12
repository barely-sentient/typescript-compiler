using Specman.Testing;
using TypeScriptRuntime.IntermediateRepresentation;
using TypeScriptRuntime.Parsing;

namespace TypeScriptRuntime.CodeGeneration.Tests;

public class CompilationTargetTests
{
    private static IrModule Lower(string source) =>
        new IrLoweringPipeline().Lower(AstParser.Parse(source));

    private sealed class RecordingBackend(string targetName) : ICompilationTargetBackend
    {
        public string TargetName { get; } = targetName;
        public bool Invoked { get; private set; }
        public IrModule? ReceivedModule { get; private set; }

        public MachineCodeImage Compile(IrModule module)
        {
            Invoked = true;
            ReceivedModule = module;
            return new MachineCodeImage(
                [0xDE, 0xAD, 0xBE, 0xEF],
                new Dictionary<string, int> { [TargetName] = 0 });
        }
    }

    [Fact]
    [SpecificationTest("TR-013-A")]
    public void SelectingWindowsTargetInvokesWindowsBackend()
    {
        var driver = new CompilerDriver();
        var module = Lower("function add(a: number, b: number): number { return a + b; }");

        var backend = driver.SelectTarget("windows");
        Assert.IsType<WindowsX64Backend>(backend);
        Assert.Equal("windows", backend.TargetName);
        Assert.Same(backend, driver.SelectTarget("Windows")); // case-insensitive selection

        var viaDriver = driver.Compile(module, "windows");
        var direct = new WindowsX64CodeGenerator().Compile(module);
        Assert.Equal(direct.Bytes, viaDriver.Bytes);
        Assert.Equal(direct.FunctionOffsets, viaDriver.FunctionOffsets);

        // And the driver-produced image actually executes.
        double result = NativeExecution.Execute<FloatBinary, double>(viaDriver, "add", f => f(20, 22));
        Assert.Equal(42.0, result);
    }

    [Fact]
    [SpecificationTest("TR-013-B")]
    public void SelectingUnregisteredTargetProducesErrorNamingIt()
    {
        var driver = new CompilerDriver();
        var module = Lower("const x = 1;");

        var selectError = Assert.Throws<UnknownTargetException>(() => driver.SelectTarget("plan9"));
        Assert.Contains("plan9", selectError.Message);
        Assert.Contains("windows", selectError.Message); // registered targets are listed

        var compileError = Assert.Throws<UnknownTargetException>(() => driver.Compile(module, "amiga"));
        Assert.Contains("amiga", compileError.Message);
        Assert.Equal("amiga", compileError.TargetName);
    }

    [Fact]
    [SpecificationTest("TR-013-C")]
    public void RegisteringNewBackendMakesItsTargetSelectableThroughDriver()
    {
        var driver = new CompilerDriver();
        var module = Lower("const x = 1;");
        var recording = new RecordingBackend("fake-target");

        driver.RegisterBackend(recording);

        Assert.Same(recording, driver.SelectTarget("fake-target"));
        var image = driver.Compile(module, "fake-target");
        Assert.True(recording.Invoked);
        Assert.Same(module, recording.ReceivedModule);
        Assert.Equal([0xDE, 0xAD, 0xBE, 0xEF], image.Bytes);

        // The pre-registered Windows target remains selectable alongside it.
        Assert.IsType<WindowsX64Backend>(driver.SelectTarget("windows"));

        // Re-registering under the same name replaces (last registration wins).
        var replacement = new RecordingBackend("fake-target");
        driver.RegisterBackend(replacement);
        Assert.Same(replacement, driver.SelectTarget("FAKE-TARGET"));
    }
}
