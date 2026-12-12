using System.Runtime.InteropServices;
using Specman.Testing;
using TypeScriptRuntime.IntermediateRepresentation;
using TypeScriptRuntime.Parsing;

namespace TypeScriptRuntime.CodeGeneration.Tests;

public class SdkExternBindingTests
{
    private static IntPtr DirectExport(string dll, string export) =>
        NativeLibrary.GetExport(NativeLibrary.Load(dll), export);

    private static IrModule Lower(string source) =>
        new IrLoweringPipeline().Lower(AstParser.Parse(source));

    [Fact]
    [SpecificationTest("TR-015-A")]
    public void KnownSdkExternResolvesToRealNativeAddress()
    {
        var binder = new SdkExternBinder();

        IntPtr sleep = binder.Resolve("Sleep");
        Assert.NotEqual(IntPtr.Zero, sleep);
        Assert.Equal(DirectExport("kernel32.dll", "Sleep"), sleep);

        Assert.Equal(DirectExport("kernel32.dll", "GetCurrentProcessId"), binder.Resolve("GetCurrentProcessId"));
        Assert.Contains("Sleep", binder.KnownExterns);
    }

    [Fact]
    [SpecificationTest("TR-015-A")]
    public void CompilationBindsReferencedExternToNativeAddress()
    {
        var module = Lower("""
            declare function Sleep(ms: number): void;
            function f() { Sleep(1); }
            """);

        var image = new WindowsX64CodeGenerator().Compile(module);

        Assert.Equal(DirectExport("kernel32.dll", "Sleep"), image.ExternBindings["Sleep"]);
        Assert.Single(image.ExternBindings);
    }

    [Fact]
    [SpecificationTest("TR-015-A")]
    public void CustomRegisteredExternResolvesThroughBinder()
    {
        var binder = new SdkExternBinder();
        binder.RegisterExtern("MyProcessId", "kernel32.dll", "GetCurrentProcessId");

        Assert.Equal(DirectExport("kernel32.dll", "GetCurrentProcessId"), binder.Resolve("MyProcessId"));
    }

    [Fact]
    [SpecificationTest("TR-015-B")]
    public void UnknownSdkExternProducesErrorNamingTheSymbol()
    {
        var binder = new SdkExternBinder();
        var direct = Assert.Throws<SdkExternException>(() => binder.Resolve("NoSuchSdkFunction"));
        Assert.Contains("NoSuchSdkFunction", direct.Message);
        Assert.Equal("NoSuchSdkFunction", direct.SymbolName);

        var module = Lower("""
            declare function NoSuchSdkFunction(x: number): void;
            function f() { NoSuchSdkFunction(1); }
            """);
        var compileError = Assert.Throws<SdkExternException>(
            () => new WindowsX64CodeGenerator().Compile(module));
        Assert.Contains("NoSuchSdkFunction", compileError.Message);

        // A registered name whose export does not exist also fails, naming the symbol.
        binder.RegisterExtern("BogusExport", "kernel32.dll", "NoSuchExportXYZ");
        var bogus = Assert.Throws<SdkExternException>(() => binder.Resolve("BogusExport"));
        Assert.Contains("BogusExport", bogus.Message);
    }

    [Fact]
    [SpecificationTest("TR-015-C")]
    public void RepeatedReferencesResolveToSameNativePointer()
    {
        var binder = new SdkExternBinder();
        Assert.Equal(binder.Resolve("Sleep"), binder.Resolve("Sleep"));
        Assert.Equal(binder.Resolve("GetTickCount64"), binder.Resolve("GetTickCount64"));

        // Compilation binds each referenced extern once, however often it is called.
        var module = Lower("""
            declare function Sleep(ms: number): void;
            function f() { Sleep(1); Sleep(2); Sleep(3); }
            """);
        var generator = new WindowsX64CodeGenerator(binder);
        var first = generator.Compile(module);
        var second = generator.Compile(module);

        Assert.Single(first.ExternBindings);
        Assert.Equal(first.ExternBindings["Sleep"], second.ExternBindings["Sleep"]);
        Assert.Equal(binder.Resolve("Sleep"), first.ExternBindings["Sleep"]);
    }
}
