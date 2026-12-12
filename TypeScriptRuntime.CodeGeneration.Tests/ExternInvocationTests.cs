using System.Diagnostics;
using System.Runtime.InteropServices;
using Specman.Testing;
using TypeScriptRuntime.IntermediateRepresentation;
using TypeScriptRuntime.Parsing;

namespace TypeScriptRuntime.CodeGeneration.Tests;

/// <summary>TR-016: generated code invoking bound SDK externs — arguments
/// delivered (A), return values received (B), execution continuing (C),
/// including through PE imports in a standalone executable.</summary>
public class ExternInvocationTests
{
    private static IrModule Lower(string source) =>
        new IrLoweringPipeline().Lower(AstParser.Parse(source));

    private static MachineCodeImage Compile(string source, SdkExternBinder? binder = null) =>
        new WindowsX64CodeGenerator(binder).Compile(Lower(source));

    [Fact]
    [SpecificationTest("TR-016-A")]
    public void NativeSdkFunctionReceivesCallSiteArguments()
    {
        // Real kernel32 Sleep: the supplied millisecond value must reach it.
        var image = Compile("""
            declare function Sleep(ms);
            function wait(ms) { Sleep(ms); }
            """);

        var elapsed120 = Stopwatch.StartNew();
        NativeExecution.Execute<VoidInt64, object>(image, "wait", f => { f(120); return new object(); });
        elapsed120.Stop();
        Assert.True(elapsed120.ElapsedMilliseconds >= 60,
            $"Sleep(120) returned after only {elapsed120.ElapsedMilliseconds}ms: argument not received");

        var elapsed0 = Stopwatch.StartNew();
        NativeExecution.Execute<VoidInt64, object>(image, "wait", f => { f(0); return new object(); });
        elapsed0.Stop();
        Assert.True(elapsed0.ElapsedMilliseconds < 60,
            $"Sleep(0) took {elapsed0.ElapsedMilliseconds}ms: argument value not honoured");
    }

    [Fact]
    [SpecificationTest("TR-016-A")]
    public void ControlledExternReceivesExactArgumentValue()
    {
        long recorded = long.MinValue;
        int calls = 0;
        Int64Unary recorder = value =>
        {
            recorded = value;
            calls++;
            return value * 3;
        };
        IntPtr pointer = Marshal.GetFunctionPointerForDelegate(recorder);
        var binder = new SdkExternBinder((_, export) =>
            export == "Triple" ? pointer : throw new EntryPointNotFoundException(export));
        binder.RegisterExtern("Triple", "testdll", "Triple");

        var image = Compile("""
            declare function Triple(x);
            function f(x) { return Triple(x); }
            """, binder);

        long result = NativeExecution.Execute<Int64Unary, long>(image, "f", f => f(14));
        GC.KeepAlive(recorder);

        Assert.Equal(14, recorded);
        Assert.Equal(1, calls);
        Assert.Equal(42, result);
    }

    [Fact]
    [SpecificationTest("TR-016-B")]
    public void GeneratedCodeReceivesSdkReturnValue()
    {
        // Real kernel32 GetCurrentProcessId through the bound pointer.
        var image = Compile("""
            declare function GetCurrentProcessId();
            function f() { return GetCurrentProcessId(); }
            """);
        long pid = NativeExecution.Execute<Int64Func, long>(image, "f", f => f());
        Assert.Equal(Environment.ProcessId, pid);

        // Controlled extern returning a computed value.
        Int64Unary triple = value => value * 3;
        IntPtr pointer = Marshal.GetFunctionPointerForDelegate(triple);
        var binder = new SdkExternBinder((_, export) =>
            export == "Triple" ? pointer : throw new EntryPointNotFoundException(export));
        binder.RegisterExtern("Triple", "testdll", "Triple");
        var tripleImage = Compile("""
            declare function Triple(x);
            function f(x) { return Triple(x); }
            """, binder);
        long tripleResult = NativeExecution.Execute<Int64Unary, long>(tripleImage, "f", f => f(14));
        GC.KeepAlive(triple);
        Assert.Equal(42, tripleResult);
    }

    [Fact]
    [SpecificationTest("TR-016-C")]
    public void ExecutionContinuesAfterSdkExternReturns()
    {
        long recorded = 0;
        int calls = 0;
        Int64Unary recorder = value =>
        {
            recorded = value;
            calls++;
            return value;
        };
        IntPtr pointer = Marshal.GetFunctionPointerForDelegate(recorder);
        var binder = new SdkExternBinder((_, export) =>
            export == "Record" ? pointer : throw new EntryPointNotFoundException(export));
        binder.RegisterExtern("Record", "testdll", "Record");

        var image = Compile("""
            declare function Record(x);
            function f() { Record(5); return 7; }
            """, binder);

        long result = NativeExecution.Execute<Int64Func, long>(image, "f", f => f());
        GC.KeepAlive(recorder);
        Assert.Equal(1, calls);
        Assert.Equal(5, recorded);
        Assert.Equal(7, result); // instructions after the extern call executed

        // Same continuation property through a real SDK call.
        var realImage = Compile("""
            declare function Sleep(ms);
            function f() { Sleep(1); return 7; }
            """);
        long realResult = NativeExecution.Execute<Int64Func, long>(realImage, "f", f => f());
        Assert.Equal(7, realResult);
    }

    [Fact]
    [SpecificationTest("TR-016-B")]
    public void StandaloneExecutableInvokesSdkExternThroughPeImports()
    {
        var module = Lower("""
            declare function GetCurrentProcessId();
            return GetCurrentProcessId();
            """);
        byte[] pe = new CompilerDriver().EmitExecutable(module, "windows");

        var (exitCode, childPid) = RunExecutable(pe);
        Assert.Equal(childPid, exitCode); // GetCurrentProcessId() inside the child returned the child's own PID
    }

    private static (int ExitCode, int Pid) RunExecutable(byte[] bytes)
    {
        Assert.True(OperatingSystem.IsWindows());
        string path = Path.Combine(Path.GetTempPath(), $"tsrt-{Guid.NewGuid():N}.exe");
        File.WriteAllBytes(path, bytes);
        try
        {
            var startInfo = new ProcessStartInfo(path) { UseShellExecute = false, CreateNoWindow = true };
            using var process = Process.Start(startInfo);
            Assert.NotNull(process);
            int pid = process.Id;
            Assert.True(process.WaitForExit(10000), "executable did not exit within 10 seconds");
            return (process.ExitCode, pid);
        }
        finally
        {
            try { File.Delete(path); } catch (IOException) { /* temp cleanup best-effort */ }
        }
    }
}
