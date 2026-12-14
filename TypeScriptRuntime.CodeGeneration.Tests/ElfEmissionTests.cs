using System.Buffers.Binary;
using Specman.Testing;
using TypeScriptRuntime.IntermediateRepresentation;
using TypeScriptRuntime.Parsing;

namespace TypeScriptRuntime.CodeGeneration.Tests;

/// <summary>Linux ELF emission (TR-049): structural verification of the
/// ELF64 image, _start contract, and syscall thunk emission. Execution is
/// verified on Linux hosts; this Windows-hosted loop checks bytes.</summary>
public class ElfEmissionTests
{
    private static IrModule Lower(string source) =>
        new CompilerDriver().CompileModuleFromText(source);

    private static byte[] EmitLinux(string source) =>
        new CompilerDriver().EmitExecutable(Lower(source), "linux");

    [Fact]
    [SpecificationTest("TR-049-A")]
    public void LinuxTargetEmitsValidElf64Header()
    {
        byte[] elf = EmitLinux("console.log(\"hi\");");

        Assert.Equal(0x7F, elf[0]);
        Assert.Equal((byte)'E', elf[1]);
        Assert.Equal((byte)'L', elf[2]);
        Assert.Equal((byte)'F', elf[3]);
        Assert.Equal(2, elf[4]); // ELFCLASS64
        Assert.Equal(1, elf[5]); // little-endian
        Assert.Equal(1, elf[6]); // version
        Assert.Equal(2, BinaryPrimitives.ReadUInt16LittleEndian(elf.AsSpan(16)));   // ET_EXEC
        Assert.Equal(0x3E, BinaryPrimitives.ReadUInt16LittleEndian(elf.AsSpan(18))); // EM_X86_64
        ulong entry = BinaryPrimitives.ReadUInt64LittleEndian(elf.AsSpan(24));
        Assert.Equal(0x400000UL + 120, entry);
        Assert.Equal(64UL, BinaryPrimitives.ReadUInt64LittleEndian(elf.AsSpan(32))); // e_phoff

        // One PT_LOAD, RWX, covering the whole file at 0x400000.
        Assert.Equal(1u, BinaryPrimitives.ReadUInt32LittleEndian(elf.AsSpan(64)));
        Assert.Equal(7u, BinaryPrimitives.ReadUInt32LittleEndian(elf.AsSpan(68)));
        Assert.Equal(0UL, BinaryPrimitives.ReadUInt64LittleEndian(elf.AsSpan(72)));
        Assert.Equal(0x400000UL, BinaryPrimitives.ReadUInt64LittleEndian(elf.AsSpan(80)));
        Assert.Equal((ulong)elf.Length, BinaryPrimitives.ReadUInt64LittleEndian(elf.AsSpan(96)));
        Assert.Equal((ulong)elf.Length, BinaryPrimitives.ReadUInt64LittleEndian(elf.AsSpan(104)));
    }

    [Fact]
    [SpecificationTest("TR-049-B")]
    public void StartStubStashesStackAndExitsViaSyscall()
    {
        byte[] elf = EmitLinux("console.log(\"hi\");");

        // _start at file offset 120: lea rax,[rip+blob]; mov [rax+136],rsp;
        // and rsp,-16; sub rsp,32; call $main; mov edi,eax; mov eax,60; syscall
        Assert.Equal(new byte[] { 0x48, 0x8D, 0x05 }, elf.AsSpan(120, 3).ToArray());
        Assert.Equal(new byte[] { 0x48, 0x89, 0x80, 0x88, 0x00, 0x00, 0x00 }, elf.AsSpan(127, 7).ToArray());
        Assert.Equal(new byte[] { 0x48, 0x83, 0xE4, 0xF0 }, elf.AsSpan(134, 4).ToArray());
        Assert.Equal(new byte[] { 0x48, 0x83, 0xEC, 0x20 }, elf.AsSpan(138, 4).ToArray());
        Assert.Equal((byte)0xE8, elf[142]);
        int callDisp = BinaryPrimitives.ReadInt32LittleEndian(elf.AsSpan(143));
        // Call target = next-instruction VA (0x400000+147) + disp == $main VA.
        long callTarget = 0x400000L + 147 + callDisp;
        Assert.Equal(0x400000L + 120 + 36, callTarget); // $main is image offset 0
        Assert.Equal(new byte[] { 0x89, 0xC7, 0xB8, 0x3C, 0x00, 0x00, 0x00, 0x0F, 0x05 },
            elf.AsSpan(147, 9).ToArray());
    }

    [Fact]
    [SpecificationTest("TR-049-C")]
    public void ConsoleProgramEmitsSyscallThunks()
    {
        var image = new LinuxX64Backend().Compile(Lower("console.log(\"hi\");"));

        Assert.Contains("$thunk$WriteFile", image.FunctionOffsets.Keys);
        Assert.Contains("$thunk$VirtualAlloc", image.FunctionOffsets.Keys);
        Assert.Contains("$thunk$WideCharToMultiByte", image.FunctionOffsets.Keys);
        Assert.Contains("$thunk$GetStdHandle", image.FunctionOffsets.Keys);

        byte[] BytesAt(string name)
        {
            int off = image.GetFunctionOffset(name);
            int next = image.FunctionOffsets.Values.Where(o => o > off).DefaultIfEmpty(image.Bytes.Length).Min();
            return image.Bytes.AsSpan(off, next - off).ToArray();
        }

        // WriteFile thunk contains a syscall; VirtualAlloc contains mmap (nr 9).
        Assert.Contains(new byte[] { 0x0F, 0x05 }, BytesAt("$thunk$WriteFile"));
        Assert.Contains(new byte[] { 0xB8, 0x09, 0x00, 0x00, 0x00 }, BytesAt("$thunk$VirtualAlloc"));
        // GetStdHandle maps -11 to fd 1.
        Assert.Contains(new byte[] { 0x48, 0x83, 0xF9, 0xF5 }, BytesAt("$thunk$GetStdHandle"));
    }

    private static ReadOnlySpan<byte> ThunkBytes(MachineCodeImage image, string name)
    {
        int off = image.GetFunctionOffset(name);
        int next = image.FunctionOffsets.Values.Where(o => o > off).DefaultIfEmpty(image.Bytes.Length).Min();
        return image.Bytes.AsSpan(off, next - off);
    }

    [Fact]
    [SpecificationTest("TR-049-D")]
    public void ConversionThunksHandleSurrogatesAndInvalidSequences()
    {
        var image = new LinuxX64Backend().Compile(Lower("const b = Buffer.from(\"hi\"); console.log(b.toString());"));

        ReadOnlySpan<byte> wide = ThunkBytes(image, "$thunk$WideCharToMultiByte");
        // Surrogate range compares (0xD800..0xDBFF high, 0xDC00..0xDFFF low)
        // and the U+FFFD replacement constant are present in the loop.
        Assert.True(wide.IndexOf(new byte[] { 0x48, 0x81, 0xF8, 0x00, 0xD8, 0x00, 0x00 }) >= 0, "wide: cmp rax,0xD800");
        Assert.True(wide.IndexOf(new byte[] { 0x48, 0x81, 0xF8, 0xFF, 0xDB, 0x00, 0x00 }) >= 0, "wide: cmp rax,0xDBFF");
        Assert.True(wide.IndexOf(new byte[] { 0xBA, 0xFD, 0xFF, 0x00, 0x00 }) >= 0, "wide: mov edx,0xFFFD");
        // Bounded output: cmp written,cap appears (cmp r12,r14).
        Assert.True(wide.IndexOf(new byte[] { 0x4D, 0x39, 0xF4 }) >= 0, "wide: cap check");

        ReadOnlySpan<byte> multi = ThunkBytes(image, "$thunk$MultiByteToWideChar");
        // UTF-8 lead-byte thresholds and replacement char.
        Assert.True(multi.IndexOf(new byte[] { 0x48, 0x81, 0xF8, 0x80, 0x00, 0x00, 0x00 }) >= 0, "multi: cmp rax,0x80");
        Assert.True(multi.IndexOf(new byte[] { 0x48, 0x81, 0xF8, 0xC2, 0x00, 0x00, 0x00 }) >= 0, "multi: cmp rax,0xC2");
        Assert.True(multi.IndexOf(new byte[] { 0x48, 0x81, 0xF8, 0xE0, 0x00, 0x00, 0x00 }) >= 0, "multi: cmp rax,0xE0");
        Assert.True(multi.IndexOf(new byte[] { 0xB8, 0xFD, 0xFF, 0x00, 0x00 }) >= 0, "multi: mov eax,0xFFFD");
    }

    private static bool ContainsAscii(byte[] haystack, string needle) =>
        haystack.AsSpan().IndexOf(System.Text.Encoding.ASCII.GetBytes(needle)) >= 0;

    private static bool ContainsUtf16(byte[] haystack, string needle) =>
        haystack.AsSpan().IndexOf(System.Text.Encoding.Unicode.GetBytes(needle)) >= 0;

    [Fact]
    [SpecificationTest("TR-049-E")]
    public void PlatformStringMatchesTarget()
    {
        var module = Lower("console.log(process.platform);");
        var linux = new LinuxX64Backend().Compile(module);
        var windows = new WindowsX64Backend().Compile(module);

        Assert.True(ContainsUtf16(linux.Bytes, "linux"));
        Assert.False(ContainsUtf16(linux.Bytes, "win32"));
        Assert.True(ContainsUtf16(windows.Bytes, "win32"));
        Assert.False(ContainsUtf16(windows.Bytes, "linux"));
    }

    [Fact]
    [SpecificationTest("TR-049-E")]
    public void PidThunkUsesGetpidSyscall()
    {
        var image = new LinuxX64Backend().Compile(Lower("console.log(process.pid);"));

        Assert.Contains("$thunk$GetCurrentProcessId", image.FunctionOffsets.Keys);
        // mov eax, 39 (getpid); syscall; ret
        Assert.True(ThunkBytes(image, "$thunk$GetCurrentProcessId")
            .IndexOf(new byte[] { 0xB8, 0x27, 0x00, 0x00, 0x00, 0x0F, 0x05 }) >= 0);
    }

    [Fact]
    [SpecificationTest("TR-049-E")]
    public void ArgvAndEnvReadInitialStack()
    {
        // mov rcx, [rax+136] — the _start-stashed initial stack pointer.
        byte[] stackLoad = { 0x48, 0x8B, 0x88, 0x88, 0x00, 0x00, 0x00 };

        var argvImage = new LinuxX64Backend().Compile(Lower("console.log(process.argv.length);"));
        Assert.True(argvImage.Bytes.AsSpan().IndexOf(stackLoad) >= 0);
        Assert.Contains("$thunk$MultiByteToWideChar", argvImage.FunctionOffsets.Keys);

        var envImage = new LinuxX64Backend().Compile(Lower("console.log(process.env.FOO);"));
        Assert.True(envImage.Bytes.AsSpan().IndexOf(stackLoad) >= 0);

        var windowsArgv = new WindowsX64Backend().Compile(Lower("console.log(process.argv.length);"));
        Assert.True(windowsArgv.Bytes.AsSpan().IndexOf(stackLoad) < 0);
    }

    [Fact]
    [SpecificationTest("TR-049-F")]
    public void FsProgramsEmitExpectedThunks()
    {
        (string Source, string[] Expected)[] cases =
        [
            ("console.log(fs.readFileSync(\"/tmp/x.txt\", \"utf8\"));",
                // TR-060: chunked TS reads replace GetFileSizeEx sizing.
                ["$thunk$CreateFileW", "$thunk$ReadFile", "$thunk$CloseHandle"]),
            ("fs.writeFileSync(\"/tmp/x.txt\", \"data\");",
                ["$thunk$CreateFileW", "$thunk$WriteFile", "$thunk$CloseHandle"]),
            ("console.log(fs.statSync(\"/tmp/x.txt\").size);",
                ["$thunk$GetFileAttributesExW"]),
            ("console.log(fs.readdirSync(\"/tmp\").length);",
                ["$thunk$FindFirstFileW", "$thunk$FindNextFileW", "$thunk$FindClose"]),
            ("fs.mkdirSync(\"/tmp/a/b\", { recursive: true });",
                ["$thunk$CreateDirectoryW"]),
            ("fs.rmSync(\"/tmp/x.txt\");",
                ["$thunk$GetFileAttributesW", "$thunk$DeleteFileW", "$thunk$RemoveDirectoryW"]),
            ("console.log(fs.existsSync(\"/tmp/x.txt\"));",
                ["$thunk$GetFileAttributesW"]),
        ];
        foreach ((string source, string[] expected) in cases)
        {
            var image = new LinuxX64Backend().Compile(Lower(source));
            foreach (string thunk in expected)
                Assert.Contains(thunk, image.FunctionOffsets.Keys);
        }
    }

    [Fact]
    [SpecificationTest("TR-049-F")]
    public void FsThunksUseExpectedSyscalls()
    {
        var image = new LinuxX64Backend().Compile(Lower("fs.writeFileSync(\"/tmp/x.txt\", \"data\");"));
        ReadOnlySpan<byte> create = ThunkBytes(image, "$thunk$CreateFileW");
        // openat syscall number 257, AT_FDCWD -100, O_APPEND mapping immediate.
        Assert.True(create.IndexOf(new byte[] { 0xB8, 0x01, 0x01, 0x00, 0x00 }) >= 0, "openat nr");
        Assert.True(create.IndexOf(new byte[] { 0x48, 0xC7, 0xC7, 0x9C, 0xFF, 0xFF, 0xFF }) >= 0, "AT_FDCWD");
        Assert.True(create.IndexOf(new byte[] { 0x0F, 0x05 }) >= 0, "syscall");

        var readdir = new LinuxX64Backend().Compile(Lower("console.log(fs.readdirSync(\"/tmp\").length);"));
        // getdents64 syscall number 217 in both find thunks.
        Assert.True(ThunkBytes(readdir, "$thunk$FindFirstFileW")
            .IndexOf(new byte[] { 0xB8, 0xD9, 0x00, 0x00, 0x00 }) >= 0, "FindFirst getdents64");
        Assert.True(ThunkBytes(readdir, "$thunk$FindNextFileW")
            .IndexOf(new byte[] { 0xB8, 0xD9, 0x00, 0x00, 0x00 }) >= 0, "FindNext getdents64");
    }

    [Fact]
    [SpecificationTest("TR-049-G")]
    public void TimerProgramEmitsClockAndSleepThunks()
    {
        var image = new LinuxX64Backend().Compile(Lower("setTimeout(() => { console.log(\"tick\"); }, 1);"));

        Assert.Contains("$thunk$GetTickCount64", image.FunctionOffsets.Keys);
        Assert.Contains("$thunk$Sleep", image.FunctionOffsets.Keys);
        // clock_gettime (228) in GetTickCount64; nanosleep (35) in Sleep.
        Assert.True(ThunkBytes(image, "$thunk$GetTickCount64")
            .IndexOf(new byte[] { 0xB8, 0xE4, 0x00, 0x00, 0x00 }) >= 0, "clock_gettime nr");
        Assert.True(ThunkBytes(image, "$thunk$Sleep")
            .IndexOf(new byte[] { 0xB8, 0x23, 0x00, 0x00, 0x00 }) >= 0, "nanosleep nr");
    }

    [Fact]
    [SpecificationTest("TR-049-H")]
    public void NumberFormattingEmitsStrtodAndSnprintfThunks()
    {
        var image = new LinuxX64Backend().Compile(Lower("console.log(1e21);"));

        Assert.Contains("$thunk$strtod", image.FunctionOffsets.Keys);
        Assert.Contains("$thunk$snprintf", image.FunctionOffsets.Keys);

        ReadOnlySpan<byte> strtod = ThunkBytes(image, "$thunk$strtod");
        // movabs rax, 10.0 bits (0x4024000000000000) seeds the accumulator scale.
        Assert.True(strtod.IndexOf(new byte[] { 0x48, 0xB8, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x24, 0x40 }) >= 0,
            "strtod: 10.0 constant");
        // Infinity bit pattern for the Infinity literal path.
        Assert.True(strtod.IndexOf(new byte[] { 0x48, 0xB8, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xF0, 0x7F }) >= 0,
            "strtod: Infinity constant");

        ReadOnlySpan<byte> snprintf = ThunkBytes(image, "$thunk$snprintf");
        // Format verification: cmp rax, '%' (0x25) via imm8 form.
        Assert.True(snprintf.IndexOf(new byte[] { 0x48, 0x83, 0xF8, 0x25 }) >= 0, "snprintf: fmt check");
        Assert.True(snprintf.IndexOf(new byte[] { 0x48, 0xB8, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x24, 0x40 }) >= 0,
            "snprintf: 10.0 constant");
    }

    [Fact]
    [SpecificationTest("TR-049-C")]
    public void UnknownLinuxExternFailsNamingIt()
    {
        var ex = Assert.ThrowsAny<Exception>(() =>
            EmitLinux("declare function Frobnicate(): void;\nFrobnicate();"));
        Assert.Contains("Frobnicate", ex.Message);
    }
}
