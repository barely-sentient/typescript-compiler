using System.Buffers.Binary;

namespace TypeScriptRuntime.CodeGeneration;

/// <summary>
/// Emits a standalone Linux ELF64 x86-64 executable from a machine-code
/// image (TR-049). Layout: ELF header + one program header, a _start stub,
/// then the image bytes (functions, syscall thunks, string blobs, handler
/// blob) in a single PT_LOAD segment (RWE) at 0x400000. Every reference
/// inside the image is RIP/rel32-relative, so the load base is cosmetic.
/// _start stashes the initial stack pointer (argc/argv/envp) into the
/// handler blob's initial-stack slot (+136; +48 is the built argv array
/// cache), aligns the stack, calls $main, and exits via syscall 60 with
/// $main's return value.
/// </summary>
public static class LinuxElfEmitter
{
    private const ulong LoadBase = 0x400000;
    private const int HeaderSize = 64 + 56; // Elf64_Ehdr + one Elf64_Phdr
    private const int StartSize = 36;

    /// <summary>Wraps a compiled image in an ELF64 executable (single RWX PT_LOAD segment).</summary>
    /// <param name="image">The compiled machine-code image.</param>
    /// <param name="entryFunctionName">Function to enter (its return value becomes the exit code).</param>
    /// <returns>The complete ELF file bytes.</returns>
    public static byte[] Emit(MachineCodeImage image, string entryFunctionName = "$main")
    {
        ArgumentNullException.ThrowIfNull(image);
        int mainOffset = image.GetFunctionOffset(entryFunctionName);
        int handlerArea = image.HasHandlerBlob ? WindowsX64CodeGenerator.HandlerBlobSize : 0;

        byte[] file = new byte[HeaderSize + StartSize + image.Bytes.Length];
        ulong entryVa = LoadBase + (ulong)HeaderSize;
        ulong blobVa = LoadBase + (ulong)(HeaderSize + StartSize + image.Bytes.Length - handlerArea);
        ulong mainVa = LoadBase + (ulong)(HeaderSize + StartSize + mainOffset);

        WriteStart(file.AsSpan(HeaderSize, StartSize), entryVa, blobVa, mainVa);
        image.Bytes.CopyTo(file, HeaderSize + StartSize);
        WriteHeaders(file, entryVa, (ulong)file.Length);
        return file;
    }

    private static void WriteStart(Span<byte> start, ulong entryVa, ulong blobVa, ulong mainVa)
    {
        int p = 0;
        // lea rax, [rip + blobDisp]
        start[p++] = 0x48; start[p++] = 0x8D; start[p++] = 0x05;
        WriteInt32(start, p, (int)(blobVa - (entryVa + 7))); p += 4;
        // mov [rax+136], rsp       (initial-stack slot = blob+136)
        start[p++] = 0x48; start[p++] = 0x89; start[p++] = 0x80;
        WriteInt32(start, p, 136); p += 4;
        // and rsp, -16
        start[p++] = 0x48; start[p++] = 0x83; start[p++] = 0xE4; start[p++] = 0xF0;
        // sub rsp, 32
        start[p++] = 0x48; start[p++] = 0x83; start[p++] = 0xEC; start[p++] = 0x20;
        // call rel32 $main
        start[p++] = 0xE8;
        WriteInt32(start, p, (int)(mainVa - (entryVa + (ulong)p + 4))); p += 4;
        // mov edi, eax
        start[p++] = 0x89; start[p++] = 0xC7;
        // mov eax, 60 (exit)
        start[p++] = 0xB8; start[p++] = 60; start[p++] = 0; start[p++] = 0; start[p++] = 0;
        // syscall
        start[p++] = 0x0F; start[p++] = 0x05;
    }

    private static void WriteHeaders(byte[] file, ulong entryVa, ulong totalSize)
    {
        Span<byte> eh = file.AsSpan(0, 64);
        eh[0] = 0x7F; eh[1] = (byte)'E'; eh[2] = (byte)'L'; eh[3] = (byte)'F';
        eh[4] = 2; // EI_CLASS = ELFCLASS64
        eh[5] = 1; // EI_DATA = little-endian
        eh[6] = 1; // EI_VERSION
        // EI_OSABI (7) = 0 (System V), reserved zeroed.
        BinaryPrimitives.WriteUInt16LittleEndian(eh[16..], 2);   // e_type = EXEC
        BinaryPrimitives.WriteUInt16LittleEndian(eh[18..], 0x3E); // e_machine = x86-64
        BinaryPrimitives.WriteUInt32LittleEndian(eh[20..], 1);   // e_version
        BinaryPrimitives.WriteUInt64LittleEndian(eh[24..], entryVa);
        BinaryPrimitives.WriteUInt64LittleEndian(eh[32..], 64);  // e_phoff
        BinaryPrimitives.WriteUInt64LittleEndian(eh[40..], 0);   // e_shoff
        BinaryPrimitives.WriteUInt32LittleEndian(eh[48..], 0);   // e_flags
        BinaryPrimitives.WriteUInt16LittleEndian(eh[52..], 64);  // e_ehsize
        BinaryPrimitives.WriteUInt16LittleEndian(eh[54..], 56);  // e_phentsize
        BinaryPrimitives.WriteUInt16LittleEndian(eh[56..], 1);   // e_phnum
        // e_shentsize / e_shnum / e_shstrndx = 0 (no sections).

        Span<byte> ph = file.AsSpan(64, 56);
        BinaryPrimitives.WriteUInt32LittleEndian(ph[0..], 1);    // p_type = PT_LOAD
        BinaryPrimitives.WriteUInt32LittleEndian(ph[4..], 7);    // p_flags = RWX
        BinaryPrimitives.WriteUInt64LittleEndian(ph[8..], 0);    // p_offset
        BinaryPrimitives.WriteUInt64LittleEndian(ph[16..], LoadBase);  // p_vaddr
        BinaryPrimitives.WriteUInt64LittleEndian(ph[24..], LoadBase);  // p_paddr
        BinaryPrimitives.WriteUInt64LittleEndian(ph[32..], totalSize); // p_filesz
        BinaryPrimitives.WriteUInt64LittleEndian(ph[40..], totalSize); // p_memsz
        BinaryPrimitives.WriteUInt64LittleEndian(ph[48..], 0x1000);    // p_align
    }

    private static void WriteInt32(Span<byte> dst, int offset, int value) =>
        BinaryPrimitives.WriteInt32LittleEndian(dst[offset..], value);
}
