using System.Buffers.Binary;
using System.Text;

namespace TypeScriptRuntime.CodeGeneration;

/// <summary>
/// Emits a standalone Windows PE32+ (x64) executable from a machine-code
/// image (TR-014). Layout: DOS header + PE signature, COFF header,
/// PE32+ optional header (console subsystem, fixed image base, ASLR-capable
/// because every reference is RIP/rel32-relative), a .text section whose
/// first bytes are an entry thunk (align stack, call $main, mov ecx,eax,
/// call [IAT] ExitProcess), and a .rdata section holding the kernel32
/// import directory for ExitProcess. No JavaScript runtime is involved:
/// the image is the generated machine code plus standard PE headers (TR-014-B).
/// </summary>
public static class WindowsPeEmitter
{
    private const int FileAlignment = 0x200;
    private const int SectionAlignment = 0x1000;
    private const ulong ImageBase = 0x140000000;
    private const int TextRva = 0x1000;
    private const int RdataRva = 0x2000;
    private const int HeadersSize = 512;
    private const int PeHeaderOffset = 128;
    private const int ThunkSize = 21;

    public static byte[] Emit(MachineCodeImage image, string entryFunctionName = "$main")
    {
        ArgumentNullException.ThrowIfNull(image);
        int mainOffset = image.GetFunctionOffset(entryFunctionName);

        // .rdata layout (offsets within the section). The import directory is an
        // array terminated by an all-zero descriptor — omitting it makes the
        // loader walk into the ILT bytes as a garbage descriptor and crash.
        const int descriptorOffset = 0;              // 20 bytes + 20-byte null terminator
        int iltOffset = Align(descriptorOffset + 40, 8);
        int iatOffset = iltOffset + 16; // ILT entry + null terminator qword
        int hintNameOffset = iatOffset + 16; // IAT entry + null terminator qword
        int dllNameOffset = hintNameOffset + 2 + "ExitProcess\0".Length;
        int rdataVirtualSize = dllNameOffset + "kernel32.dll\0".Length;
        int rdataRawSize = Align(rdataVirtualSize, FileAlignment);

        byte[] textRaw = new byte[Align(ThunkSize + image.Bytes.Length, FileAlignment)];
        WriteEntryThunk(textRaw, entryFunctionName, image, mainOffset, RdataRva + iatOffset);
        image.Bytes.CopyTo(textRaw, ThunkSize);

        int textRawOffset = HeadersSize;
        int rdataRawOffset = textRawOffset + textRaw.Length;
        int totalSize = rdataRawOffset + rdataRawSize;
        byte[] file = new byte[totalSize];

        WriteHeaders(file, textRaw.Length, rdataVirtualSize, rdataRawSize);
        textRaw.CopyTo(file, textRawOffset);
        WriteImportData(file, rdataRawOffset, iltOffset, iatOffset, hintNameOffset, dllNameOffset);
        return file;
    }

    private static void WriteEntryThunk(byte[] text, string entryFunctionName, MachineCodeImage image, int mainOffset, int iatSlotRva)
    {
        // and rsp, -16 ; sub rsp, 32 — the loader's entry alignment is not assumed:
        // align down, then reserve shadow space so rsp ≡ 0 before each call
        // (callee entry then sees the ABI-required rsp ≡ 8).
        text[0] = 0x48; text[1] = 0x83; text[2] = 0xE4; text[3] = 0xF0;
        text[4] = 0x48; text[5] = 0x83; text[6] = 0xEC; text[7] = 0x20;
        // call $main (rel32 at offset 9, next IP at section offset 13)
        text[8] = 0xE8;
        int callTarget = ThunkSize + mainOffset;
        BinaryPrimitives.WriteInt32LittleEndian(text.AsSpan(9, 4), callTarget - 13);
        // mov ecx, eax
        text[13] = 0x89; text[14] = 0xC1;
        // call qword ptr [rip + disp32]  -> ExitProcess IAT slot; next IP at RVA TextRva+21.
        text[15] = 0xFF; text[16] = 0x15;
        BinaryPrimitives.WriteInt32LittleEndian(text.AsSpan(17, 4), iatSlotRva - (TextRva + 21));
        _ = entryFunctionName;
        _ = image;
    }

    private static void WriteHeaders(byte[] file, int textRawSize, int rdataVirtualSize, int rdataRawSize)
    {
        // DOS header.
        BinaryPrimitives.WriteUInt16LittleEndian(file, 0x5A4D); // "MZ"
        BinaryPrimitives.WriteInt32LittleEndian(file.AsSpan(0x3C, 4), PeHeaderOffset);
        Encoding.ASCII.GetBytes("PE\0\0").CopyTo(file, PeHeaderOffset);

        int coff = PeHeaderOffset + 4;
        BinaryPrimitives.WriteUInt16LittleEndian(file.AsSpan(coff), 0x8664);       // Machine: AMD64
        BinaryPrimitives.WriteUInt16LittleEndian(file.AsSpan(coff + 2), 2);        // NumberOfSections
        BinaryPrimitives.WriteUInt32LittleEndian(file.AsSpan(coff + 4), 0);        // TimeDateStamp (reproducible)
        BinaryPrimitives.WriteUInt16LittleEndian(file.AsSpan(coff + 16), 240);     // SizeOfOptionalHeader
        BinaryPrimitives.WriteUInt16LittleEndian(file.AsSpan(coff + 18), 0x0022);   // EXECUTABLE | LARGE_ADDRESS_AWARE

        int opt = coff + 20;
        BinaryPrimitives.WriteUInt16LittleEndian(file.AsSpan(opt), 0x20B);         // Magic PE32+
        file[opt + 2] = 14;                                                        // MajorLinkerVersion
        BinaryPrimitives.WriteUInt32LittleEndian(file.AsSpan(opt + 4), (uint)textRawSize);   // SizeOfCode
        BinaryPrimitives.WriteUInt32LittleEndian(file.AsSpan(opt + 8), (uint)rdataRawSize);  // SizeOfInitializedData
        BinaryPrimitives.WriteUInt32LittleEndian(file.AsSpan(opt + 16), (uint)TextRva);      // AddressOfEntryPoint
        BinaryPrimitives.WriteUInt32LittleEndian(file.AsSpan(opt + 20), (uint)TextRva);      // BaseOfCode
        BinaryPrimitives.WriteUInt64LittleEndian(file.AsSpan(opt + 24), ImageBase);
        BinaryPrimitives.WriteUInt32LittleEndian(file.AsSpan(opt + 32), SectionAlignment);
        BinaryPrimitives.WriteUInt32LittleEndian(file.AsSpan(opt + 36), FileAlignment);
        BinaryPrimitives.WriteUInt16LittleEndian(file.AsSpan(opt + 40), 6);        // MajorOSVersion
        BinaryPrimitives.WriteUInt16LittleEndian(file.AsSpan(opt + 48), 6);        // MajorSubsystemVersion
        BinaryPrimitives.WriteUInt32LittleEndian(file.AsSpan(opt + 56), (uint)(RdataRva + Align(rdataVirtualSize, SectionAlignment))); // SizeOfImage
        BinaryPrimitives.WriteUInt32LittleEndian(file.AsSpan(opt + 60), HeadersSize); // SizeOfHeaders
        BinaryPrimitives.WriteUInt16LittleEndian(file.AsSpan(opt + 68), 3);        // Subsystem: Windows CUI (console)
        BinaryPrimitives.WriteUInt16LittleEndian(file.AsSpan(opt + 70), 0x0140);   // DllCharacteristics: DYNAMIC_BASE | NX_COMPAT (code is fully RIP-relative)
        BinaryPrimitives.WriteUInt64LittleEndian(file.AsSpan(opt + 72), 0x100000); // SizeOfStackReserve
        BinaryPrimitives.WriteUInt64LittleEndian(file.AsSpan(opt + 80), 0x1000);   // SizeOfStackCommit
        BinaryPrimitives.WriteUInt64LittleEndian(file.AsSpan(opt + 88), 0x100000); // SizeOfHeapReserve
        BinaryPrimitives.WriteUInt64LittleEndian(file.AsSpan(opt + 96), 0x1000);   // SizeOfHeapCommit
        BinaryPrimitives.WriteUInt32LittleEndian(file.AsSpan(opt + 108), 16);      // NumberOfRvaAndSizes
        // DataDirectory[1] = Import Table (offset opt+120).
        BinaryPrimitives.WriteUInt32LittleEndian(file.AsSpan(opt + 120), (uint)RdataRva);
        BinaryPrimitives.WriteUInt32LittleEndian(file.AsSpan(opt + 124), 40); // import directory size (2 descriptors incl. terminator)

        int sections = opt + 240;
        WriteSection(file, sections, ".text", textRawSize, TextRva, textRawSize, HeadersSize, 0x60000020);
        WriteSection(file, sections + 40, ".rdata", rdataVirtualSize, RdataRva, rdataRawSize, HeadersSize + textRawSize, 0xC0000040);
    }

    private static void WriteSection(byte[] file, int offset, string name, int virtualSize, int rva, int rawSize, int rawOffset, uint characteristics)
    {
        Encoding.ASCII.GetBytes(name).CopyTo(file, offset);
        BinaryPrimitives.WriteUInt32LittleEndian(file.AsSpan(offset + 8), (uint)virtualSize);
        BinaryPrimitives.WriteUInt32LittleEndian(file.AsSpan(offset + 12), (uint)rva);
        BinaryPrimitives.WriteUInt32LittleEndian(file.AsSpan(offset + 16), (uint)rawSize);
        BinaryPrimitives.WriteUInt32LittleEndian(file.AsSpan(offset + 20), (uint)rawOffset);
        BinaryPrimitives.WriteUInt32LittleEndian(file.AsSpan(offset + 36), characteristics);
    }

    private static void WriteImportData(byte[] file, int rdataRawOffset, int iltOffset, int iatOffset, int hintNameOffset, int dllNameOffset)
    {
        int hintNameRva = RdataRva + hintNameOffset;
        // Import descriptor.
        BinaryPrimitives.WriteUInt32LittleEndian(file.AsSpan(rdataRawOffset), (uint)(RdataRva + iltOffset));
        BinaryPrimitives.WriteUInt32LittleEndian(file.AsSpan(rdataRawOffset + 12), (uint)(RdataRva + dllNameOffset));
        BinaryPrimitives.WriteUInt32LittleEndian(file.AsSpan(rdataRawOffset + 16), (uint)(RdataRva + iatOffset));
        // ILT and IAT entries (RVA of hint/name), null-terminated.
        BinaryPrimitives.WriteUInt64LittleEndian(file.AsSpan(rdataRawOffset + iltOffset), (ulong)hintNameRva);
        BinaryPrimitives.WriteUInt64LittleEndian(file.AsSpan(rdataRawOffset + iatOffset), (ulong)hintNameRva);
        // Hint/name ("ExitProcess") and DLL name strings.
        Encoding.ASCII.GetBytes("ExitProcess\0").CopyTo(file, rdataRawOffset + hintNameOffset + 2);
        Encoding.ASCII.GetBytes("kernel32.dll\0").CopyTo(file, rdataRawOffset + dllNameOffset);
    }

    private static int Align(int value, int alignment) => (value + alignment - 1) / alignment * alignment;
}
