using System.Buffers.Binary;
using System.Text;

namespace TypeScriptRuntime.CodeGeneration;

/// <summary>
/// Emits a standalone Windows PE32+ (x64) executable from a machine-code
/// image (TR-014). Layout: DOS header + PE signature, COFF header,
/// PE32+ optional header (console subsystem, fixed image base, ASLR-capable
/// because every reference is RIP/rel32-relative), a .text section whose
/// first bytes are an entry thunk (align stack, call $main, mov ecx,eax,
/// call [IAT] ExitProcess), and a .rdata section holding the import
/// directory: kernel32!ExitProcess for the thunk plus one import per bound
/// SDK extern (TR-016), grouped by DLL with null-terminated descriptor,
/// ILT, and IAT arrays. No JavaScript runtime is involved: the image is the
/// generated machine code plus standard PE headers (TR-014-B).
/// </summary>
public static class WindowsPeEmitter
{
    private const int FileAlignment = 0x200;
    private const int SectionAlignment = 0x1000;
    private const ulong ImageBase = 0x140000000;
    private const int TextRva = 0x1000;
    private const int HeadersSize = 512;
    private const int PeHeaderOffset = 128;
    private const int ThunkSize = 21;

    private sealed record DllLayout(
        string Dll,
        IReadOnlyList<string> Exports,
        int IltOffset,
        int IatOffset,
        IReadOnlyDictionary<string, int> HintNameOffsets,
        int DllNameOffset);

    /// <summary>Wraps a compiled image in a PE32+ executable with IAT imports for its extern call sites.</summary>
    /// <param name="image">The compiled machine-code image (import mode).</param>
    /// <param name="entryFunctionName">Entry function (its return value becomes the exit code).</param>
    /// <returns>The complete PE file bytes.</returns>
    public static byte[] Emit(MachineCodeImage image, string entryFunctionName = "$main")
    {
        ArgumentNullException.ThrowIfNull(image);
        int mainOffset = image.GetFunctionOffset(entryFunctionName);

        int handlerArea = image.HasHandlerBlob ? WindowsX64CodeGenerator.HandlerBlobSize : 0;
        // .rdata follows .text dynamically: generated code (incl. the TR-033
        // drain epilogue in every function) can exceed one section page, and
        // overlapping sections are rejected by the loader.
        int codeLength = image.Bytes.Length - handlerArea;
        int textVirtualSize = Align(ThunkSize + codeLength, SectionAlignment);
        int rdataRva = TextRva + textVirtualSize;
        var (dllLayouts, iatSlotRvaByDllAndExport) = LayoutImports(image, handlerArea, rdataRva);
        int exitProcessSlotRva = iatSlotRvaByDllAndExport["kernel32.dll!ExitProcess"];
        int rdataVirtualSize = dllLayouts.Count == 0
            ? 0
            : dllLayouts[^1].DllNameOffset + dllLayouts[^1].Dll.Length + 1;
        int rdataRawSize = Align(rdataVirtualSize, FileAlignment);
        int importDirectorySize = 20 * (dllLayouts.Count + 1);

        byte[] textRaw = new byte[Align(ThunkSize + codeLength, FileAlignment)];
        WriteEntryThunk(textRaw, exitProcessSlotRva, mainOffset);
        image.Bytes.AsSpan(0, codeLength).CopyTo(textRaw.AsSpan(ThunkSize));
        PatchExternCallSites(textRaw, image, iatSlotRvaByDllAndExport);
        PatchHandlerLeas(textRaw, image, rdataRva);

        int textRawOffset = HeadersSize;
        int rdataRawOffset = textRawOffset + textRaw.Length;
        int totalSize = rdataRawOffset + rdataRawSize;
        byte[] file = new byte[totalSize];

        WriteHeaders(file, textRaw.Length, rdataVirtualSize, rdataRawSize, importDirectorySize, rdataRva + handlerArea, rdataRva);
        textRaw.CopyTo(file, textRawOffset);
        if (dllLayouts.Count > 0) WriteImportData(file, rdataRawOffset, dllLayouts, handlerArea, rdataRva);
        return file;
    }

    private static (List<DllLayout> Layouts, Dictionary<string, int> IatSlotRvaByDllAndExport) LayoutImports(MachineCodeImage image, int handlerArea, int rdataRva)
    {
        var dllOrder = new List<string>();
        var exportsByDll = new Dictionary<string, List<string>>(StringComparer.OrdinalIgnoreCase);
        void AddImport(string dll, string export)
        {
            if (!exportsByDll.TryGetValue(dll, out var exports))
            {
                exports = [];
                exportsByDll[dll] = exports;
                dllOrder.Add(dll);
            }
            if (!exports.Contains(export)) exports.Add(export);
        }

        AddImport("kernel32.dll", "ExitProcess");
        foreach (SdkExternInfo info in image.ExternImports.Values)
            AddImport(info.DllName, info.ExportName);

        var layouts = new List<DllLayout>();
        var slotRvas = new Dictionary<string, int>(StringComparer.Ordinal);
        int cursor = handlerArea + 20 * (dllOrder.Count + 1); // handler area + descriptor array incl. null terminator
        foreach (string dll in dllOrder)
        {
            List<string> exports = exportsByDll[dll];
            int iltOffset = Align(cursor, 8);
            int iatOffset = iltOffset + 8 * (exports.Count + 1);
            cursor = iatOffset + 8 * (exports.Count + 1);
            var hintOffsets = new Dictionary<string, int>(StringComparer.Ordinal);
            foreach (string export in exports)
            {
                hintOffsets[export] = cursor;
                cursor += 2 + export.Length + 1;
            }
            int dllNameOffset = cursor;
            cursor += dll.Length + 1;
            layouts.Add(new DllLayout(dll, exports, iltOffset, iatOffset, hintOffsets, dllNameOffset));
            for (int i = 0; i < exports.Count; i++)
                slotRvas[$"{dll}!{exports[i]}"] = rdataRva + iatOffset + i * 8;
        }
        return (layouts, slotRvas);
    }

    private static void PatchExternCallSites(
        byte[] textRaw, MachineCodeImage image, Dictionary<string, int> iatSlotRvaByDllAndExport)
    {
        foreach (ExternCallSite site in image.ExternCallSites)
        {
            if (!image.ExternImports.TryGetValue(site.ExternName, out SdkExternInfo? info))
                throw new MachineCodeException(
                    $"Cannot emit PE import for extern '{site.ExternName}': no catalogue info in the image.");
            int slotRva = iatSlotRvaByDllAndExport[$"{info.DllName}!{info.ExportName}"];
            int dispOffsetInSection = ThunkSize + site.DispOffset;
            int disp = slotRva - (TextRva + dispOffsetInSection + 4);
            BinaryPrimitives.WriteInt32LittleEndian(textRaw.AsSpan(dispOffsetInSection, 4), disp);
        }
    }

    private static void WriteEntryThunk(byte[] text, int iatSlotRva, int mainOffset)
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
    }

    private static void PatchHandlerLeas(byte[] textRaw, MachineCodeImage image, int rdataRva)
    {
        // Handler head/exception qwords live at the start of .rdata in the PE
        // (writable), not in the trailing image blob (which is .text, read-only).
        foreach (int dispPos in image.HandlerLeaDispOffsets)
        {
            int sectionOffset = ThunkSize + dispPos;
            int disp = rdataRva - (TextRva + sectionOffset + 4);
            BinaryPrimitives.WriteInt32LittleEndian(textRaw.AsSpan(sectionOffset, 4), disp);
        }
    }

    private static void WriteHeaders(byte[] file, int textRawSize, int rdataVirtualSize, int rdataRawSize, int importDirectorySize, int importDirectoryRva, int rdataRva)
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
        BinaryPrimitives.WriteUInt32LittleEndian(file.AsSpan(opt + 56), (uint)(rdataRva + Align(rdataVirtualSize, SectionAlignment))); // SizeOfImage
        BinaryPrimitives.WriteUInt32LittleEndian(file.AsSpan(opt + 60), HeadersSize); // SizeOfHeaders
        BinaryPrimitives.WriteUInt16LittleEndian(file.AsSpan(opt + 68), 3);        // Subsystem: Windows CUI (console)
        BinaryPrimitives.WriteUInt16LittleEndian(file.AsSpan(opt + 70), 0x0140);   // DllCharacteristics: DYNAMIC_BASE | NX_COMPAT (code is fully RIP-relative)
        BinaryPrimitives.WriteUInt64LittleEndian(file.AsSpan(opt + 72), 0x100000); // SizeOfStackReserve
        BinaryPrimitives.WriteUInt64LittleEndian(file.AsSpan(opt + 80), 0x1000);   // SizeOfStackCommit
        BinaryPrimitives.WriteUInt64LittleEndian(file.AsSpan(opt + 88), 0x100000); // SizeOfHeapReserve
        BinaryPrimitives.WriteUInt64LittleEndian(file.AsSpan(opt + 96), 0x1000);   // SizeOfHeapCommit
        BinaryPrimitives.WriteUInt32LittleEndian(file.AsSpan(opt + 108), 16);      // NumberOfRvaAndSizes
        // DataDirectory[1] = Import Table (offset opt+120).
        BinaryPrimitives.WriteUInt32LittleEndian(file.AsSpan(opt + 120), (uint)importDirectoryRva);
        BinaryPrimitives.WriteUInt32LittleEndian(file.AsSpan(opt + 124), (uint)importDirectorySize);

        int sections = opt + 240;
        WriteSection(file, sections, ".text", textRawSize, TextRva, textRawSize, HeadersSize, 0x60000020);
        WriteSection(file, sections + 40, ".rdata", rdataVirtualSize, rdataRva, rdataRawSize, HeadersSize + textRawSize, 0xC0000040);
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

    private static void WriteImportData(byte[] file, int rdataRawOffset, List<DllLayout> layouts, int handlerArea, int rdataRva)
    {
        for (int d = 0; d < layouts.Count; d++)
        {
            DllLayout layout = layouts[d];
            int descriptor = rdataRawOffset + handlerArea + d * 20;
            BinaryPrimitives.WriteUInt32LittleEndian(file.AsSpan(descriptor), (uint)(rdataRva + layout.IltOffset));
            BinaryPrimitives.WriteUInt32LittleEndian(file.AsSpan(descriptor + 12), (uint)(rdataRva + layout.DllNameOffset));
            BinaryPrimitives.WriteUInt32LittleEndian(file.AsSpan(descriptor + 16), (uint)(rdataRva + layout.IatOffset));
            for (int i = 0; i < layout.Exports.Count; i++)
            {
                string export = layout.Exports[i];
                ulong hintNameRva = (ulong)(rdataRva + layout.HintNameOffsets[export]);
                BinaryPrimitives.WriteUInt64LittleEndian(file.AsSpan(rdataRawOffset + layout.IltOffset + i * 8), hintNameRva);
                BinaryPrimitives.WriteUInt64LittleEndian(file.AsSpan(rdataRawOffset + layout.IatOffset + i * 8), hintNameRva);
                Encoding.ASCII.GetBytes(export + "\0").CopyTo(file, rdataRawOffset + layout.HintNameOffsets[export] + 2);
            }
            Encoding.ASCII.GetBytes(layout.Dll + "\0").CopyTo(file, rdataRawOffset + layout.DllNameOffset);
        }
    }

    private static int Align(int value, int alignment) => (value + alignment - 1) / alignment * alignment;
}
