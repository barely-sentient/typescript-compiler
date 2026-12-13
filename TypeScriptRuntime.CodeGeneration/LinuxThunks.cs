namespace TypeScriptRuntime.CodeGeneration;

/// <summary>
/// Hand-assembled Linux syscall thunks (TR-049): each bound Win32-shaped
/// extern gets a small native routine speaking the MS x64 calling
/// convention on entry (rcx/rdx/r8/r9 + shadow-space stack args, exactly as
/// generated call sites set them up) and performing the operation with
/// Linux syscalls. Thunks are emitted lazily for the externs a program
/// actually calls; unknown names fail naming the symbol, mirroring the
/// binder's contract on Windows.
/// </summary>
internal static class LinuxThunks
{
    // x86-64 register ids.
    private const int RAX = 0, RCX = 1, RDX = 2, RBX = 3, RSP = 4, RBP = 5, RSI = 6, RDI = 7;
    private const int R8 = 8, R9 = 9, R10 = 10, R11 = 11, R12 = 12, R13 = 13, R14 = 14, R15 = 15;

    // Linux syscall numbers (x86-64).
    private const int SysRead = 0;
    private const int SysWrite = 1;
    private const int SysClose = 3;
    private const int SysMmap = 9;

    public static byte[] Build(string externName) => externName switch
    {
        "VirtualAlloc" => VirtualAlloc(),
        "ExitProcess" => ExitProcess(),
        "GetStdHandle" => GetStdHandle(),
        "WriteFile" => WriteFile(),
        "ReadFile" => ReadFile(),
        "WideCharToMultiByte" => WideCharToMultiByte(),
        "MultiByteToWideChar" => MultiByteToWideChar(),
        "GetCurrentProcessId" => GetCurrentProcessId(),
        _ => throw new MachineCodeException(
            $"No Linux syscall thunk for extern '{externName}' (TR-049 supports a fixed Win32-shaped surface)."),
    };

    private static byte[] VirtualAlloc()
    {
        var w = new ThunkWriter();
        string retAddr = w.NewLabel(), fail = w.NewLabel();
        w.TestSame(RCX);
        w.Jcc(0x5, retAddr);                 // jne retaddr (commit on existing reserve)
        w.XorReg32(RDI);                     // addr = NULL
        w.MovRegReg(RSI, RDX);               // size
        w.MovRegImm32(RDX, 3);               // PROT_READ|PROT_WRITE
        w.MovRegImm32(R10, 0x22);            // MAP_PRIVATE|MAP_ANONYMOUS
        w.MovRegImm32Sign(R8, -1);           // fd = -1
        w.XorReg32(R9);                      // offset = 0
        w.MovRegImm32(RAX, SysMmap);
        w.Syscall();
        w.CmpRegImm(RAX, -4095);
        w.Jcc(0x3, fail);                    // jae fail (error range -4095..-1 unsigned)
        w.Ret();
        w.Mark(fail);
        w.XorReg32(RAX);
        w.Ret();
        w.Mark(retAddr);
        w.MovRegReg(RAX, RCX);
        w.Ret();
        return w.Build();
    }

    private static byte[] ExitProcess()
    {
        var w = new ThunkWriter();
        w.MovRegReg(RDI, RCX);
        w.MovRegImm32(RAX, 60);              // exit
        w.Syscall();
        return w.Build();
    }

    private static byte[] GetCurrentProcessId()
    {
        var w = new ThunkWriter();
        w.MovRegImm32(RAX, 39);              // getpid
        w.Syscall();
        w.Ret();
        return w.Build();
    }

    private static byte[] GetStdHandle()
    {
        var w = new ThunkWriter();
        string stdoutLabel = w.NewLabel(), stderrLabel = w.NewLabel(), stdinLabel = w.NewLabel();
        w.CmpRegImm(RCX, -11);
        w.Jcc(0x4, stdoutLabel);             // je
        w.CmpRegImm(RCX, -12);
        w.Jcc(0x4, stderrLabel);             // je
        w.CmpRegImm(RCX, -10);
        w.Jcc(0x4, stdinLabel);              // je
        w.Mark(stdoutLabel);
        w.MovRegImm32(RAX, 1);
        w.Ret();
        w.Mark(stderrLabel);
        w.MovRegImm32(RAX, 2);
        w.Ret();
        w.Mark(stdinLabel);
        w.XorReg32(RAX);
        w.Ret();
        return w.Build();
    }

    private static byte[] WriteFile() => FileIoThunk(write: true);

    private static byte[] ReadFile() => FileIoThunk(write: false);

    /// <summary>WriteFile/ReadFile loop: (fd, buf, len, totalPtr, ignored).
    /// Returns BOOL (1 ok / 0 error) and stores the byte total when the
    /// pointer is non-null. Partial transfers loop like the real APIs.</summary>
    private static byte[] FileIoThunk(bool write)
    {
        var w = new ThunkWriter();
        string loop = w.NewLabel(), ok = w.NewLabel(), fail = w.NewLabel(), done = w.NewLabel(), storeOk = w.NewLabel(), storeFail = w.NewLabel();
        w.Push(RBX); w.Push(R12); w.Push(R13); w.Push(R14); w.Push(R15);
        w.MovRegReg(RBX, RCX);               // fd
        w.MovRegReg(R12, RDX);               // cursor
        w.MovRegReg(R13, R8);                // remaining
        w.MovRegReg(R14, R9);                // totalPtr
        w.XorReg32(R15);                     // total
        w.Mark(loop);
        w.TestSame(R13);
        w.Jcc(0xE, ok);                      // jle done-ok (nothing left)
        w.MovRegReg(RDI, RBX);
        w.MovRegReg(RSI, R12);
        w.MovRegReg(RDX, R13);
        w.MovRegImm32(RAX, write ? SysWrite : SysRead);
        w.Syscall();
        w.CmpRegImm(RAX, 0);
        if (write)
        {
            w.Jcc(0xE, fail);                // jle fail (write <= 0 is an error)
        }
        else
        {
            w.Jcc(0x4, ok);                  // je ok (EOF)
            w.Jcc(0xC, fail);                // jl fail (read error)
        }
        w.AddRegReg(R12, RAX);
        w.SubRegReg(R13, RAX);
        w.AddRegReg(R15, RAX);
        w.Jmp(loop);
        // ok: store total (if ptr), return 1
        w.Mark(ok);
        w.TestSame(R14);
        w.Jcc(0x4, storeOk);                 // je storeOk (null ptr)
        w.MovMemReg(R14, 0, R15);
        w.Mark(storeOk);
        w.MovRegImm32(RAX, 1);
        w.Jmp(done);
        // fail: store total, return 0
        w.Mark(fail);
        w.TestSame(R14);
        w.Jcc(0x4, storeFail);
        w.MovMemReg(R14, 0, R15);
        w.Mark(storeFail);
        w.XorReg32(RAX);
        w.Mark(done);
        w.Pop(R15); w.Pop(R14); w.Pop(R13); w.Pop(R12); w.Pop(RBX);
        w.Ret();
        return w.Build();
    }

    /// <summary>WideCharToMultiByte(65001, flags, src16, cch, dst8, cb, ...):
    /// converts UTF-16LE to UTF-8 with surrogate-pair handling and output
    /// truncation; returns bytes written. Other codepages are treated as
    /// UTF-8 (all in-runtime call sites pass 65001).</summary>
    private static byte[] WideCharToMultiByte()
    {
        var w = new ThunkWriter();
        string lengthLoop = w.NewLabel();
        string loop = w.NewLabel(), done = w.NewLabel();
        string bmp = w.NewLabel(), fffd = w.NewLabel(), encode = w.NewLabel();
        string oneByte = w.NewLabel(), twoByte = w.NewLabel(), threeByte = w.NewLabel();
        string emitDone = w.NewLabel();
        w.Push(RBX); w.Push(R12); w.Push(R13); w.Push(R14); w.Push(R15);
        // After 5 pushes: entry stack args sit at [rsp+80] (dst) / [rsp+88] (cb).
        w.MovRegReg(RBX, R8);                // src cursor
        w.MovRegMem(R13, RSP, 80);           // dst cursor
        w.MovRegMem(R14, RSP, 88);           // cb (64-bit load; callers pass small counts)
        w.MovRegReg(R15, R9);                // remaining chars (signed)
        w.XorReg32(R12);                     // written bytes = 0
        w.CmpRegImm(R15, 0);
        w.Jcc(0xC, lengthLoop);              // jl compute wcslen
        w.Jmp(loop);
        w.Mark(lengthLoop);
        EmitWideCharLengthScan(w, RBX, R15);
        w.Mark(loop);
        w.TestSame(R15);
        w.Jcc(0xE, done);                    // jle done
        w.MovzxWordMem(RAX, RBX, 0);         // eax = wchar
        w.CmpRegImm(RAX, 0xD800);
        w.Jcc(0x2, bmp);                     // jb bmp (unsigned)
        w.CmpRegImm(RAX, 0xDBFF);
        w.Jcc(0x7, bmp);                     // ja bmp (unsigned)
        // High surrogate: consume a following low surrogate when present.
        w.CmpRegImm(R15, 1);
        w.Jcc(0xE, fffd);                    // jle fffd (lone surrogate)
        w.MovzxWordMem(RCX, RBX, 2);
        w.CmpRegImm(RCX, 0xDC00);
        w.Jcc(0x2, fffd);                    // jb fffd
        w.CmpRegImm(RCX, 0xDFFF);
        w.Jcc(0x7, fffd);                    // ja fffd
        w.MovRegReg(RDX, RAX);
        w.AndRegImm(RDX, 0x3FF);
        w.ShlRegImm(RDX, 10);
        w.AddRegImm(RDX, 0x10000);           // cp = 0x10000 + hi*1024 + lo (lo added next)
        w.MovRegReg(RAX, RCX);
        w.AndRegImm(RAX, 0x3FF);
        w.AddRegReg(RDX, RAX);
        w.AddRegImm(RBX, 2);
        w.DecReg(R15);
        w.Jmp(encode);
        w.Mark(bmp);
        w.MovRegReg(RDX, RAX);
        w.Jmp(encode);
        w.Mark(fffd);
        w.MovRegImm32(RDX, 0xFFFD);
        w.Mark(encode);
        // edx = code point; advance input by one wchar.
        w.AddRegImm(RBX, 2);
        w.DecReg(R15);
        w.CmpRegImm(RDX, 0x80);
        w.Jcc(0x2, oneByte);                 // jb one_byte
        w.CmpRegImm(RDX, 0x800);
        w.Jcc(0x2, twoByte);                 // jb two_byte
        w.CmpRegImm(RDX, 0x10000);
        w.Jcc(0x2, threeByte);               // jb three_byte
        // 4-byte: F0|(cp>>18), 80|((cp>>12)&3F), 80|((cp>>6)&3F), 80|(cp&3F)
        w.MovRegReg(RAX, RDX);
        w.ShrRegImm(RAX, 18);
        w.OrRegImm(RAX, 0xF0);
        EmitStoreByte(w, done, R13, R14, RAX);
        w.MovRegReg(RAX, RDX);
        w.ShrRegImm(RAX, 12);
        w.AndRegImm(RAX, 0x3F);
        w.OrRegImm(RAX, 0x80);
        EmitStoreByte(w, done, R13, R14, RAX);
        w.MovRegReg(RAX, RDX);
        w.ShrRegImm(RAX, 6);
        w.AndRegImm(RAX, 0x3F);
        w.OrRegImm(RAX, 0x80);
        EmitStoreByte(w, done, R13, R14, RAX);
        w.MovRegReg(RAX, RDX);
        w.AndRegImm(RAX, 0x3F);
        w.OrRegImm(RAX, 0x80);
        EmitStoreByte(w, done, R13, R14, RAX);
        w.Jmp(emitDone);
        w.Mark(threeByte);
        // E0|(cp>>12), 80|((cp>>6)&3F), 80|(cp&3F)
        w.MovRegReg(RAX, RDX);
        w.ShrRegImm(RAX, 12);
        w.OrRegImm(RAX, 0xE0);
        EmitStoreByte(w, done, R13, R14, RAX);
        w.MovRegReg(RAX, RDX);
        w.ShrRegImm(RAX, 6);
        w.AndRegImm(RAX, 0x3F);
        w.OrRegImm(RAX, 0x80);
        EmitStoreByte(w, done, R13, R14, RAX);
        w.MovRegReg(RAX, RDX);
        w.AndRegImm(RAX, 0x3F);
        w.OrRegImm(RAX, 0x80);
        EmitStoreByte(w, done, R13, R14, RAX);
        w.Jmp(emitDone);
        w.Mark(twoByte);
        // C0|(cp>>6), 80|(cp&3F)
        w.MovRegReg(RAX, RDX);
        w.ShrRegImm(RAX, 6);
        w.OrRegImm(RAX, 0xC0);
        EmitStoreByte(w, done, R13, R14, RAX);
        w.MovRegReg(RAX, RDX);
        w.AndRegImm(RAX, 0x3F);
        w.OrRegImm(RAX, 0x80);
        EmitStoreByte(w, done, R13, R14, RAX);
        w.Jmp(emitDone);
        w.Mark(oneByte);
        EmitStoreByte(w, done, R13, R14, RDX);
        w.Mark(emitDone);
        w.Jmp(loop);
        w.Mark(done);
        // rax = bytes written = original dst distance: recompute as (r13 - dstBase);
        // dstBase was moved; use stack-saved base? Track total in R12 instead:
        // (handled by caller-side convention below)
        w.MovRegReg(RAX, R12);
        w.Pop(R15); w.Pop(R14); w.Pop(R13); w.Pop(R12); w.Pop(RBX);
        w.Ret();
        return w.Build();
    }

    /// <summary>Scan a NUL-terminated UTF-16 string at RBX into R15 (chars).</summary>
    private static void EmitWideCharLengthScan(ThunkWriter w, int srcReg, int countReg)
    {
        string scanLoop = w.NewLabel(), scanDone = w.NewLabel();
        w.XorReg32(countReg);
        w.Mark(scanLoop);
        w.MovzxWordMem(RAX, srcReg, 0);
        w.TestSame(RAX);
        w.Jcc(0x4, scanDone);                // je done
        w.IncReg(countReg);
        w.AddRegImm(srcReg, 2);
        w.Jmp(scanLoop);
        w.Mark(scanDone);
        // Restore src cursor: recompute from end is messy; instead the scan
        // above is only reached with cursor at string start and we kept the
        // start in a caller-saved temp is not possible here — see caller:
        // WideCharToMultiByte saves src in RBX before scanning via this helper
        // only when cch<0, and the helper advances RBX; fix by subtracting back.
        w.MovRegReg(RAX, countReg);
        w.ShlRegImm(RAX, 1);
        w.SubRegReg(srcReg, RAX);
    }

    /// <summary>Emit one bounded UTF-8 byte store: if written &gt;= cap jump to
    /// done; else [dstCursor]=byteRegLow, dstCursor++, written++.
    /// (dstCursor in R13, cap in R14, written tracked in R12 by the caller.)</summary>
    private static void EmitStoreByte(ThunkWriter w, string doneLabel, int dstCursorReg, int capReg, int byteReg)
    {
        w.CmpRegReg(R12, capReg);
        w.Jcc(0x3, doneLabel);               // jae done (written >= cap)
        w.MovByteMemReg(dstCursorReg, 0, byteReg);
        w.IncReg(dstCursorReg);
        w.IncReg(R12);
    }

    /// <summary>MultiByteToWideChar(65001, flags, src8, cb, dst16, cch, ...):
    /// converts UTF-8 to UTF-16LE with replacement-character handling for
    /// invalid sequences; returns wide chars written.</summary>
    private static byte[] MultiByteToWideChar()
    {
        var w = new ThunkWriter();
        string loop = w.NewLabel(), done = w.NewLabel(), fffd = w.NewLabel(), storeCp = w.NewLabel();
        string decode2 = w.NewLabel(), decode3 = w.NewLabel(), pair = w.NewLabel();
        string scanInit = w.NewLabel(), scanLoop = w.NewLabel(), scanDone = w.NewLabel(), ascii = w.NewLabel();
        w.Push(RBX); w.Push(R12); w.Push(R13); w.Push(R14); w.Push(R15);
        w.MovRegReg(RBX, R8);                // src cursor
        w.MovRegMem(R13, RSP, 80);           // dst cursor
        w.MovRegMem(R14, RSP, 88);           // cch cap
        w.MovsxdReg(R15, R9);                // remaining bytes (signed)
        w.XorReg32(R12);                     // written chars
        w.MovsxdReg(R15, R9);                // remaining bytes (signed)
        w.CmpRegImm(R15, 0);
        w.Jcc(0xC, scanInit);                // jl strlen scan (cb == -1)
        w.Jmp(loop);
        // strlen scan: count bytes to NUL into R15, then rewind RBX.
        w.Mark(scanInit);
        w.XorReg32(R15);
        w.Mark(scanLoop);
        w.MovzxByteMem(RAX, RBX, 0);
        w.TestSame(RAX);
        w.Jcc(0x4, scanDone);                // je scanDone
        w.IncReg(R15);
        w.IncReg(RBX);
        w.Jmp(scanLoop);
        w.Mark(scanDone);
        w.MovRegReg(RAX, R15);
        w.SubRegReg(RBX, RAX);
        w.Mark(loop);
        w.CmpRegImm(R15, 0);
        w.Jcc(0xE, done);                    // jle done
        w.MovzxByteMem(RAX, RBX, 0);         // eax = byte
        w.TestSame(RAX);
        w.Jcc(0x4, done);                    // je done (NUL terminator)
        w.CmpRegImm(RAX, 0x80);
        w.Jcc(0x2, ascii);                   // jb ascii (cp in rax)
        w.CmpRegImm(RAX, 0xC2);
        w.Jcc(0x2, fffd);                    // jb fffd (invalid lead)
        w.CmpRegImm(RAX, 0xE0);
        w.Jcc(0x2, decode2);                 // jb decode2
        w.CmpRegImm(RAX, 0xF0);
        w.Jcc(0x2, decode3);                 // jb decode3
        w.CmpRegImm(RAX, 0xF5);
        w.Jcc(0x3, fffd);                    // jae fffd
        // decode4: cp = ((b&7)<<18) | ((b1&3F)<<12) | ((b2&3F)<<6) | (b3&3F)
        w.CmpRegImm(R15, 4);
        w.Jcc(0xE, fffd);                    // jle fffd
        w.AndRegImm(RAX, 0x07);
        w.ShlRegImm(RAX, 18);
        w.MovzxByteMem(RCX, RBX, 1);
        w.AndRegImm(RCX, 0x3F);
        w.ShlRegImm(RCX, 12);
        w.AddRegReg(RAX, RCX);
        w.MovzxByteMem(RCX, RBX, 2);
        w.AndRegImm(RCX, 0x3F);
        w.ShlRegImm(RCX, 6);
        w.AddRegReg(RAX, RCX);
        w.MovzxByteMem(RCX, RBX, 3);
        w.AndRegImm(RCX, 0x3F);
        w.AddRegReg(RAX, RCX);
        w.AddRegImm(RBX, 4);
        w.SubRegImm(R15, 4);
        w.Jmp(storeCp);
        w.Mark(decode2);
        // cp = ((b&0x1F)<<6) | (next&0x3F); needs 2 bytes left.
        w.CmpRegImm(R15, 2);
        w.Jcc(0xE, fffd);                    // jle fffd
        w.AndRegImm(RAX, 0x1F);
        w.ShlRegImm(RAX, 6);
        w.MovzxByteMem(RCX, RBX, 1);
        w.AndRegImm(RCX, 0x3F);
        w.AddRegReg(RAX, RCX);
        w.AddRegImm(RBX, 2);
        w.SubRegImm(R15, 2);
        w.Jmp(storeCp);
        w.Mark(decode3);
        // cp = ((b&0x0F)<<12) | ((b1&0x3F)<<6) | (b2&0x3F); needs 3 bytes.
        w.CmpRegImm(R15, 3);
        w.Jcc(0xE, fffd);
        w.AndRegImm(RAX, 0x0F);
        w.ShlRegImm(RAX, 12);
        w.MovzxByteMem(RCX, RBX, 1);
        w.AndRegImm(RCX, 0x3F);
        w.ShlRegImm(RCX, 6);
        w.AddRegReg(RAX, RCX);
        w.MovzxByteMem(RCX, RBX, 2);
        w.AndRegImm(RCX, 0x3F);
        w.AddRegReg(RAX, RCX);
        w.AddRegImm(RBX, 3);
        w.SubRegImm(R15, 3);
        w.Jmp(storeCp);
        w.Mark(ascii);
        w.IncReg(RBX);
        w.DecReg(R15);
        w.Jmp(storeCp);
        w.Mark(fffd);
        w.MovRegImm32(RAX, 0xFFFD);
        w.IncReg(RBX);
        w.DecReg(R15);
        w.Mark(storeCp);
        // rax = code point. Single wide char at or below U+FFFF, else a pair.
        w.CmpRegImm(RAX, 0x10000);
        w.Jcc(0x3, pair);                    // jae pair
        EmitStoreWide(w, done, R13, R14, R12, RAX);
        w.Jmp(loop);
        w.Mark(pair);
        w.SubRegImm(RAX, 0x10000);
        w.MovRegReg(RCX, RAX);
        w.ShrRegImm(RCX, 10);
        w.OrRegImm(RCX, 0xD800);
        EmitStoreWide(w, done, R13, R14, R12, RCX);
        w.MovRegReg(RCX, RAX);
        w.AndRegImm(RCX, 0x3FF);
        w.OrRegImm(RCX, 0xDC00);
        EmitStoreWide(w, done, dstReg: R13, capReg: R14, writtenReg: R12, cpReg: RCX);
        w.Jmp(loop);
        w.Mark(done);
        w.MovRegReg(RAX, R12);
        w.Pop(R15); w.Pop(R14); w.Pop(R13); w.Pop(R12); w.Pop(RBX);
        w.Ret();
        return w.Build();
    }

    private static void EmitStoreWide(ThunkWriter w, string done, int dstReg, int capReg, int writtenReg, int cpReg)
    {
        w.CmpRegReg(writtenReg, capReg);
        w.Jcc(0x3, done);                    // jae done
        w.MovWordMemReg(dstReg, 0, cpReg);
        w.AddRegImm(dstReg, 2);
        w.IncReg(writtenReg);
    }

    /// <summary>Minimal x86-64 byte builder for syscall thunks: register ops,
    /// memory ops with disp32, rel32 branches with label patching.</summary>
    private sealed class ThunkWriter
    {
        // Register ids.
        private const int RAX = 0, RCX = 1, RDX = 2, RBX = 3, RSP = 4, RBP = 5, RSI = 6, RDI = 7;

        private readonly List<byte> _code = [];
        private readonly Dictionary<string, int> _labels = new(StringComparer.Ordinal);
        private readonly List<(int DispPos, string Label)> _fixups = [];
        private int _labelCounter;

        public string NewLabel() => "L" + _labelCounter++;

        public void Mark(string label) => _labels[label] = _code.Count;

        public byte[] Build()
        {
            foreach ((int dispPos, string label) in _fixups)
            {
                int target = _labels[label];
                int disp = target - (dispPos + 4);
                _code[dispPos] = (byte)disp;
                _code[dispPos + 1] = (byte)(disp >> 8);
                _code[dispPos + 2] = (byte)(disp >> 16);
                _code[dispPos + 3] = (byte)(disp >> 24);
            }
            return _code.ToArray();
        }

        public void Emit(params byte[] bytes) => _code.AddRange(bytes);

        private void Rex(bool w, bool r, bool b)
        {
            byte rex = (byte)(0x40 | (w ? 8 : 0) | (r ? 4 : 0) | (b ? 1 : 0));
            if (rex != 0x40) _code.Add(rex);
        }

        private static byte ModRm(int mod, int reg, int rm) => (byte)((mod << 6) | ((reg & 7) << 3) | (rm & 7));

        private void Disp32(int disp)
        {
            _code.Add((byte)disp);
            _code.Add((byte)(disp >> 8));
            _code.Add((byte)(disp >> 16));
            _code.Add((byte)(disp >> 24));
        }

        private void OperandMem(int regField, int baseReg)
        {
            // mod=10 (disp32) with SIB when base is rsp/r12.
            _code.Add(ModRm(2, regField, baseReg));
            if ((baseReg & 7) == 4) _code.Add(0x24);
        }

        public void MovRegReg(int dst, int src)
        {
            Rex(true, src >= 8, dst >= 8);
            Emit(0x89, ModRm(3, src, dst));
        }

        public void MovRegImm32(int reg, int imm)
        {
            if (reg >= 8) Emit(0x41);
            Emit((byte)(0xB8 + (reg & 7)));
            Disp32(imm);
        }

        public void MovRegImm32Sign(int reg, int imm)
        {
            Rex(true, false, reg >= 8);
            Emit(0xC7, ModRm(3, 0, reg));
            Disp32(imm);
        }

        public void XorReg32(int reg)
        {
            if (reg >= 8) Emit(0x45);
            Emit(0x31, ModRm(3, reg, reg));
        }

        public void TestSame(int reg)
        {
            Rex(true, reg >= 8, reg >= 8);
            Emit(0x85, ModRm(3, reg, reg));
        }

        public void CmpRegImm(int reg, int imm)
        {
            if (imm is >= -128 and <= 127)
            {
                Rex(true, false, reg >= 8);
                Emit(0x83, ModRm(3, 7, reg), (byte)imm);
            }
            else
            {
                Rex(true, false, reg >= 8);
                Emit(0x81, ModRm(3, 7, reg));
                Disp32(imm);
            }
        }

        public void CmpRegReg(int a, int b)
        {
            // cmp a, b (a - b)
            Rex(true, b >= 8, a >= 8);
            Emit(0x39, ModRm(3, b, a));
        }

        public void AddRegImm(int reg, int imm) => AluImm(reg, 0, imm);

        public void SubRegImm(int reg, int imm) => AluImm(reg, 5, imm);

        public void AndRegImm(int reg, int imm) => AluImm(reg, 4, imm);

        public void OrRegImm(int reg, int imm) => AluImm(reg, 1, imm);

        private void AluImm(int reg, int ext, int imm)
        {
            if (imm is >= -128 and <= 127)
            {
                Rex(true, false, reg >= 8);
                Emit(0x83, ModRm(3, ext, reg), (byte)imm);
            }
            else
            {
                Rex(true, false, reg >= 8);
                Emit(0x81, ModRm(3, ext, reg));
                Disp32(imm);
            }
        }

        public void IncReg(int reg)
        {
            Rex(true, false, reg >= 8);
            Emit(0xFF, ModRm(3, 0, reg));
        }

        public void DecReg(int reg)
        {
            Rex(true, false, reg >= 8);
            Emit(0xFF, ModRm(3, 1, reg));
        }

        public void AddRegReg(int dst, int src)
        {
            Rex(true, src >= 8, dst >= 8);
            Emit(0x01, ModRm(3, src, dst));
        }

        public void SubRegReg(int dst, int src)
        {
            Rex(true, src >= 8, dst >= 8);
            Emit(0x29, ModRm(3, src, dst));
        }

        public void ShlRegImm(int reg, int n) => ShiftImm(reg, 4, n);

        public void ShrRegImm(int reg, int n) => ShiftImm(reg, 5, n);

        private void ShiftImm(int reg, int ext, int n)
        {
            Rex(true, false, reg >= 8);
            Emit(0xC1, ModRm(3, ext, reg), (byte)n);
        }

        public void Push(int reg)
        {
            if (reg >= 8) Emit(0x41);
            Emit((byte)(0x50 + (reg & 7)));
        }

        public void Pop(int reg)
        {
            if (reg >= 8) Emit(0x41);
            Emit((byte)(0x58 + (reg & 7)));
        }

        public void Syscall() => Emit(0x0F, 0x05);

        public void Ret() => Emit(0xC3);

        public void Jmp(string label)
        {
            Emit(0xE9);
            _fixups.Add((_code.Count, label));
            Disp32(0);
        }

        public void Jcc(byte cc, string label)
        {
            Emit(0x0F, (byte)(0x80 + cc));
            _fixups.Add((_code.Count, label));
            Disp32(0);
        }

        public void MovRegMem(int reg, int baseReg, int disp)
        {
            Rex(true, reg >= 8, baseReg >= 8);
            Emit(0x8B);
            OperandMem(reg, baseReg);
            Disp32(disp);
        }

        public void MovMemReg(int baseReg, int disp, int srcReg)
        {
            Rex(true, srcReg >= 8, baseReg >= 8);
            Emit(0x89);
            OperandMem(srcReg, baseReg);
            Disp32(disp);
        }

        public void MovzxWordMem(int reg, int baseReg, int disp)
        {
            Rex(true, reg >= 8, baseReg >= 8);
            Emit(0x0F, 0xB7);
            OperandMem(reg, baseReg);
            Disp32(disp);
        }

        public void MovzxByteMem(int reg, int baseReg, int disp)
        {
            Rex(true, reg >= 8, baseReg >= 8);
            Emit(0x0F, 0xB6);
            OperandMem(reg, baseReg);
            Disp32(disp);
        }

        public void MovByteMemReg(int baseReg, int disp, int srcReg)
        {
            Rex(false, srcReg >= 8, baseReg >= 8);
            Emit(0x88);
            OperandMem(srcReg, baseReg);
            Disp32(disp);
        }

        public void MovWordMemReg(int baseReg, int disp, int srcReg)
        {
            if (srcReg >= 8 || baseReg >= 8) Emit((byte)(0x40 | (srcReg >= 8 ? 4 : 0) | (baseReg >= 8 ? 1 : 0)));
            Emit(0x66, 0x89);
            OperandMem(srcReg, baseReg);
            Disp32(disp);
        }

        public void MovsxdReg(int dst64, int src32)
        {
            Rex(true, dst64 >= 8, src32 >= 8);
            Emit(0x63, ModRm(3, dst64, src32));
        }
    }
}
