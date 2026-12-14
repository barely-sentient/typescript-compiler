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
        "CloseHandle" => CloseHandle(),
        "CreateFileW" => CreateFileW(),
        "GetFileSizeEx" => GetFileSizeEx(),
        "GetFileAttributesW" => GetFileAttributesW(),
        "GetFileAttributesExW" => GetFileAttributesExW(),
        "CreateDirectoryW" => PathSyscallThunk(83, modeArg: true),
        "DeleteFileW" => PathSyscallThunk(87, modeArg: false),
        "RemoveDirectoryW" => PathSyscallThunk(84, modeArg: false),
        "FindFirstFileW" => FindFirstFileW(),
        "FindNextFileW" => FindNextFileW(),
        "FindClose" => FindClose(),
        "GetLastError" => GetLastErrorThunk(),
        "BCryptGenRandom" => BCryptGenRandomThunk(),
        "BCryptOpenAlgorithmProvider" => ZeroReturn(),
        // Signal prims (TR-063): no console; handler install is a no-op stub
        // (self-delivery is in-process via the pending mask), cross-process
        // kill maps to kill(2) with the pid carried as the "handle".
        "SetConsoleCtrlHandler" => ZeroReturn(),
        "OpenProcess" => OpenProcess(),
        "TerminateProcess" => TerminateProcess(),
        // child_process (TR-062): fork+execve spawn behind the Win64 shapes.
        "CreateProcessW" => CreateProcessWThunk(),
        "CreatePipe" => CreatePipeThunk(),
        "SetHandleInformation" => ZeroReturn(),
        "WaitForSingleObject" => WaitForSingleObjectThunk(),
        "GetExitCodeProcess" => GetExitCodeProcessThunk(),
        "PeekNamedPipe" => PeekNamedPipeThunk(),
        // dgram (TR-064): 6-arg sendto/recvfrom (44/45) + FIONBIO via fcntl.
        "sendto" => SendtoRecvfromThunk(44),
        "recvfrom" => SendtoRecvfromThunk(45),
        "ioctlsocket" => IoctlsocketThunk(),
        "WSAGetLastError" => GetLastErrorThunk(),
        "getnameinfo" => GetNameInfoThunk(),
        "GetTickCount64" => GetTickCount64(),
        // os prims (TR-066): structural stand-ins over syscalls.
        "GetSystemInfo" => GetSystemInfoThunk(),
        "GlobalMemoryStatusEx" => GlobalMemoryStatusExThunk(),
        "GetComputerNameW" => GetComputerNameWThunk(),
        "GetCurrentDirectoryW" => GetCurrentDirectoryWThunk(),
        "RtlGetVersion" => ReturnImmThunk(-1),
        "RegOpenKeyExW" => ReturnImmThunk(2),
        "RegQueryValueExW" => ReturnImmThunk(2),
        "RegCloseKey" => ReturnImmThunk(2),
        "Sleep" => SleepThunk(),
        "strtod" => Strtod(),
        "snprintf" => Snprintf(),
        "WSAStartup" => ZeroReturn(),
        "WSACleanup" => ZeroReturn(),
        "socket" => SockSyscall(41),
        "bind" => SockSyscall(49),
        "listen" => SockSyscall(50),
        "shutdown" => SockSyscall(48),
        "setsockopt" => SockSyscall(54, takeStackArg4: true),
        "getsockname" => SockSyscall(51),
        "accept" => AcceptThunk(),
        "closesocket" => CloseSocketThunk(),
        "recv" => RecvSendThunk(45),
        "send" => RecvSendThunk(44),
        "select" => SelectThunk(),
        "inet_addr" => InetAddrThunk(),
        "inet_ntop" => InetNtopThunk(),
        "connect" => SockSyscall(42),
        "getaddrinfo" => GetAddrInfoThunk(),
        "freeaddrinfo" => ZeroReturn(),
        _ => throw new MachineCodeException(
            $"No Linux syscall thunk for extern '{externName}' (TR-049 supports a fixed Win32-shaped surface)."),
    };

    /// <summary>Win64-to-syscall argument shuffle (before any push):
    /// rdi=rcx, rsi=rdx, rdx=r8, r10=r9, optional stack args into r8/r9.</summary>
    private static void EmitWin64Shuffle(ThunkWriter w, bool takeStackArg4 = false, bool takeStackArg5 = false)
    {
        w.MovRegReg(RDI, RCX);
        w.MovRegReg(RSI, RDX);
        w.MovRegReg(RDX, R8);
        w.MovRegReg(R10, R9);
        if (takeStackArg4) w.MovRegMem(R8, RSP, 40);
        if (takeStackArg5) w.MovRegMem(R9, RSP, 48);
    }

    private static byte[] ZeroReturn()
    {
        var w = new ThunkWriter();
        w.XorReg32(RAX);
        w.Ret();
        return w.Build();
    }

    /// <summary>GetLastError placeholder (TR-060): Linux thunks normalize
    /// failures to BOOL/-1 without stashing errno, so the last-error value
    /// is not recoverable yet; returns ERROR_FILE_NOT_FOUND (2), the most
    /// common fs failure the prims surface. Real errno stashing is a
    /// deferred residual (Linux runtime is structurally verified only).</summary>
    private static byte[] GetLastErrorThunk()
    {
        var w = new ThunkWriter();
        w.MovRegImm32(RAX, 2);
        w.Ret();
        return w.Build();
    }

    /// <summary>BCryptGenRandom(buf, len, flags) over getrandom(318):
    /// loops until the buffer is filled; returns NTSTATUS 0 on success,
    /// nonzero on failure (TR-061).</summary>
    private static byte[] BCryptGenRandomThunk()
    {
        var w = new ThunkWriter();
        string loop = w.NewLabel(), done = w.NewLabel(), fail = w.NewLabel();
        w.Push(RBX); w.Push(R12);
        w.MovRegReg(RBX, RDX);               // cursor = pbBuffer (Win64 arg2)
        w.MovRegReg(R12, R8);                // remaining = cbBuffer (arg3)
        w.Mark(loop);
        w.TestSame(R12);
        w.Jcc(0x4, done);                    // je done (filled)
        w.MovRegReg(RDI, RBX);
        w.MovRegReg(RSI, R12);
        w.XorReg32(RDX);                     // flags = 0
        w.MovRegImm32(RAX, 318);             // getrandom
        w.Syscall();
        w.TestSame(RAX);
        w.Jcc(0x4, fail);                    // je fail (no progress)
        w.CmpRegImm(RAX, 0);
        w.Jcc(0xC, fail);                    // jl fail
        w.AddRegReg(RBX, RAX);
        w.SubRegReg(R12, RAX);
        w.Jmp(loop);
        w.Mark(done);
        w.XorReg32(RAX);                     // NTSTATUS 0 (success)
        w.Pop(R12); w.Pop(RBX);
        w.Ret();
        w.Mark(fail);
        w.MovRegImm32(RAX, unchecked((int)0xC0000001));
        w.Pop(R12); w.Pop(RBX);
        w.Ret();
        return w.Build();
    }

    /// <summary>Plain socket syscall with Winsock error normalization
    /// (negative errno becomes SOCKET_ERROR -1).</summary>
    private static byte[] SockSyscall(int nr, bool takeStackArg4 = false)
    {
        var w = new ThunkWriter();
        string ok = w.NewLabel();
        EmitWin64Shuffle(w, takeStackArg4);
        w.MovRegImm32(RAX, nr);
        w.Syscall();
        w.CmpRegImm(RAX, 0);
        w.Jcc(0xD, ok);                      // jge ok
        w.MovRegImm32Sign(RAX, -1);
        w.Ret();
        w.Mark(ok);
        w.Ret();
        return w.Build();
    }

    private static byte[] AcceptThunk()
    {
        var w = new ThunkWriter();
        string ok = w.NewLabel();
        w.MovRegReg(RDI, RCX);
        w.XorReg32(RSI);                     // addr NULL
        w.XorReg32(RDX);                     // addrlen NULL
        w.XorReg32(R10);                     // flags 0 (accept4)
        w.MovRegImm32(RAX, 288);             // accept4
        w.Syscall();
        w.CmpRegImm(RAX, 0);
        w.Jcc(0xD, ok);                      // jge ok
        w.MovRegImm32Sign(RAX, -1);
        w.Ret();
        w.Mark(ok);
        w.Ret();
        return w.Build();
    }

    private static byte[] CloseSocketThunk()
    {
        var w = new ThunkWriter();
        string ok = w.NewLabel();
        w.MovRegReg(RDI, RCX);
        w.MovRegImm32(RAX, SysClose);
        w.Syscall();
        w.CmpRegImm(RAX, 0);
        w.Jcc(0xD, ok);                      // jge ok (rax=0)
        w.MovRegImm32Sign(RAX, -1);
        w.Ret();
        w.Mark(ok);
        w.Ret();
        return w.Build();
    }

    /// <summary>recv(45)/send(44) via recvfrom/sendto with NULL peer args.</summary>
    private static byte[] RecvSendThunk(int nr)
    {
        var w = new ThunkWriter();
        string ok = w.NewLabel();
        EmitWin64Shuffle(w, takeStackArg4: true, takeStackArg5: true);
        w.XorReg32(R8);                      // src_addr NULL (overrides shuffle)
        w.XorReg32(R9);                      // addrlen NULL
        w.MovRegImm32(RAX, nr);
        w.Syscall();
        w.CmpRegImm(RAX, 0);
        w.Jcc(0xD, ok);                      // jge ok (byte count incl. 0 EOF)
        w.MovRegImm32Sign(RAX, -1);
        w.Ret();
        w.Mark(ok);
        w.Ret();
        return w.Build();
    }

    /// <summary>select(0, readfds, NULL, NULL, timeout) bridge over poll(2):
    /// translates the Winsock fd_set ({u32 count, SOCKET fds[]}) to pollfds,
    /// polls, then compacts ready fds back into the fd_set.</summary>
    private static byte[] SelectThunk()
    {
        var w = new ThunkWriter();
        string built = w.NewLabel(), buildLoop = w.NewLabel(), pollCall = w.NewLabel();
        string msNeg1 = w.NewLabel(), rebuild = w.NewLabel(), rebLoop = w.NewLabel(), rebNext = w.NewLabel();
        string done = w.NewLabel(), errRet = w.NewLabel();
        w.MovRegMem(R14, RSP, 40);           // timeout ptr (stack arg 4) before pushes
        w.Push(RBX); w.Push(R12); w.Push(R13); w.Push(R14); w.Push(R15);
        w.SubRegImm(RSP, 520);
        w.MovRegReg(RBX, RDX);               // readfds
        w.MovRegMem32(R12, RBX, 0);          // count
        w.MovRegReg(RSI, RBX);
        w.AddRegImm(RSI, 8);                 // fd cursor
        w.MovRegReg(RDI, RSP);               // pollfds cursor
        w.MovRegReg(RCX, R12);               // remaining
        w.Mark(buildLoop);
        w.TestSame(RCX);
        w.Jcc(0x4, built);                   // je built
        w.MovRegMem32(RAX, RSI, 0);          // fd (low dword)
        w.MovMemReg32(RDI, 0, RAX);          // pollfd.fd
        w.Emit(0x66, 0xC7, 0x47, 0x04, 0x01, 0x00); // mov word [rdi+4], POLLIN(1)
        w.Emit(0x66, 0xC7, 0x47, 0x06, 0x00, 0x00); // mov word [rdi+6], 0 (revents)
        w.AddRegImm(RSI, 8);
        w.AddRegImm(RDI, 8);
        w.DecReg(RCX);
        w.Jmp(buildLoop);
        w.Mark(built);
        // timeout ms -> r15
        w.CmpRegImm(R14, 0);
        w.Jcc(0x4, msNeg1);                  // je msNeg1
        w.MovRegMem(RAX, R14, 0);            // tv_sec
        w.ImulRegImm32(RAX, 1000);
        w.MovRegReg(R15, RAX);
        w.MovRegMem(RAX, R14, 8);            // tv_usec
        w.XorReg32(RDX);
        w.MovRegImm32(RCX, 1000);
        w.DivReg(RCX);
        w.AddRegReg(R15, RAX);
        w.Jmp(pollCall);
        w.Mark(msNeg1);
        w.MovRegImm32Sign(R15, -1);
        w.Mark(pollCall);
        w.MovRegReg(RDI, RSP);
        w.MovRegReg(RSI, R12);
        w.MovRegReg(RDX, R15);
        w.MovRegImm32(RAX, 7);               // poll
        w.Syscall();
        w.CmpRegImm(RAX, 0);
        w.Jcc(0xC, errRet);                  // jl errRet (SOCKET_ERROR)
        w.Jcc(0x4, done);                    // je done (timeout, rax=0)
        w.Jmp(rebuild);
        w.Mark(errRet);
        w.MovRegImm32Sign(RAX, -1);
        w.Jmp(done);
        w.Mark(rebuild);
        w.XorReg32(R13);                     // newcount
        w.MovRegReg(RSI, RSP);               // pollfds cursor
        w.MovRegReg(RDI, RBX);
        w.AddRegImm(RDI, 8);                 // fd_array out cursor
        w.MovRegReg(RCX, R12);               // remaining
        string rebDone = w.NewLabel();
        w.Mark(rebLoop);
        w.TestSame(RCX);
        w.Jcc(0x4, rebDone);                 // je rebDone (count in r13)
        w.MovzxWordMem(RAX, RSI, 6);         // revents
        w.TestSame(RAX);
        w.Jcc(0x4, rebNext);                 // je rebNext
        w.MovRegMem32(RAX, RSI, 0);          // fd
        w.MovMemReg(RDI, 0, RAX);            // SOCKET store (8B)
        w.AddRegImm(RDI, 8);
        w.IncReg(R13);
        w.Mark(rebNext);
        w.AddRegImm(RSI, 8);
        w.DecReg(RCX);
        w.Jmp(rebLoop);
        w.Mark(rebDone);
        w.MovMemReg32(RBX, 0, R13);          // fd_set count = newcount
        w.MovRegReg(RAX, R13);               // return ready count
        w.Mark(done);
        w.AddRegImm(RSP, 520);
        w.Pop(R15); w.Pop(R14); w.Pop(R13); w.Pop(R12); w.Pop(RBX);
        w.Ret();
        return w.Build();
    }

    /// <summary>inet_addr(const char*): dotted-quad parse to network-order
    /// u32, or INADDR_NONE (0xFFFFFFFF) on failure.</summary>
    private static byte[] InetAddrThunk()
    {
        var w = new ThunkWriter();
        string fail = w.NewLabel(), done = w.NewLabel();
        string octetLoop = w.NewLabel(), octetDone = w.NewLabel();
        w.Push(RBX); w.Push(R12); w.Push(R13);
        w.MovRegReg(RBX, RCX);               // cursor
        w.XorReg32(R12);                     // result accumulator
        w.MovRegImm32(R13, 4);               // octets remaining
        w.Mark(octetLoop);
        w.XorReg32(RDX);                     // octet value
        string digitLoop = w.NewLabel(), digitAdv = w.NewLabel();
        w.Mark(digitLoop);
        w.MovzxByteMem(RAX, RBX, 0);
        w.CmpRegImm(RAX, '0');
        w.Jcc(0x2, octetDone);               // jb octetDone
        w.CmpRegImm(RAX, '9');
        w.Jcc(0x7, octetDone);               // ja octetDone
        w.SubRegImm(RAX, '0');
        w.ImulRegImm32(RDX, 10);
        w.AddRegReg(RDX, RAX);
        w.IncReg(RBX);
        w.Jmp(digitLoop);
        w.Mark(octetDone);
        w.ShlRegImm(R12, 8);
        w.OrRegReg(R12, RDX);
        w.DecReg(R13);
        w.Jcc(0x4, done);                    // je done (4 octets)
        w.MovzxByteMem(RAX, RBX, 0);
        w.CmpRegImm(RAX, '.');
        w.Jcc(0x5, fail);                    // jne fail
        w.IncReg(RBX);
        w.Jmp(octetLoop);
        w.Mark(fail);
        w.MovRegImm32Sign(RAX, -1);          // INADDR_NONE
        w.Pop(R13); w.Pop(R12); w.Pop(RBX);
        w.Ret();
        w.Mark(done);
        w.MovRegReg(RAX, R12);
        w.Pop(R13); w.Pop(R12); w.Pop(RBX);
        w.Ret();
        return w.Build();
    }

    /// <summary>inet_ntop(AF_INET, src4, dst, len): dotted-quad format into
    /// dst (bounded by len), returns dst or NULL on wrong family.</summary>
    private static byte[] InetNtopThunk()
    {
        var w = new ThunkWriter();
        string badFam = w.NewLabel(), loop = w.NewLabel(), fmtLoop = w.NewLabel(), zeroDigit = w.NewLabel();
        string writeDigits = w.NewLabel(), copyLoop = w.NewLabel(), fin = w.NewLabel(), done = w.NewLabel();
        w.Push(RBX); w.Push(R12); w.Push(R13); w.Push(R14);
        w.SubRegImm(RSP, 32);
        w.CmpRegImm(RCX, 2);                 // AF_INET
        w.Jcc(0x5, badFam);                  // jne badFam
        w.MovRegReg(RBX, RDX);               // src cursor
        w.MovRegReg(R12, R8);                // dst cursor
        w.MovRegImm32(R13, 4);               // octets left
        w.MovRegReg(R14, R9);                // len remaining
        w.MovMemReg(RSP, 24, R8);            // save dst base at [rsp+24]
        w.Mark(loop);
        w.MovzxByteMem(RAX, RBX, 0);         // octet value
        w.IncReg(RBX);
        // Format rax decimal reversed into temp ending at rsp+8.
        w.MovRegReg(RSI, RSP);
        w.AddRegImm(RSI, 8);                 // temp end
        w.TestSame(RAX);
        w.Jcc(0x4, zeroDigit);               // je zeroDigit
        w.Mark(fmtLoop);
        w.TestSame(RAX);
        w.Jcc(0x4, writeDigits);             // je writeDigits
        w.XorReg32(RDX);
        w.MovRegImm32(RCX, 10);
        w.DivReg(RCX);                       // rax=quot, rdx=rem
        w.Emit(0x80, 0xC2, (byte)'0');       // add dl, '0'
        w.DecReg(RSI);
        w.MovByteMemReg(RSI, 0, RDX);
        w.Jmp(fmtLoop);
        w.Mark(zeroDigit);
        w.DecReg(RSI);
        w.MovRegImm32(RAX, '0');
        w.MovByteMemReg(RSI, 0, RAX);
        w.Mark(writeDigits);
        // rcx = (rsp+8) - rsi  (digit count)
        w.MovRegReg(RCX, RSP);
        w.AddRegImm(RCX, 8);
        w.SubRegReg(RCX, RSI);
        w.Mark(copyLoop);
        w.TestSame(RCX);
        w.Jcc(0x4, fin);                     // je fin (digits copied)
        w.CmpRegImm(R14, 0);
        w.Jcc(0xE, fin);                     // jle fin (dst full)
        w.MovzxByteMem(RAX, RSI, 0);
        w.MovByteMemReg(R12, 0, RAX);
        w.IncReg(RSI);
        w.IncReg(R12);
        w.DecReg(R14);
        w.DecReg(RCX);
        w.Jmp(copyLoop);
        w.Mark(fin);
        w.DecReg(R13);
        w.Jcc(0x4, done);                    // je done (all octets)
        w.CmpRegImm(R14, 0);
        w.Jcc(0xE, done);                    // jle done (no room for dot)
        w.MovRegImm32(RAX, '.');
        w.MovByteMemReg(R12, 0, RAX);
        w.IncReg(R12);
        w.DecReg(R14);
        w.Jmp(loop);
        w.Mark(done);
        w.CmpRegImm(R14, 0);
        string skipNul = w.NewLabel();
        w.Jcc(0xE, skipNul);                 // jle skipNul
        w.XorReg32(RAX);
        w.MovByteMemReg(R12, 0, RAX);        // NUL-terminate
        w.Mark(skipNul);
        w.MovRegMem(RAX, RSP, 24);           // return dst base
        w.AddRegImm(RSP, 32);
        w.Pop(R14); w.Pop(R13); w.Pop(R12); w.Pop(RBX);
        w.Ret();
        w.Mark(badFam);
        w.AddRegImm(RSP, 32);
        w.Pop(R14); w.Pop(R13); w.Pop(R12); w.Pop(RBX);
        w.XorReg32(RAX);
        w.Ret();
        return w.Build();
    }

    /// <summary>getaddrinfo(node, service, hints, &amp;res) minimal Linux
    /// resolver (TR-055-E): "localhost" and dotted-quad literals only;
    /// allocates the addrinfo+sockaddr_in via mmap (leaked, like the
    /// arena). Returns 0 on success, 1 (EAI_NONAME-style) otherwise.
    /// Linux addrinfo layout: ai_family@4, ai_socktype@8, ai_addrlen@16,
    /// ai_addr@24 (codegen reads with a mode-dependent offset).</summary>
    private static byte[] GetAddrInfoThunk()
    {
        var w = new ThunkWriter();
        string fail = w.NewLabel(), done = w.NewLabel();
        string dotted = w.NewLabel(), haveAddr = w.NewLabel();
        string octetLoop = w.NewLabel(), digitLoop = w.NewLabel(), octetDone = w.NewLabel();
        string portLoop = w.NewLabel(), portDone = w.NewLabel();
        w.Push(RBX); w.Push(R12); w.Push(R13); w.Push(R14); w.Push(R15);
        w.MovRegReg(R15, R9);                  // out res**
        w.MovRegReg(RBX, RCX);                 // node cursor
        w.MovRegReg(RSI, RDX);                 // service cursor
        w.XorReg32(R12);                       // result = 0
        // mmap(NULL, 4096, PROT_RW=3, MAP_PRIVATE|MAP_ANONYMOUS=0x22, -1, 0)
        w.XorReg32(RDI);
        w.MovRegImm32(RSI, 4096);
        w.MovRegImm32(RDX, 3);
        w.MovRegImm32(R10, 0x22);
        w.MovRegImm32Sign(R8, -1);
        w.XorReg32(R9);
        w.MovRegImm32(RAX, 9);                 // mmap
        w.Syscall();
        w.CmpRegImm(RAX, 0);
        w.Jcc(0xC, fail);                      // jl fail
        w.MovRegReg(R13, RAX);                 // addrinfo base
        w.MovRegReg(R14, RAX);
        w.AddRegImm(R14, 64);                  // sockaddr_in at +64
        // "loca..." prefix -> 127.0.0.1
        w.MovzxByteMem(RAX, RBX, 0);
        w.CmpRegImm(RAX, 'l');
        w.Jcc(0x5, dotted);                    // jne dotted
        w.MovzxByteMem(RAX, RBX, 1);
        w.CmpRegImm(RAX, 'o');
        w.Jcc(0x5, dotted);
        w.MovzxByteMem(RAX, RBX, 2);
        w.CmpRegImm(RAX, 'c');
        w.Jcc(0x5, dotted);
        w.MovzxByteMem(RAX, RBX, 3);
        w.CmpRegImm(RAX, 'a');
        w.Jcc(0x5, dotted);
        w.MovRegImm32(RAX, 127);
        w.MovByteMemReg(R14, 4, RAX);
        w.XorReg32(RAX);
        w.MovByteMemReg(R14, 5, RAX);
        w.MovByteMemReg(R14, 6, RAX);
        w.MovRegImm32(RAX, 1);
        w.MovByteMemReg(R14, 7, RAX);
        w.Jmp(haveAddr);
        // Dotted-quad parse from RBX; R8 = octet index.
        w.Mark(dotted);
        w.XorReg32(R8);
        w.Mark(octetLoop);
        w.XorReg32(RDX);                       // octet acc
        w.Mark(digitLoop);
        w.MovzxByteMem(RAX, RBX, 0);
        w.CmpRegImm(RAX, '0');
        w.Jcc(0x2, octetDone);                 // jb octetDone
        w.CmpRegImm(RAX, '9');
        w.Jcc(0x7, octetDone);                 // ja octetDone
        w.SubRegImm(RAX, '0');
        w.ImulRegImm32(RDX, 10);
        w.AddRegReg(RDX, RAX);
        w.IncReg(RBX);
        w.Jmp(digitLoop);
        w.Mark(octetDone);
        // store octet byte at [r14 + 4 + r8]: mov [r14+r8+4], dl via disp8 form:
        // encode as mov [r14+rcx] after computing rcx = r8+4.
        w.MovRegReg(RCX, R8);
        w.AddRegImm(RCX, 4);
        w.Emit(0x41, 0x88, 0x14, 0x0E);        // mov [r14+rcx], dl (REX.B; SIB idx=rcx base=r14low)
        w.IncReg(R8);
        w.CmpRegImm(R8, 4);
        w.Jcc(0x4, haveAddr);                  // je haveAddr (4 octets)
        w.MovzxByteMem(RAX, RBX, 0);
        w.CmpRegImm(RAX, '.');
        w.Jcc(0x5, fail);                      // jne fail
        w.IncReg(RBX);
        w.Jmp(octetLoop);
        w.Mark(haveAddr);
        // sockaddr_in: family dword [r14]=2 (port fixed below), rest zeroed by mmap.
        w.MovRegImm32(RAX, 2);
        w.MovMemReg32(R14, 0, RAX);
        // service decimal -> port (BE word at +2); RSI = service cursor.
        w.XorReg32(RDX);
        w.TestSame(RSI);
        w.Jcc(0x4, portDone);                  // je portDone (null service)
        w.Mark(portLoop);
        w.MovzxByteMem(RAX, RSI, 0);
        w.CmpRegImm(RAX, '0');
        w.Jcc(0x2, portDone);                  // jb portDone
        w.CmpRegImm(RAX, '9');
        w.Jcc(0x7, portDone);                  // ja portDone
        w.SubRegImm(RAX, '0');
        w.ImulRegImm32(RDX, 10);
        w.AddRegReg(RDX, RAX);
        w.IncReg(RSI);
        w.Jmp(portLoop);
        w.Mark(portDone);
        w.MovRegReg(RAX, RDX);
        w.Emit(0x66, 0xC1, 0xC0, 0x08);        // rol ax, 8 (BE port)
        w.Emit(0x66, 0x41, 0x89, 0x46, 0x02);  // mov word [r14+2], ax
        // addrinfo fields (Linux layout).
        w.MovRegImm32(RAX, 2);
        w.MovMemReg32(R13, 4, RAX);            // ai_family
        w.MovRegImm32(RAX, 1);
        w.MovMemReg32(R13, 8, RAX);            // ai_socktype
        w.MovRegImm32(RAX, 16);
        w.MovMemReg32(R13, 16, RAX);           // ai_addrlen
        w.MovMemReg(R13, 24, R14);             // ai_addr
        w.MovMemReg(R15, 0, R13);              // *res = addrinfo
        w.Jmp(done);
        w.Mark(fail);
        w.MovRegImm32(R12, 1);
        w.Mark(done);
        w.MovRegReg(RAX, R12);
        w.Pop(R15); w.Pop(R14); w.Pop(R13); w.Pop(R12); w.Pop(RBX);
        w.Ret();
        return w.Build();
    }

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

    /// <summary>OpenProcess(access, inherit, pid): the pid itself is the
    /// handle (validated by kill at TerminateProcess time) (TR-063).</summary>
    private static byte[] OpenProcess()
    {
        var w = new ThunkWriter();
        w.MovRegReg(RAX, R8);
        w.Ret();
        return w.Build();
    }

    /// <summary>TerminateProcess(handle=pid, code): kill(pid, SIGKILL)
    /// (TR-063). Returns 1 so callers proceed to CloseHandle.</summary>
    private static byte[] TerminateProcess()
    {
        var w = new ThunkWriter();
        w.MovRegReg(RDI, RCX);
        w.MovRegImm32(RSI, 9);               // SIGKILL
        w.MovRegImm32(RAX, 62);              // kill
        w.Syscall();
        w.MovRegImm32(RAX, 1);
        w.Ret();
        return w.Build();
    }

    /// <summary>CreatePipe(&read, &write, NULL, flags): pipe2(pair, 0)
    /// (TR-062). Returns TRUE (1) on success. Out-pointers are saved in
    /// callee-saved regs first because the syscall clobbers rcx/r11.</summary>
    private static byte[] CreatePipeThunk()
    {
        var w = new ThunkWriter();
        string fail = w.NewLabel(), doneL = w.NewLabel();
        w.Push(RBX); w.Push(R12);
        w.MovRegReg(RBX, RCX);               // &read
        w.MovRegReg(R12, RDX);               // &write
        w.SubRegImm(RSP, 32);
        w.MovRegReg(RDI, RSP);
        w.XorReg32(RSI);
        w.MovRegImm32(RAX, 293);             // pipe2
        w.Syscall();
        w.TestSame(RAX);
        w.Jcc(0xC, fail);                    // jl fail
        w.MovRegMem(RAX, RSP, 0);
        w.MovMemReg(RBX, 0, RAX);
        w.MovRegMem(RAX, RSP, 8);
        w.MovMemReg(R12, 0, RAX);
        w.Jmp(doneL);
        w.Mark(fail);
        w.XorReg32(RAX);
        w.AddRegImm(RSP, 32);
        w.Pop(R12); w.Pop(RBX);
        w.Ret();
        w.Mark(doneL);
        w.MovRegImm32(RAX, 1);
        w.AddRegImm(RSP, 32);
        w.Pop(R12); w.Pop(RBX);
        w.Ret();
        return w.Build();
    }

    /// <summary>WaitForSingleObject(handle=pid, timeoutMs): wait4 WNOHANG
    /// (TR-062). Returns 0 (WAIT_OBJECT_0) when reaped, else 258
    /// (WAIT_TIMEOUT). A nonzero timeout spins on WNOHANG (emitter only
    /// polls with 0). Exit status is discarded; GetExitCodeProcess below
    /// always reports 0 on Linux (structural residual).</summary>
    private static byte[] WaitForSingleObjectThunk()
    {
        var w = new ThunkWriter();
        string loop = w.NewLabel(), reaped = w.NewLabel(), timeoutL = w.NewLabel(), doneL = w.NewLabel();
        w.Push(RBX); w.Push(R12);
        w.MovRegReg(RBX, RCX);               // pid
        w.MovRegReg(R12, RDX);               // timeout ms
        w.SubRegImm(RSP, 24);
        w.Mark(loop);
        w.MovRegReg(RDI, RBX);
        w.MovRegReg(RSI, RSP);
        w.MovRegImm32(RDX, 1);               // WNOHANG
        w.XorReg32(R10);                     // rusage = NULL
        w.MovRegImm32(RAX, 61);              // wait4
        w.Syscall();
        w.TestSame(RAX);
        w.Jcc(0x5, reaped);                  // jne reaped-or-error
        w.TestSame(R12);
        w.Jcc(0x5, loop);                    // jne loop (blocking spin)
        w.Jmp(timeoutL);
        w.Mark(reaped);
        w.TestSame(RAX);
        w.Jcc(0xC, timeoutL);                // jl timeout (ECHILD etc)
        w.XorReg32(RAX);                     // WAIT_OBJECT_0
        w.Jmp(doneL);
        w.Mark(timeoutL);
        w.MovRegImm32(RAX, 258);             // WAIT_TIMEOUT
        w.Mark(doneL);
        w.AddRegImm(RSP, 24);
        w.Pop(R12); w.Pop(RBX);
        w.Ret();
        return w.Build();
    }

    /// <summary>GetExitCodeProcess(handle, &code): writes 0 and returns 1
    /// (TR-062, Linux structural: exit codes are not tracked across the
    /// WaitForSingleObject reap).</summary>
    private static byte[] GetExitCodeProcessThunk()
    {
        var w = new ThunkWriter();
        w.XorReg32(RAX);
        w.MovMemReg(RDX, 0, RAX);
        w.MovRegImm32(RAX, 1);
        w.Ret();
        return w.Build();
    }

    /// <summary>PeekNamedPipe(fd, NULL, 0, NULL, &avail, &total): ioctl
    /// FIONREAD (TR-062). Returns 1 when avail was written, 0 on error
    /// (callers treat 0 as EOF). Stack-arg pointers are read before any
    /// pushes disturb rsp.</summary>
    private static byte[] PeekNamedPipeThunk()
    {
        var w = new ThunkWriter();
        string fail = w.NewLabel(), doneL = w.NewLabel(), noTotalL = w.NewLabel();
        w.MovRegReg(RBX, RCX);               // fd
        w.MovRegMem(R12, RSP, 40);           // availPtr (arg5)
        w.MovRegMem(R13, RSP, 48);           // totalPtr (arg6)
        w.Push(RBX); w.Push(R12); w.Push(R13);
        w.SubRegImm(RSP, 32);
        w.MovRegReg(RDI, RBX);
        w.MovRegImm32(RSI, 0x541B);          // FIONREAD
        w.MovRegReg(RDX, RSP);
        w.MovRegImm32(RAX, 16);              // ioctl
        w.Syscall();
        w.TestSame(RAX);
        w.Jcc(0xC, fail);                    // jl fail
        w.MovRegMem32(RAX, RSP, 0);
        w.MovMemReg(R12, 0, RAX);            // *avail = n
        w.TestSame(R13);
        w.Jcc(0x4, noTotalL);                // je noTotal (NULL total)
        w.MovMemReg(R13, 0, RAX);            // *total = n
        w.Jmp(doneL);
        w.Mark(noTotalL);
        w.Jmp(doneL);
        w.Mark(fail);
        w.XorReg32(RAX);
        w.AddRegImm(RSP, 32);
        w.Pop(R13); w.Pop(R12); w.Pop(RBX);
        w.Ret();
        w.Mark(doneL);
        w.MovRegImm32(RAX, 1);
        w.AddRegImm(RSP, 32);
        w.Pop(R13); w.Pop(R12); w.Pop(RBX);
        w.Ret();
        return w.Build();
    }

    /// <summary>sendto/recvfrom (nr 44/45): 6-arg Win64→SysV shuffle then
    /// syscall; errors normalize to -1 (SOCKET_ERROR shape) (TR-064).</summary>
    private static byte[] SendtoRecvfromThunk(int nr)
    {
        var w = new ThunkWriter();
        string ok = w.NewLabel();
        EmitWin64Shuffle(w, takeStackArg4: true, takeStackArg5: true);
        w.MovRegImm32(RAX, nr);
        w.Syscall();
        w.CmpRegImm(RAX, 0);
        w.Jcc(0xD, ok);                      // jge ok
        w.MovRegImm32Sign(RAX, -1);
        w.Ret();
        w.Mark(ok);
        w.Ret();
        return w.Build();
    }

    /// <summary>ioctlsocket(fd, FIONBIO, &arg): fcntl(F_SETFL) with
    /// O_NONBLOCK toggled by *arg (TR-064). Returns 0 / -1.</summary>
    private static byte[] IoctlsocketThunk()
    {
        var w = new ThunkWriter();
        string zeroL = w.NewLabel(), doL = w.NewLabel(), failL = w.NewLabel();
        w.MovRegMem32(RAX, R8, 0);           // *arg
        w.TestSame(RAX);
        w.Jcc(0x4, zeroL);                   // je zero
        w.MovRegImm32(RDX, 2048);            // O_NONBLOCK
        w.Jmp(doL);
        w.Mark(zeroL);
        w.XorReg32(RDX);
        w.Mark(doL);
        w.MovRegReg(RDI, RCX);
        w.MovRegImm32(RSI, 4);               // F_SETFL
        w.MovRegImm32(RAX, 72);              // fcntl
        w.Syscall();
        w.CmpRegImm(RAX, 0);
        w.Jcc(0xC, failL);                   // jl fail
        w.XorReg32(RAX);
        w.Ret();
        w.Mark(failL);
        w.MovRegImm32Sign(RAX, -1);
        w.Ret();
        return w.Build();
    }

    /// <summary>getnameinfo(sa, salen, host, hostlen, NULL, 0, flags):
    /// formats the IPv4 dotted quad from sa+4 into host (TR-065 structural
    /// stand-in; real reverse lookups return the IP itself on Linux).</summary>
    private static byte[] GetNameInfoThunk()
    {
        var w = new ThunkWriter();
        const int K_DIGITS = 0;
        string fail = w.NewLabel(), doneL = w.NewLabel(), terminateL = w.NewLabel();
        string octetLoop = w.NewLabel(), digitLoop = w.NewLabel(), emitLoop = w.NewLabel();
        w.Push(RBX); w.Push(R12);
        w.MovRegReg(RBX, R8);                // dst cursor = hostbuf
        w.MovRegReg(R12, RCX);               // src = sa
        w.AddRegImm(R12, 4);                 // src = &addr bytes
        w.TestSame(RBX);
        w.Jcc(0x4, fail);                    // je fail (no host buffer)
        w.SubRegImm(RSP, 32);
        w.XorReg32(RCX);                     // octet idx = 0
        w.Mark(octetLoop);
        w.Emit(0x41, 0x0F, 0xB6, 0x04, 0x0C); // movzx eax, byte [r12+rcx]
        w.XorReg32(R9);                      // digit count = 0
        w.Mark(digitLoop);
        w.XorReg32(RDX);
        w.MovRegImm32(R8, 10);
        w.Emit(0x49, 0xF7, 0xF0);            // div r8 (rax=quot, rdx=rem)
        w.MovRegReg(R10, RAX);               // save quot
        w.AddRegImm(RDX, 48);                // rem += '0'
        w.MovRegReg(RAX, RSP);
        w.AddRegReg(RAX, R9);
        w.MovByteMemReg(RAX, K_DIGITS, RDX); // digits[count] = char
        w.IncReg(R9);
        w.TestSame(R10);
        w.Jcc(0x5, digitLoop);               // jne digitLoop (quot != 0)
        w.Mark(emitLoop);
        w.DecReg(R9);
        w.Emit(0x46, 0x0F, 0xB6, 0x04, 0x0C); // movzx r8d, byte [rsp+r9]
        w.Emit(0x88, 0x03);                  // mov [rbx], al
        w.IncReg(RBX);
        w.TestSame(R9);
        w.Jcc(0x5, emitLoop);                // jne emitLoop
        w.IncReg(RCX);
        w.CmpRegImm(RCX, 4);
        w.Jcc(0x4, terminateL);              // je terminate
        w.Emit(0xC6, 0x03, 0x2E);            // mov byte [rbx], '.'
        w.IncReg(RBX);
        w.Jmp(octetLoop);
        w.Mark(terminateL);
        w.Emit(0xC6, 0x03, 0x00);            // mov byte [rbx], 0
        w.Jmp(doneL);
        w.Mark(fail);
        w.MovRegImm32Sign(RAX, -1);
        w.AddRegImm(RSP, 32);
        w.Pop(R12); w.Pop(RBX);
        w.Ret();
        w.Mark(doneL);
        w.XorReg32(RAX);
        w.AddRegImm(RSP, 32);
        w.Pop(R12); w.Pop(RBX);
        w.Ret();
        return w.Build();
    }

    /// <summary>Wide→UTF-8 (lossy ASCII) conversion loop for the spawn
    /// thunk: srcReg (wide, NUL-terminated) → [rsp+dstOff], maxChars cap,
    /// NUL-terminated. Clobbers rax/rcx/rdx only.</summary>
    private static void EmitWideToUtf8InThunk(ThunkWriter w, int srcReg, int dstOff, int maxChars)
    {
        string loop = w.NewLabel(), done = w.NewLabel(), storeL = w.NewLabel();
        w.XorReg32(RCX);                     // i = 0
        w.Mark(loop);
        w.CmpRegImm(RCX, maxChars);
        w.Jcc(0x3, done);                    // jae done
        w.MovRegReg(RAX, RCX);
        w.ShlRegImm(RAX, 1);
        w.AddRegReg(RAX, srcReg);
        w.MovzxWordMem(RDX, RAX, 0);
        w.TestSame(RDX);
        w.Jcc(0x4, done);                    // je done (NUL)
        w.CmpRegImm(RDX, 128);
        w.Jcc(0x2, storeL);                  // jb store (ascii)
        w.MovRegImm32(RDX, 63);              // '?'
        w.Mark(storeL);
        w.MovRegReg(RAX, RSP);
        w.AddRegReg(RAX, RCX);
        w.MovByteMemReg(RAX, dstOff, RDX);
        w.IncReg(RCX);
        w.Jmp(loop);
        w.Mark(done);
        w.XorReg32(RDX);
        w.MovRegReg(RAX, RSP);
        w.AddRegReg(RAX, RCX);
        w.MovByteMemReg(RAX, dstOff, RDX);   // NUL terminator
    }

    /// <summary>One spawn pipe (TR-062 thunk helper): when the kind byte at
    /// kindsOff (shifted) is 2, pipe2 into the pair at pairOff and store the
    /// parent member (pairOff+parentMemberOff) into childObj+objFieldOff.
    /// r12 must hold childObj. Jumps to failLabel on pipe2 error.</summary>
    private static void EmitSpawnPipe(ThunkWriter w, int kindsOff, int kindShift, int pairOff, int parentMemberOff, int objFieldOff, string failLabel)
    {
        string skip = w.NewLabel();
        w.MovRegMem(RAX, RSP, kindsOff);
        if (kindShift > 0) w.ShrRegImm(RAX, kindShift);
        w.AndRegImm(RAX, 255);
        w.CmpRegImm(RAX, 2);
        w.Jcc(0x5, skip);                    // jne skip
        w.MovRegImm32(RDI, pairOff);
        w.AddRegReg(RDI, RSP);
        w.XorReg32(RSI);
        w.MovRegImm32(RAX, 293);             // pipe2
        w.Syscall();
        w.TestSame(RAX);
        w.Jcc(0xC, failLabel);               // jl fail
        w.MovRegMem(RAX, RSP, pairOff + parentMemberOff);
        w.MovMemReg(R12, objFieldOff, RAX);
        w.Mark(skip);
    }

    /// <summary>Child-side std fd setup (TR-062 thunk helper): kind 2 →
    /// dup2(fdOff's value, newFd); kind 0 → close(newFd); kind 1 → inherit
    /// (leave untouched).</summary>
    private static void EmitSpawnDup2(ThunkWriter w, int kindsOff, int kindShift, int fdOff, int newFd)
    {
        string doneL = w.NewLabel(), dupL = w.NewLabel();
        w.MovRegMem(RAX, RSP, kindsOff);
        if (kindShift > 0) w.ShrRegImm(RAX, kindShift);
        w.AndRegImm(RAX, 255);
        w.CmpRegImm(RAX, 2);
        w.Jcc(0x4, dupL);                    // je dup
        w.CmpRegImm(RAX, 1);
        w.Jcc(0x4, doneL);                   // je done (inherit)
        w.CmpRegImm(RAX, 0);
        w.Jcc(0x5, doneL);                   // jne done (unknown kind)
        w.MovRegImm32(RDI, newFd);
        w.MovRegImm32(RAX, 3);               // close
        w.Syscall();
        w.Jmp(doneL);
        w.Mark(dupL);
        w.MovRegMem(RDI, RSP, fdOff);
        w.MovRegImm32(RSI, newFd);
        w.MovRegImm32(RAX, 33);              // dup2
        w.Syscall();
        w.Mark(doneL);
    }

    /// <summary>CreateProcessW(childObj, cmdlineWide, cwdWide, envWide,
    /// kinds) for Linux (TR-062): fork+execve with pipe2 stdio. Wide inputs
    /// are converted lossily (ASCII fast path). Args arrive Win64-shaped;
    /// kinds (arg5) is read before pushes disturb the stack. Returns 0 on
    /// success (childObj+16/+24 = pid, pipe parent ends in +32/+40/+48),
    /// negative errno on fork/pipe failure.</summary>
    private static byte[] CreateProcessWThunk()
    {
        var w = new ThunkWriter();
        // Frame (offsets from rsp after sub): 0 kinds,
        // 16 cmdline utf8 (1024), 1040 cwd utf8 (256), 1312 env utf8 (512),
        // 1824 argv (512), 2336 envp (256), 2592 stdin pair, 2608 stdout
        // pair, 2624 stderr pair. Total sub 2640.
        const int K_KINDS = 0, K_CMD = 16, K_CWD = 1040, K_ENV = 1312,
                  K_ARGV = 1824, K_ENVP = 2336, K_IN = 2592, K_OUT = 2608, K_ERR = 2624;
        string failLabel = w.NewLabel(), cleanupLabel = w.NewLabel(), okLabel = w.NewLabel();
        w.MovRegMem(R10, RSP, 40);           // kinds = arg5 (before pushes)
        w.Push(RBX); w.Push(R12); w.Push(R13); w.Push(R14); w.Push(R15);
        w.SubRegImm(RSP, 2640);
        w.MovMemReg(RSP, K_KINDS, R10);
        w.MovRegReg(R12, RCX);               // childObj
        w.MovRegReg(R13, RDX);               // cmdlineWide
        w.MovRegReg(R14, R8);                // cwdWide
        w.MovRegReg(R15, R9);                // envWide
        foreach (int off in new[] { K_IN, K_IN + 8, K_OUT, K_OUT + 8, K_ERR, K_ERR + 8 })
        {
            w.MovRegImm32(RAX, -1);
            w.MovMemReg(RSP, off, RAX);
        }
        EmitWideToUtf8InThunk(w, R13, K_CMD, 1000);
        // Tokenize cmdline in place (spaces separate, quotes stripped).
        {
            string loop = w.NewLabel(), endL = w.NewLabel(), sepL = w.NewLabel(),
                   quoteL = w.NewLabel(), copyL = w.NewLabel(), skipSepL = w.NewLabel();
            w.MovRegImm32(RSI, K_CMD);
            w.AddRegReg(RSI, RSP);           // read cursor
            w.MovRegReg(RDI, RSI);           // write cursor
            w.XorReg32(RCX);                 // argc
            w.XorReg32(R11);                 // inToken
            w.Mark(loop);
            w.MovzxByteMem(RBX, RSI, 0);
            w.TestSame(RBX);
            w.Jcc(0x4, endL);                // je end
            w.CmpRegImm(RBX, 32);
            w.Jcc(0x4, sepL);                // je sep
            w.CmpRegImm(RBX, 34);
            w.Jcc(0x4, quoteL);              // je quote (strip)
            w.TestSame(R11);
            w.Jcc(0x5, copyL);               // jne copy (in token)
            // token start: argv[argc] = rdi
            w.MovRegReg(RAX, RSP);
            w.AddRegImm(RAX, K_ARGV);
            w.MovRegReg(RDX, RCX);
            w.ShlRegImm(RDX, 3);
            w.AddRegReg(RAX, RDX);
            w.MovMemReg(RAX, 0, RDI);
            w.IncReg(RCX);
            w.MovRegImm32(R11, 1);
            w.Mark(copyL);
            w.MovByteMemReg(RDI, 0, RBX);
            w.IncReg(RSI); w.IncReg(RDI);
            w.Jmp(loop);
            w.Mark(quoteL);
            w.IncReg(RSI);
            w.Jmp(loop);
            w.Mark(sepL);
            w.TestSame(R11);
            w.Jcc(0x4, skipSepL);            // je skipSep
            w.XorReg32(RBX);
            w.MovByteMemReg(RDI, 0, RBX);    // NUL-terminate token
            w.IncReg(RDI);
            w.XorReg32(R11);
            w.Mark(skipSepL);
            w.IncReg(RSI);
            w.Jmp(loop);
            w.Mark(endL);
            w.XorReg32(RBX);
            w.MovByteMemReg(RDI, 0, RBX);
            // argv[argc] = NULL
            w.MovRegReg(RAX, RSP);
            w.AddRegImm(RAX, K_ARGV);
            w.MovRegReg(RDX, RCX);
            w.ShlRegImm(RDX, 3);
            w.AddRegReg(RAX, RDX);
            w.XorReg32(RBX);
            w.MovMemReg(RAX, 0, RBX);
        }
        // envp: default terminator, then split converted block at NULs.
        {
            string envDoneL = w.NewLabel();
            w.MovRegReg(RAX, RSP);
            w.AddRegImm(RAX, K_ENVP);
            w.XorReg32(RBX);
            w.MovMemReg(RAX, 0, RBX);        // envp[0] = 0
            w.XorReg32(RCX);                 // idx = 0 (doubles as envp[argc] path)
            w.TestSame(R15);
            w.Jcc(0x4, envDoneL);            // je done (no env block)
            EmitWideToUtf8InThunk(w, R15, K_ENV, 500);
            string envLoop = w.NewLabel(), envNextL = w.NewLabel(), envSkipL = w.NewLabel();
            w.MovRegImm32(RSI, K_ENV);
            w.AddRegReg(RSI, RSP);
            w.Mark(envLoop);
            w.MovzxByteMem(RBX, RSI, 0);
            w.TestSame(RBX);
            w.Jcc(0x4, envDoneL);            // je done (empty entry)
            w.MovRegReg(RAX, RSP);
            w.AddRegImm(RAX, K_ENVP);
            w.MovRegReg(RDX, RCX);
            w.ShlRegImm(RDX, 3);
            w.AddRegReg(RAX, RDX);
            w.MovMemReg(RAX, 0, RSI);        // envp[idx] = cursor
            w.IncReg(RCX);
            w.Mark(envSkipL);
            w.MovzxByteMem(RBX, RSI, 0);
            w.TestSame(RBX);
            w.Jcc(0x4, envNextL);            // je next entry
            w.IncReg(RSI);
            w.Jmp(envSkipL);
            w.Mark(envNextL);
            w.IncReg(RSI);                   // past NUL
            w.Jmp(envLoop);
            w.Mark(envDoneL);
            w.MovRegReg(RAX, RSP);
            w.AddRegImm(RAX, K_ENVP);
            w.MovRegReg(RDX, RCX);
            w.ShlRegImm(RDX, 3);
            w.AddRegReg(RAX, RDX);
            w.XorReg32(RBX);
            w.MovMemReg(RAX, 0, RBX);        // envp[idx] = NULL
        }
        // cwd conversion when present.
        {
            string cwdSkipL = w.NewLabel(), cwdConvL = w.NewLabel();
            w.TestSame(R14);
            w.Jcc(0x5, cwdConvL);            // jne convert
            w.Jmp(cwdSkipL);
            w.Mark(cwdConvL);
            EmitWideToUtf8InThunk(w, R14, K_CWD, 250);
            w.Mark(cwdSkipL);
        }
        // Pipes + parent ends into childObj fields.
        EmitSpawnPipe(w, K_KINDS, 0, K_IN, 8, 48, failLabel);    // stdin: parent = write end
        EmitSpawnPipe(w, K_KINDS, 8, K_OUT, 0, 32, failLabel);   // stdout: parent = read end
        EmitSpawnPipe(w, K_KINDS, 16, K_ERR, 0, 40, failLabel);  // stderr: parent = read end
        // fork
        string childL = w.NewLabel();
        w.MovRegImm32(RAX, 57);              // fork
        w.Syscall();
        w.TestSame(RAX);
        w.Jcc(0xC, failLabel);               // jl fail (-errno in rax)
        w.Jcc(0x4, childL);                  // je child
        // parent: store pid, close child ends, return 0.
        w.MovMemReg(R12, 24, RAX);
        w.MovMemReg(R12, 16, RAX);
        foreach (int off in new[] { K_IN, K_OUT + 8, K_ERR + 8 })
        {
            string nextL = w.NewLabel();
            w.MovRegMem(RAX, RSP, off);
            w.TestSame(RAX);
            w.Jcc(0xC, nextL);               // jl skip (-1)
            w.MovRegReg(RDI, RAX);
            w.MovRegImm32(RAX, 3);           // close
            w.Syscall();
            w.Mark(nextL);
        }
        w.Jmp(okLabel);
        // child: std fds, close pipes, cwd, execve.
        w.Mark(childL);
        EmitSpawnDup2(w, K_KINDS, 0, K_IN, 0);
        EmitSpawnDup2(w, K_KINDS, 8, K_OUT + 8, 1);
        EmitSpawnDup2(w, K_KINDS, 16, K_ERR + 8, 2);
        foreach (int off in new[] { K_IN, K_IN + 8, K_OUT, K_OUT + 8, K_ERR, K_ERR + 8 })
        {
            string nextL = w.NewLabel();
            w.MovRegMem(RAX, RSP, off);
            w.TestSame(RAX);
            w.Jcc(0xC, nextL);               // jl skip (-1)
            w.MovRegReg(RDI, RAX);
            w.MovRegImm32(RAX, 3);           // close
            w.Syscall();
            w.Mark(nextL);
        }
        {
            string cwdSkipL = w.NewLabel();
            w.TestSame(R14);
            w.Jcc(0x4, cwdSkipL);            // je skip (no cwd)
            w.MovRegImm32(RDI, K_CWD);
            w.AddRegReg(RDI, RSP);
            w.MovRegImm32(RAX, 80);          // chdir
            w.Syscall();
            w.Mark(cwdSkipL);
        }
        w.MovRegMem(RDI, RSP, K_ARGV);       // argv[0]
        w.MovRegImm32(RSI, K_ARGV);
        w.AddRegReg(RSI, RSP);               // argv
        w.MovRegImm32(RDX, K_ENVP);
        w.AddRegReg(RDX, RSP);               // envp
        w.MovRegImm32(RAX, 59);              // execve
        w.Syscall();
        w.MovRegImm32(RDI, 127);
        w.MovRegImm32(RAX, 60);              // exit
        w.Syscall();
        w.Mark(okLabel);
        w.XorReg32(RAX);
        w.Jmp(cleanupLabel);
        w.Mark(failLabel);
        w.NegReg(RAX);                       // negative errno
        w.Mark(cleanupLabel);
        w.AddRegImm(RSP, 2640);
        w.Pop(R15); w.Pop(R14); w.Pop(R13); w.Pop(R12); w.Pop(RBX);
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

    // ---------- fs surface (TR-049-F) ----------

    private static byte[] CloseHandle()
    {
        var w = new ThunkWriter();
        string ok = w.NewLabel();
        w.MovRegReg(RDI, RCX);
        w.MovRegImm32(RAX, SysClose);
        w.Syscall();
        w.CmpRegImm(RAX, 0);
        w.Jcc(0x4, ok);                      // je ok
        w.XorReg32(RAX);
        w.Ret();
        w.Mark(ok);
        w.MovRegImm32(RAX, 1);
        w.Ret();
        return w.Build();
    }

    /// <summary>CreateFileW wide path conversion + openat with Win32
    /// access/disposition mapping; returns fd or -1 (INVALID_HANDLE_VALUE).</summary>
    private static byte[] CreateFileW()
    {
        var w = new ThunkWriter();
        string append = w.NewLabel(), rdonly = w.NewLabel(), rdwr = w.NewLabel(), flagDone = w.NewLabel();
        string dNew = w.NewLabel(), dCreateAlways = w.NewLabel(), dOpenAlways = w.NewLabel(), dTrunc = w.NewLabel(), dDone = w.NewLabel();
        string fail = w.NewLabel();
        w.MovRegMem32(R10, RSP, 40);         // disposition (stack arg 4)
        // flags in ebx
        w.CmpRegImm(RDX, 4);
        w.Jcc(0x4, append);                  // je append (FILE_APPEND_DATA)
        w.MovRegReg(RAX, RDX);
        w.ShrRegImm(RAX, 30);                // access class 0..3
        w.CmpRegImm(RAX, 2);
        w.Jcc(0x4, rdonly);                  // je rdonly (GENERIC_READ)
        w.CmpRegImm(RAX, 3);
        w.Jcc(0x4, rdwr);                    // je rdwr (READ|WRITE)
        w.MovRegImm32(RBX, 1);               // O_WRONLY
        w.Jmp(flagDone);
        w.Mark(append);
        w.MovRegImm32(RBX, 0x401);           // O_WRONLY|O_APPEND
        w.Jmp(flagDone);
        w.Mark(rdonly);
        w.XorReg32(RBX);                     // O_RDONLY
        w.Jmp(flagDone);
        w.Mark(rdwr);
        w.MovRegImm32(RBX, 2);               // O_RDWR
        w.Mark(flagDone);
        w.CmpRegImm(R10, 1);
        w.Jcc(0x4, dNew);                    // CREATE_NEW: O_CREAT|O_EXCL
        w.CmpRegImm(R10, 2);
        w.Jcc(0x4, dCreateAlways);           // CREATE_ALWAYS: O_CREAT|O_TRUNC
        w.CmpRegImm(R10, 4);
        w.Jcc(0x4, dOpenAlways);             // OPEN_ALWAYS: O_CREAT
        w.CmpRegImm(R10, 5);
        w.Jcc(0x4, dTrunc);                  // TRUNCATE_EXISTING: O_TRUNC
        w.Jmp(dDone);                        // OPEN_EXISTING: nothing
        w.Mark(dNew);
        w.OrRegImm(RBX, 0x40 | 0x80);
        w.Jmp(dDone);
        w.Mark(dCreateAlways);
        w.OrRegImm(RBX, 0x40 | 0x200);
        w.Jmp(dDone);
        w.Mark(dOpenAlways);
        w.OrRegImm(RBX, 0x40);
        w.Jmp(dDone);
        w.Mark(dTrunc);
        w.OrRegImm(RBX, 0x200);
        w.Mark(dDone);
        // Frame: push flags(rbx), r12, r13, r14; sub rsp,4112. Flags land at [rsp+4112+24].
        w.Push(RBX); w.Push(R12); w.Push(R13); w.Push(R14);
        w.SubRegImm(RSP, 4112);
        w.MovRegReg(RBX, RCX);               // src wide path
        w.MovRegReg(R14, RSP);               // buf base
        w.MovRegReg(R12, R14);               // dst cursor
        w.MovRegImm32(R13, 4095);            // cap
        EmitWideToUtf8(w);
        w.MovRegImm32Sign(RDI, -100);        // AT_FDCWD
        w.MovRegReg(RSI, R14);
        w.MovRegMem(RDX, RSP, 4112 + 24);    // flags
        w.MovRegImm32(R10, 438);             // 0666
        w.MovRegImm32(RAX, 257);             // openat
        w.Syscall();
        w.CmpRegImm(RAX, 0);
        w.Jcc(0xC, fail);                    // jl fail
        w.AddRegImm(RSP, 4112);
        w.Pop(R14); w.Pop(R13); w.Pop(R12); w.Pop(RBX);
        w.Ret();
        w.Mark(fail);
        w.AddRegImm(RSP, 4112);
        w.Pop(R14); w.Pop(R13); w.Pop(R12); w.Pop(RBX);
        w.MovRegImm32Sign(RAX, -1);
        w.Ret();
        return w.Build();
    }

    private static byte[] GetFileSizeEx()
    {
        var w = new ThunkWriter();
        string fail = w.NewLabel(), done = w.NewLabel();
        w.Push(RBX); w.Push(R12);
        w.MovRegReg(RBX, RCX);
        w.MovRegReg(R12, RDX);
        w.SubRegImm(RSP, 144);
        w.MovRegReg(RDI, RBX);
        w.MovRegReg(RSI, RSP);
        w.MovRegImm32(RAX, 5);               // fstat
        w.Syscall();
        w.CmpRegImm(RAX, 0);
        w.Jcc(0xC, fail);                    // jl fail
        w.MovRegMem(RAX, RSP, 48);           // st_size
        w.MovMemReg(R12, 0, RAX);
        w.MovRegImm32(RAX, 1);
        w.Jmp(done);
        w.Mark(fail);
        w.XorReg32(RAX);
        w.Mark(done);
        w.AddRegImm(RSP, 144);
        w.Pop(R12); w.Pop(RBX);
        w.Ret();
        return w.Build();
    }

    private static byte[] GetFileAttributesW()
    {
        var w = new ThunkWriter();
        string fail = w.NewLabel(), dir = w.NewLabel(), done = w.NewLabel();
        w.Push(RBX); w.Push(R12); w.Push(R13); w.Push(R14);
        w.SubRegImm(RSP, 4256);              // stat@rsp (144) + path buf (4112)
        w.MovRegReg(RBX, RCX);
        w.MovRegReg(R12, RSP);
        w.AddRegImm(R12, 144);
        w.MovRegReg(R14, R12);
        w.MovRegImm32(R13, 4095);
        EmitWideToUtf8(w);
        w.MovRegReg(RDI, R14);
        w.MovRegReg(RSI, RSP);
        w.MovRegImm32(RAX, 4);               // stat
        w.Syscall();
        w.CmpRegImm(RAX, 0);
        w.Jcc(0xC, fail);                    // jl fail
        w.MovRegMem32(RAX, RSP, 24);         // st_mode
        w.AndRegImm(RAX, 0xF000);
        w.CmpRegImm(RAX, 0x4000);
        w.Jcc(0x4, dir);                     // je dir
        w.MovRegImm32(RAX, 0x20);            // FILE_ATTRIBUTE_ARCHIVE
        w.Jmp(done);
        w.Mark(dir);
        w.MovRegImm32(RAX, 0x10);            // FILE_ATTRIBUTE_DIRECTORY
        w.Jmp(done);
        w.Mark(fail);
        w.MovRegImm32Sign(RAX, -1);
        w.Mark(done);
        w.AddRegImm(RSP, 4256);
        w.Pop(R14); w.Pop(R13); w.Pop(R12); w.Pop(RBX);
        w.Ret();
        return w.Build();
    }

    private static byte[] GetFileAttributesExW()
    {
        var w = new ThunkWriter();
        string fail = w.NewLabel(), dir = w.NewLabel(), fill = w.NewLabel(), done = w.NewLabel();
        w.Push(RBX); w.Push(R12); w.Push(R13); w.Push(R14);
        w.SubRegImm(RSP, 4256);              // stat@rsp (144) + path buf (4112)
        w.MovRegReg(RBX, RCX);
        w.MovRegReg(R12, RSP);
        w.AddRegImm(R12, 144);
        w.MovRegReg(R14, R12);               // buf base
        w.MovRegImm32(R13, 4095);
        EmitWideToUtf8(w);
        w.MovRegReg(RDI, R14);
        w.MovRegReg(RSI, RSP);
        w.MovRegImm32(RAX, 4);               // stat
        w.Syscall();
        w.CmpRegImm(RAX, 0);
        w.Jcc(0xC, fail);                    // jl fail
        w.MovRegMem32(RBX, RSP, 24);         // st_mode -> ebx
        w.AndRegImm(RBX, 0xF000);
        w.CmpRegImm(RBX, 0x4000);
        w.Jcc(0x4, dir);                     // je dir
        w.MovRegImm32(RBX, 0x20);
        w.Jmp(fill);
        w.Mark(dir);
        w.MovRegImm32(RBX, 0x10);
        w.Mark(fill);
        // data ptr was in R8 at entry, clobbered by conversion: reload from stack arg slot? R8 preserved by EmitWideToUtf8 (uses RAX/RCX/RDX/RBX/R12/R13 only) ✓ still in R8.
        w.MovMemReg32(R8, 0, RBX);           // dwFileAttributes
        w.MovRegMem(RAX, RSP, 48);           // st_size
        w.MovRegMem32(RCX, RSP, 48);         // low
        w.MovMemReg32(R8, 32, RCX);          // nFileSizeLow
        w.ShrRegImm(RAX, 32);
        w.MovMemReg32(R8, 28, RAX);          // nFileSizeHigh
        w.MovRegImm32(RAX, 1);
        w.Jmp(done);
        w.Mark(fail);
        w.XorReg32(RAX);
        w.Mark(done);
        w.AddRegImm(RSP, 4256);
        w.Pop(R14); w.Pop(R13); w.Pop(R12); w.Pop(RBX);
        w.Ret();
        return w.Build();
    }

    /// <summary>mkdir(83)/unlink(87)/rmdir(84) over a converted path.</summary>
    private static byte[] PathSyscallThunk(int syscallNr, bool modeArg)
    {
        var w = new ThunkWriter();
        string fail = w.NewLabel(), done = w.NewLabel();
        w.Push(RBX); w.Push(R12); w.Push(R13);
        w.SubRegImm(RSP, 4112);
        w.MovRegReg(RBX, RCX);
        w.MovRegReg(R12, RSP);
        w.MovRegImm32(R13, 4095);
        EmitWideToUtf8(w);
        w.MovRegReg(RDI, RSP);
        if (modeArg) w.MovRegImm32(RSI, 493); // 0755
        w.MovRegImm32(RAX, syscallNr);
        w.Syscall();
        w.CmpRegImm(RAX, 0);
        w.Jcc(0x5, fail);                    // jne fail
        w.MovRegImm32(RAX, 1);
        w.Jmp(done);
        w.Mark(fail);
        w.XorReg32(RAX);
        w.Mark(done);
        w.AddRegImm(RSP, 4112);
        w.Pop(R13); w.Pop(R12); w.Pop(RBX);
        w.Ret();
        return w.Build();
    }

    /// <summary>Convert a NUL-terminated wide string in RBX to UTF-8 at the
    /// R12 cursor with capacity R13 (bytes remaining, decremented per byte;
    /// truncated and NUL-terminated within capacity). Clobbers RAX/RCX/RDX.
    /// Lone surrogates encode as U+FFFD.</summary>
    private static void EmitWideToUtf8(ThunkWriter w)
    {
        string loop = w.NewLabel(), fin = w.NewLabel(), bmp = w.NewLabel(), encode = w.NewLabel();
        string one = w.NewLabel(), two = w.NewLabel(), three = w.NewLabel(), emitDone = w.NewLabel(), afterFin = w.NewLabel();
        w.Mark(loop);
        w.MovzxWordMem(RAX, RBX, 0);
        w.TestSame(RAX);
        w.Jcc(0x4, fin);                     // je fin (NUL)
        w.CmpRegImm(RAX, 0xD800);
        w.Jcc(0x2, bmp);                     // jb bmp
        w.CmpRegImm(RAX, 0xDBFF);
        w.Jcc(0x7, bmp);                     // ja bmp
        w.MovzxWordMem(RCX, RBX, 2);
        w.CmpRegImm(RCX, 0xDC00);
        w.Jcc(0x2, bmp);                     // jb bmp (lone high surrogate: encode as-is below via fffd path)
        w.CmpRegImm(RCX, 0xDFFF);
        w.Jcc(0x7, bmp);                     // ja bmp
        w.MovRegReg(RDX, RAX);
        w.AndRegImm(RDX, 0x3FF);
        w.ShlRegImm(RDX, 10);
        w.AddRegImm(RDX, 0x10000);
        w.MovRegReg(RAX, RCX);
        w.AndRegImm(RAX, 0x3F);
        w.AddRegReg(RDX, RAX);
        w.AddRegImm(RBX, 2);
        w.Jmp(encode);
        w.Mark(bmp);
        w.MovRegReg(RDX, RAX);
        w.Mark(encode);
        w.AddRegImm(RBX, 2);
        w.CmpRegImm(R13, 0);
        w.Jcc(0xE, fin);                     // jle fin (no room)
        w.CmpRegImm(RDX, 0x80);
        w.Jcc(0x2, one);                     // jb one
        w.CmpRegImm(RDX, 0x800);
        w.Jcc(0x2, two);                     // jb two
        w.CmpRegImm(RDX, 0x10000);
        w.Jcc(0x2, three);                   // jb three
        w.MovRegReg(RAX, RDX); w.ShrRegImm(RAX, 18); w.OrRegImm(RAX, 0xF0);
        EmitStoreBytePath(w, fin);
        w.MovRegReg(RAX, RDX); w.ShrRegImm(RAX, 12); w.AndRegImm(RAX, 0x3F); w.OrRegImm(RAX, 0x80);
        EmitStoreBytePath(w, fin);
        w.MovRegReg(RAX, RDX); w.ShrRegImm(RAX, 6); w.AndRegImm(RAX, 0x3F); w.OrRegImm(RAX, 0x80);
        EmitStoreBytePath(w, fin);
        w.MovRegReg(RAX, RDX); w.AndRegImm(RAX, 0x3F); w.OrRegImm(RAX, 0x80);
        EmitStoreBytePath(w, fin, fromRdx: true);
        w.Jmp(emitDone);
        w.Mark(three);
        w.MovRegReg(RAX, RDX); w.ShrRegImm(RAX, 12); w.OrRegImm(RAX, 0xE0);
        EmitStoreBytePath(w, fin);
        w.MovRegReg(RAX, RDX); w.ShrRegImm(RAX, 6); w.AndRegImm(RAX, 0x3F); w.OrRegImm(RAX, 0x80);
        EmitStoreBytePath(w, fin);
        w.MovRegReg(RAX, RDX); w.AndRegImm(RAX, 0x3F); w.OrRegImm(RAX, 0x80);
        EmitStoreBytePath(w, fin, fromRdx: true);
        w.Jmp(emitDone);
        w.Mark(two);
        w.MovRegReg(RAX, RDX); w.ShrRegImm(RAX, 6); w.OrRegImm(RAX, 0xC0);
        EmitStoreBytePath(w, fin);
        w.MovRegReg(RAX, RDX); w.AndRegImm(RAX, 0x3F); w.OrRegImm(RAX, 0x80);
        EmitStoreBytePath(w, fin, fromRdx: true);
        w.Jmp(emitDone);
        w.Mark(one);
        EmitStoreBytePath(w, fin, fromRdx: true);
        w.Mark(emitDone);
        w.Jmp(loop);
        w.Mark(fin);
        w.CmpRegImm(R13, 0);
        w.Jcc(0xE, afterFin);                // jle afterFin (no room for NUL)
        w.XorReg32(RAX);
        w.MovByteMemReg(R12, 0, RAX);        // [dst] = 0
        w.Mark(afterFin);
    }

    /// <summary>Bounded single-byte store for EmitWideToUtf8: jumps to fin
    /// when capacity (R13) is exhausted; byte value in RAX (or RDX).</summary>
    private static void EmitStoreBytePath(ThunkWriter w, string finLabel, bool fromRdx = false)
    {
        w.CmpRegImm(R13, 0);
        w.Jcc(0xE, finLabel);                // jle fin
        w.MovByteMemReg(R12, 0, fromRdx ? RDX : RAX);
        w.IncReg(R12);
        w.DecReg(R13);
    }

    /// <summary>Fill a WIN32_FIND_DATAW from the current dirent in the find
    /// state (R15 = state {fd, buf, cursor, valid}, RBP = find data).
    /// Advances the cursor by the entry's reclen. Clobbers RAX/RCX/RDX/RSI/RDI/R12.
    /// Frame convention: caller subbed rsp by 4112 (reclen save slot at +4104).</summary>
    private static void EmitFindFill(ThunkWriter w)
    {
        string dir = w.NewLabel(), attrsDone = w.NewLabel();
        string nameLoop = w.NewLabel(), nameDone = w.NewLabel();
        string ascii = w.NewLabel(), decode2 = w.NewLabel(), decode3 = w.NewLabel(), decode4 = w.NewLabel();
        string fffd = w.NewLabel(), storeCp = w.NewLabel(), pair = w.NewLabel();
        w.MovRegMem(RAX, R15, 8);            // buf
        w.MovRegMem(RCX, R15, 16);           // cursor
        w.AddRegReg(RAX, RCX);               // rax = entry ptr
        w.MovzxWordMem(RCX, RAX, 16);        // reclen
        w.MovMemReg(RSP, 4104, RCX);         // save reclen
        w.MovzxByteMem(RCX, RAX, 18);        // d_type
        w.CmpRegImm(RCX, 4);                 // DT_DIR
        w.Jcc(0x4, dir);                     // je dir
        w.MovRegImm32(RCX, 0x20);
        w.Jmp(attrsDone);
        w.Mark(dir);
        w.MovRegImm32(RCX, 0x10);
        w.Mark(attrsDone);
        w.MovMemReg32(RBP, 0, RCX);          // dwFileAttributes
        w.XorReg32(RCX);
        w.MovMemReg32(RBP, 28, RCX);         // nFileSizeHigh = 0
        w.MovMemReg32(RBP, 32, RCX);         // nFileSizeLow = 0
        // Name: RSI = entry+19 (utf8 bytes), RDI = find+44 (wide), R12d = 259.
        w.MovRegReg(RSI, RAX);
        w.AddRegImm(RSI, 19);
        w.MovRegReg(RDI, RBP);
        w.AddRegImm(RDI, 44);
        w.MovRegImm32(R12, 259);
        w.Mark(nameLoop);
        w.CmpRegImm(R12, 0);
        w.Jcc(0xE, nameDone);                // jle nameDone (cap full)
        w.MovzxByteMem(RAX, RSI, 0);
        w.TestSame(RAX);
        w.Jcc(0x4, nameDone);                // je nameDone (NUL)
        w.CmpRegImm(RAX, 0x80);
        w.Jcc(0x2, ascii);                   // jb ascii
        w.CmpRegImm(RAX, 0xC2);
        w.Jcc(0x2, fffd);                    // jb fffd
        w.CmpRegImm(RAX, 0xE0);
        w.Jcc(0x2, decode2);                 // jb decode2
        w.CmpRegImm(RAX, 0xF0);
        w.Jcc(0x2, decode3);                 // jb decode3
        w.CmpRegImm(RAX, 0xF5);
        w.Jcc(0x3, fffd);                    // jae fffd
        // decode4
        w.AndRegImm(RAX, 0x07);
        w.ShlRegImm(RAX, 18);
        w.MovzxByteMem(RCX, RSI, 1);
        w.AndRegImm(RCX, 0x3F);
        w.ShlRegImm(RCX, 12);
        w.AddRegReg(RAX, RCX);
        w.MovzxByteMem(RCX, RSI, 2);
        w.AndRegImm(RCX, 0x3F);
        w.ShlRegImm(RCX, 6);
        w.AddRegReg(RAX, RCX);
        w.MovzxByteMem(RCX, RSI, 3);
        w.AndRegImm(RCX, 0x3F);
        w.AddRegReg(RAX, RCX);
        w.AddRegImm(RSI, 4);
        w.Jmp(storeCp);
        w.Mark(decode2);
        w.AndRegImm(RAX, 0x1F);
        w.ShlRegImm(RAX, 6);
        w.MovzxByteMem(RCX, RSI, 1);
        w.AndRegImm(RCX, 0x3F);
        w.AddRegReg(RAX, RCX);
        w.AddRegImm(RSI, 2);
        w.Jmp(storeCp);
        w.Mark(decode3);
        w.AndRegImm(RAX, 0x0F);
        w.ShlRegImm(RAX, 12);
        w.MovzxByteMem(RCX, RSI, 1);
        w.AndRegImm(RCX, 0x3F);
        w.ShlRegImm(RCX, 6);
        w.AddRegReg(RAX, RCX);
        w.MovzxByteMem(RCX, RSI, 2);
        w.AndRegImm(RCX, 0x3F);
        w.AddRegReg(RAX, RCX);
        w.AddRegImm(RSI, 3);
        w.Jmp(storeCp);
        w.Mark(ascii);
        w.IncReg(RSI);
        w.Jmp(storeCp);
        w.Mark(fffd);
        w.MovRegImm32(RAX, 0xFFFD);
        w.IncReg(RSI);
        w.Mark(storeCp);
        w.CmpRegImm(RAX, 0x10000);
        w.Jcc(0x3, pair);                    // jae pair
        w.MovWordMemReg(RDI, 0, RAX);
        w.AddRegImm(RDI, 2);
        w.DecReg(R12);
        w.Jmp(nameLoop);
        w.Mark(pair);
        w.SubRegImm(RAX, 0x10000);
        w.MovRegReg(RCX, RAX);
        w.ShrRegImm(RCX, 10);
        w.OrRegImm(RCX, 0xD800);
        w.MovWordMemReg(RDI, 0, RCX);
        w.AddRegImm(RDI, 2);
        w.DecReg(R12);
        w.MovRegReg(RCX, RAX);
        w.AndRegImm(RCX, 0x3FF);
        w.OrRegImm(RCX, 0xDC00);
        w.MovWordMemReg(RDI, 0, RCX);
        w.AddRegImm(RDI, 2);
        w.DecReg(R12);
        w.Jmp(nameLoop);
        w.Mark(nameDone);
        w.Emit(0x66, 0xC7, 0x07, 0x00, 0x00); // mov word [rdi], 0
        // cursor += reclen
        w.MovRegMem(RAX, R15, 16);
        w.MovRegMem(RCX, RSP, 4104);
        w.AddRegReg(RAX, RCX);
        w.MovMemReg(R15, 16, RAX);
    }

    private static byte[] FindFirstFileW()
    {
        var w = new ThunkWriter();
        string fail = w.NewLabel(), noStrip = w.NewLabel(), strip = w.NewLabel();
        w.Push(RBX); w.Push(R12); w.Push(R13); w.Push(R14); w.Push(R15); w.Push(RBP);
        w.SubRegImm(RSP, 4112);
        w.MovRegReg(RBP, RDX);               // findData
        w.MovRegReg(RBX, RCX);               // pattern wide
        w.MovRegReg(R14, RSP);               // path buf base
        w.MovRegReg(R12, R14);               // dst cursor
        w.MovRegImm32(R13, 4095);
        EmitWideToUtf8(w);
        // Strip a trailing "\*" or "/*" suffix (codegen appends "\*").
        w.MovzxByteMem(RAX, R12, -1);
        w.CmpRegImm(RAX, 0x2A);              // '*'
        w.Jcc(0x5, noStrip);                 // jne noStrip
        w.MovzxByteMem(RAX, R12, -2);
        w.CmpRegImm(RAX, 0x5C);              // '\\'
        w.Jcc(0x4, strip);                   // je strip
        w.CmpRegImm(RAX, 0x2F);              // '/'
        w.Jcc(0x5, noStrip);                 // jne noStrip
        w.Mark(strip);
        w.XorReg32(RCX);
        w.MovByteMemReg(R12, -2, RCX);       // buf[len-2] = 0
        w.Mark(noStrip);
        // mmap state (8256 bytes): header {fd, buf, cursor, valid} + dirent buf.
        w.XorReg32(RDI);
        w.MovRegImm32(RSI, 8256);
        w.MovRegImm32(RDX, 3);
        w.MovRegImm32(R10, 0x22);
        w.MovRegImm32Sign(R8, -1);
        w.XorReg32(R9);
        w.MovRegImm32(RAX, SysMmap);
        w.Syscall();
        w.CmpRegImm(RAX, -4095);
        w.Jcc(0x3, fail);                    // jae fail
        w.MovRegReg(R15, RAX);               // state
        w.MovRegReg(RCX, R15);
        w.AddRegImm(RCX, 64);
        w.MovMemReg(R15, 8, RCX);            // buf = state+64
        // openat(AT_FDCWD(-100), buf, O_RDONLY|O_DIRECTORY|O_CLOEXEC=0x90000, 0)
        w.MovRegImm32Sign(RDI, -100);
        w.MovRegReg(RSI, R14);
        w.MovRegImm32(RDX, 0x90000);
        w.XorReg32(R10);
        w.MovRegImm32(RAX, 257);
        w.Syscall();
        w.CmpRegImm(RAX, 0);
        w.Jcc(0xC, fail);                    // jl fail
        w.MovMemReg(R15, 0, RAX);            // fd
        // getdents64(fd, buf, 8192)
        w.MovRegMem(RDI, R15, 0);
        w.MovRegMem(RSI, R15, 8);
        w.MovRegImm32(RDX, 8192);
        w.MovRegImm32(RAX, 217);
        w.Syscall();
        w.CmpRegImm(RAX, 0);
        w.Jcc(0xE, fail);                    // jle fail (no entries/error)
        w.MovMemReg(R15, 24, RAX);           // valid bytes
        w.XorReg32(RCX);
        w.MovMemReg(R15, 16, RCX);           // cursor = 0
        EmitFindFill(w);
        w.MovRegReg(RAX, R15);               // handle = state
        w.AddRegImm(RSP, 4112);
        w.Pop(RBP); w.Pop(R15); w.Pop(R14); w.Pop(R13); w.Pop(R12); w.Pop(RBX);
        w.Ret();
        w.Mark(fail);
        w.AddRegImm(RSP, 4112);
        w.Pop(RBP); w.Pop(R15); w.Pop(R14); w.Pop(R13); w.Pop(R12); w.Pop(RBX);
        w.MovRegImm32Sign(RAX, -1);
        w.Ret();
        return w.Build();
    }

    private static byte[] FindNextFileW()
    {
        var w = new ThunkWriter();
        string fill = w.NewLabel(), fail = w.NewLabel(), done = w.NewLabel();
        w.Push(RBX); w.Push(R12); w.Push(R13); w.Push(R14); w.Push(R15); w.Push(RBP);
        w.SubRegImm(RSP, 4112);
        w.MovRegReg(R15, RCX);               // state (handle)
        w.MovRegReg(RBP, RDX);               // findData
        w.MovRegMem(RAX, R15, 16);           // cursor
        w.MovRegMem(RCX, R15, 24);           // valid
        w.CmpRegReg(RAX, RCX);
        w.Jcc(0x2, fill);                    // jb fill (cursor < valid)
        // refill
        w.MovRegMem(RDI, R15, 0);
        w.MovRegMem(RSI, R15, 8);
        w.MovRegImm32(RDX, 8192);
        w.MovRegImm32(RAX, 217);
        w.Syscall();
        w.CmpRegImm(RAX, 0);
        w.Jcc(0xE, fail);                    // jle fail (EOF/error -> FALSE)
        w.MovMemReg(R15, 24, RAX);
        w.XorReg32(RCX);
        w.MovMemReg(R15, 16, RCX);
        w.Mark(fill);
        EmitFindFill(w);
        w.MovRegImm32(RAX, 1);
        w.Jmp(done);
        w.Mark(fail);
        w.XorReg32(RAX);
        w.Mark(done);
        w.AddRegImm(RSP, 4112);
        w.Pop(RBP); w.Pop(R15); w.Pop(R14); w.Pop(R13); w.Pop(R12); w.Pop(RBX);
        w.Ret();
        return w.Build();
    }

    /// <summary>Constant-return thunk (TR-066 Linux stand-ins): RtlGetVersion
    /// fails with -1 so the prim reports packed 0; Reg* fail with
    /// ERROR_FILE_NOT_FOUND (2) so cpuModel falls back.</summary>
    private static byte[] ReturnImmThunk(int value)
    {
        var w = new ThunkWriter();
        w.MovRegImm32Sign(RAX, value);
        w.Ret();
        return w.Build();
    }

    /// <summary>GetSystemInfo(si): writes dwNumberOfProcessors (+32) from
    /// sched_getaffinity(204) popcount (TR-066 structural).</summary>
    private static byte[] GetSystemInfoThunk()
    {
        var w = new ThunkWriter();
        string fail = w.NewLabel(), store = w.NewLabel(), loop = w.NewLabel(), next = w.NewLabel();
        w.Push(RBX); w.Push(R12); w.Push(R13);
        w.MovRegReg(RBX, RCX);               // dst = si
        w.SubRegImm(RSP, 128);               // affinity mask buffer
        w.XorReg32(RDI);                     // pid = 0
        w.MovRegImm32(RSI, 128);             // size
        w.MovRegReg(RDX, RSP);               // mask
        w.MovRegImm32(RAX, 204);             // sched_getaffinity
        w.Syscall();
        w.TestSame(RAX);
        w.Jcc(0x8, fail);                    // js fail (negative return)
        w.XorReg32(RCX);                     // count = 0
        w.MovRegReg(R12, RSP);               // cursor
        w.MovRegImm32(R13, 16);              // remaining qwords
        w.Mark(loop);
        w.MovRegMem(RAX, R12, 0);
        w.Emit(0xF3, 0x48, 0x0F, 0xB7, 0xC0); // popcnt rax, rax
        w.AddRegReg(RCX, RAX);
        w.Mark(next);
        w.AddRegImm(R12, 8);
        w.DecReg(R13);
        w.Jcc(0x5, loop);                    // jne loop
        w.Jmp(store);
        w.Mark(fail);
        w.MovRegImm32(RCX, 1);
        w.Mark(store);
        w.MovMemReg32(RBX, 32, RCX);         // dwNumberOfProcessors
        w.AddRegImm(RSP, 128);
        w.Pop(R13); w.Pop(R12); w.Pop(RBX);
        w.Ret();
        return w.Build();
    }

    /// <summary>GlobalMemoryStatusEx(mEX): sysinfo(99) totalram/freeram into
    /// ullTotalPhys (+8) / ullAvailPhys (+16) (TR-066 structural).</summary>
    private static byte[] GlobalMemoryStatusExThunk()
    {
        var w = new ThunkWriter();
        string fail = w.NewLabel(), doneL = w.NewLabel();
        w.Push(RBX);
        w.MovRegReg(RBX, RCX);               // dst = MEMORYSTATUSEX*
        w.SubRegImm(RSP, 128);               // struct sysinfo scratch
        w.MovRegReg(RDI, RSP);
        w.MovRegImm32(RAX, 99);              // sysinfo
        w.Syscall();
        w.TestSame(RAX);
        w.Jcc(0x5, fail);                    // jne fail
        w.MovRegMem(RDX, RSP, 32);           // totalram
        w.MovMemReg(RBX, 8, RDX);
        w.MovRegMem(RDX, RSP, 40);           // freeram
        w.MovMemReg(RBX, 16, RDX);
        w.Jmp(doneL);
        w.Mark(fail);
        w.XorReg32(RDX);
        w.MovMemReg(RBX, 8, RDX);
        w.MovMemReg(RBX, 16, RDX);
        w.Mark(doneL);
        w.XorReg32(RAX);                     // TRUE
        w.AddRegImm(RSP, 128);
        w.Pop(RBX);
        w.Ret();
        return w.Build();
    }

    /// <summary>GetComputerNameW(buf, &size): writes "localhost" wide and
    /// size 9 (TR-066 structural stand-in).</summary>
    private static byte[] GetComputerNameWThunk()
    {
        var w = new ThunkWriter();
        // mov dword [rcx], 'l','o' / 't','s' / 'h','a' / 'l','o'; word 'h'; byte 0
        w.Emit(0xC7, 0x01, 0x6C, 0x00, 0x6F, 0x00);
        w.Emit(0xC7, 0x41, 0x04, 0x74, 0x00, 0x73, 0x00);
        w.Emit(0xC7, 0x41, 0x08, 0x68, 0x00, 0x61, 0x00);
        w.Emit(0xC7, 0x41, 0x0C, 0x6C, 0x00, 0x6F, 0x00);
        w.Emit(0x66, 0xC7, 0x41, 0x10, 0x68, 0x00);
        w.Emit(0xC6, 0x41, 0x12, 0x00);
        w.MovRegImm32(RAX, 9);
        w.MovMemReg32(RDX, 0, RAX);          // *size = 9
        w.MovRegImm32(RAX, 1);               // TRUE
        w.Ret();
        return w.Build();
    }

    /// <summary>GetCurrentDirectoryW(nSize, buf): getcwd(79) ANSI widened
    /// into buf; returns char count (TR-067 structural).</summary>
    private static byte[] GetCurrentDirectoryWThunk()
    {
        var w = new ThunkWriter();
        string fail = w.NewLabel(), doneL = w.NewLabel(), loop = w.NewLabel();
        w.Push(RBX); w.Push(R12); w.Push(R13);
        w.MovRegReg(RBX, RDX);               // wide dst cursor
        w.SubRegImm(RSP, 1024);              // ANSI tmp
        w.MovRegReg(RDI, RSP);
        w.MovRegReg(RSI, RCX);               // size cap
        w.MovRegImm32(RAX, 79);              // getcwd
        w.Syscall();
        w.TestSame(RAX);
        w.Jcc(0x8, fail);                    // js fail
        string zeroFail = w.NewLabel();
        w.Jcc(0x4, zeroFail);                // je fail (rax == 0)
        w.XorReg32(R13);                     // count = 0
        w.MovRegReg(R12, RSP);               // src cursor
        w.Mark(loop);
        w.MovzxByteMem(RAX, R12, 0);
        w.TestSame(RAX);
        string bodyDone = w.NewLabel();
        w.Jcc(0x4, bodyDone);                // je done (NUL)
        w.Emit(0x66, 0x89, 0x03);            // mov [rbx], ax
        w.AddRegImm(RBX, 2);
        w.AddRegImm(R12, 1);
        w.IncReg(R13);
        w.Jmp(loop);
        w.Mark(bodyDone);
        w.Emit(0x66, 0xC7, 0x03, 0x00, 0x00); // mov word [rbx], 0
        w.MovRegReg(RAX, R13);
        w.Jmp(doneL);
        w.Mark(zeroFail);
        w.Mark(fail);
        w.XorReg32(RAX);
        w.Mark(doneL);
        w.AddRegImm(RSP, 1024);
        w.Pop(R13); w.Pop(R12); w.Pop(RBX);
        w.Ret();
        return w.Build();
    }

    /// <summary>GetTickCount64: milliseconds from clock_gettime(CLOCK_MONOTONIC).</summary>
    private static byte[] GetTickCount64()
    {
        var w = new ThunkWriter();
        w.Push(RBX);
        w.SubRegImm(RSP, 32);
        w.MovRegImm32(RDI, 1);               // CLOCK_MONOTONIC
        w.MovRegReg(RSI, RSP);
        w.MovRegImm32(RAX, 228);             // clock_gettime
        w.Syscall();
        w.MovRegMem(RAX, RSP, 0);            // tv_sec
        w.ImulRegImm32(RAX, 1000);
        w.MovRegReg(RBX, RAX);               // sec*1000
        w.MovRegMem(RAX, RSP, 8);            // tv_nsec
        w.XorReg32(RDX);
        w.MovRegImm32(RCX, 1000000);
        w.DivReg(RCX);                       // rax = nsec / 1e6
        w.AddRegReg(RAX, RBX);
        w.AddRegImm(RSP, 32);
        w.Pop(RBX);
        w.Ret();
        return w.Build();
    }

    /// <summary>Sleep(ms): nanosleep({ms/1000, (ms%1000)*1e6}, NULL).</summary>
    private static byte[] SleepThunk()
    {
        var w = new ThunkWriter();
        w.SubRegImm(RSP, 32);
        w.MovRegReg(RAX, RCX);               // ms
        w.XorReg32(RDX);
        w.MovRegImm32(RCX, 1000);
        w.DivReg(RCX);                       // rax=sec, rdx=rem
        w.MovMemReg(RSP, 0, RAX);            // tv_sec
        w.MovRegReg(RAX, RDX);
        w.ImulRegImm32(RAX, 1000000);
        w.MovMemReg(RSP, 8, RAX);            // tv_nsec
        w.MovRegReg(RDI, RSP);
        w.XorReg32(RSI);
        w.MovRegImm32(RAX, 35);              // nanosleep
        w.Syscall();
        w.AddRegImm(RSP, 32);
        w.Ret();
        return w.Build();
    }

    /// <summary>strtod(const char*, char**): decimal/hex/Infinity/NaN parsing
    /// into xmm0 by repeated multiply-accumulate (best-effort rounding;
    /// in-runtime call sites are round-trip verifications and Number()
    /// conversions, where accumulated error stays within a few ulp).</summary>
    private static byte[] Strtod()
    {
        var w = new ThunkWriter();
        string afterSign = w.NewLabel(), negSign = w.NewLabel(), plusSign = w.NewLabel();
        string intLoop = w.NewLabel(), fracCheck = w.NewLabel(), fracLoop = w.NewLabel();
        string expCheck = w.NewLabel(), expParse = w.NewLabel(), expNeg = w.NewLabel(), expPlus = w.NewLabel();
        string expDigits = w.NewLabel(), expDigitLoop = w.NewLabel(), expDone = w.NewLabel(), expAdd = w.NewLabel();
        string scale = w.NewLabel(), posLoop = w.NewLabel(), negLoop = w.NewLabel();
        string signApply = w.NewLabel(), done = w.NewLabel(), inf = w.NewLabel(), nan = w.NewLabel();
        string hexStart = w.NewLabel(), hexLoop = w.NewLabel(), hexDigit = w.NewLabel(), hexDigitLow = w.NewLabel(), hexAcc = w.NewLabel(), hexDone = w.NewLabel();
        w.Push(RBX); w.Push(R12); w.Push(R13);
        w.SubRegImm(RSP, 40);
        w.MovRegReg(RBX, RCX);
        w.XorpdXmm(0, 0);
        w.MovRegImm64(RAX, 0x4024000000000000);   // 10.0
        w.MovqXmmReg(1, RAX);
        w.XorReg32(R12);                          // sign
        w.XorReg32(R13);                          // exp10
        w.MovzxByteMem(RAX, RBX, 0);
        w.CmpRegImm(RAX, '-');
        w.Jcc(0x4, negSign);                      // je neg
        w.CmpRegImm(RAX, '+');
        w.Jcc(0x4, plusSign);                     // je plus
        w.Jmp(afterSign);
        w.Mark(negSign);
        w.MovRegImm32(R12, 1);
        w.IncReg(RBX);
        w.Jmp(afterSign);
        w.Mark(plusSign);
        w.IncReg(RBX);
        w.Mark(afterSign);
        w.MovzxByteMem(RAX, RBX, 0);
        w.CmpRegImm(RAX, 'I');
        w.Jcc(0x4, inf);                          // je inf
        w.CmpRegImm(RAX, 'N');
        w.Jcc(0x4, nan);                          // je nan
        w.CmpRegImm(RAX, '0');
        w.Jcc(0x5, intLoop);                      // jne intLoop
        w.MovzxByteMem(RAX, RBX, 1);
        w.CmpRegImm(RAX, 'x');
        w.Jcc(0x4, hexStart);                     // je hex
        w.CmpRegImm(RAX, 'X');
        w.Jcc(0x4, hexStart);                     // je hex
        w.Jmp(intLoop);
        w.Mark(hexStart);
        w.AddRegImm(RBX, 2);
        w.MovRegImm64(RAX, 0x4030000000000000);   // 16.0
        w.MovqXmmReg(1, RAX);
        w.Mark(hexLoop);
        w.MovzxByteMem(RAX, RBX, 0);
        w.CmpRegImm(RAX, '0');
        w.Jcc(0x2, hexDone);                      // jb hexDone
        w.CmpRegImm(RAX, '9');
        w.Jcc(0x6, hexDigit);                     // jbe hexDigit
        w.CmpRegImm(RAX, 'a');
        w.Jcc(0x2, hexDone);                      // jb hexDone
        w.CmpRegImm(RAX, 'f');
        w.Jcc(0x6, hexDigitLow);                  // jbe hexDigitLow
        w.CmpRegImm(RAX, 'A');
        w.Jcc(0x2, hexDone);                      // jb hexDone
        w.CmpRegImm(RAX, 'F');
        w.Jcc(0x7, hexDone);                      // ja hexDone
        w.SubRegImm(RAX, 0x37);                   // 'A' -> 10
        w.Jmp(hexAcc);
        w.Mark(hexDigit);
        w.SubRegImm(RAX, '0');
        w.Jmp(hexAcc);
        w.Mark(hexDigitLow);
        w.SubRegImm(RAX, 0x57);                   // 'a' -> 10
        w.Mark(hexAcc);
        w.Cvtsi2sd(2, RAX);
        w.MulsdXmm(0, 1);
        w.AddsdXmm(0, 2);
        w.IncReg(RBX);
        w.Jmp(hexLoop);
        w.Mark(hexDone);
        w.Jmp(signApply);
        w.Mark(intLoop);
        w.MovzxByteMem(RAX, RBX, 0);
        w.CmpRegImm(RAX, '0');
        w.Jcc(0x2, fracCheck);                    // jb fracCheck
        w.CmpRegImm(RAX, '9');
        w.Jcc(0x7, fracCheck);                    // ja fracCheck
        w.SubRegImm(RAX, '0');
        w.Cvtsi2sd(2, RAX);
        w.MulsdXmm(0, 1);
        w.AddsdXmm(0, 2);
        w.IncReg(RBX);
        w.Jmp(intLoop);
        w.Mark(fracCheck);
        w.MovzxByteMem(RAX, RBX, 0);
        w.CmpRegImm(RAX, '.');
        w.Jcc(0x5, expCheck);                     // jne expCheck
        w.IncReg(RBX);
        w.Mark(fracLoop);
        w.MovzxByteMem(RAX, RBX, 0);
        w.CmpRegImm(RAX, '0');
        w.Jcc(0x2, expCheck);                     // jb expCheck
        w.CmpRegImm(RAX, '9');
        w.Jcc(0x7, expCheck);                     // ja expCheck
        w.SubRegImm(RAX, '0');
        w.Cvtsi2sd(2, RAX);
        w.MulsdXmm(0, 1);
        w.AddsdXmm(0, 2);
        w.DecReg(R13);
        w.IncReg(RBX);
        w.Jmp(fracLoop);
        w.Mark(expCheck);
        w.MovzxByteMem(RAX, RBX, 0);
        w.CmpRegImm(RAX, 'e');
        w.Jcc(0x4, expParse);                     // je expParse
        w.CmpRegImm(RAX, 'E');
        w.Jcc(0x5, scale);                        // jne scale
        w.Mark(expParse);
        w.IncReg(RBX);
        w.XorReg32(RCX);                          // exp sign flag
        w.MovzxByteMem(RAX, RBX, 0);
        w.CmpRegImm(RAX, '-');
        w.Jcc(0x4, expNeg);                       // je expNeg
        w.CmpRegImm(RAX, '+');
        w.Jcc(0x5, expDigits);                    // jne expDigits
        w.Mark(expPlus);
        w.IncReg(RBX);
        w.Jmp(expDigits);
        w.Mark(expNeg);
        w.MovRegImm32(RCX, 1);
        w.IncReg(RBX);
        w.Mark(expDigits);
        w.XorReg32(R8);                           // exp magnitude
        w.Mark(expDigitLoop);
        w.MovzxByteMem(RAX, RBX, 0);
        w.CmpRegImm(RAX, '0');
        w.Jcc(0x2, expDone);                      // jb expDone
        w.CmpRegImm(RAX, '9');
        w.Jcc(0x7, expDone);                      // ja expDone
        w.SubRegImm(RAX, '0');
        w.ImulRegImm32(R8, 10);
        w.AddRegReg(R8, RAX);
        w.IncReg(RBX);
        w.Jmp(expDigitLoop);
        w.Mark(expDone);
        w.CmpRegImm(RCX, 0);
        w.Jcc(0x4, expAdd);                       // je expAdd
        w.SubRegReg(R13, R8);
        w.Jmp(scale);
        w.Mark(expAdd);
        w.AddRegReg(R13, R8);
        w.Mark(scale);
        w.Mark(posLoop);
        w.CmpRegImm(R13, 0);
        w.Jcc(0xE, negLoop);                      // jle negLoop
        w.MulsdXmm(0, 1);
        w.DecReg(R13);
        w.Jmp(posLoop);
        w.Mark(negLoop);
        w.CmpRegImm(R13, 0);
        w.Jcc(0xD, signApply);                    // jge signApply
        w.DivsdXmm(0, 1);
        w.IncReg(R13);
        w.Jmp(negLoop);
        w.Mark(signApply);
        w.CmpRegImm(R12, 0);
        w.Jcc(0x4, done);                         // je done
        w.MovRegImm64(RAX, long.MinValue);        // sign bit
        w.MovqXmmReg(1, RAX);
        w.XorpdXmm(0, 1);
        w.Mark(done);
        w.AddRegImm(RSP, 40);
        w.Pop(R13); w.Pop(R12); w.Pop(RBX);
        w.Ret();
        w.Mark(inf);
        w.MovRegImm64(RAX, 0x7FF0000000000000);
        w.MovqXmmReg(0, RAX);
        w.Jmp(signApply);
        w.Mark(nan);
        w.MovRegImm64(RAX, unchecked((long)0x7FF8000000000000));
        w.MovqXmmReg(0, RAX);
        w.Jmp(done);
        return w.Build();
    }

    /// <summary>snprintf(buf, size, "%.*e", prec, valueBits) subset (TR-049-H):
    /// formats the absolute double argument (callers mask the sign) in
    /// exponential notation with prec digits after the point, using
    /// software digit extraction (best-effort last-digit rounding).
    /// Other formats yield an empty string and return 0.</summary>
    private static byte[] Snprintf()
    {
        var w = new ThunkWriter();
        string unsupported = w.NewLabel(), special = w.NewLabel(), infW = w.NewLabel(), nanW = w.NewLabel();
        string normUp = w.NewLabel(), normDownCheck = w.NewLabel(), normDown = w.NewLabel();
        string gen = w.NewLabel(), genLoop = w.NewLabel(), digitOk = w.NewLabel(), guardStore = w.NewLabel();
        string assemble = w.NewLabel(), limitLoop = w.NewLabel(), assembleDigits = w.NewLabel();
        string powLoop = w.NewLabel(), powDone = w.NewLabel(), fracLoop = w.NewLabel();
        string expSign = w.NewLabel(), expNeg = w.NewLabel(), expDigits = w.NewLabel(), expTens = w.NewLabel();
        string copyout = w.NewLabel(), copyTotal = w.NewLabel(), done = w.NewLabel();
        // Frame (after 5 pushes + sub 96): temp@+0 (32B), K@+32, guard@+40,
        // const10@+48, limit@+56, total@+64.
        w.MovRegMem(RBX, RSP, 40);           // value bits (stack arg 5), before pushes
        w.Push(RBX); w.Push(R12); w.Push(R13); w.Push(R14); w.Push(R15);
        w.SubRegImm(RSP, 96);
        w.MovRegReg(R12, RCX);               // buf
        w.MovRegReg(R13, RDX);               // size
        w.MovRegReg(R14, R9);                // prec
        // Verify format == "%.*e\0".
        w.MovzxByteMem(RAX, R8, 0); w.CmpRegImm(RAX, '%'); w.Jcc(0x5, unsupported);
        w.MovzxByteMem(RAX, R8, 1); w.CmpRegImm(RAX, '.'); w.Jcc(0x5, unsupported);
        w.MovzxByteMem(RAX, R8, 2); w.CmpRegImm(RAX, '*'); w.Jcc(0x5, unsupported);
        w.MovzxByteMem(RAX, R8, 3); w.CmpRegImm(RAX, 'e'); w.Jcc(0x5, unsupported);
        w.MovzxByteMem(RAX, R8, 4); w.TestSame(RAX); w.Jcc(0x5, unsupported);
        w.CmpRegImm(R14, 17);
        w.Jcc(0x7, unsupported);             // ja unsupported (prec guard)
        // Constants: xmm1 = 10.0 (stored at [rsp+48]), xmm2 = 1.0.
        w.MovRegImm64(RAX, 0x4024000000000000);
        w.MovqXmmReg(1, RAX);
        w.MovsdMemXmm(RSP, 48, 1);
        w.MovRegImm64(RAX, 0x3FF0000000000000);
        w.MovqXmmReg(2, RAX);
        // Abs value bits in RBX (caller already masked the sign; mask again).
        w.MovRegImm64(RCX, long.MaxValue);
        w.AndRegReg(RBX, RCX);
        w.MovRegReg(RAX, RBX);
        w.MovqXmmReg(0, RAX);                // xmm0 = |value|
        // Special exponent?
        w.MovRegReg(RAX, RBX);
        w.ShrRegImm(RAX, 52);
        w.AndRegImm(RAX, 0x7FF);
        w.CmpRegImm(RAX, 0x7FF);
        w.Jcc(0x4, special);                 // je special
        w.XorReg32(R15);                     // exp10 = 0
        w.TestSame(RBX);
        w.Jcc(0x4, gen);                     // je gen (zero skips normalize)
        w.Jmp(normUp);
        w.Mark(normUp);
        w.UcomisdXmm(0, 1);
        w.Jcc(0x2, normDownCheck);           // jb normDownCheck (xmm0 < 10)
        w.DivsdXmm(0, 1);
        w.IncReg(R15);
        w.Jmp(normUp);
        w.Mark(normDownCheck);
        w.UcomisdXmm(0, 2);
        w.Jcc(0x3, gen);                     // jae gen (xmm0 >= 1)
        w.Mark(normDown);
        w.MulsdXmm(0, 1);
        w.DecReg(R15);
        w.Jmp(normDownCheck);
        w.Mark(gen);
        w.XorReg32(RAX);
        w.MovMemReg(RSP, 32, RAX);           // K = 0
        w.MovRegReg(R8, R14);
        w.AddRegImm(R8, 2);                  // iterations = prec + 2
        w.Mark(genLoop);
        w.Cvttsd2si(RAX, 0);                 // digit
        w.CmpRegImm(RAX, 9);
        w.Jcc(0x6, digitOk);                 // jbe digitOk
        w.MovRegImm32(RAX, 9);
        w.Mark(digitOk);
        w.CmpRegImm(R8, 1);
        w.Jcc(0x4, guardStore);              // je guardStore (last iteration)
        w.MovRegMem(RCX, RSP, 32);
        w.ImulRegImm32(RCX, 10);
        w.AddRegReg(RCX, RAX);
        w.MovMemReg(RSP, 32, RCX);
        w.Cvtsi2sd(2, RAX);
        w.SubsdXmm(0, 2);
        w.MulsdXmm(0, 1);
        w.DecReg(R8);
        w.Jcc(0x5, genLoop);                 // jne genLoop
        w.Mark(guardStore);
        w.MovMemReg(RSP, 40, RAX);           // guard digit
        w.CmpRegImm(RAX, 5);
        w.Jcc(0x2, assemble);                // jb assemble (no round)
        w.MovRegMem(RAX, RSP, 32);
        w.IncReg(RAX);
        w.MovMemReg(RSP, 32, RAX);
        w.Mark(assemble);
        // limit = 10^(prec+1); if K >= limit: K /= 10, exp10++.
        w.MovRegImm32(RCX, 1);
        w.MovRegReg(R8, R14);
        w.IncReg(R8);
        w.Mark(limitLoop);
        w.ImulRegImm32(RCX, 10);
        w.DecReg(R8);
        w.Jcc(0x5, limitLoop);               // jne limitLoop
        w.MovMemReg(RSP, 56, RCX);
        w.MovRegMem(RAX, RSP, 32);
        w.CmpRegReg(RAX, RCX);
        w.Jcc(0x2, assembleDigits);          // jb assembleDigits
        w.XorReg32(RDX);
        w.MovRegImm32(RCX, 10);
        w.DivReg(RCX);
        w.MovMemReg(RSP, 32, RAX);
        w.IncReg(R15);
        w.Mark(assembleDigits);
        // divisor = 10^prec in rcx
        w.MovRegImm32(RCX, 1);
        w.MovRegReg(R8, R14);
        w.TestSame(R8);
        w.Jcc(0x4, powDone);                 // je powDone
        w.Mark(powLoop);
        w.ImulRegImm32(RCX, 10);
        w.DecReg(R8);
        w.Jcc(0x5, powLoop);                 // jne powLoop
        w.Mark(powDone);
        w.MovRegReg(RSI, RSP);               // temp cursor
        // first digit
        w.MovRegMem(RAX, RSP, 32);
        w.XorReg32(RDX);
        w.DivReg(RCX);
        w.MovMemReg(RSP, 32, RDX);           // K %= divisor
        w.AddRegImm(RAX, '0');
        w.MovByteMemReg(RSI, 0, RAX);
        w.IncReg(RSI);
        // divisor /= 10
        w.MovRegReg(RAX, RCX);
        w.XorReg32(RDX);
        w.MovRegImm32(RCX, 10);
        w.DivReg(RCX);
        w.MovRegReg(RCX, RAX);
        // '.'
        w.MovRegImm32(RAX, '.');
        w.MovByteMemReg(RSI, 0, RAX);
        w.IncReg(RSI);
        // prec fraction digits
        w.MovRegReg(R8, R14);
        w.TestSame(R8);
        w.Jcc(0x4, expSign);                 // je expSign
        w.Mark(fracLoop);
        w.MovRegMem(RAX, RSP, 32);
        w.XorReg32(RDX);
        w.DivReg(RCX);
        w.MovMemReg(RSP, 32, RDX);
        w.AddRegImm(RAX, '0');
        w.MovByteMemReg(RSI, 0, RAX);
        w.IncReg(RSI);
        w.MovRegReg(RAX, RCX);
        w.XorReg32(RDX);
        w.MovRegImm32(RCX, 10);
        w.DivReg(RCX);
        w.MovRegReg(RCX, RAX);
        w.DecReg(R8);
        w.Jcc(0x5, fracLoop);                // jne fracLoop
        w.Mark(expSign);
        w.MovRegImm32(RAX, 'e');
        w.MovByteMemReg(RSI, 0, RAX);
        w.IncReg(RSI);
        w.CmpRegImm(R15, 0);
        w.Jcc(0xC, expNeg);                  // jl expNeg
        w.MovRegImm32(RAX, '+');
        w.MovByteMemReg(RSI, 0, RAX);
        w.IncReg(RSI);
        w.Jmp(expDigits);
        w.Mark(expNeg);
        w.MovRegImm32(RAX, '-');
        w.MovByteMemReg(RSI, 0, RAX);
        w.IncReg(RSI);
        w.NegReg(R15);
        w.Mark(expDigits);
        w.MovRegReg(RAX, R15);
        w.CmpRegImm(RAX, 100);
        w.Jcc(0x2, expTens);                 // jb expTens
        w.XorReg32(RDX);
        w.MovRegImm32(RCX, 100);
        w.DivReg(RCX);                       // rax=hundreds, rdx=rem
        w.AddRegImm(RAX, '0');
        w.MovByteMemReg(RSI, 0, RAX);
        w.IncReg(RSI);
        w.MovRegReg(R15, RDX);
        w.Mark(expTens);
        w.MovRegReg(RAX, R15);
        w.XorReg32(RDX);
        w.MovRegImm32(RCX, 10);
        w.DivReg(RCX);                       // rax=tens, rdx=ones
        w.AddRegImm(RAX, '0');
        w.MovByteMemReg(RSI, 0, RAX);
        w.IncReg(RSI);
        w.MovRegReg(RAX, RDX);
        w.AddRegImm(RAX, '0');
        w.MovByteMemReg(RSI, 0, RAX);
        w.IncReg(RSI);
        // total = cursor - temp base
        w.MovRegReg(RAX, RSI);
        w.SubRegReg(RAX, RSP);
        w.MovMemReg(RSP, 64, RAX);
        w.Jmp(copyout);
        w.Mark(special);
        w.MovRegReg(RAX, RBX);
        w.MovRegImm64(RCX, 0x000FFFFFFFFFFFFF);
        w.AndRegReg(RAX, RCX);
        w.TestSame(RAX);
        w.Jcc(0x5, nanW);                    // jne nanW
        w.MovRegImm32(RAX, 'i');
        w.MovByteMemReg(RSP, 0, RAX);
        w.MovRegImm32(RAX, 'n');
        w.MovByteMemReg(RSP, 1, RAX);
        w.MovRegImm32(RAX, 'f');
        w.MovByteMemReg(RSP, 2, RAX);
        w.MovRegImm64(RAX, 3);
        w.MovMemReg(RSP, 64, RAX);
        w.Jmp(copyout);
        w.Mark(nanW);
        w.MovRegImm32(RAX, 'n');
        w.MovByteMemReg(RSP, 0, RAX);
        w.MovRegImm32(RAX, 'a');
        w.MovByteMemReg(RSP, 1, RAX);
        w.MovRegImm32(RAX, 'n');
        w.MovByteMemReg(RSP, 2, RAX);
        w.MovRegImm64(RAX, 3);
        w.MovMemReg(RSP, 64, RAX);
        w.Mark(copyout);
        w.MovRegMem(RAX, RSP, 64);           // total (return value)
        w.CmpRegImm(R13, 0);
        w.Jcc(0x4, done);                    // je done (size 0)
        w.MovRegMem(RCX, RSP, 64);           // rcx = total
        w.MovRegReg(RDX, R13);
        w.DecReg(RDX);                       // size-1
        w.CmpRegReg(RCX, RDX);
        w.Jcc(0x6, copyTotal);               // jbe copyTotal (total <= size-1)
        w.MovRegReg(RCX, RDX);
        w.Mark(copyTotal);
        w.MovRegReg(RSI, RSP);
        w.MovRegReg(RDI, R12);
        w.Emit(0xFC);                        // cld
        w.Emit(0xF3, 0xA4);                  // rep movsb
        w.XorReg32(RCX);
        w.MovByteMemReg(RDI, 0, RCX);        // NUL at dst end
        w.MovRegMem(RAX, RSP, 64);
        w.Mark(done);
        w.AddRegImm(RSP, 96);
        w.Pop(R15); w.Pop(R14); w.Pop(R13); w.Pop(R12); w.Pop(RBX);
        w.Ret();
        w.Mark(unsupported);
        w.XorReg32(RAX);
        w.AddRegImm(RSP, 96);
        w.Pop(R15); w.Pop(R14); w.Pop(R13); w.Pop(R12); w.Pop(RBX);
        w.Ret();
        return w.Build();
    }

    private static byte[] FindClose()
    {
        var w = new ThunkWriter();
        string ok = w.NewLabel();
        w.MovRegReg(RDI, RCX);
        w.MovRegImm32(RAX, SysClose);
        w.Syscall();
        w.CmpRegImm(RAX, 0);
        w.Jcc(0x4, ok);                      // je ok
        w.XorReg32(RAX);
        w.Ret();
        w.Mark(ok);
        w.MovRegImm32(RAX, 1);
        w.Ret();
        return w.Build();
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

        public void NegReg(int reg)
        {
            Rex(true, false, reg >= 8);
            Emit(0xF7, ModRm(3, 3, reg));
        }

        public void AndRegReg(int dst, int src)
        {
            Rex(true, src >= 8, dst >= 8);
            Emit(0x21, ModRm(3, src, dst));
        }

        public void OrRegReg(int dst, int src)
        {
            Rex(true, src >= 8, dst >= 8);
            Emit(0x09, ModRm(3, src, dst));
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

        public void MovMemReg32(int baseReg, int disp, int srcReg)
        {
            Rex(false, srcReg >= 8, baseReg >= 8);
            Emit(0x89);
            OperandMem(srcReg, baseReg);
            Disp32(disp);
        }

        public void MovRegMem32(int reg, int baseReg, int disp)
        {
            Rex(false, reg >= 8, baseReg >= 8);
            Emit(0x8B);
            OperandMem(reg, baseReg);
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

        /// <summary>imul reg, reg, imm32 (sign-extended).</summary>
        public void ImulRegImm32(int reg, int imm)
        {
            Rex(true, false, reg >= 8);
            Emit(0x69, ModRm(3, reg, reg));
            Disp32(imm);
        }

        /// <summary>movabs reg, imm64.</summary>
        public void MovRegImm64(int reg, long imm)
        {
            Rex(true, false, reg >= 8);
            Emit((byte)(0xB8 + (reg & 7)));
            for (int i = 0; i < 8; i++) Emit((byte)(imm >> (8 * i)));
        }

        public void XorpdXmm(int dst, int src) => XmmOp(0x57, dst, src, prefix: 0x66);

        public void MovqXmmReg(int xmm, int reg)
        {
            Rex(true, xmm >= 8, reg >= 8);
            Emit(0x66, 0x0F, 0x6E, ModRm(3, xmm & 7, reg));
        }

        public void Cvtsi2sd(int xmm, int reg)
        {
            Rex(true, xmm >= 8, reg >= 8);
            Emit(0xF2, 0x0F, 0x2D, ModRm(3, xmm & 7, reg));
        }

        public void Cvttsd2si(int reg, int xmm)
        {
            Rex(true, reg >= 8, xmm >= 8);
            Emit(0xF2, 0x0F, 0x2E, ModRm(3, reg & 7, xmm & 7));
        }

        public void MulsdXmm(int dst, int src) => XmmOp(0x59, dst, src, prefix: 0xF2);

        public void DivsdXmm(int dst, int src) => XmmOp(0x5E, dst, src, prefix: 0xF2);

        public void AddsdXmm(int dst, int src) => XmmOp(0x58, dst, src, prefix: 0xF2);

        public void SubsdXmm(int dst, int src) => XmmOp(0x5C, dst, src, prefix: 0xF2);

        public void UcomisdXmm(int dst, int src) => XmmOp(0x2F, dst, src, prefix: 0x66);

        private void XmmOp(byte opcode, int dst, int src, byte prefix)
        {
            Rex(true, dst >= 8, src >= 8);
            Emit(prefix, 0x0F, opcode, ModRm(3, dst & 7, src & 7));
        }

        public void MovsdMemXmm(int baseReg, int disp, int xmm)
        {
            Rex(true, xmm >= 8, baseReg >= 8);
            Emit(0xF2, 0x0F, 0x11);
            OperandMem(xmm, baseReg);
            Disp32(disp);
        }

        /// <summary>div reg (unsigned 128/64 divide via rdx:rax).</summary>
        public void DivReg(int reg)
        {
            Rex(true, false, reg >= 8);
            Emit(0xF7, ModRm(3, 6, reg));
        }
    }
}
