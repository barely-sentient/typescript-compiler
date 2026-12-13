using System.Buffers.Binary;
using TypeScriptRuntime.IntermediateRepresentation;
using TypeScriptRuntime.Tokenisation;
using TypeScriptRuntime.TypeSystem;

namespace TypeScriptRuntime.CodeGeneration;

/// <summary>Machine-code compilation failure naming the unsupported IR operation (TR-012-B).</summary>
public sealed class MachineCodeException(string message, IrInstruction? instruction = null) : Exception(message)
{
    public IrInstruction? Instruction { get; } = instruction;
}

/// <summary>One imported-extern call site: the offset of its disp32 field in the image bytes.</summary>
public sealed record ExternCallSite(string ExternName, int DispOffset);

/// <summary>Compiled native bytes for a whole IR module, with per-function offsets
/// and the SDK extern bindings resolved during compilation (TR-015).</summary>
public sealed class MachineCodeImage(
    byte[] bytes,
    IReadOnlyDictionary<string, int> functionOffsets,
    IReadOnlyDictionary<string, IntPtr>? externBindings = null,
    IReadOnlyDictionary<string, SdkExternInfo>? externImports = null,
    IReadOnlyList<ExternCallSite>? externCallSites = null,
    bool hasHandlerBlob = false,
    IReadOnlyList<int>? handlerLeaDispOffsets = null)
{
    public byte[] Bytes { get; } = bytes;
    public IReadOnlyDictionary<string, int> FunctionOffsets { get; } = functionOffsets;

    /// <summary>True when the handler/microtask state blob terminates the image (TR-021/TR-033/TR-026).</summary>
    public bool HasHandlerBlob { get; } = hasHandlerBlob;

    /// <summary>Image offsets of disp32 fields in `lea` instructions targeting the handler slot.</summary>
    public IReadOnlyList<int> HandlerLeaDispOffsets { get; } = handlerLeaDispOffsets ?? [];
    public IReadOnlyDictionary<string, IntPtr> ExternBindings { get; } =
        externBindings ?? new Dictionary<string, IntPtr>(StringComparer.Ordinal);

    /// <summary>Catalogue info for each bound extern (DLL/export), for PE import emission (TR-016).</summary>
    public IReadOnlyDictionary<string, SdkExternInfo> ExternImports { get; } =
        externImports ?? new Dictionary<string, SdkExternInfo>(StringComparer.Ordinal);

    /// <summary>Import-mode call sites (empty in absolute-pointer mode).</summary>
    public IReadOnlyList<ExternCallSite> ExternCallSites { get; } = externCallSites ?? [];

    public int GetFunctionOffset(string name) =>
        FunctionOffsets.TryGetValue(name, out int offset)
            ? offset
            : throw new KeyNotFoundException($"No function '{name}' in machine code image.");
}

/// <summary>
/// Windows x64 (System V-insensitive, MS x64 ABI) machine-code generator for
/// optimised IR (TR-012-A/C). Supported subset, deliberately explicit:
/// numeric/boolean constants; variable load/store/declare; binary/unary
/// arithmetic, comparison and bool-logic on int64 and f64 operands (operand
/// kind inferred from parameter annotations and use contexts); direct calls
/// to IR functions or bound SDK externs (TR-015) with at most four
/// register/stack-class arguments; branches,
/// conditional branches, returns. Every register/slot lives in an 8-byte
/// stack home slot under a standard frame (push rbp; sub rsp, N with 32-byte
/// shadow space). Anything outside the subset â€” object/array allocation,
/// member access, method/new calls, string constants, excessive args,
/// unsupported operators â€” fails with <see cref="MachineCodeException"/>
/// naming the operation (TR-012-B) instead of emitting wrong code.
/// </summary>
public sealed class WindowsX64CodeGenerator
{
    /// <summary>Size of the trailing state blob: handler head, thrown value, microtask
    /// queue head/tail, call depth, draining flag, cached argv array, global
    /// environment pointer (TR-026/TR-036), arena base/offset/capacity/temp,
    /// nextTick queue head/tail, timer list head and next timer id (TR-045),
    /// promise registry head and initial-stack pointer (TR-048/TR-049),
    /// http listen/connection list heads (TR-054).</summary>
    public const int HandlerBlobSize = 192;

    private readonly SdkExternBinder _binder;
    private readonly bool _importExternCalls;
    private readonly bool _linuxMode;

    /// <param name="importExternCalls">
    /// False (default): extern calls go through the bound absolute pointer
    /// (in-process execution). True: extern calls emit <c>call [rip+disp32]</c>
    /// placeholders recorded in <see cref="MachineCodeImage.ExternCallSites"/>
    /// for PE import emission (TR-016).
    /// </param>
    /// <param name="linuxTarget">
    /// True: Linux ELF mode (TR-049) — extern calls go to per-API syscall
    /// thunks appended to the image; no host binder resolution happens.
    /// </param>
    public WindowsX64CodeGenerator(SdkExternBinder? binder = null, bool importExternCalls = false, bool linuxTarget = false)
    {
        _binder = binder ?? new SdkExternBinder();
        _importExternCalls = importExternCalls;
        _linuxMode = linuxTarget;
    }

    public MachineCodeImage Compile(IrModule module)
    {
        ArgumentNullException.ThrowIfNull(module);
        var returnTypes = module.Functions.ToDictionary(f => f.Name, f => f, StringComparer.Ordinal);
        var (externBindings, externImports) = _linuxMode
            ? (new Dictionary<string, IntPtr>(StringComparer.Ordinal), new Dictionary<string, SdkExternInfo>(StringComparer.Ordinal))
            : ResolveExterns(module, returnTypes);
        var externCallSites = new List<ExternCallSite>();
        var classLayouts = new Dictionary<string, AllocLayout>(StringComparer.Ordinal);
        var thisLayoutsByFunction = new Dictionary<string, AllocLayout>(StringComparer.Ordinal);
        foreach (IrFunction fn in module.Functions)
        {
            var localLayouts = new Dictionary<string, AllocLayout>(StringComparer.Ordinal);
            foreach (IrInstruction instr in fn.AllInstructions)
            {
                if (instr.Opcode == IrOpcode.AllocateObject && instr.Result is not null)
                {
                    var layout = new AllocLayout
                    {
                        IsArray = false,
                        Fields = instr.FieldNames,
                        Capacity = instr.FieldNames.Count,
                        ClassName = instr.ObjectTypeName,
                    };
                    localLayouts[instr.Result] = layout;
                    // Field-less allocations with a Name are prototype objects (TR-037),
                    // not instance layouts for $this seeding.
                    if (instr.ObjectTypeName is { } className && !classLayouts.ContainsKey(className)
                        && !(instr.Name is not null && instr.FieldNames.Count == 0))
                        classLayouts[className] = layout;
                }
                // Object-literal methods: the stored function value's $this is this allocation.
                // Field-less prototype allocations (TR-037) are excluded: their method
                // stores must not seed $this with the empty prototype layout. Closure
                // and constructor objects ({code,env} / {code,proto,env,tag}) are
                // excluded for the same reason.
                if (instr.Opcode == IrOpcode.StoreMember
                    && instr.Right is { Kind: IrOperandKind.FunctionReference, Name: { } methodName }
                    && instr.Left is { Kind: IrOperandKind.Register, Name: { } targetReg }
                    && localLayouts.TryGetValue(targetReg, out var methodLayout)
                    && methodLayout.Fields.Count > 0
                    && !methodLayout.Fields.SequenceEqual(["code", "env"])
                    && !methodLayout.Fields.SequenceEqual(["code", "env", "tag"])
                    && !methodLayout.Fields.SequenceEqual(["code", "proto", "env", "tag"]))
                    thisLayoutsByFunction[methodName] = methodLayout;
            }
        }
        // Blob 0 is reserved for the exception-handler head/exception slots and
        // is placed last in the image (TR-021); string blobs follow it logically.
        var blobs = new List<byte[]> { new byte[HandlerBlobSize] };
        var blobByValue = new Dictionary<string, int>(StringComparer.Ordinal);
        int InternString(string decoded)
        {
            if (blobByValue.TryGetValue(decoded, out int existing)) return existing;
            int index = blobs.Count;
            blobByValue[decoded] = index;
            blobs.Add(BuildStringBlob(decoded));
            return index;
        }

        // The microtask-drain epilogue is only emitted when the module can
        // queue microtasks; otherwise code shape and extern bindings are
        // exactly as before promises existed (TR-033).
        bool moduleUsesPromises = module.Functions
            .SelectMany(f => f.AllInstructions)
            .Any(i => i.Left is { Kind: IrOperandKind.FunctionReference, Name: { } n }
                && n.StartsWith("$promise", StringComparison.Ordinal)
                || i.Opcode == IrOpcode.Unary && i.Name == "await");
        // Timers/nextTick (TR-045) drive the event-loop drain at the epilogue.
        bool moduleUsesTimers = module.Functions
            .SelectMany(f => f.AllInstructions)
            .Any(i => i.Left is { Kind: IrOperandKind.FunctionReference, Name: "$nodeSetTimeout" or "$nodeSetInterval" or "$nodeClearTimeout" or "$nodeProcessNextTick" });
        // HTTP servers/clients (TR-054/TR-055) keep the epilogue alive on sockets.
        bool moduleUsesHttpServer = module.Functions
            .SelectMany(f => f.AllInstructions)
            .Any(i => i.Left is { Kind: IrOperandKind.FunctionReference, Name: "$nodeHttpCreateServer" or "$nodeHttpGet" or "$nodeHttpRequest" });
        // Canonical heap-environment field list (TR-036): every captured/global
        // slot name appearing in member accesses or env allocations, sorted.
        var envFieldSet = new SortedSet<string>(StringComparer.Ordinal);
        foreach (IrInstruction instruction in module.Functions.SelectMany(f => f.AllInstructions))
        {
            if (instruction.Opcode == IrOpcode.AllocateObject)
                foreach (string field in instruction.FieldNames)
                    if (field.Contains('@') || field.StartsWith("$delegate", StringComparison.Ordinal) || field == "$arrowThis") envFieldSet.Add(field);
            if (instruction.Opcode is IrOpcode.LoadMember or IrOpcode.StoreMember
                && instruction.Name is { } memberName
                && (memberName.Contains('@') || memberName.StartsWith("$delegate", StringComparison.Ordinal) || memberName == "$arrowThis"))
                envFieldSet.Add(memberName);
        }
        string[] envFields = envFieldSet.ToArray();
        // Class name -> heap slot holding its prototype object (TR-037), from
        // instance allocations that recorded the class cell slot in Name.
        var protoSlotByClass = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (IrInstruction instruction in module.Functions.SelectMany(f => f.AllInstructions))
            if (instruction.Opcode == IrOpcode.AllocateObject && instruction.Name is { } protoSlot
                && instruction.ObjectTypeName is { } className)
                protoSlotByClass[className] = protoSlot;
        // Cell value types by slot name, from parameter/declaration annotations
        // anywhere in the module (TR-036): lets nested functions load captured
        // variables with the right numeric class.
        var envValueTypes = new Dictionary<string, NumType>(StringComparer.Ordinal);
        foreach (IrFunction f in module.Functions)
        {
            foreach (IrParameter p in f.Parameters)
                if (p.Type is not null) envValueTypes[p.Slot] = TypeOfRuntime(p.Type);
            foreach (IrInstruction instruction in f.AllInstructions)
                if (instruction.Opcode == IrOpcode.DeclareVariable && instruction.Name is not null && instruction.Type is not null)
                    envValueTypes[instruction.Name] = TypeOfRuntime(instruction.Type);
        }
        var compiled = new List<(byte[] Bytes, List<(int PatchPos, string Target)> Calls, List<(int DispPos, int BlobIndex)> StringFixups)>();
        var offsets = new Dictionary<string, int>(StringComparer.Ordinal);
        int total = 0;
        // Two-phase layout harvest: analyse every function first so env-cell
        // value layouts (captured strings/arrays) are known when each function
        // seeds its cell layouts for emission.
        var envFieldLayouts = new Dictionary<string, AllocLayout>(StringComparer.Ordinal);
        var stringReturningFunctions = new HashSet<string>(StringComparer.Ordinal);
        // Per-function call signatures for identity dispatch at indirect call
        // sites (residual cleanup P1.2): filled after analysis from each
        // function's inferred slot types.
        var signatureByFunction = new Dictionary<string, (bool ExpectsThisParam, bool ExpectsThisAny, NumType[] Classes, bool ReturnsFloat)>(StringComparer.Ordinal);
        var compilers = module.Functions.Select(function => new FunctionCompiler(
            function, returnTypes, externBindings, _importExternCalls, _linuxMode, _binder, classLayouts,
            thisLayoutsByFunction, InternString, moduleUsesPromises || moduleUsesTimers || moduleUsesHttpServer, moduleUsesTimers || moduleUsesHttpServer, envFields, envValueTypes, protoSlotByClass,
            envFieldLayouts, stringReturningFunctions, signatureByFunction)).ToList();
        foreach (var analysing in compilers) analysing.AnalyseLayouts();
        for (int fi = 0; fi < compilers.Count; fi++)
        {
            IrFunction fn = module.Functions[fi];
            var classes = fn.Parameters
                .Select(p => compilers[fi].SlotTypesSnapshot.TryGetValue(p.Slot, out var t) ? t : TypeOfRuntime(p.Type))
                .ToArray();
            bool expectsThisParam = fn.Parameters.Count > 0 && fn.Parameters[0].Name == "$this";
            bool expectsThisAny = expectsThisParam
                || fn.AllInstructions.Any(i => i.Name == "$this"
                    && i.Opcode is IrOpcode.LoadVariable or IrOpcode.StoreVariable);
            signatureByFunction[fn.Name] = (expectsThisParam, expectsThisAny, classes,
                TypeOfRuntime(fn.ReturnType) == NumType.Float);
        }
        // String-returning functions (residual cleanup): annotated string
        // returns, or every return operand statically string-layout.
        for (int fi = 0; fi < compilers.Count; fi++)
        {
            var compiler = compilers[fi];
            var function = module.Functions[fi];
            if (function.ReturnType is PrimitiveRuntimeType { PrimitiveKind: PrimitiveKind.String })
            {
                stringReturningFunctions.Add(function.Name);
                continue;
            }
            var returns = function.AllInstructions.Where(i => i.Opcode == IrOpcode.Return).ToList();
            if (returns.Count == 0) continue;
            bool allString = returns.All(ret =>
            {
                if (ret.Left is not { } operand) return false;
                return operand.Kind switch
                {
                    IrOperandKind.Constant => operand.Constant?.Kind == IrConstantKind.String,
                    IrOperandKind.Register => operand.Name is { } reg
                        && compiler.RegLayoutsSnapshot.TryGetValue(reg, out var layout) && layout.IsString,
                    IrOperandKind.Variable => operand.Name is { } slot
                        && compiler.SlotLayoutsSnapshot.TryGetValue(slot, out var slotLayout) && slotLayout.IsString,
                    _ => false,
                };
            });
            if (allString) stringReturningFunctions.Add(function.Name);
            // Float-returning functions (P3.15): annotated float returns, or
            // every return operand statically float-typed.
            bool allFloat = returns.All(ret =>
            {
                if (ret.Left is not { } operand) return false;
                return operand.Kind switch
                {
                    IrOperandKind.Constant => operand.Constant is { Kind: IrConstantKind.Numeric, Number: { } n }
                        && n != Math.Truncate(n),
                    IrOperandKind.Register => operand.Name is { } reg
                        && compiler.RegTypesSnapshot.TryGetValue(reg, out var t) && t == NumType.Float,
                    IrOperandKind.Variable => operand.Name is { } slot
                        && compiler.SlotTypesSnapshot.TryGetValue(slot, out var st) && st == NumType.Float,
                    _ => false,
                };
            });
            if (allFloat && signatureByFunction.TryGetValue(function.Name, out var sig))
                signatureByFunction[function.Name] = (sig.ExpectsThisParam, sig.ExpectsThisAny, sig.Classes, true);
        }
        void HarvestLayout(string slot, AllocLayout layout)
        {
            if (!envFieldSet.Contains(slot)) return;
            if (!envFieldLayouts.TryGetValue(slot, out var existing)
                || (!existing.IsString && !existing.IsArray && existing.ClassName is null
                    && (layout.IsString || layout.IsArray || layout.ClassName is not null)))
                envFieldLayouts[slot] = layout;
        }
        void HarvestAll()
        {
            foreach (var analysing in compilers)
            {
                foreach (var (slot, layout) in analysing.SlotLayoutsSnapshot)
                    HarvestLayout(slot, layout);
                // Heap-cell stores: StoreMember "value" on a cell register carries
                // the declared variable's layout (post-transform IR shape).
                for (int fi = 0; fi < compilers.Count; fi++)
                {
                    var compiler = compilers[fi];
                    foreach (IrInstruction instruction in module.Functions[fi].AllInstructions)
                    {
                        if (instruction.Opcode == IrOpcode.StoreMember && instruction.Name == "value"
                            && instruction.Left is { Kind: IrOperandKind.Register, Name: { } cellReg }
                            && compiler.CellRegisters.TryGetValue(cellReg, out string? field)
                            && instruction.Right is { Name: { } valueReg }
                            && compiler.RegLayoutsSnapshot.TryGetValue(valueReg, out var valueLayout))
                            HarvestLayout(field, valueLayout);
                    }
                }
            }
        }
        HarvestAll();
        // Second round (residual cleanup): cell-value layouts harvested above
        // unlock multi-hop chains (cell -> element -> cell) during analysis;
        // re-analyse so those propagate, then harvest again.
        foreach (var analysing in compilers) analysing.AnalyseLayouts();
        HarvestAll();
        for (int fi = 0; fi < compilers.Count; fi++)
        {
            var compiler = compilers[fi];
            byte[] bytes = compiler.Compile(out var calls);
            offsets[module.Functions[fi].Name] = total;
            compiled.Add((bytes, calls, compiler.StringFixups));
            foreach (ExternCallSite site in compiler.ExternCallSites)
                externCallSites.Add(new ExternCallSite(site.ExternName, site.DispOffset + total));
            total += bytes.Length;
        }

        // Linux (TR-049): append per-API syscall thunks after the functions,
        // in first-use order, so rel32 binder calls resolve like functions.
        var thunkBlobs = new List<(string Name, byte[] Bytes)>();
        if (_linuxMode)
        {
            var seenThunks = new HashSet<string>(StringComparer.Ordinal);
            foreach (var (_, calls, _) in compiled)
                foreach ((_, string target) in calls)
                    if (target.StartsWith("$thunk$", StringComparison.Ordinal) && seenThunks.Add(target))
                    {
                        byte[] thunkBytes = LinuxThunks.Build(target["$thunk$".Length..]);
                        thunkBlobs.Add((target, thunkBytes));
                        offsets[target] = total;
                        total += thunkBytes.Length;
                    }
        }

        int blobBytesTotal = blobs.Sum(b => b.Length);
        var blob = new byte[total + blobBytesTotal];
        var blobOffsets = new int[blobs.Count];
        var handlerLeaDispOffsets = new List<int>();
        for (int i = 1, pos = total; i < blobs.Count; i++)
        {
            blobOffsets[i] = pos;
            blobs[i].CopyTo(blob, pos);
            pos += blobs[i].Length;
        }
        blobOffsets[0] = total + blobBytesTotal - blobs[0].Length;
        blobs[0].CopyTo(blob, blobOffsets[0]);
        int cursor = 0;
        foreach (var (bytes, calls, stringFixups) in compiled)
        {
            bytes.CopyTo(blob, cursor);
            foreach ((int patchPos, string target) in calls)
            {
                if (!offsets.TryGetValue(target, out int targetOffset))
                    throw new MachineCodeException($"Call target function '{target}' is not present in the module.");
                int absolutePatch = cursor + patchPos;
                int rel = targetOffset - (absolutePatch + 4);
                BinaryPrimitives.WriteInt32LittleEndian(blob.AsSpan(absolutePatch, 4), rel);
            }
            foreach ((int dispPos, int blobIndex) in stringFixups)
            {
                int absolutePatch = cursor + dispPos;
                int rel = blobOffsets[blobIndex] - (absolutePatch + 4);
                BinaryPrimitives.WriteInt32LittleEndian(blob.AsSpan(absolutePatch, 4), rel);
                if (blobIndex == 0) handlerLeaDispOffsets.Add(absolutePatch);
            }
            cursor += bytes.Length;
        }
        foreach ((_, byte[] thunkBytes) in thunkBlobs)
        {
            thunkBytes.CopyTo(blob, cursor);
            cursor += thunkBytes.Length;
        }
        // PE import completeness (TR-016): some binder calls are emitted by
        // runtime-dispatch fallbacks (e.g. stream-magic method-call blocks)
        // that the pre-scan cannot attribute to a feature flag, so any
        // emitted call site whose extern was not pre-bound gets catalogued
        // here instead of failing PE emission.
        if (_importExternCalls)
        {
            foreach (ExternCallSite site in externCallSites)
            {
                if (!externImports.ContainsKey(site.ExternName))
                {
                    externImports[site.ExternName] = _binder.GetExternInfo(site.ExternName);
                    externBindings[site.ExternName] = _binder.Resolve(site.ExternName);
                }
            }
        }
        return new MachineCodeImage(blob, offsets, externBindings, externImports, externCallSites,
            hasHandlerBlob: true, handlerLeaDispOffsets: handlerLeaDispOffsets);
    }

    /// <summary>Resolve every referenced extern not defined in the module to its
    /// native pointer via the binder (TR-015); unknown symbols fail here,
    /// naming the missing symbol, before any bytes are emitted for them.</summary>
    private (Dictionary<string, IntPtr> Bindings, Dictionary<string, SdkExternInfo> Imports) ResolveExterns(
        IrModule module, Dictionary<string, IrFunction> functionsByName)
    {
        var bindings = new Dictionary<string, IntPtr>(StringComparer.Ordinal);
        var imports = new Dictionary<string, SdkExternInfo>(StringComparer.Ordinal);
        void Bind(string name)
        {
            if (bindings.ContainsKey(name)) return;
            bindings[name] = _binder.Resolve(name);
            imports[name] = _binder.GetExternInfo(name);
        }
        // Valueâ†’string conversion reaches strtod/MultiByteToWideChar from IR
        // shapes (binary +, toString) flagged during the scan below.
        bool needsConversion = false;
        bool needsConsoleLog = false;
        bool needsFs = false;
        foreach (IrFunction function in module.Functions)
        foreach (IrInstruction instruction in function.AllInstructions)
        {
            if (instruction.Opcode is IrOpcode.AllocateObject or IrOpcode.AllocateArray)
                Bind("VirtualAlloc"); // EmitAllocate calls it inline (PE import sites, TR-021)
            if (instruction.Opcode == IrOpcode.Binary && instruction.Operator == TokenKind.Plus)
                needsConversion = true; // string concat conversion (TR-038)
            if (instruction.MethodName == "toString")
                needsConversion = true;
            if (instruction.Opcode != IrOpcode.Call || instruction.MethodName is not null || instruction.IsNew) continue;
            if (instruction.Left is not { Kind: IrOperandKind.FunctionReference, Name: { } target }) continue;
            if (functionsByName.ContainsKey(target)) continue;
            if (target is "$nodeConsoleLog" or "$nodeConsoleError" or "$nodeStdoutWrite" or "$nodeStderrWrite") { needsConsoleLog = true; continue; } // codegen-special-cased (TR-022/TR-046)
            if (target == "$protoOf" || target == "$protoSet") continue; // codegen-special-cased (TR-037/TR-040)
            if (target == "$nodePlatform") continue; // codegen-special-cased (TR-049-E)
            if (target.StartsWith("$nodeFs", StringComparison.Ordinal)) { needsFs = true; continue; } // codegen-special-cased (TR-023)
            if (target.StartsWith("$promise", StringComparison.Ordinal)) { Bind("VirtualAlloc"); Bind("ExitProcess"); Bind("GetStdHandle"); Bind("WideCharToMultiByte"); Bind("WriteFile"); continue; } // promise allocations (TR-033); unhandled-rejection diagnostics (TR-048)
            if (target == "$envGlobal") { Bind("VirtualAlloc"); continue; } // global environment cells (TR-036)
            if (target.StartsWith("$nodePath", StringComparison.Ordinal)) { Bind("VirtualAlloc"); continue; } // path result allocation (TR-024)
            if (target.StartsWith("$nodeBuffer", StringComparison.Ordinal)) { Bind("WideCharToMultiByte"); Bind("MultiByteToWideChar"); Bind("VirtualAlloc"); continue; } // Buffer conversions (TR-043)
            if (target == "$nodeObjectKeys") { Bind("VirtualAlloc"); continue; } // Object.keys enumeration (residual cleanup)
            if (target == "$nodeHttpCreateServer") { Bind("VirtualAlloc"); continue; } // http server objects (TR-054)
            if (target is "$nodeHttpGet" or "$nodeHttpRequest") { Bind("VirtualAlloc"); Bind("WideCharToMultiByte"); Bind("WSAStartup"); Bind("socket"); Bind("connect"); Bind("getaddrinfo"); Bind("freeaddrinfo"); Bind("send"); Bind("recv"); Bind("select"); Bind("closesocket"); continue; } // http client (TR-055)
            if (target is "$nodeStreamPipeStdout" or "$nodeStreamPipeStderr") { Bind("GetStdHandle"); Bind("WriteFile"); Bind("CreateFileW"); Bind("GetFileSizeEx"); Bind("ReadFile"); Bind("CloseHandle"); Bind("VirtualAlloc"); Bind("MultiByteToWideChar"); continue; } // stream pipe to stdio (P3.11)
            if (target is "$nodeSetTimeout" or "$nodeSetInterval" or "$nodeClearTimeout" or "$nodeProcessNextTick") { Bind("GetTickCount64"); Bind("Sleep"); Bind("VirtualAlloc"); Bind("ExitProcess"); Bind("GetStdHandle"); Bind("WideCharToMultiByte"); Bind("WriteFile"); continue; } // timers (TR-045)
            if (target == "$nodeToStringString")
            {
                Bind("MultiByteToWideChar"); Bind("VirtualAlloc"); Bind("strtod"); Bind("snprintf");
                continue;
            }
            if (target.StartsWith("$nodeProcess", StringComparison.Ordinal) || target.StartsWith("$nodeEnv", StringComparison.Ordinal))
            {
                Bind("GetCommandLineW"); Bind("CommandLineToArgvW"); Bind("GetEnvironmentVariableW");
                Bind("ExitProcess"); Bind("VirtualAlloc"); continue;
            }
            Bind(target);
        }
        if (needsConsoleLog)
        {
            // Inline console sequence calls these by name (PE IAT sites).
            Bind("GetStdHandle");
            Bind("WideCharToMultiByte");
            Bind("MultiByteToWideChar");
            Bind("WriteFile");
            Bind("VirtualAlloc");
            Bind("strtod");
            Bind("snprintf");
        }
        if (needsConversion)
        {
            Bind("strtod");
            Bind("MultiByteToWideChar");
            Bind("VirtualAlloc");
            Bind("snprintf");
        }
        if (needsFs)
        {
            // Inline fs sequences call these by name (PE IAT sites, TR-023).
            Bind("CreateFileW");
            Bind("ReadFile");
            Bind("WriteFile");
            Bind("CloseHandle");
            Bind("GetFileSizeEx");
            Bind("MultiByteToWideChar");
            Bind("WideCharToMultiByte");
            Bind("GetFileAttributesW");
            Bind("GetFileAttributesExW");
            Bind("FindFirstFileW");
            Bind("FindNextFileW");
            Bind("FindClose");
            Bind("CreateDirectoryW");
            Bind("DeleteFileW");
            Bind("RemoveDirectoryW");
            Bind("VirtualAlloc");
        }
        return (bindings, imports);
    }

    private enum NumType { Unknown, Int, Float, Bool }

    private static NumType TypeOfRuntime(RuntimeType? type) => type switch
    {
        PrimitiveRuntimeType { PrimitiveKind: PrimitiveKind.Number } => NumType.Float,
        PrimitiveRuntimeType { PrimitiveKind: PrimitiveKind.Boolean } => NumType.Bool,
        PrimitiveRuntimeType => NumType.Int,
        LiteralRuntimeType { Underlying.PrimitiveKind: PrimitiveKind.Number } => NumType.Float,
        LiteralRuntimeType { Underlying.PrimitiveKind: PrimitiveKind.Boolean } => NumType.Bool,
        _ => NumType.Unknown,
    };

    private sealed class AllocLayout
    {
        public required bool IsArray { get; init; }
        public required IReadOnlyList<string> Fields { get; init; }
        public required int Capacity { get; init; }
        public string? ClassName { get; init; }
        public bool IsString { get; init; }
        public Dictionary<string, NumType> FieldTypes { get; } = new(StringComparer.Ordinal);
        public Dictionary<string, AllocLayout> FieldLayouts { get; } = new(StringComparer.Ordinal);
        /// <summary>Observed array element class for spread conversion
        /// decisions (P1.3): Int elements convert to double bits for float
        /// params; Float/Mixed/Unknown elements pass through unchanged.</summary>
        public NumType ElementType { get; set; } = NumType.Unknown;
        public bool ElementTypeMixed { get; set; }
        /// <summary>Per-index element classes from literal stores, for
        /// heterogeneous literal arrays (P3.15).</summary>
        public Dictionary<int, NumType> ElementTypesByIndex { get; } = [];
    }

    /// <summary>Decode JS string escapes in raw inner literal text (TR-019).</summary>
    internal static string DecodeJsString(string raw)
    {
        var sb = new System.Text.StringBuilder(raw.Length);
        for (int i = 0; i < raw.Length; i++)
        {
            char c = raw[i];
            if (c != '\\') { sb.Append(c); continue; }
            if (++i >= raw.Length) break;
            char e = raw[i];
            switch (e)
            {
                case 'n': sb.Append('\n'); break;
                case 'r': sb.Append('\r'); break;
                case 't': sb.Append('\t'); break;
                case 'b': sb.Append('\b'); break;
                case 'f': sb.Append('\f'); break;
                case 'v': sb.Append('\v'); break;
                case '0': sb.Append('\0'); break;
                case 'x':
                    if (i + 2 < raw.Length && Uri.IsHexDigit(raw[i + 1]) && Uri.IsHexDigit(raw[i + 2]))
                    {
                        sb.Append((char)(Uri.FromHex(raw[i + 1]) * 16 + Uri.FromHex(raw[i + 2])));
                        i += 2;
                    }
                    else sb.Append('x');
                    break;
                case 'u':
                    if (i + 1 < raw.Length && raw[i + 1] == '{')
                    {
                        int end = raw.IndexOf('}', i + 2);
                        if (end > i + 2 && int.TryParse(raw.AsSpan(i + 2, end - i - 2), System.Globalization.NumberStyles.HexNumber, null, out int cp)
                            && char.ConvertFromUtf32(cp) is { } pair)
                        {
                            sb.Append(pair);
                            i = end;
                        }
                        else sb.Append('u');
                    }
                    else if (i + 4 < raw.Length + 1 && i + 4 <= raw.Length - 1 + 1 && i + 5 <= raw.Length
                        && Uri.IsHexDigit(raw[i + 1]) && Uri.IsHexDigit(raw[i + 2]) && Uri.IsHexDigit(raw[i + 3]) && Uri.IsHexDigit(raw[i + 4]))
                    {
                        int cp = 0;
                        for (int k = 1; k <= 4; k++) cp = cp * 16 + Uri.FromHex(raw[i + k]);
                        sb.Append((char)cp);
                        i += 4;
                    }
                    else sb.Append('u');
                    break;
                case '\n': break; // line continuation
                case '\r':
                    if (i + 1 < raw.Length && raw[i + 1] == '\n') i++;
                    break;
                case '\u2028':
                case '\u2029':
                    break;
                default:
                    sb.Append(e);
                    break;
            }
        }
        return sb.ToString();
    }

    /// <summary>String blob layout: [0]=char length, [8]=byte length, then UTF-16LE data + null (TR-019).</summary>
    private static byte[] BuildStringBlob(string decoded)
    {
        byte[] data = System.Text.Encoding.Unicode.GetBytes(decoded);
        byte[] blob = new byte[16 + data.Length + 2];
        BinaryPrimitives.WriteInt64LittleEndian(blob.AsSpan(0, 8), decoded.Length);
        BinaryPrimitives.WriteInt64LittleEndian(blob.AsSpan(8, 8), data.Length);
        data.CopyTo(blob, 16);
        return blob;
    }

    private sealed class FunctionCompiler(
        IrFunction function,
        Dictionary<string, IrFunction> functionsByName,
        Dictionary<string, IntPtr> externBindings,
        bool importExternCalls,
        bool linuxMode,
        SdkExternBinder binder,
        Dictionary<string, AllocLayout> classLayouts,
        Dictionary<string, AllocLayout> thisLayoutsByFunction,
        Func<string, int> internStringBlob,
        bool emitMicrotaskDrain,
        bool emitEventLoop,
        IReadOnlyList<string> envFields,
        IReadOnlyDictionary<string, NumType> envValueTypes,
        IReadOnlyDictionary<string, string> protoSlotByClass,
        IReadOnlyDictionary<string, AllocLayout> envFieldLayouts,
        HashSet<string> stringReturningFunctions,
        IReadOnlyDictionary<string, (bool ExpectsThisParam, bool ExpectsThisAny, NumType[] Classes, bool ReturnsFloat)> signatureByFunction)
    {
        public List<ExternCallSite> ExternCallSites { get; } = [];

        /// <summary>Standalone-executable behavior (PE imports or Linux ELF):
        /// process-exit paths are taken, unlike in-process hosting.</summary>
        private bool StandaloneExecutable => importExternCalls || linuxMode;

        public IReadOnlyDictionary<string, AllocLayout> SlotLayoutsSnapshot => _slotLayouts;

        public IReadOnlyDictionary<string, NumType> SlotTypesSnapshot => _slotTypes;

        public IReadOnlyDictionary<string, NumType> RegTypesSnapshot => _regTypes;

        public IReadOnlyDictionary<string, AllocLayout> RegLayoutsSnapshot => _regLayouts;

        /// <summary>Register â†’ env field for LoadMember cell loads (post heap
        /// transform), used to harvest cell value layouts from stores.</summary>
        public Dictionary<string, string> CellRegisters { get; } = new(StringComparer.Ordinal);

        /// <summary>Pre-emission analysis pass: slot allocation and type/layout
        /// inference only, so the module-level harvest can seed env-cell layouts.</summary>
        public void AnalyseLayouts()
        {
            _regLayouts.Clear();
            _regTypes.Clear();
            _slotLayouts.Clear();
            AllocateSlots();
            ScanLoadVariableSources();
            SeedThisLayout();
            InferTypes();
            CellRegisters.Clear();
            foreach (IrInstruction instruction in function.AllInstructions)
            {
                if (instruction.Opcode == IrOpcode.LoadMember && instruction.Result is not null
                    && instruction.Name is { } fieldName
                    && (fieldName.Contains('@') || fieldName.StartsWith("$delegate", StringComparison.Ordinal)))
                    CellRegisters[instruction.Result] = fieldName;
            }
        }

        public List<(int DispPos, int BlobIndex)> StringFixups { get; } = [];

        private readonly Dictionary<string, AllocLayout> _regLayouts = new(StringComparer.Ordinal);
        private readonly Dictionary<string, AllocLayout> _slotLayouts = new(StringComparer.Ordinal);
        private const int Rax = 0, Rcx = 1, Rdx = 2, Rbx = 3, Rsp = 4, Rbp = 5, Rsi = 6, Rdi = 7, R8 = 8, R9 = 9, R10 = 10, R11 = 11, R12 = 12, R13 = 13, R14 = 14, R15 = 15;

        private readonly List<byte> _code = [];
        private readonly Dictionary<string, int> _slotOffsets = new(StringComparer.Ordinal);
        private readonly Dictionary<string, NumType> _regTypes = new(StringComparer.Ordinal);
        private readonly Dictionary<string, IrConstantKind> _regConstantKinds = new(StringComparer.Ordinal);
        private readonly Dictionary<string, NumType> _slotTypes = new(StringComparer.Ordinal);

        // (String-returning functions are supplied via the constructor:
        // call results to them get a static string layout so binary + and
        // conversions take the static string paths â€” residual cleanup.)
        private readonly Dictionary<string, int> _blockOffsets = new(StringComparer.Ordinal);
        private readonly List<(int PatchPos, string Label)> _blockFixups = [];
        private readonly List<(int PatchPos, string Target)> _callFixups = [];
        private int _frameSize;

        public byte[] Compile(out List<(int PatchPos, string Target)> calls)
        {
            AllocateSlots();
            ScanLoadVariableSources();
            SeedThisLayout();
            InferTypes();
            EmitPrologue();
            EmitParameterStores();
            foreach (IrBasicBlock block in function.Blocks)
            {
                _blockOffsets[block.Label] = _code.Count;
                foreach (IrInstruction instruction in block.Instructions)
                    EmitInstruction(instruction);
            }
            PatchBlockFixups();
            calls = _callFixups;
            return _code.ToArray();
        }

        // Receiver provenance (TR-039): array growth reallocates, so the new
        // pointer must be written back to the storage the receiver was loaded
        // from â€” a plain variable slot, or an env cell field in heap-env mode
        // (LoadVariable $envSelf â†’ LoadMember field â†’ LoadMember "value").
        private readonly Dictionary<string, string> _regVarSources = new(StringComparer.Ordinal);
        private readonly Dictionary<string, string> _regCellSources = new(StringComparer.Ordinal);

        private void ScanLoadVariableSources()
        {
            var envSelfRegs = new HashSet<string>(StringComparer.Ordinal);
            var cellRegs = new Dictionary<string, string>(StringComparer.Ordinal);
            foreach (IrInstruction instruction in function.AllInstructions)
            {
                if (instruction.Opcode == IrOpcode.LoadVariable && instruction.Result is not null
                    && instruction.Name == "$envSelf")
                    envSelfRegs.Add(instruction.Result);
                else if (instruction.Opcode == IrOpcode.LoadMember && instruction.Result is not null
                    && instruction.Name is not null
                    && instruction.Left is { Kind: IrOperandKind.Register, Name: { } leftReg }
                    && envSelfRegs.Contains(leftReg))
                    cellRegs[instruction.Result] = instruction.Name;
            }
            foreach (IrInstruction instruction in function.AllInstructions)
            {
                if (instruction.Opcode == IrOpcode.LoadVariable && instruction.Result is not null
                    && instruction.Name is not null && instruction.Name != "$envSelf")
                    _regVarSources[instruction.Result] = instruction.Name;
                else if (instruction.Opcode == IrOpcode.LoadMember && instruction.Result is not null
                    && instruction.Name == "value"
                    && instruction.Left is { Kind: IrOperandKind.Register, Name: { } cellReg }
                    && cellRegs.TryGetValue(cellReg, out string? fieldName))
                    _regCellSources[instruction.Result] = fieldName;
            }
        }

        // ---------- frame / slots ----------

        /// <summary>Bind the $this slot to the owning class layout in methods/constructors (TR-018).</summary>
        private void SeedThisLayout()
        {
            // Every env object shares the canonical field list (TR-036).
            if (envFields.Count > 0)
                _slotLayouts["$envSelf"] = new AllocLayout
                {
                    IsArray = false, Fields = envFields, Capacity = envFields.Count,
                };
            // `string`-annotated parameters carry the runtime string layout (TR-023):
            // length is only known at runtime, hence the unbounded capacity.
            foreach (IrParameter parameter in function.Parameters)
            {
                if (parameter.Type is PrimitiveRuntimeType { PrimitiveKind: PrimitiveKind.String })
                    _slotLayouts[parameter.Slot] = new AllocLayout
                    {
                        IsArray = false, Fields = [], Capacity = int.MaxValue, IsString = true,
                    };
                else if (parameter.Type is ArrayRuntimeType { ElementType: PrimitiveRuntimeType { PrimitiveKind: PrimitiveKind.String } })
                    _slotLayouts[parameter.Slot] = new AllocLayout
                    {
                        IsArray = true, Fields = [], Capacity = int.MaxValue, ClassName = "$ArrayOfString",
                    };
            }
            if (thisLayoutsByFunction.TryGetValue(function.Name, out var ownLayout))
            {
                _slotLayouts["$this"] = ownLayout;
                return;
            }
            string? className = function.Name.Contains('.')
                ? function.Name[..function.Name.IndexOf('.')]
                : function.Name;
            if (className is not null && classLayouts.TryGetValue(className, out var layout))
                _slotLayouts["$this"] = layout;
        }

        private void EmitLeaFunction(int reg, string target)
        {
            Emit(Rex(w: true, r: reg >= 8), 0x8D, ModRm(0, reg, 5)); // lea reg, [rip + disp32]
            _callFixups.Add((_code.Count, target));
            EmitInt32(0);
        }

        private void EmitLeaString(int reg, int blobIndex)
        {
            Emit(Rex(w: true, r: reg >= 8), 0x8D, ModRm(0, reg, 5)); // lea reg, [rip + disp32] -> string blob
            StringFixups.Add((_code.Count, blobIndex));
            EmitInt32(0);
        }

        private void AllocateSlots()
        {
            var names = new List<string>();
            void Add(string? name)
            {
                if (name is not null && !names.Contains(name)) names.Add(name);
            }
            foreach (IrParameter parameter in function.Parameters) Add(parameter.Slot);
        Add("$concatL");
        Add("$concatR");
        Add("$utf8Buf");
        Add("$utf8Len");
        Add("$fsErr");
        Add("$fsHandle");
        Add("$fsSize");
        Add("$promPtr");
        Add("$promValue");
        Add("$promState");
        Add("$promParent");
        Add("$promHandler");
        Add("$promTask");
        Add("$promCur");
        Add("$promNext");
        Add("$mtRetVal");
        Add("$mtTask");
        Add("$mtPromise");
        Add("$mtHandler");
        Add("$mtChild");
        Add("$mtCb");
        Add("$mtCbResult");
        Add("$mtKind");
        Add("$mtState");
        Add("$mtValue");
        Add("$mtThrew");
        Add("$mtRec");
        Add("$mtRec#addr");
        Add("$mtRec#rbp");
        Add("$mtRec#rsp");
        Add("$mtRec#exc");
        Add("$mtRec#depth");
        Add("$mtExc");
        Add("$pathSeg");
        Add("$pathSegLen");
        Add("$pathStart");
        Add("$pathEnd");
        Add("$pathIdx");
        Add("$pathEff");
        Add("$pathTotal");
        Add("$pathWritten");
        Add("$pathBase");
        Add("$pathDst");
        Add("$pathFound");
        Add("$pathSepPos");
        Add("$argvCount");
        Add("$argvWide");
        Add("$argvIndex");
        Add("$argvStr");
        Add("$allState");
        Add("$allResults");
        Add("$allIndex");
        Add("$allElem");
        Add("$dynObj");
        Add("$dynKey");
        Add("$dynNode");
        Add("$dynValue");
        Add("$strArg");
        Add("$strNum");
        Add("$strNum2");
        Add("$strBits");
        Add("$strSearchLen");
        Add("$strRepl");
        Add("$strJ");
        Add("$arrObj");
        Add("$arrIdx");
        Add("$arrAcc");
        Add("$arrRes");
        Add("$arrElem");
        Add("$arrTmp");
        Add("$arrTmp2");
        Add("$arrNew");
        Add("$arrLen");
        Add("$arrGrowCap");
        Add("$arrGrowLen");
        // Spread-call scratch (residual cleanup): 64 value slots + 64 class flags.
        for (int i = 0; i < 64; i++) Add("$spread" + i);
        for (int i = 0; i < 64; i++) Add("$spreadF" + i);
        Add("$spreadCount");
        Add("$spreadIdx");
        Add("$spreadPos");
        Add("$spreadIntCls");
        Add("$spreadFloatCls");
            foreach (IrInstruction instruction in function.AllInstructions)
            {
                Add(instruction.Result);
                AddOperandName(names, instruction.Left);
                AddOperandName(names, instruction.Right);
                foreach (IrArgument argument in instruction.Arguments) AddOperandName(names, argument.Operand);
                if (instruction.Opcode is IrOpcode.LoadVariable or IrOpcode.StoreVariable or IrOpcode.DeclareVariable)
                    Add(instruction.Name);
                if (instruction.Opcode is IrOpcode.PushExceptionHandler or IrOpcode.PopExceptionHandler && instruction.Name is not null)
                {
                    Add(instruction.Name);
                    Add(instruction.Name + "#addr");
                    Add(instruction.Name + "#rbp");
                    Add(instruction.Name + "#rsp");
                    Add(instruction.Name + "#exc");
                    Add(instruction.Name + "#depth");
                }
            }
            for (int i = 0; i < names.Count; i++)
                _slotOffsets[names[i]] = 32 + i * 8;
            _frameSize = Align16(32 + names.Count * 8);
            foreach (IrParameter parameter in function.Parameters)
                _slotTypes[parameter.Slot] = parameter.Type is null ? NumType.Int : TypeOfRuntime(parameter.Type);
        }

        private static void AddOperandName(List<string> names, IrOperand? operand)
        {
            if (operand is { Kind: IrOperandKind.Register or IrOperandKind.Variable, Name: { } name }
                && !names.Contains(name))
                names.Add(name);
        }

        private static int Align16(int value) => (value + 15) / 16 * 16;

        private int SlotOffset(string name) =>
            _slotOffsets.TryGetValue(name, out int offset)
                ? offset
                : throw Unsupported($"slot '{name}'", null);

        private static NumType TypeOfRuntime(RuntimeType? type) => type switch
        {
            PrimitiveRuntimeType { PrimitiveKind: PrimitiveKind.Number } => NumType.Float,
            PrimitiveRuntimeType { PrimitiveKind: PrimitiveKind.Boolean } => NumType.Bool,
            // String-typed values carry no numeric class: conversions and
            // binary + dispatch on runtime shape for them (residual cleanup).
            PrimitiveRuntimeType { PrimitiveKind: PrimitiveKind.String } => NumType.Unknown,
            PrimitiveRuntimeType => NumType.Int,
            LiteralRuntimeType { Underlying.PrimitiveKind: PrimitiveKind.Number } => NumType.Float,
            LiteralRuntimeType { Underlying.PrimitiveKind: PrimitiveKind.Boolean } => NumType.Bool,
            _ => NumType.Unknown,
        };

        // ---------- typing pre-pass ----------

        private NumType OperandType(IrOperand? operand) => operand switch
        {
            { Kind: IrOperandKind.Register, Name: { } name } => _regTypes.GetValueOrDefault(name),
            { Kind: IrOperandKind.Variable, Name: { } name } => _slotTypes.GetValueOrDefault(name),
            { Kind: IrOperandKind.Constant, Constant: { Kind: IrConstantKind.Boolean } } => NumType.Bool,
            _ => NumType.Unknown,
        };

        private AllocLayout? OperandLayout(IrOperand? operand) => operand switch
        {
            { Kind: IrOperandKind.Register, Name: { } name } => _regLayouts.GetValueOrDefault(name),
            { Kind: IrOperandKind.Variable, Name: { } name } => _slotLayouts.GetValueOrDefault(name),
            _ => null,
        };

        private void InferTypes()
        {
            bool returnIsFloat = TypeOfRuntime(function.ReturnType) == NumType.Float;
            // Function-value provenance for indirect-call result typing
            // (P3.15): register/slot -> candidate IR function names.
            var regFnCandidates = new Dictionary<string, HashSet<string>>(StringComparer.Ordinal);
            var slotFnCandidates = new Dictionary<string, HashSet<string>>(StringComparer.Ordinal);
            var objFieldCandidates = new Dictionary<string, HashSet<string>>(StringComparer.Ordinal);
            var regConstInts = new Dictionary<string, int>(StringComparer.Ordinal);
            HashSet<string>? CandidatesOf(IrOperand? operand) => operand switch
            {
                { Kind: IrOperandKind.FunctionReference, Name: { } fn } => [fn],
                { Kind: IrOperandKind.Register, Name: { } rn } => regFnCandidates.TryGetValue(rn, out var rc) ? new HashSet<string>(rc, StringComparer.Ordinal) : null,
                { Kind: IrOperandKind.Variable, Name: { } sn } => slotFnCandidates.TryGetValue(sn, out var sc) ? new HashSet<string>(sc, StringComparer.Ordinal) : null,
                _ => null,
            };
            for (int round = 0; round < 6; round++)
            {
                // Float demand: registers used where a float is required (other
                // operand float-typed, float return, store into a float slot).
                // Demand propagates register â†’ slot (via LoadVariable) â†’ stored
                // constant register across rounds.
                var floatDemanded = new HashSet<string>(StringComparer.Ordinal);
                foreach (IrInstruction instruction in function.AllInstructions)
                {
                    if (instruction.Opcode == IrOpcode.Return && returnIsFloat
                        && instruction.Left is { Name: { } rn, Kind: IrOperandKind.Register })
                        floatDemanded.Add(rn);
                    if (instruction.Opcode == IrOpcode.Binary
                        && !(instruction.Operator == TokenKind.Plus
                            && instruction.Left is { } demandLeft && instruction.Right is { } demandRight
                            && (IsStringOperand(demandLeft) || IsStringOperand(demandRight))))
                    {
                        // String concatenation converts rather than arithmetizes (TR-038):
                        // a float-typed other operand must not demand the string side.
                        if (OperandType(instruction.Left) == NumType.Float
                            && instruction.Right is { Name: { } rn2, Kind: IrOperandKind.Register })
                            floatDemanded.Add(rn2);
                        if (OperandType(instruction.Right) == NumType.Float
                            && instruction.Left is { Name: { } ln, Kind: IrOperandKind.Register })
                            floatDemanded.Add(ln);
                    }
                    if (instruction.Opcode == IrOpcode.StoreVariable && instruction.Name is not null
                        && _slotTypes.GetValueOrDefault(instruction.Name) == NumType.Float
                        && instruction.Left is { Name: { } sn, Kind: IrOperandKind.Register })
                        floatDemanded.Add(sn);
                    if (instruction.Opcode == IrOpcode.Call
                        && instruction.Left is { Kind: IrOperandKind.FunctionReference, Name: { } calleeName }
                        && functionsByName.TryGetValue(calleeName, out var callee))
                    {
                        for (int i = 0; i < Math.Min(instruction.Arguments.Count, callee.Parameters.Count); i++)
                        {
                            // Spread sources are arrays/strings, never float
                            // arguments: demanding float for them corrupts the
                            // source pointer (residual cleanup).
                            if (!instruction.Arguments[i].IsSpread
                                && TypeOfRuntime(callee.Parameters[i].Type) == NumType.Float
                                && instruction.Arguments[i].Operand is { Name: { } an, Kind: IrOperandKind.Register })
                                floatDemanded.Add(an);
                        }
                    }
                }

                foreach (IrInstruction instruction in function.AllInstructions)
                {
                    switch (instruction.Opcode)
                    {
                        case IrOpcode.Constant when instruction.Result is not null:
                            if (instruction.Constant is not null)
                                _regConstantKinds[instruction.Result] = instruction.Constant.Kind;
                            if (instruction.Constant is { Kind: IrConstantKind.Numeric, Number: { } cnum }
                                && cnum == Math.Truncate(cnum) && cnum >= 0 && cnum <= int.MaxValue)
                                regConstInts[instruction.Result] = (int)cnum;
                            if (instruction.Constant?.Kind == IrConstantKind.String)
                                _regLayouts[instruction.Result] = new AllocLayout
                                {
                                    IsArray = false,
                                    Fields = [],
                                    Capacity = DecodeJsString(instruction.Constant.StringValue ?? "").Length,
                                    IsString = true,
                                };
                            bool nonIntegral = instruction.Constant is { Kind: IrConstantKind.Numeric, Number: { } n }
                                && n != Math.Truncate(n);
                            bool intOverflow = instruction.Constant is { Kind: IrConstantKind.Numeric, Number: { } n2 }
                                && Math.Abs(n2) >= 9223372036854775808.0;
                            if (instruction.Constant?.Kind == IrConstantKind.Boolean)
                                _regTypes[instruction.Result] = NumType.Bool;
                            else if (nonIntegral || intOverflow || floatDemanded.Contains(instruction.Result))
                                _regTypes[instruction.Result] = NumType.Float;
                            else if (!_regTypes.ContainsKey(instruction.Result))
                                _regTypes[instruction.Result] = NumType.Unknown;
                            break;
                        case IrOpcode.DeclareVariable when instruction.Name is not null && instruction.Type is not null:
                            _slotTypes[instruction.Name] = TypeOfRuntime(instruction.Type);
                            break;
                        case IrOpcode.LoadVariable when instruction.Result is not null && instruction.Name is not null:
                            if (floatDemanded.Contains(instruction.Result))
                                _slotTypes[instruction.Name] = NumType.Float;
                            if (_slotTypes.TryGetValue(instruction.Name, out var slotType) && slotType != NumType.Unknown)
                                _regTypes[instruction.Result] = slotType;
                            if (_slotLayouts.TryGetValue(instruction.Name, out var loadedLayout))
                                _regLayouts[instruction.Result] = loadedLayout;
                            if (slotFnCandidates.TryGetValue(instruction.Name, out var loadCands))
                                regFnCandidates[instruction.Result] = new HashSet<string>(loadCands, StringComparer.Ordinal);
                            break;
                        case IrOpcode.StoreVariable when instruction.Name is not null:
                            NumType valueType = OperandType(instruction.Left);
                            if (valueType != NumType.Unknown && _slotTypes.GetValueOrDefault(instruction.Name) == NumType.Unknown)
                                _slotTypes[instruction.Name] = valueType;
                            if (OperandLayout(instruction.Left) is { } storedLayout)
                                _slotLayouts[instruction.Name] = storedLayout;
                            if (CandidatesOf(instruction.Left) is { } storeCands)
                                slotFnCandidates[instruction.Name] = storeCands;
                            break;
                        case IrOpcode.AllocateObject when instruction.Result is not null:
                            _regLayouts[instruction.Result] = new AllocLayout
                            {
                                IsArray = false,
                                Fields = instruction.FieldNames,
                                Capacity = instruction.FieldNames.Count,
                                ClassName = instruction.ObjectTypeName,
                            };
                            _regTypes[instruction.Result] = NumType.Int;
                            break;
                        case IrOpcode.AllocateArray when instruction.Result is not null:
                            _regLayouts[instruction.Result] = new AllocLayout
                            {
                                IsArray = true,
                                Fields = [],
                                Capacity = Math.Max(64, instruction.ElementCount + 16),
                            };
                            _regTypes[instruction.Result] = NumType.Int;
                            break;
                        case IrOpcode.StoreIndex when instruction.Left is not null && instruction.Arguments.Count > 0:
                            // Track observed element class for spread conversion (P1.3).
                            if (OperandLayout(instruction.Left.Value) is { IsArray: true } elemArrLayout)
                            {
                                IrOperand elem = instruction.Arguments[0].Operand;
                                // Integral constants stay Unknown-typed; only
                                // float-typed registers count as Float here.
                                NumType elemType = OperandLayout(elem) is { IsString: true } ? NumType.Unknown
                                    : IsFloatOperand(elem) ? NumType.Float
                                    : NumType.Int;
                                if (elemType != NumType.Unknown)
                                {
                                    if (elemArrLayout.ElementType == NumType.Unknown && !elemArrLayout.ElementTypeMixed)
                                        elemArrLayout.ElementType = elemType;
                                    else if (elemArrLayout.ElementType != elemType)
                                        elemArrLayout.ElementTypeMixed = true;
                                    int? elemIndex = null;
                                    if (instruction.Right is { } rightOp)
                                    {
                                        if (TryStaticIndex(rightOp, out int staticElemIndex)) elemIndex = staticElemIndex;
                                        else if (rightOp is { Kind: IrOperandKind.Register, Name: { } elemReg }
                                            && regConstInts.TryGetValue(elemReg, out int regElemIndex)) elemIndex = regElemIndex;
                                    }
                                    if (elemIndex is { } ei)
                                        elemArrLayout.ElementTypesByIndex[ei] = elemType;
                                }
                            }
                            break;
                        case IrOpcode.StoreMember when instruction.Left is not null && instruction.Name is not null:
                            if (OperandLayout(instruction.Left) is { } memberLayout)
                            {
                                NumType memberValueType = OperandType(instruction.Right);
                                if (memberValueType != NumType.Unknown)
                                    memberLayout.FieldTypes[instruction.Name] = memberValueType;
                                if (OperandLayout(instruction.Right) is { } memberValueLayout)
                                    memberLayout.FieldLayouts[instruction.Name] = memberValueLayout;
                            }
                            if (instruction.Name == "code" && instruction.Right is { Kind: IrOperandKind.FunctionReference, Name: { } codeFn }
                                && instruction.Left.Value is { Kind: IrOperandKind.Register, Name: { } codeReg })
                                regFnCandidates[codeReg] = [codeFn];
                            if (instruction.Left.Value is { Kind: IrOperandKind.Register, Name: { } fieldObjReg }
                                && CandidatesOf(instruction.Right) is { } fieldCands)
                                objFieldCandidates[fieldObjReg + "|" + instruction.Name] = fieldCands;
                            if (instruction.Name == "value" && instruction.Left.Value is { Kind: IrOperandKind.Register, Name: { } vCellReg }
                                && CellRegisters.TryGetValue(vCellReg, out string? vField)
                                && CandidatesOf(instruction.Right) is { } vCands)
                                slotFnCandidates[vField] = vCands;
                            break;
                        case IrOpcode.LoadIndex when instruction.Result is not null && instruction.Left is not null:
                            // argv / string-array elements are runtime strings (TR-026/TR-035).
                            if (OperandLayout(instruction.Left) is { ClassName: "$ArgvArray" or "$ArrayOfString" })
                                _regLayouts[instruction.Result] = new AllocLayout
                                {
                                    IsArray = false, Fields = [], Capacity = int.MaxValue, IsString = true,
                                };
                            break;
                        case IrOpcode.LoadMember when instruction.Result is not null && instruction.Name is not null:
                            if (OperandLayout(instruction.Left) is { } loadLayout
                                && loadLayout.FieldTypes.TryGetValue(instruction.Name, out var fieldType))
                                _regTypes[instruction.Result] = fieldType;
                            if (OperandLayout(instruction.Left) is { } fieldLoadLayout
                                && fieldLoadLayout.FieldLayouts.TryGetValue(instruction.Name, out var fieldLayout))
                                _regLayouts[instruction.Result] = fieldLayout;
                            if (OperandLayout(instruction.Left) is { IsString: true } && instruction.Name == "length")
                                _regTypes[instruction.Result] = NumType.Int;
                            if (OperandLayout(instruction.Left) is { IsArray: true } && instruction.Name == "length")
                                _regTypes[instruction.Result] = NumType.Int;
                            // Unknown receivers: .length falls back to header[0]
                            // at runtime (dyn-load miss path), so type it Int —
                            // otherwise large lengths shape-check as pointers (P3.11).
                            if (OperandLayout(instruction.Left) is null && instruction.Name == "length")
                                _regTypes[instruction.Result] = NumType.Int;
                            // Env field loads yield cells {value} (TR-036).
                            if (envFields.Contains(instruction.Name))
                            {
                                var cellLayout = new AllocLayout
                                {
                                    IsArray = false, Fields = ["value"], Capacity = 1,
                                };
                                if (envValueTypes.TryGetValue(instruction.Name, out var cellValueType))
                                    cellLayout.FieldTypes["value"] = cellValueType;
                                if (envFieldLayouts.TryGetValue(instruction.Name, out var cellValueLayout))
                                    cellLayout.FieldLayouts["value"] = cellValueLayout;
                                _regLayouts[instruction.Result] = cellLayout;
                            }
                            if (instruction.Name == "value" && instruction.Left is { Kind: IrOperandKind.Register, Name: { } cellReg2 }
                                && CellRegisters.TryGetValue(cellReg2, out string? cellField2)
                                && slotFnCandidates.TryGetValue(cellField2, out var cellCands))
                                regFnCandidates[instruction.Result] = new HashSet<string>(cellCands, StringComparer.Ordinal);
                            if (instruction.Left is { Kind: IrOperandKind.Register, Name: { } fieldSrcReg }
                                && objFieldCandidates.TryGetValue(fieldSrcReg + "|" + instruction.Name, out var fieldCands2))
                                regFnCandidates[instruction.Result] = new HashSet<string>(fieldCands2, StringComparer.Ordinal);
                            break;
                        case IrOpcode.Binary when instruction.Result is not null && instruction.Operator is { } binOp:
                            _regTypes[instruction.Result] = IsComparison(binOp) ? NumType.Bool : BinaryResultType(instruction);
                            // String concatenation yields a runtime string (TR-033 tests rely on this).
                            // With one string side the other converts (TR-038): length unknown.
                            if (binOp == TokenKind.Plus
                                && OperandLayout(instruction.Left) is { IsString: true } leftString
                                && OperandLayout(instruction.Right) is { IsString: true } rightString)
                            {
                                long total = (long)leftString.Capacity + rightString.Capacity;
                                _regLayouts[instruction.Result] = new AllocLayout
                                {
                                    IsArray = false, Fields = [],
                                    Capacity = total > int.MaxValue ? int.MaxValue : (int)total,
                                    IsString = true,
                                };
                            }
                            else if (binOp == TokenKind.Plus
                                && (IsStringOperand(instruction.Left!.Value) || IsStringOperand(instruction.Right!.Value)))
                            {
                                _regLayouts[instruction.Result] = new AllocLayout
                                {
                                    IsArray = false, Fields = [], Capacity = int.MaxValue, IsString = true,
                                };
                            }
                            break;
                        case IrOpcode.Unary when instruction.Result is not null && instruction.Name == "length" && instruction.Left is not null:
                            _regTypes[instruction.Result] = NumType.Int;
                            break;
                        case IrOpcode.Unary when instruction.Result is not null && instruction.Name == "element" && instruction.Left is not null:
                            // For-of element (TR-039): string iteration yields 1-char strings.
                            if (OperandLayout(instruction.Left) is { IsString: true } or { ClassName: "$ArrayOfString" or "$ArgvArray" })
                                _regLayouts[instruction.Result] = new AllocLayout
                                {
                                    IsArray = false, Fields = [], Capacity = int.MaxValue, IsString = true,
                                };
                            break;
                        case IrOpcode.Unary when instruction.Result is not null && instruction.Name == "await" && instruction.Left is not null:
                            // Await unwraps the promise value type (TR-034).
                            _regTypes[instruction.Result] = floatDemanded.Contains(instruction.Result)
                                ? NumType.Float
                                : OperandType(instruction.Left);
                            if (OperandLayout(instruction.Left) is { } awaitedLayout)
                            {
                                if (awaitedLayout.ClassName == "$PromiseString")
                                    _regLayouts[instruction.Result] = new AllocLayout
                                    {
                                        IsArray = false, Fields = [], Capacity = int.MaxValue, IsString = true,
                                    };
                                else if (awaitedLayout.ClassName != "$Promise")
                                    _regLayouts[instruction.Result] = awaitedLayout;
                            }
                            break;
                        case IrOpcode.Unary when instruction.Result is not null && instruction.Operator is { } unaryOp:
                            if (unaryOp == TokenKind.KeywordTypeOf)
                            {
                                // typeof results are strings (TR-022-D).
                                // Legacy function values (raw code pointers)
                                // are indistinguishable by runtime shape:
                                // provenance candidates mark them "function".
                                _regTypes[instruction.Result] = NumType.Unknown;
                                _regLayouts[instruction.Result] = new AllocLayout
                                {
                                    IsArray = false, Fields = [], Capacity = int.MaxValue, IsString = true,
                                    ClassName = CandidatesOf(instruction.Left) is { Count: > 0 } ? "$typeofFn" : null,
                                };
                            }
                            else
                                _regTypes[instruction.Result] = unaryOp == TokenKind.Not ? NumType.Bool : OperandType(instruction.Left);
                            break;
                        case IrOpcode.Call when instruction.Result is not null:
                            _regTypes[instruction.Result] = instruction.Left is { Kind: IrOperandKind.FunctionReference, Name: { } target }
                                && functionsByName.TryGetValue(target, out var calleeFunction)
                                ? TypeOfRuntime(calleeFunction.ReturnType)
                                : NumType.Unknown;
                            // Indirect calls: unanimous float-returning
                            // candidates type the result Float (P3.15).
                            {
                                HashSet<string>? callCands = CandidatesOf(instruction.Left);
                                if (callCands is null && instruction.MethodName is { } callMethod
                                    && instruction.Left is { } callObj
                                    && OperandLayout(callObj) is { ClassName: { } callClassName })
                                {
                                    string candName = $"{callClassName}.{callMethod}";
                                    if (signatureByFunction.ContainsKey(candName)) callCands = [candName];
                                }
                                if (callCands is { Count: > 0 }
                                    && callCands.All(cn => signatureByFunction.TryGetValue(cn, out var csig) && csig.ReturnsFloat))
                                    _regTypes[instruction.Result] = NumType.Float;
                                // Method calls on unknown receivers: if every
                                // function with this method name returns float,
                                // the result is float regardless of receiver (P3.15).
                                if (instruction.MethodName is { } suffixMethod && _regTypes[instruction.Result] != NumType.Float)
                                {
                                    bool anySuffix = false;
                                    bool allSuffixFloat = true;
                                    foreach ((string fname, var fsig) in signatureByFunction)
                                    {
                                        if (fname != suffixMethod
                                            && !fname.EndsWith("." + suffixMethod, StringComparison.Ordinal)
                                            && !fname.EndsWith("$" + suffixMethod, StringComparison.Ordinal)) continue;
                                        anySuffix = true;
                                        if (!fsig.ReturnsFloat) { allSuffixFloat = false; break; }
                                    }
                                    if (anySuffix && allSuffixFloat)
                                        _regTypes[instruction.Result] = NumType.Float;
                                }
                            }
                            // `new`: the call result is the allocated `this` (first argument), layout included.
                            if (instruction.IsNew && instruction.Arguments.Count > 0
                                && OperandLayout(instruction.Arguments[0].Operand) is { } newLayout)
                                _regLayouts[instruction.Result] = newLayout;
                            // Ambient fs reads yield runtime strings of unknown length (TR-023).
                            if (instruction.Left is { Kind: IrOperandKind.FunctionReference, Name: "$nodeFsReadUtf8" or "$nodeFsReadCb" })
                                _regLayouts[instruction.Result] = new AllocLayout
                                {
                                    IsArray = false, Fields = [], Capacity = int.MaxValue, IsString = true,
                                };
                            if (instruction.Left is { Kind: IrOperandKind.FunctionReference, Name: "$nodeFsExists" })
                                _regTypes[instruction.Result] = NumType.Bool;
                            if (instruction.Left is { Kind: IrOperandKind.FunctionReference, Name: "$nodeToStringString" })
                                _regLayouts[instruction.Result] = new AllocLayout
                                {
                                    IsArray = false, Fields = [], Capacity = int.MaxValue, IsString = true,
                                };
                            if (instruction.Left is { Kind: IrOperandKind.FunctionReference, Name: "$protoOf" })
                                _regLayouts[instruction.Result] = new AllocLayout
                                {
                                    IsArray = false, Fields = [], Capacity = 0,
                                };
                            if (instruction.Left is { Kind: IrOperandKind.FunctionReference, Name: "$envGlobal" })
                                _regLayouts[instruction.Result] = new AllocLayout
                                {
                                    IsArray = false, Fields = envFields, Capacity = envFields.Count,
                                };
                            // process.argv is a runtime array; env reads yield runtime strings (TR-026).
                            if (instruction.Left is { Kind: IrOperandKind.FunctionReference, Name: "$nodeProcessArgv" })
                                _regLayouts[instruction.Result] = new AllocLayout
                                {
                                    IsArray = true, Fields = [], Capacity = int.MaxValue, ClassName = "$ArgvArray",
                                };
                            if (instruction.Left is { Kind: IrOperandKind.FunctionReference, Name: "$nodeEnvGet" })
                                _regLayouts[instruction.Result] = new AllocLayout
                                {
                                    IsArray = false, Fields = [], Capacity = int.MaxValue, IsString = true,
                                };
                            // Object.keys yields a string array (residual cleanup):
                            // element loads must stay string-typed across segments.
                            if (instruction.Left is { Kind: IrOperandKind.FunctionReference, Name: "$nodeObjectKeys" })
                                _regLayouts[instruction.Result] = new AllocLayout
                                {
                                    IsArray = true, Fields = [], Capacity = int.MaxValue, ClassName = "$ArrayOfString",
                                };
                            // String intrinsics results (TR-038). Unannotated
                            // receivers have no layout; the method name alone
                            // seeds the result shape (runtime dispatch decides
                            // the actual call path).
                            if (instruction.MethodName is { } strMethod
                                && (OperandLayout(instruction.Left) is { IsString: true }
                                    || strMethod is "slice" or "substring" or "charAt" or "at" or "trim" or "trimStart" or "trimEnd"
                                        or "toUpperCase" or "toLowerCase" or "replace" or "replaceAll" or "repeat" or "padStart" or "padEnd" or "split"))
                            {
                                if (strMethod is "slice" or "substring" or "charAt" or "at" or "trim" or "trimStart" or "trimEnd"
                                    or "toUpperCase" or "toLowerCase" or "replace" or "replaceAll" or "repeat" or "padStart" or "padEnd" or "concat")
                                    _regLayouts[instruction.Result] = new AllocLayout
                                    {
                                        IsArray = false, Fields = [], Capacity = int.MaxValue, IsString = true,
                                    };
                                else if (strMethod == "split")
                                    _regLayouts[instruction.Result] = new AllocLayout
                                    {
                                        IsArray = true, Fields = [], Capacity = int.MaxValue, ClassName = "$ArrayOfString",
                                    };
                                else if (strMethod is "indexOf" or "charCodeAt")
                                    _regTypes[instruction.Result] = NumType.Int;
                                else if (strMethod is "includes" or "startsWith" or "endsWith")
                                    _regTypes[instruction.Result] = NumType.Bool;
                            }
                            if (instruction.MethodName == "toString"
                                && OperandType(instruction.Left) is NumType.Int or NumType.Float or NumType.Bool)
                                _regLayouts[instruction.Result] = new AllocLayout
                                {
                                    IsArray = false, Fields = [], Capacity = int.MaxValue, IsString = true,
                                };
                            // Array library results (TR-039).
                            if (instruction.MethodName is { } arrMethod
                                && OperandLayout(instruction.Left) is { IsArray: true } arrLayout)
                            {
                                bool sourceIsStringArray = arrLayout.ClassName is "$ArrayOfString" or "$ArgvArray";
                                switch (arrMethod)
                                {
                                    case "map":
                                    case "filter":
                                        string? elemClass = null;
                                        if (arrMethod == "map" && sourceIsStringArray
                                            && instruction.Arguments.Count > 0
                                            && instruction.Arguments[0].Operand is { Kind: IrOperandKind.FunctionReference, Name: { } cbName }
                                            && functionsByName.TryGetValue(cbName, out var cbFn)
                                            && cbFn.ReturnType is PrimitiveRuntimeType { PrimitiveKind: PrimitiveKind.String })
                                            elemClass = "$ArrayOfString";
                                        else if (arrMethod == "filter" && sourceIsStringArray)
                                            elemClass = "$ArrayOfString";
                                        _regLayouts[instruction.Result] = new AllocLayout
                                        {
                                            IsArray = true, Fields = [], Capacity = int.MaxValue, ClassName = elemClass,
                                        };
                                        break;
                                    case "join":
                                        _regLayouts[instruction.Result] = new AllocLayout
                                        {
                                            IsArray = false, Fields = [], Capacity = int.MaxValue, IsString = true,
                                        };
                                        break;
                                    case "slice":
                                    case "concat":
                                        _regLayouts[instruction.Result] = new AllocLayout
                                        {
                                            IsArray = true, Fields = [], Capacity = int.MaxValue,
                                            ClassName = sourceIsStringArray ? "$ArrayOfString" : null,
                                        };
                                        break;
                                    case "fill":
                                    case "reverse":
                                        _regLayouts[instruction.Result] = arrLayout;
                                        break;
                                    case "find":
                                    case "pop":
                                    case "shift":
                                        if (sourceIsStringArray)
                                            _regLayouts[instruction.Result] = new AllocLayout
                                            {
                                                IsArray = false, Fields = [], Capacity = int.MaxValue, IsString = true,
                                            };
                                        break;
                                    case "push":
                                    case "unshift":
                                    case "indexOf":
                                        _regTypes[instruction.Result] = NumType.Int;
                                        break;
                                    case "includes":
                                    case "some":
                                    case "every":
                                        _regTypes[instruction.Result] = NumType.Bool;
                                        break;
                                    case "reduce":
                                        _regTypes[instruction.Result] = instruction.Arguments.Count > 1
                                            && IsFloatOperand(instruction.Arguments[1].Operand) ? NumType.Float : NumType.Int;
                                        break;
                                }
                            }
                            // Path operations yield runtime strings of unknown length (TR-024).
                            if (instruction.Left is { Kind: IrOperandKind.FunctionReference, Name: "$nodePathJoin" or "$nodePathDirname" or "$nodePathBasename" })
                                _regLayouts[instruction.Result] = new AllocLayout
                                {
                                    IsArray = false, Fields = [], Capacity = int.MaxValue, IsString = true,
                                };
                            // Settling a promise with a string value marks it string-valued
                            // (fs.promises readFile, TR-034) so await restores string layout.
                            if (instruction.Left is { Kind: IrOperandKind.FunctionReference, Name: "$promiseSettleResolve" }
                                && instruction.Arguments.Count == 2
                                && instruction.Arguments[0].Operand is { Kind: IrOperandKind.Register, Name: { } promiseReg }
                                && IsStringOperand(instruction.Arguments[1].Operand))
                                _regLayouts[promiseReg] = new AllocLayout
                                {
                                    IsArray = false,
                                    Fields = ["state", "value", "head", "tail"],
                                    Capacity = 4,
                                    ClassName = "$PromiseString",
                                };
                            // Promise-producing specials share the promise object layout (TR-033).
                            // A string-valued Promise.resolve keeps a string marker so await
                            // unwrapping restores the string layout (TR-034).
                            if (instruction.Left is { Kind: IrOperandKind.FunctionReference, Name: "$promiseNew" or "$promiseResolveStatic" or "$promiseRejectStatic" or "$promiseThen" or "$nodeFsReadPromise" or "$nodeFsWritePromise" })
                                _regLayouts[instruction.Result] = new AllocLayout
                                {
                                    IsArray = false,
                                    Fields = ["state", "value", "head", "tail"],
                                    Capacity = 4,
                                    ClassName = (instruction.Left is { Name: "$promiseResolveStatic" }
                                        && instruction.Arguments.Count == 1
                                        && IsStringOperand(instruction.Arguments[0].Operand))
                                        || instruction.Left is { Name: "$nodeFsReadPromise" }
                                            ? "$PromiseString"
                                            : "$Promise",
                                };
                            // String-returning callees (annotated or body-inferred)
                            // yield statically string-typed results (residual cleanup).
                            if (instruction.Left is { Kind: IrOperandKind.FunctionReference, Name: { } retTarget }
                                && stringReturningFunctions.Contains(retTarget))
                                _regLayouts[instruction.Result] = new AllocLayout
                                {
                                    IsArray = false, Fields = [], Capacity = int.MaxValue, IsString = true,
                                };
                            break;
                    }
                }
            }
        }

        private NumType BinaryResultType(IrInstruction instruction)
        {
            if (IsComparison(instruction.Operator!.Value)) return NumType.Bool;
            NumType left = OperandType(instruction.Left);
            NumType right = OperandType(instruction.Right);
            // Int wins over Float: unannotated (implicit-any) numeric slots are int64,
            // and a float literal combined with one stays on the integer path.
            if (left == NumType.Int || right == NumType.Int) return NumType.Int;
            if (OperandLayout(instruction.Left)?.IsString == true && OperandLayout(instruction.Right)?.IsString == true)
                return NumType.Int; // string concat yields a string pointer (int-class slot)
            if (left == NumType.Float || right == NumType.Float) return NumType.Float;
            if (left == NumType.Bool && right == NumType.Bool) return NumType.Bool;
            return NumType.Unknown;
        }

        private bool BinaryIsFloat(IrInstruction instruction)
        {
            NumType left = OperandType(instruction.Left);
            NumType right = OperandType(instruction.Right);
            return (left == NumType.Float || right == NumType.Float)
                && left != NumType.Int && right != NumType.Int;
        }

        private static bool IsComparison(TokenKind op) => op is
            TokenKind.EqualsEquals or TokenKind.NotEquals or TokenKind.StrictEquals or TokenKind.StrictNotEquals
            or TokenKind.LessThan or TokenKind.GreaterThan or TokenKind.LessThanOrEqual or TokenKind.GreaterThanOrEqual;

        // ---------- emission helpers ----------

        private static MachineCodeException Unsupported(string operation, IrInstruction? instruction) =>
            new($"Unsupported IR operation '{operation}' cannot be lowered to Windows x64 machine code by this backend.", instruction);

        private static string OperationName(IrInstruction instruction)
        {
            string name = instruction.Opcode.ToString();
            if (instruction.Operator is { } op) name += $" {op}";
            if (instruction.MethodName is not null) name += $" ({instruction.MethodName})";
            if (instruction.IsNew) name += " (new)";
            return name;
        }

        private MachineCodeException Unsupported(IrInstruction instruction) => Unsupported(OperationName(instruction), instruction);

        private void Emit(params byte[] bytes) => _code.AddRange(bytes);

        private void EmitInt32(int value)
        {
            Span<byte> tmp = stackalloc byte[4];
            BinaryPrimitives.WriteInt32LittleEndian(tmp, value);
            _code.AddRange(tmp.ToArray());
        }

        private void EmitInt64(long value)
        {
            Span<byte> tmp = stackalloc byte[8];
            BinaryPrimitives.WriteInt64LittleEndian(tmp, value);
            _code.AddRange(tmp.ToArray());
        }

        private static byte Rex(bool w, bool r = false, bool b = false, bool x = false) =>
            (byte)(0x40 | (w ? 8 : 0) | (r ? 4 : 0) | (x ? 2 : 0) | (b ? 1 : 0));

        private static byte ModRm(int mod, int reg, int rm) => (byte)((mod << 6) | ((reg & 7) << 3) | (rm & 7));

        private void EmitMovRegImm64(int reg, long value)
        {
            Emit(Rex(w: true, b: reg >= 8), (byte)(0xB8 + (reg & 7)));
            EmitInt64(value);
        }

        private void EmitMovRegFromMem(int reg, int slotOffset)
        {
            Emit(Rex(w: true, r: reg >= 8), 0x8B, ModRm(2, reg, 4), 0x24);
            EmitInt32(slotOffset);
        }

        private void EmitMovMemFromReg(int slotOffset, int reg)
        {
            Emit(Rex(w: true, r: reg >= 8), 0x89, ModRm(2, reg, 4), 0x24);
            EmitInt32(slotOffset);
        }

        // General [baseReg + disp32] / [baseReg + indexReg*8 + disp32] addressing (TR-017).
        private void EmitMovRegFromMemDisp(int reg, int baseReg, int disp)
        {
            Emit(Rex(w: true, r: reg >= 8, b: baseReg >= 8), 0x8B, ModRm(2, reg, baseReg));
            if ((baseReg & 7) == 4) Emit(0x24);
            EmitInt32(disp);
        }

        private void EmitMovMemDispFromReg(int disp, int baseReg, int srcReg)
        {
            Emit(Rex(w: true, r: srcReg >= 8, b: baseReg >= 8), 0x89, ModRm(2, srcReg, baseReg));
            if ((baseReg & 7) == 4) Emit(0x24);
            EmitInt32(disp);
        }

        private void EmitMovsdMemDispFromXmm(int disp, int baseReg, int xmm)
        {
            Emit(0xF2, 0x0F, 0x11, ModRm(2, xmm, baseReg));
            if ((baseReg & 7) == 4) Emit(0x24);
            EmitInt32(disp);
        }

        private void EmitMovRegFromIndex(int destReg, int baseReg, int indexReg, int disp)
        {
            Emit(Rex(w: true, r: destReg >= 8, b: baseReg >= 8, x: indexReg >= 8), 0x8B, ModRm(2, destReg, 4),
                (byte)((3 << 6) | ((indexReg & 7) << 3) | (baseReg & 7)));
            EmitInt32(disp);
        }

        private void EmitMovMemIndexFromReg(int baseReg, int indexReg, int srcReg, int disp)
        {
            Emit(Rex(w: true, r: srcReg >= 8, b: baseReg >= 8, x: indexReg >= 8), 0x89, ModRm(2, srcReg, 4),
                (byte)((3 << 6) | ((indexReg & 7) << 3) | (baseReg & 7)));
            EmitInt32(disp);
        }

        private void EmitMovsdMemIndexFromXmm(int baseReg, int indexReg, int xmm, int disp)
        {
            Emit(0xF2, Rex(w: true, r: xmm >= 8, b: baseReg >= 8, x: indexReg >= 8), 0x0F, 0x11, ModRm(2, xmm, 4),
                (byte)((3 << 6) | ((indexReg & 7) << 3) | (baseReg & 7)));
            EmitInt32(disp);
        }

        private void EmitMovzxRegFromMemDisp(int reg, int baseReg, int disp)
        {
            Emit(Rex(w: false, r: reg >= 8, b: baseReg >= 8), 0x0F, 0xB7, ModRm(2, reg, baseReg));
            if ((baseReg & 7) == 4) Emit(0x24);
            EmitInt32(disp);
        }

        private void EmitMovzxRegFromIndex(int destReg, int baseReg, int indexReg, int disp)
        {
            Emit(Rex(w: false, r: destReg >= 8, x: indexReg >= 8, b: baseReg >= 8), 0x0F, 0xB7, ModRm(2, destReg, 4),
                (byte)((1 << 6) | ((indexReg & 7) << 3) | (baseReg & 7)));
            EmitInt32(disp);
        }

        /// <summary>Jump to outOfRangeLabel when indexReg (unsigned) is at or
        /// past the qword bound at [pointerReg+boundOffset]. Out-of-range
        /// reads yield undefined (0) rather than trapping (residual cleanup).</summary>
        private void EmitJumpIfIndexOutOfRange(int pointerReg, int indexReg, int boundOffset, string outOfRangeLabel)
        {
            Emit(Rex(w: true, b: pointerReg >= 8), 0x3B, ModRm(2, indexReg, pointerReg));
            if ((pointerReg & 7) == 4) Emit(0x24);
            EmitInt32(boundOffset);
            EmitJccLocal(0x3, outOfRangeLabel); // jae outOfRange
        }

        private void EmitMovsdXmmFromMem(int xmm, int slotOffset)
        {
            Emit(0xF2, 0x0F, 0x10, ModRm(2, xmm, 4), 0x24);
            EmitInt32(slotOffset);
        }

        private void EmitMovsdXmmFromMemDisp(int xmm, int baseReg, int disp)
        {
            Emit(0xF2, 0x0F, 0x10, ModRm(2, xmm, baseReg));
            if ((baseReg & 7) == 4) Emit(0x24);
            EmitInt32(disp);
        }

        private void EmitMovsdMemFromXmm(int slotOffset, int xmm)
        {
            Emit(0xF2, 0x0F, 0x11, ModRm(2, xmm, 4), 0x24);
            EmitInt32(slotOffset);
        }

        private void EmitMovqXmmFromReg(int xmm, int reg)
        {
            Emit(0x66, Rex(w: true, r: xmm >= 8, b: reg >= 8), 0x0F, 0x6E, ModRm(3, xmm, reg));
        }

        private void EmitRegReg(byte opcode, int destRm, int srcReg)
        {
            Emit(Rex(w: true, r: srcReg >= 8, b: destRm >= 8), opcode, ModRm(3, srcReg, destRm));
        }

        private void EmitImul(int dest, int src)
        {
            Emit(Rex(w: true, r: dest >= 8, b: src >= 8), 0x0F, 0xAF, ModRm(3, dest, src));
        }

        private void EmitSetcc(byte conditionCode, int reg)
        {
            if (reg >= 8) Emit(Rex(w: false, b: true));
            Emit(0x0F, (byte)(0x90 + conditionCode), ModRm(3, 0, reg));
        }

        private void EmitXor32(int reg)
        {
            // Both ModRM fields name the register: REX.R (reg field) and REX.B (rm field).
            if (reg >= 8) Emit(Rex(w: false, r: true, b: true));
            Emit(0x31, ModRm(3, reg, reg));
        }

        private static byte SignedCondition(TokenKind op) => op switch
        {
            TokenKind.LessThan => 0xC,          // setl
            TokenKind.GreaterThan => 0xF,       // setg
            TokenKind.LessThanOrEqual => 0xE,   // setle
            TokenKind.GreaterThanOrEqual => 0xD,// setge
            TokenKind.EqualsEquals or TokenKind.StrictEquals => 0x4, // sete
            TokenKind.NotEquals or TokenKind.StrictNotEquals => 0x5, // setne
            _ => throw new ArgumentOutOfRangeException(nameof(op)),
        };

        private static byte FloatCondition(TokenKind op) => op switch
        {
            TokenKind.LessThan => 0x2,          // setb (comisd)
            TokenKind.GreaterThan => 0x7,       // seta
            TokenKind.LessThanOrEqual => 0x6,   // setbe
            TokenKind.GreaterThanOrEqual => 0x3,// setae
            TokenKind.EqualsEquals or TokenKind.StrictEquals => 0x4,
            TokenKind.NotEquals or TokenKind.StrictNotEquals => 0x5,
            _ => throw new ArgumentOutOfRangeException(nameof(op)),
        };

        private void PatchBlockFixups()
        {
            foreach ((int patchPos, string label) in _blockFixups)
            {
                if (!_blockOffsets.TryGetValue(label, out int target))
                    throw Unsupported($"branch to unknown block '{label}'", null);
                int rel = target - (patchPos + 4);
                byte[] bytes = BitConverter.GetBytes(rel);
                for (int i = 0; i < 4; i++) _code[patchPos + i] = bytes[i];
            }
        }

        private void EmitJmp(string label)
        {
            Emit(0xE9);
            _blockFixups.Add((_code.Count, label));
            EmitInt32(0);
        }

        private void EmitJccNotEqual(string label)
        {
            Emit(0x0F, 0x85);
            _blockFixups.Add((_code.Count, label));
            EmitInt32(0);
        }

        // ---------- operand loads ----------

        private int SlotOf(IrOperand operand) => operand.Name is { } name && _slotOffsets.TryGetValue(name, out int offset)
            ? offset
            : throw Unsupported("operand slot", null);

        private bool IsFloatOperand(IrOperand? operand) => OperandType(operand) == NumType.Float;

        private void LoadIntOperand(IrOperand operand, int reg, string operation)
        {
            switch (operand.Kind)
            {
                case IrOperandKind.Register:
                case IrOperandKind.Variable:
                    EmitMovRegFromMem(reg, SlotOf(operand));
                    break;
                case IrOperandKind.FunctionReference:
                    EmitLeaFunction(reg, operand.Name!);
                    break;
                case IrOperandKind.Constant:
                    switch (operand.Constant)
                    {
                        case { Kind: IrConstantKind.Numeric, Number: { } number }:
                            EmitMovRegImm64(reg, unchecked((long)number));
                            break;
                        case { Kind: IrConstantKind.Boolean, Bool: { } b }:
                            EmitMovRegImm64(reg, b ? 1 : 0);
                            break;
                        case { Kind: IrConstantKind.Null or IrConstantKind.Undefined }:
                            EmitRegReg(0x31, reg, reg); // xor reg,reg
                            break;
                        case { Kind: IrConstantKind.String }:
                            EmitLeaString(reg, internStringBlob(DecodeJsString(operand.Constant.StringValue ?? "")));
                            break;
                        default:
                            throw Unsupported($"Constant ({operand.Constant?.Kind}) in {operation}", null);
                    }
                    break;
                default:
                    throw Unsupported($"{operation} with {operand.Kind} operand", null);
            }
        }

        private void LoadFloatOperand(IrOperand operand, int xmm, string operation)
        {
            switch (operand.Kind)
            {
                case IrOperandKind.Register:
                case IrOperandKind.Variable:
                    EmitMovsdXmmFromMem(xmm, SlotOf(operand));
                    break;
                case IrOperandKind.Constant when operand.Constant is { Kind: IrConstantKind.Numeric, Number: { } number }:
                    EmitMovRegImm64(Rax, BitConverter.DoubleToInt64Bits(number));
                    EmitMovqXmmFromReg(xmm, Rax);
                    break;
                default:
                    throw Unsupported($"{operation} with {operand.Kind} operand", null);
            }
        }

        /// <summary>Load an operand as int64, converting float-typed operands via
        /// cvttsd2si (mixed int/float arithmetic coherence, residual cleanup).</summary>
        private void LoadIntConverted(IrOperand operand, int reg, string operation)
        {
            if (IsFloatOperand(operand))
            {
                LoadFloatOperand(operand, 0, operation);
                // cvttsd2si reg, xmm0: destination is the ModRM reg field.
                Emit(0xF2, Rex(w: true, r: reg >= 8), 0x0F, 0x2C, ModRm(3, reg, 0));
            }
            else LoadIntOperand(operand, reg, operation);
        }

        /// <summary>Load an operand as double in xmm, converting int-typed operands
        /// via cvtsi2sd (mixed int/float arithmetic coherence).</summary>
        private void LoadFloatConverted(IrOperand operand, int xmm, string operation)
        {
            if (IsFloatOperand(operand)) LoadFloatOperand(operand, xmm, operation);
            else
            {
                LoadIntOperand(operand, Rax, operation);
                Emit(0xF2, 0x48, 0x0F, 0x2A, ModRm(3, xmm, Rax)); // cvtsi2sd xmmN, rax
            }
        }

        private void StoreOperandToSlot(string slot, IrOperand operand, string operation)
        {
            int offset = SlotOffset(slot);
            bool valueIsFloat = IsFloatOperand(operand);
            NumType slotType = _slotTypes.GetValueOrDefault(slot);
            bool slotIsFloat = slotType == NumType.Float;
            if (valueIsFloat && slotType == NumType.Int)
            {
                LoadIntConverted(operand, Rax, operation);
                EmitMovMemFromReg(offset, Rax);
            }
            else if (slotIsFloat && !valueIsFloat)
            {
                LoadFloatConverted(operand, 0, operation);
                EmitMovsdMemFromXmm(offset, 0);
            }
            else if (valueIsFloat)
            {
                LoadFloatOperand(operand, 0, operation);
                EmitMovsdMemFromXmm(offset, 0);
            }
            else
            {
                LoadIntOperand(operand, Rax, operation);
                EmitMovMemFromReg(offset, Rax);
            }
        }

        // ---------- prologue / parameters ----------

        private void EmitPrologue()
        {
            Emit(0x55);                    // push rbp
            Emit(0x48, 0x89, 0xE5);        // mov rbp, rsp
            Emit(0x48, 0x81, 0xEC);        // sub rsp, frameSize
            EmitInt32(_frameSize);
            // Heap-environment pointer arrives in r10 (TR-036); park it in the
            // $envSelf slot before anything can clobber r10.
            if (_slotOffsets.TryGetValue("$envSelf", out int envSlot))
                EmitMovMemFromReg(envSlot, R10);
            // Plain functions (no $this parameter) called as methods receive
            // `this` in rcx: park it in the $this slot when the body uses it (TR-037).
            if (_slotOffsets.TryGetValue("$this", out int thisSlot)
                && function.Parameters.All(p => p.Slot != "$this"))
                EmitMovMemFromReg(thisSlot, Rcx);
            if (emitMicrotaskDrain)
            {
                EmitLeaString(Rax, 0);
                Emit(0x48, 0xFF, 0x40, 0x20);  // inc qword [rax+32] (blob.depth++, TR-033)
            }
        }

        /// <summary>Stack-empty epilogue: save the return value, decrement the
        /// call-depth counter, and when the outermost generated frame returns
        /// (and no drain is already running) run the microtask queue (TR-033).</summary>
        private void EmitEpilogue()
        {
            if (!emitMicrotaskDrain)
            {
                Emit(0xC9, 0xC3); // leave; ret (no promise use in this module)
                return;
            }
            bool isFloatReturn = TypeOfRuntime(function.ReturnType) == NumType.Float;
            int retValSlot = SlotOffset("$mtRetVal");
            if (isFloatReturn) EmitMovsdMemFromXmm(retValSlot, 0);
            else EmitMovMemFromReg(retValSlot, Rax);

            string skipLabel = NewLocalLabel("mt-skip");
            EmitLeaString(Rax, 0);
            Emit(0x48, 0xFF, 0x48, 0x20);            // dec qword [rax+32] (depth)
            Emit(0x48, 0x83, 0x78, 0x20, 0x00);      // cmp qword [rax+32], 0
            EmitJccNotEqual(skipLabel);
            Emit(0x48, 0x83, 0x78, 0x28, 0x00);      // cmp qword [rax+40], 0 (draining)
            EmitJccNotEqual(skipLabel);
            Emit(0x48, 0xC7, 0x40, 0x28); EmitInt32(1); // draining = 1
            if (emitEventLoop) EmitDrainEventLoop();
            else EmitDrainMicrotasks();
            EmitReportUnhandledRejections();
            EmitLeaString(Rax, 0);
            Emit(0x48, 0xC7, 0x40, 0x28); EmitInt32(0); // draining = 0
            MarkLocalLabel(skipLabel);

            if (isFloatReturn) EmitMovsdXmmFromMem(0, retValSlot);
            else EmitMovRegFromMem(Rax, retValSlot);
            Emit(0xC9, 0xC3); // leave; ret
        }

        private void EmitParameterStores()
        {
            // MS x64 ABI: overall arguments 0..3 go to rcx/rdx/r8/r9 or xmm0..3 by
            // class; argument 4+ are on the stack at [rbp+48+(i-4)*8] after push rbp.
            int intClass = 0, floatClass = 0;
            int[] intRegs = [Rcx, Rdx, R8, R9];
            for (int i = 0; i < function.Parameters.Count; i++)
            {
                IrParameter parameter = function.Parameters[i];
                int offset = SlotOffset(parameter.Slot);
                bool isFloat = _slotTypes.GetValueOrDefault(parameter.Slot) == NumType.Float;
                if (i < 4)
                {
                    if (isFloat) EmitMovsdMemFromXmm(offset, floatClass++);
                    else EmitMovMemFromReg(offset, intRegs[intClass++]);
                }
                else
                {
                    int stackDisp = 48 + (i - 4) * 8;
                    if (isFloat)
                    {
                        EmitMovsdXmmFromMemDisp(4, Rbp, stackDisp);
                        EmitMovsdMemFromXmm(offset, 4);
                    }
                    else
                    {
                        EmitMovRegFromMemDisp(Rax, Rbp, stackDisp);
                        EmitMovMemFromReg(offset, Rax);
                    }
                }
            }
            // Functions without a $this parameter (top level, plain
            // functions/arrows reading an outer this for capture seeding)
            // never seed the $this slot from a register: pin it to
            // undefined (0) so codegen member guards make this.x a graceful
            // miss instead of a dereference of an uninitialized frame slot.
            // Segment functions reload $this from their async/generator
            // state before any body read, so zeroing is overwritten there.
            if (function.Parameters.All(p => p.Name != "$this")
                && _slotOffsets.TryGetValue("$this", out int thisSlot))
            {
                EmitXor32(Rax);
                EmitMovMemFromReg(thisSlot, Rax);
            }
        }

        // ---------- instructions ----------

        private void EmitInstruction(IrInstruction instruction)
        {
            switch (instruction.Opcode)
            {
                case IrOpcode.Constant:
                    if (instruction.Result is null || instruction.Constant is null) throw Unsupported(instruction);
                    if (_regTypes.GetValueOrDefault(instruction.Result) == NumType.Float)
                    {
                        LoadFloatOperand(IrOperand.Literal(instruction.Constant), 0, "Constant");
                        EmitMovsdMemFromXmm(SlotOffset(instruction.Result), 0);
                    }
                    else StoreOperandToSlot(instruction.Result, IrOperand.Literal(instruction.Constant), "Constant");
                    break;
                case IrOpcode.DeclareVariable:
                    break; // slot preallocated in the frame
                case IrOpcode.LoadVariable:
                {
                    if (instruction.Result is null || instruction.Name is null) throw Unsupported(instruction);
                    string sourceSlot = instruction.Name;
                    int sourceOffset = SlotOffset(sourceSlot);
                    int resultOffset = SlotOffset(instruction.Result);
                    if (_slotTypes.GetValueOrDefault(sourceSlot) == NumType.Float)
                    {
                        EmitMovsdXmmFromMem(0, sourceOffset);
                        EmitMovsdMemFromXmm(resultOffset, 0);
                    }
                    else
                    {
                        EmitMovRegFromMem(Rax, sourceOffset);
                        EmitMovMemFromReg(resultOffset, Rax);
                    }
                    break;
                }
                case IrOpcode.StoreVariable:
                    if (instruction.Name is null || instruction.Left is null) throw Unsupported(instruction);
                    StoreOperandToSlot(instruction.Name, instruction.Left.Value, "StoreVariable");
                    break;
                case IrOpcode.Binary:
                    EmitBinary(instruction);
                    break;
                case IrOpcode.Unary:
                    EmitUnary(instruction);
                    break;
                case IrOpcode.Return:
                {
                    if (instruction.Left is null) throw Unsupported(instruction);
                    if (TypeOfRuntime(function.ReturnType) == NumType.Float)
                        LoadFloatConverted(instruction.Left.Value, 0, "Return");
                    else
                        LoadIntConverted(instruction.Left.Value, Rax, "Return");
                    EmitEpilogue();
                    break;
                }
                case IrOpcode.Branch:
                    if (instruction.TargetBlock is null) throw Unsupported(instruction);
                    EmitJmp(instruction.TargetBlock);
                    break;
                case IrOpcode.ConditionalBranch:
                    EmitConditional(instruction);
                    break;
                case IrOpcode.Call:
                    EmitCall(instruction);
                    break;
                case IrOpcode.PushExceptionHandler:
                    EmitPushHandlerInstruction(instruction);
                    break;
                case IrOpcode.PopExceptionHandler:
                    EmitPopHandlerInstruction(instruction);
                    break;
                case IrOpcode.Throw:
                    EmitThrowUnwind(instruction);
                    break;
                case IrOpcode.AllocateObject:
                case IrOpcode.AllocateArray:
                    EmitAllocate(instruction);
                    break;
                case IrOpcode.AssignSpread:
                    EmitAssignSpread(instruction);
                    break;
                case IrOpcode.LoadMember:
                    EmitLoadMember(instruction);
                    break;
                case IrOpcode.StoreMember:
                    EmitStoreMember(instruction);
                    break;
                case IrOpcode.LoadIndex:
                    EmitLoadIndex(instruction);
                    break;
                case IrOpcode.StoreIndex:
                    EmitStoreIndex(instruction);
                    break;
                default:
                    throw Unsupported(instruction);
            }
        }

        // ---------- heap allocation & member/index access (TR-017) ----------
        // Layout (16-byte header): [0] = field count (objects) / element count
        // (arrays), [8] = capacity in qwords, payload from offset 16.

        private void EmitAllocate(IrInstruction instruction)
        {
            if (instruction.Result is null) throw Unsupported(instruction);
            AllocLayout layout = _regLayouts.GetValueOrDefault(instruction.Result)
                ?? throw Unsupported(instruction);
            int headerCount = layout.IsArray ? instruction.ElementCount : layout.Fields.Count;
            // Objects carry two extra trailing slots after the declared fields:
            // dynamic-property map head and prototype pointer (TR-037).
            int totalSize = 16 + layout.Capacity * 8 + (layout.IsArray ? 0 : 16);

            if (layout.IsArray)
            {
                // Reserve-backed array (residual cleanup): reserve the growth
                // arena up front, commit only the pages the initial capacity
                // needs. Growth commits more pages in place (header[8] negated
                // marks reserved blocks), so aliases never stale.
                EmitXor32(Rcx);
                EmitMovRegImm64(Rdx, 16 + ArrayReserveElems * 8);
                Emit(0x41, 0xB8); EmitInt32(0x2000);                                   // r8d = MEM_RESERVE
                Emit(0x41, 0xB9); EmitInt32(0x01);                                     // r9d = PAGE_NOACCESS
                EmitCallVirtualAllocRaw();
                EmitMovMemFromReg(ArrObjSlot, Rax);
                EmitMovRegImm64(Rdx, layout.Capacity);
                Emit(0x48, 0xC1, 0xE2, 0x03);                                          // shl rdx, 3
                Emit(0x48, 0x83, 0xC2, 0x10);                                          // add rdx, 16
                Emit(0x48, 0x81, 0xC2); EmitInt32(4095);                               // add rdx, 4095
                Emit(0x48, 0x81, 0xE2); EmitInt32(-4096);                              // and rdx, -4096
                EmitMovRegFromMem(Rcx, ArrObjSlot);
                Emit(0x41, 0xB8); EmitInt32(0x1000);                                   // r8d = MEM_COMMIT
                Emit(0x41, 0xB9); EmitInt32(0x04);                                     // r9d = PAGE_READWRITE
                EmitCallVirtualAllocRaw();
                EmitMovRegFromMem(Rax, ArrObjSlot);
            }
            else
            {
                EmitXor32(Rcx);                                                        // rcx = 0 (lpAddress)
                EmitMovRegImm64(Rdx, totalSize);                                       // rdx = size
                Emit(0x41, 0xB8); EmitInt32(0x3000);                                   // r8d = MEM_COMMIT|MEM_RESERVE
                Emit(0x41, 0xB9); EmitInt32(0x40);                                     // r9d = PAGE_READWRITE
                EmitCallVirtualAllocRaw();
            }

            Emit(0x48, 0xC7, 0x00); EmitInt32(headerCount);                            // mov qword [rax], count
            // Zero-field objects report capacity 1 so they never look like empty
            // strings to the dynamic-lookup guard (header[8] == 2*header[0]).
            // Reserved arrays store the negated capacity as their marker.
            int headerCapacity = layout.IsArray ? -layout.Capacity : Math.Max(1, layout.Capacity);
            Emit(0x48, 0xC7, 0x40, 0x08); EmitInt32(headerCapacity);                   // mov qword [rax+8], capacity
            // Class instances: proto slot = prototype object from the class cell,
            // lazily allocating and publishing it when still null (TR-037).
            if (!layout.IsArray && instruction.Name is { } protoSlotName
                && EnvFieldIndex(protoSlotName) >= 0)
            {
                string skipLabel = NewLocalLabel("proto-skip");
                string haveLabel = NewLocalLabel("proto-have");
                EmitMovMemFromReg(DynObjSlot, Rax);                                    // preserve instance
                if (_slotOffsets.TryGetValue("$envSelf", out int protoEnvOff))
                {
                    EmitMovRegFromMem(Rcx, protoEnvOff);
                }
                else
                {
                    // Legacy (no-env) functions: read the owning module's
                    // prototype cell from the shared global env (P3.13).
                    EmitLeaString(Rcx, 0);
                    EmitMovRegFromMemDisp(Rcx, Rcx, 56);                               // global env or 0
                    EmitRegReg(0x85, Rcx, Rcx);
                    EmitJccLocal(0x4, skipLabel);                                      // je skip (no global env)
                }
                EmitMovRegFromMemDisp(Rcx, Rcx, 16 + EnvFieldIndex(protoSlotName) * 8); // cell
                EmitRegReg(0x85, Rcx, Rcx);
                EmitJccLocal(0x4, skipLabel);                                          // je skip (no cell)
                EmitMovRegFromMemDisp(Rdx, Rcx, 16);                                   // proto object
                EmitRegReg(0x85, Rdx, Rdx);
                EmitJccLocal(0x5, haveLabel);                                          // jne have
                EmitMovMemFromReg(DynNodeSlot, Rcx);                                   // preserve cell
                EmitAllocRaw(0, 0, 32);                                                // new prototype
                EmitMovRegFromMem(Rcx, DynNodeSlot);
                EmitMovMemDispFromReg(16, Rcx, Rax);                                   // publish
                EmitRegReg(0x89, Rdx, Rax);
                MarkLocalLabel(haveLabel);
                EmitMovRegFromMem(Rax, DynObjSlot);
                EmitMovMemDispFromReg(16 + (layout.Capacity + 1) * 8, Rax, Rdx);
                MarkLocalLabel(skipLabel);
            }
            EmitMovMemFromReg(SlotOffset(instruction.Result), Rax);
        }

        private int EnvFieldIndex(string name)
        {
            for (int i = 0; i < envFields.Count; i++)
                if (envFields[i] == name) return i;
            return -1;
        }

        private static int FieldIndex(AllocLayout layout, string name)
        {
            for (int i = 0; i < layout.Fields.Count; i++)
                if (layout.Fields[i] == name) return i;
            return -1;
        }

        private AllocLayout RequireLayout(IrInstruction instruction, IrOperand obj, bool wantArray, string fieldName)
        {
            AllocLayout? layout = OperandLayout(obj);
            if (layout is null || layout.IsArray != wantArray)
                throw Unsupported($"{OperationName(instruction)} on a value without a known {(wantArray ? "array" : "object")} layout", instruction);
            if (!wantArray && !layout.Fields.Contains(fieldName))
                throw Unsupported($"{instruction.Opcode} '{fieldName}' outside the allocated object layout", instruction);
            return layout;
        }

        /// <summary>Call a bound extern by name: absolute pointer (in-process) or IAT slot (PE import mode).
        /// Caller owns shadow-space sub/add around this helper.</summary>
        private void EmitBinderCall(string externName)
        {
            if (linuxMode)
            {
                // Linux (TR-049): rel32 call to the per-API syscall thunk
                // appended at assembly time (patched like function calls).
                Emit(0xE8);
                _callFixups.Add((_code.Count, "$thunk$" + externName));
                EmitInt32(0);
            }
            else if (importExternCalls)
            {
                Emit(0xFF, 0x15); // call qword ptr [rip + disp32]
                ExternCallSites.Add(new ExternCallSite(externName, _code.Count));
                EmitInt32(0);
            }
            else
            {
                EmitMovRegImm64(Rax, (long)binder.Resolve(externName));
                Emit(0xFF, 0xD0); // call rax
            }
        }

        /// <summary>Allocate with rcx/rdx/r8/r9 preset as for VirtualAlloc; result in rax.
        /// Ordinary fresh allocations (rcx=0, MEM_COMMIT|RESERVE, RW, size â‰¤ 1MB) bump-
        /// allocate from a 4MB arena chunk tracked in the handler blob (+64 base/+72
        /// offset/+80 capacity/+88 temp) â€” chunks are fresh OS pages, hence zero-filled.
        /// Reserve/commit calls and oversized requests fall through to the real
        /// VirtualAlloc. Traps (ud2) on failure.</summary>
        private void EmitCallVirtualAllocRaw()
        {
            string realLabel = NewLocalLabel("alloc-real");
            string growLabel = NewLocalLabel("alloc-grow");
            string okLabel = NewLocalLabel("alloc-ok");
            // Fast-path gate: rcx==0, r8d==0x3000, r9d==0x40, rdx<=1MB.
            EmitRegReg(0x85, Rcx, Rcx);
            EmitJccLocal(0x5, realLabel);              // jne real
            Emit(0x41, 0x81, 0xF8); EmitInt32(0x3000);  // cmp r8d, 0x3000
            EmitJccLocal(0x5, realLabel);              // jne real
            Emit(0x41, 0x81, 0xF9); EmitInt32(0x40);    // cmp r9d, 0x40
            EmitJccLocal(0x5, realLabel);              // jne real
            EmitMovRegImm64(Rax, 1024 * 1024);
            EmitRegReg(0x39, Rdx, Rax);                // cmp rdx, rax
            EmitJccLocal(0x7, realLabel);              // ja real (size > 1MB)
            // r11 = aligned size
            EmitRegReg(0x89, 11, Rdx);                 // mov r11, rdx
            Emit(0x49, 0x83, 0xC3, 0x0F);              // add r11, 15
            Emit(0x49, 0x81, 0xE3); EmitInt32(-16);    // and r11, -16
            EmitLeaString(Rcx, 0);                     // blob base
            EmitMovRegFromMemDisp(Rax, Rcx, 64);       // arena base
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0x4, growLabel);              // je grow (uninitialised)
            EmitMovRegFromMemDisp(Rax, Rcx, 72);       // offset
            EmitRegReg(0x01, Rax, 11);                 // needed = offset + aligned (add rax, r11)
            EmitMovMemDispFromReg(88, Rcx, R11);       // temp = aligned
            EmitMovRegFromMemDisp(Rdx, Rcx, 80);       // capacity
            EmitRegReg(0x39, Rdx, Rax);                // cmp capacity, needed
            EmitJccLocal(0x2, growLabel);              // jb grow
            EmitMovMemDispFromReg(72, Rcx, Rax);       // offset = needed
            Emit(0x4C, 0x29, 0xD8);                    // sub rax, r11 (old offset)
            EmitMovRegFromMemDisp(Rdx, Rcx, 64);       // arena base
            EmitRegReg(0x01, Rax, Rdx);                // rax = base + oldOffset
            EmitJmp(okLabel);
            // Grow: fresh 4MB chunk via the real VirtualAlloc.
            MarkLocalLabel(growLabel);
            EmitMovMemDispFromReg(88, Rcx, R11);       // temp = aligned (survives the call in blob)
            EmitXor32(Rcx);
            EmitMovRegImm64(Rdx, 4 * 1024 * 1024);
            Emit(0x41, 0xB8); EmitInt32(0x3000);
            Emit(0x41, 0xB9); EmitInt32(0x40);
            Emit(0x48, 0x83, 0xEC, 0x20);              // sub rsp, 32 (shadow)
            EmitBinderCall("VirtualAlloc");
            Emit(0x48, 0x83, 0xC4, 0x20);              // add rsp, 32
            EmitLeaString(Rcx, 0);
            EmitMovMemDispFromReg(64, Rcx, Rax);       // base = chunk
            EmitMovRegImm64(Rdx, 4 * 1024 * 1024);
            EmitMovMemDispFromReg(80, Rcx, Rdx);       // capacity = 4MB
            EmitMovRegFromMemDisp(Rdx, Rcx, 88);       // aligned
            EmitMovMemDispFromReg(72, Rcx, Rdx);       // offset = aligned
            // rax already holds the chunk base = result
            EmitJmp(okLabel);
            // Real VirtualAlloc path (reserve/commit/oversized/nonstandard).
            MarkLocalLabel(realLabel);
            EmitXor32(Rcx);
            Emit(0x41, 0xB8); EmitInt32(0x3000);
            Emit(0x41, 0xB9); EmitInt32(0x40);
            Emit(0x48, 0x83, 0xEC, 0x20);              // sub rsp, 32 (shadow)
            EmitBinderCall("VirtualAlloc");
            Emit(0x48, 0x83, 0xC4, 0x20);              // add rsp, 32
            EmitRegReg(0x85, Rax, Rax);                // test rax, rax
            EmitJccLocal(0x5, okLabel);                // jne ok (past the trap)
            Emit(0x0F, 0x0B);                          // ud2 (allocation failure traps)
            MarkLocalLabel(okLabel);
        }

        // ---------- dynamic objects & prototypes (TR-037) ----------
        // Every heap object carries two trailing slots after its declared
        // fields: dynamic-map head at 16+count*8, prototype at 16+(count+1)*8
        // (count = header[0]). Map nodes are {key(+16), value(+24), next(+32)}.

        private int DynObjSlot => SlotOffset("$dynObj");
        private int DynKeySlot => SlotOffset("$dynKey");
        private int DynNodeSlot => SlotOffset("$dynNode");
        private int DynValueSlot => SlotOffset("$dynValue");

        /// <summary>rax = prototype object for a class slot name, lazily allocating
        /// and publishing an empty prototype when the cell is still null
        /// (function-as-constructor prototypes, TR-037).</summary>
        private void EmitLoadProtoObject(string slotName)
        {
            if (!_slotOffsets.TryGetValue("$envSelf", out int envOff))
                throw Unsupported($"prototype load for '{slotName}' without an environment slot", null);
            string allocLocalLabel = NewLocalLabel("proto-obj-alloc-local");
            string allocGlobalLabel = NewLocalLabel("proto-obj-alloc-global");
            string globalLabel = NewLocalLabel("proto-obj-global");
            string syncLabel = NewLocalLabel("proto-obj-sync");
            string rememberLabel = NewLocalLabel("proto-obj-remember");
            string doneLabel = NewLocalLabel("proto-obj-done");
            int fieldDisp = 16 + EnvFieldIndex(slotName) * 8;
            EmitMovRegFromMem(Rax, envOff);
            EmitMovRegFromMemDisp(Rcx, Rax, fieldDisp); // local cell
            EmitMovMemFromReg(DynNodeSlot, Rcx);       // park local cell (or 0)
            EmitRegReg(0x85, Rcx, Rcx);
            EmitJccLocal(0x4, globalLabel);            // je global (no local cell)
            EmitMovRegFromMemDisp(Rax, Rcx, 16);       // cell.value
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0x5, doneLabel);              // jne done (exists)
            // Local cell exists but is empty. Another module may own the
            // prototype in the global env cell (imported classes): consult
            // it, and whichever prototype wins is synced back into the
            // local cell so later loads in this env agree (residual cleanup).
            MarkLocalLabel(globalLabel);
            EmitLeaString(Rax, 0);
            EmitMovRegFromMemDisp(Rdx, Rax, 56);       // global env or 0
            EmitRegReg(0x85, Rdx, Rdx);
            EmitJccLocal(0x4, allocLocalLabel);        // je allocLocal (no global env)
            EmitMovRegFromMemDisp(Rcx, Rdx, fieldDisp); // global cell
            EmitRegReg(0x85, Rcx, Rcx);
            EmitJccLocal(0x4, allocLocalLabel);        // je allocLocal (no global cell)
            EmitMovRegFromMemDisp(Rax, Rcx, 16);       // global cell.value
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0x5, syncLabel);              // jne sync (module-owned proto in rax, cell in rcx)
            EmitJmp(allocGlobalLabel);                 // global cell empty: allocate there too
            MarkLocalLabel(allocLocalLabel);
            EmitAllocRaw(0, 0, 32);                    // empty proto with dyn+proto slots
            EmitMovRegFromMem(Rcx, DynNodeSlot);       // local cell (or 0)
            EmitRegReg(0x85, Rcx, Rcx);
            EmitJccLocal(0x4, doneLabel);              // je done (nowhere to publish)
            EmitMovMemDispFromReg(16, Rcx, Rax);       // cell.value = new proto
            EmitJmp(doneLabel);
            MarkLocalLabel(allocGlobalLabel);
            EmitMovMemFromReg(SlotOffset("$concatL"), Rcx); // park global cell across alloc
            EmitAllocRaw(0, 0, 32);
            EmitMovRegFromMem(Rcx, SlotOffset("$concatL"));
            EmitMovMemDispFromReg(16, Rcx, Rax);       // global cell.value = new proto
            MarkLocalLabel(syncLabel);                 // rax = proto, rcx = global cell
            EmitMovRegFromMem(Rdx, DynNodeSlot);       // local cell (or 0)
            EmitRegReg(0x85, Rdx, Rdx);
            EmitJccLocal(0x4, rememberLabel);          // je remember (adopt global cell pointer)
            EmitRegReg(0x39, Rdx, Rcx);
            EmitJccLocal(0x4, doneLabel);              // je done (shared cell already)
            EmitMovMemDispFromReg(16, Rdx, Rax);       // local cell.value = proto
            EmitJmp(doneLabel);
            MarkLocalLabel(rememberLabel);
            EmitMovRegFromMem(Rdx, envOff);
            EmitMovMemDispFromReg(fieldDisp, Rdx, Rcx); // env.field = global cell
            MarkLocalLabel(doneLabel);
        }

        /// <summary>Resolve an object operand into $dynObj: class references resolve
        /// to their prototype object, everything else loads the value.</summary>
        private void EmitResolveDynObject(IrOperand operand, string operation)
        {
            if (operand.Kind == IrOperandKind.FunctionReference
                && protoSlotByClass.TryGetValue(operand.Name!, out string? slotName))
                EmitLoadProtoObject(slotName);
            else
                LoadIntOperand(operand, Rax, operation);
            EmitMovMemFromReg(DynObjSlot, Rax);
        }

        /// <summary>rcx = qword index of the dyn-map slot (headerCount+2) or proto
        /// slot (headerCount+3) for scale-8 addressing; rax = object (preserved).</summary>
        private void EmitRuntimeDynDisp(bool proto)
        {
            EmitMovRegFromMemDisp(Rcx, Rax, 0);
            Emit(0x48, 0x83, 0xC1, proto ? (byte)3 : (byte)2); // add rcx, 2 or 3
        }

        /// <summary>Branch to eqLabel when $dynNode's key string-equals $dynKey, else neLabel.</summary>
        private void EmitDynKeyEquals(string eqLabel, string neLabel)
        {
            EmitMovRegFromMem(Rax, DynNodeSlot);
            EmitMovRegFromMemDisp(Rax, Rax, 16);       // node key
            EmitMovRegFromMemDisp(Rcx, Rax, 0);        // lenA
            EmitMovRegFromMem(Rdx, DynKeySlot);
            EmitMovRegFromMemDisp(R8, Rdx, 0);         // lenB
            EmitRegReg(0x39, Rcx, R8);                 // cmp rcx, r8
            EmitJccLocal(0x5, neLabel);                // jne ne
            EmitRegReg(0x01, Rcx, Rcx);                // byte count
            EmitRegReg(0x89, Rsi, Rax);
            Emit(0x48, 0x83, 0xC6, 0x10);              // add rsi, 16
            EmitRegReg(0x89, Rdi, Rdx);
            Emit(0x48, 0x83, 0xC7, 0x10);              // add rdi, 16
            Emit(0xF3, 0xA6);                          // repe cmpsb
            EmitJccLocal(0x4, eqLabel);                // je eq
            EmitJmp(neLabel);
        }

        /// <summary>Branch to eqLabel when $dynKey string-equals the given literal.</summary>
        private void EmitKeyEqualsLiteral(string literal, string eqLabel, string neLabel)
        {
            EmitMovRegFromMem(Rax, DynKeySlot);
            EmitMovRegFromMemDisp(Rcx, Rax, 0);
            EmitMovRegImm64(Rdx, literal.Length);
            EmitRegReg(0x39, Rcx, Rdx);                // cmp rcx, rdx
            EmitJccLocal(0x5, neLabel);                // jne ne
            EmitRegReg(0x01, Rcx, Rcx);
            EmitRegReg(0x89, Rsi, Rax);
            Emit(0x48, 0x83, 0xC6, 0x10);              // add rsi, 16
            EmitLeaString(Rdi, internStringBlob(literal));
            Emit(0x48, 0x83, 0xC7, 0x10);              // add rdi, 16
            Emit(0xF3, 0xA6);                          // repe cmpsb
            EmitJccLocal(0x4, eqLabel);                // je eq
            EmitJmp(neLabel);
        }

        /// <summary>Jump to missLabel when rax looks like a runtime string
        /// (byteLength == 2*charLength and a NUL terminator at the data end),
        /// so dynamic lookup never treats string data as map nodes (TR-037).</summary>
        private void EmitJumpIfStringLike(string missLabel)
        {
            string notStringLabel = NewLocalLabel("dyn-not-string");
            EmitMovRegFromMemDisp(Rdx, Rax, 8);        // byte length
            EmitMovRegFromMemDisp(Rcx, Rax, 0);        // char length
            EmitRegReg(0x89, R8, Rcx);                 // mov r8, rcx
            EmitRegReg(0x01, R8, R8);                  // add r8, r8 (2*len)
            EmitRegReg(0x39, Rdx, R8);                 // cmp rdx, r8
            EmitJccLocal(0x5, notStringLabel);         // jne notString
            EmitLoadCharWord(Rdx, Rax, Rcx);           // word at data[len]
            EmitCmpDxImm8(0);
            EmitJccLocal(0x4, missLabel);              // je miss (string-like)
            MarkLocalLabel(notStringLabel);
        }

        /// <summary>Guard $dynObj for dynamic lookup: null, non-pointer values and
        /// (optionally) strings miss without dereferencing garbage (TR-037).</summary>
        private void EmitDynGuard(string missLabel, bool mayBeString)
        {
            EmitMovRegFromMem(Rax, DynObjSlot);
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0x4, missLabel);              // je miss (null)
            EmitJumpIfNotPromiseLike(missLabel);
            if (mayBeString) EmitJumpIfStringLike(missLabel);
            // Buffers are not dynamic objects: their header[0] is a byte
            // length, and reading a dyn-map slot at that index would
            // dereference adjacent allocations (TR-043).
            EmitMovRegFromMemDisp(Rcx, Rax, 8);
            EmitMovRegImm64(Rdx, BufferMagic);
            EmitRegReg(0x39, Rcx, Rdx);
            EmitJccLocal(0x4, missLabel);              // je miss (buffer)
        }

        /// <summary>Jump to notHeapLabel unless rax is a non-null pointer at/above
        /// the heap range (VirtualAlloc blocks and the interned string blob; blob
        /// strings are not 8-aligned, so no alignment requirement). Checked before
        /// any deref; values are untagged so small integers must never dereference.</summary>
        private void EmitJumpIfNotHeapShaped(string notHeapLabel)
        {
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0x4, notHeapLabel);             // je not (null)
            EmitMovRegImm64(Rcx, 0x10000);
            EmitRegReg(0x39, Rax, Rcx);
            EmitJccLocal(0x2, notHeapLabel);             // jb not (below heap range)
        }

        /// <summary>Jump to notStringLabel unless rax is string-shaped (heap pointer
        /// with header[8] == 2*header[0] and a plausible char length).</summary>
        private void EmitJumpIfNotStringShaped(string notStringLabel)
        {
            EmitJumpIfNotHeapShaped(notStringLabel);
            EmitMovRegFromMemDisp(Rcx, Rax, 0);          // char length
            EmitMovRegImm64(Rdx, 0x100000);
            EmitRegReg(0x39, Rcx, Rdx);
            EmitJccLocal(0x3, notStringLabel);           // jae not (implausible length)
            EmitMovRegFromMemDisp(Rdx, Rax, 8);          // byte length
            EmitRegReg(0x01, Rcx, Rcx);                  // chars*2
            EmitRegReg(0x39, Rdx, Rcx);
            EmitJccLocal(0x5, notStringLabel);           // jne not (header mismatch)
        }

        /// <summary>Search $dynObj's dynamic map, then its prototype chain.
        /// $dynNode = found node or 0. $dynObj ends at the last object searched.</summary>
        private void EmitDynFindChain(bool mayBeString = false)
        {
            string objLoop = NewLocalLabel("dyn-obj-loop");
            string nodeLoop = NewLocalLabel("dyn-node-loop");
            string nextNode = NewLocalLabel("dyn-next-node");
            string nextObj = NewLocalLabel("dyn-next-obj");
            string found = NewLocalLabel("dyn-found");
            string done = NewLocalLabel("dyn-done");
            EmitXor32(Rax);
            EmitMovMemFromReg(DynNodeSlot, Rax);
            EmitDynGuard(done, mayBeString);
            MarkLocalLabel(objLoop);
            EmitMovRegFromMem(Rax, DynObjSlot);
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0x4, done);                   // je done (null object; node==0)
            EmitRuntimeDynDisp(false);
            EmitMovRegFromIndex(Rdx, Rax, Rcx, 0);
            EmitMovMemFromReg(DynNodeSlot, Rdx);
            MarkLocalLabel(nodeLoop);
            EmitMovRegFromMem(Rax, DynNodeSlot);
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0x4, nextObj);                // je nextObj (map exhausted)
            EmitDynKeyEquals(found, nextNode);
            MarkLocalLabel(nextNode);
            EmitMovRegFromMem(Rax, DynNodeSlot);
            EmitMovRegFromMemDisp(Rcx, Rax, 32);
            EmitMovMemFromReg(DynNodeSlot, Rcx);
            EmitJmp(nodeLoop);
            MarkLocalLabel(nextObj);
            EmitMovRegFromMem(Rax, DynObjSlot);
            EmitRuntimeDynDisp(true);                     // prototype slot disp
            EmitMovRegFromIndex(Rdx, Rax, Rcx, 0);
            EmitMovMemFromReg(DynObjSlot, Rdx);
            EmitRegReg(0x85, Rdx, Rdx);
            EmitJccLocal(0x5, objLoop);                // jne objLoop (more prototype)
            EmitJmp(done);
            MarkLocalLabel(found);
            MarkLocalLabel(done);
        }

        /// <summary>Search only $dynObj's own dynamic map (no prototype walk).</summary>
        private void EmitDynFindOwn(bool mayBeString = false)
        {
            string nodeLoop = NewLocalLabel("dyn-own-loop");
            string nextNode = NewLocalLabel("dyn-own-next");
            string found = NewLocalLabel("dyn-own-found");
            string done = NewLocalLabel("dyn-own-done");
            EmitXor32(Rax);
            EmitMovMemFromReg(DynNodeSlot, Rax);
            EmitDynGuard(done, mayBeString);
            EmitMovRegFromMem(Rax, DynObjSlot);
            EmitRuntimeDynDisp(false);
            EmitMovRegFromIndex(Rdx, Rax, Rcx, 0);
            EmitMovMemFromReg(DynNodeSlot, Rdx);
            MarkLocalLabel(nodeLoop);
            EmitMovRegFromMem(Rax, DynNodeSlot);
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0x4, done);                   // je done (miss; node==0)
            EmitDynKeyEquals(found, nextNode);
            MarkLocalLabel(nextNode);
            EmitMovRegFromMem(Rax, DynNodeSlot);
            EmitMovRegFromMemDisp(Rcx, Rax, 32);
            EmitMovMemFromReg(DynNodeSlot, Rcx);
            EmitJmp(nodeLoop);
            MarkLocalLabel(found);
            MarkLocalLabel(done);
        }

        /// <summary>Store $dynValue under $dynKey in $dynObj's own map (allocating a node on miss).</summary>
        private void EmitDynStore(bool mayBeString = false)
        {
            string allocLabel = NewLocalLabel("dyn-store-alloc");
            string done = NewLocalLabel("dyn-store-done");
            // Stores skip the string-shape check: an empty object is shape-identical
            // to an empty string, and prototype objects must remain storable (TR-037).
            EmitDynGuard(done, mayBeString: false);
            EmitDynFindOwn(mayBeString: false);
            EmitMovRegFromMem(Rax, DynNodeSlot);
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0x4, allocLabel);             // je alloc (miss)
            EmitMovRegFromMem(Rcx, DynValueSlot);
            EmitMovMemDispFromReg(24, Rax, Rcx);       // existing node.value = $dynValue
            EmitJmp(done);
            MarkLocalLabel(allocLabel);
            EmitAllocRaw(3, 3, 40);
            EmitMovMemFromReg(DynNodeSlot, Rax);
            EmitMovRegFromMem(Rcx, DynKeySlot);
            EmitMovMemDispFromReg(16, Rax, Rcx);       // node.key
            EmitMovRegFromMem(Rcx, DynValueSlot);
            EmitMovMemDispFromReg(24, Rax, Rcx);       // node.value
            // Prepend (head insert); enumeration order is restored at the
            // Object.keys/for-in site by reverse-filling (P3.10).
            EmitMovRegFromMem(Rax, DynObjSlot);
            EmitRuntimeDynDisp(false);
            EmitMovRegFromIndex(Rdx, Rax, Rcx, 0);     // old head
            EmitMovRegFromMem(Rax, DynNodeSlot);
            EmitMovMemDispFromReg(32, Rax, Rdx);       // node.next = old head
            EmitMovRegFromMem(Rax, DynObjSlot);
            EmitRuntimeDynDisp(false);
            EmitMovRegFromMem(Rdx, DynNodeSlot);
            EmitMovMemIndexFromReg(Rax, Rcx, Rdx, 0);  // obj.dynHead = node
            MarkLocalLabel(done);
        }

        /// <summary>Load a value's bits into $dynValue (floats travel as bit patterns).</summary>
        private void EmitStoreDynValue(IrOperand value, string operation)
        {
            if (IsFloatOperand(value))
            {
                LoadFloatOperand(value, 0, operation);
                Emit(0x66, Rex(w: true), 0x0F, 0x7E, ModRm(3, 0, Rax)); // movq rax, xmm0
            }
            else
            {
                LoadIntOperand(value, Rax, operation);
            }
            EmitMovMemFromReg(DynValueSlot, Rax);
        }

        /// <summary>Load the receiver for an accessor-wrapper invocation into
        /// rcx. Plain accesses pass the accessed object; super accesses pass
        /// the current $this (the getter/setter runs on the instance, not
        /// the base prototype where the wrapper was found).</summary>
        private void EmitAccessorReceiver(IrInstruction instruction)
        {
            if (instruction.Left.Value is { Kind: IrOperandKind.Variable, Name: "$super" }
                && _slotOffsets.TryGetValue("$this", out int thisOff))
                EmitMovRegFromMem(Rcx, thisOff);
            else
                LoadIntOperand(instruction.Left.Value, Rcx, OperationName(instruction));
        }

        private void EmitLoadMember(IrInstruction instruction)
        {
            if (instruction.Result is null || instruction.Left is null || instruction.Name is null) throw Unsupported(instruction);
            if (OperandLayout(instruction.Left.Value) is { IsString: true })
            {
                if (instruction.Name != "length")
                    throw Unsupported($"LoadMember '{instruction.Name}' on a string (only 'length' is supported)", instruction);
                string nullLabel = NewLocalLabel("str-len-null");
                string lenDoneLabel = NewLocalLabel("str-len-done");
                LoadIntOperand(instruction.Left.Value, Rax, OperationName(instruction));
                EmitRegReg(0x85, Rax, Rax);
                EmitJccLocal(0x4, nullLabel);            // je null (undefined receiver)
                EmitMovRegFromMemDisp(Rax, Rax, 0); // header[0] = length
                EmitJmp(lenDoneLabel);
                MarkLocalLabel(nullLabel);
                EmitXor32(Rax);
                MarkLocalLabel(lenDoneLabel);
                EmitMovMemFromReg(SlotOffset(instruction.Result), Rax);
                return;
            }
            AllocLayout? layout = OperandLayout(instruction.Left.Value);
            if (layout is { IsArray: true })
            {
                if (instruction.Name != "length")
                    throw Unsupported($"LoadMember '{instruction.Name}' on an array value (only 'length' is supported)", instruction);
                string nullLabel = NewLocalLabel("arr-len-null");
                string lenDoneLabel = NewLocalLabel("arr-len-done");
                LoadIntOperand(instruction.Left.Value, Rax, OperationName(instruction));
                EmitRegReg(0x85, Rax, Rax);
                EmitJccLocal(0x4, nullLabel);            // je null (undefined receiver)
                EmitMovRegFromMemDisp(Rax, Rax, 0); // header[0] = length (TR-039)
                EmitJmp(lenDoneLabel);
                MarkLocalLabel(nullLabel);
                EmitXor32(Rax);
                MarkLocalLabel(lenDoneLabel);
                EmitMovMemFromReg(SlotOffset(instruction.Result), Rax);
                return;
            }
            if (layout is not null && layout.Fields.Contains(instruction.Name))
            {
                int disp = 16 + FieldIndex(layout, instruction.Name) * 8;
                string nullLabel = NewLocalLabel("field-null");
                string mirrorCheckLabel = NewLocalLabel("field-mirror-check");
                string keepLayoutLabel = NewLocalLabel("field-keep-layout");
                string fieldDoneLabel = NewLocalLabel("field-done");
                LoadIntOperand(instruction.Left.Value, Rax, OperationName(instruction));
                EmitRegReg(0x85, Rax, Rax);
                EmitJccLocal(0x4, nullLabel);            // je null (undefined receiver: extracted method calls)
                EmitMovRegFromMemDisp(Rax, Rax, disp);
                EmitJmp(mirrorCheckLabel);
                MarkLocalLabel(nullLabel);
                EmitXor32(Rax);
                MarkLocalLabel(mirrorCheckLabel);
                // Prefer the own dyn mirror when present: layout stores
                // always mirror, but dyn stores (e.g. base-class accessors
                // running on a derived-layout instance) update only the
                // mirror, so it is never staler than the layout slot.
                EmitMovMemFromReg(ArrElemSlot, Rax);     // park layout value
                LoadIntOperand(instruction.Left.Value, Rax, OperationName(instruction));
                EmitMovMemFromReg(DynObjSlot, Rax);
                EmitLeaString(Rax, internStringBlob(instruction.Name));
                EmitMovMemFromReg(DynKeySlot, Rax);
                EmitDynFindOwn(mayBeString: false);
                EmitMovRegFromMem(Rax, DynNodeSlot);
                EmitRegReg(0x85, Rax, Rax);
                EmitJccLocal(0x4, keepLayoutLabel);      // je keep (no mirror)
                EmitMovRegFromMemDisp(Rax, Rax, 24);     // mirror value wins
                EmitJmp(fieldDoneLabel);
                MarkLocalLabel(keepLayoutLabel);
                EmitMovRegFromMem(Rax, ArrElemSlot);
                MarkLocalLabel(fieldDoneLabel);
                EmitMovMemFromReg(SlotOffset(instruction.Result), Rax);
                return;
            }
            // Dynamic path (TR-037): computed/unknown fields via the dyn map + prototype chain.
            if (instruction.Name == "prototype"
                && instruction.Left.Value.Kind == IrOperandKind.FunctionReference
                && protoSlotByClass.TryGetValue(instruction.Left.Value.Name!, out string? protoSlotName))
            {
                EmitLoadProtoObject(protoSlotName);
                EmitMovMemFromReg(SlotOffset(instruction.Result), Rax);
                return;
            }
            int resultSlot = SlotOffset(instruction.Result);
            string missLabel = NewLocalLabel("dyn-load-miss");
            string doneLabel = NewLocalLabel("dyn-load-done");
            // C.prototype on a constructor object value {code,proto,env,tag=1} (TR-037).
            if (instruction.Name == "prototype"
                && instruction.Left.Value.Kind is IrOperandKind.Register or IrOperandKind.Variable)
            {
                string notCtorLabel = NewLocalLabel("dyn-proto-not-ctor");
                LoadIntOperand(instruction.Left.Value, Rax, OperationName(instruction));
                EmitRegReg(0x85, Rax, Rax);
                EmitJccLocal(0x4, notCtorLabel);        // je notCtor (null)
                EmitMovRegFromMemDisp(Rcx, Rax, 0);
                EmitMovRegImm64(Rdx, 4);
                EmitRegReg(0x39, Rcx, Rdx);
                EmitJccLocal(0x5, notCtorLabel);        // jne notCtor
                EmitMovRegFromMemDisp(Rcx, Rax, 40);    // tag
                EmitMovRegImm64(Rdx, 1);
                EmitRegReg(0x39, Rcx, Rdx);
                EmitJccLocal(0x5, notCtorLabel);        // jne notCtor
                EmitMovRegFromMemDisp(Rcx, Rax, 24);    // proto
                EmitMovMemFromReg(resultSlot, Rcx);
                EmitJmp(doneLabel);
                MarkLocalLabel(notCtorLabel);
            }
            EmitResolveDynObject(instruction.Left.Value, OperationName(instruction));
            EmitLeaString(Rax, internStringBlob(instruction.Name));
            EmitMovMemFromReg(DynKeySlot, Rax);
            EmitDynFindChain(mayBeString: layout is null);
            EmitMovRegFromMem(Rax, DynNodeSlot);
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0x4, missLabel);              // je miss (undefined)
            EmitMovRegFromMemDisp(Rcx, Rax, 24);
            // Getter intercept (TR-040): wrapper objects tagged 5 are invoked.
            {
                string notGetterLabel = NewLocalLabel("dyn-get-notgetter");
                EmitMovMemFromReg(ArrElemSlot, Rcx);       // park value
                EmitRegReg(0x89, Rax, Rcx);                // mov rax, rcx
                EmitJumpIfNotHeapShaped(notGetterLabel);
                EmitRegReg(0x89, Rcx, Rax);                // mov rcx, rax (alignment: -1-sized values)
                Emit(0x48, 0x83, 0xE1, 0x07);                  // and rcx, 7
                EmitJccLocal(0x5, notGetterLabel);           // jne notGetter
                EmitMovRegFromMemDisp(Rcx, Rax, 32);       // wrapper tag field
                EmitMovRegImm64(Rdx, 5);
                EmitRegReg(0x39, Rcx, Rdx);
                EmitJccLocal(0x5, notGetterLabel);         // jne notGetter
                EmitMovRegFromMemDisp(R10, Rax, 24);       // env
                EmitMovRegFromMemDisp(Rax, Rax, 16);       // code
                EmitAccessorReceiver(instruction); // this (super accesses: current $this)
                Emit(0x48, 0x83, 0xEC, 0x20);
                Emit(0xFF, 0xD0);                          // call rax
                Emit(0x48, 0x83, 0xC4, 0x20);
                EmitMovMemFromReg(resultSlot, Rax);
                EmitJmp(doneLabel);
                MarkLocalLabel(notGetterLabel);
                EmitMovRegFromMem(Rcx, ArrElemSlot);
            }
            EmitMovMemFromReg(resultSlot, Rcx);
            EmitJmp(doneLabel);
            MarkLocalLabel(missLabel);
            if (instruction.Name == "length")
            {
                // Unannotated array/string receivers (layout unknown at compile
                // time) miss the dynamic map; header[0] is still the length.
                string notHeapLabel = NewLocalLabel("dyn-length-notheap");
                LoadIntOperand(instruction.Left.Value, Rax, OperationName(instruction));
                EmitJumpIfNotHeapShaped(notHeapLabel);
                EmitMovRegFromMemDisp(Rax, Rax, 0);
                EmitMovMemFromReg(resultSlot, Rax);
                EmitJmp(doneLabel);
                MarkLocalLabel(notHeapLabel);
            }
            EmitXor32(Rax);
            EmitMovMemFromReg(resultSlot, Rax);
            MarkLocalLabel(doneLabel);
        }

        private void EmitStoreMember(IrInstruction instruction)
        {
            if (instruction.Left is null || instruction.Right is null || instruction.Name is null) throw Unsupported(instruction);
            AllocLayout? layout = OperandLayout(instruction.Left.Value);
            if (layout is { IsArray: true })
            {
                if (instruction.Name != "length")
                    throw Unsupported($"StoreMember '{instruction.Name}' on an array value (only 'length' is supported)", instruction);
                // arr.length = n: clamp negatives to 0, grow capacity when
                // needed, then set header[0] (TR-039).
                string nonNegLabel = NewLocalLabel("arr-len-nonneg");
                string clampedLabel = NewLocalLabel("arr-len-clamped");
                LoadIntOperand(instruction.Right.Value, Rax, OperationName(instruction));
                EmitRegReg(0x85, Rax, Rax);
                EmitJccLocal(0xD, nonNegLabel);          // jge nonNeg
                EmitXor32(Rax);
                EmitJmp(clampedLabel);
                MarkLocalLabel(nonNegLabel);
                EmitMovMemFromReg(ArrTmp2Slot, Rax);
                MarkLocalLabel(clampedLabel);
                EmitMovMemFromReg(ArrTmp2Slot, Rax);
                string skipLabel = NewLocalLabel("arr-len-store-skip");
                LoadIntOperand(instruction.Left.Value, Rax, OperationName(instruction));
                EmitRegReg(0x85, Rax, Rax);
                EmitJccLocal(0x4, skipLabel);            // je skip (undefined receiver)
                EmitMovMemFromReg(ArrObjSlot, Rax);
                EmitGrowArrayIfNeeded(instruction.Left.Value);
                EmitMovRegFromMem(Rax, ArrObjSlot);
                EmitMovRegFromMem(Rcx, ArrTmp2Slot);
                EmitMovMemDispFromReg(0, Rax, Rcx);
                MarkLocalLabel(skipLabel);
                return;
            }
            if (layout is not null && layout.Fields.Contains(instruction.Name))
            {
                int disp = 16 + FieldIndex(layout, instruction.Name) * 8;
                IrOperand value = instruction.Right.Value;
                bool isFloat = IsFloatOperand(value);
                string skipLabel = NewLocalLabel("field-store-skip");
                if (isFloat) LoadFloatOperand(value, 1, OperationName(instruction));
                else LoadIntOperand(value, Rdx, OperationName(instruction));
                LoadIntOperand(instruction.Left.Value, Rax, OperationName(instruction));
                EmitRegReg(0x85, Rax, Rax);
                EmitJccLocal(0x4, skipLabel);            // je skip (undefined receiver)
                if (isFloat) EmitMovsdMemDispFromXmm(disp, Rax, 1);
                else EmitMovMemDispFromReg(disp, Rax, Rdx);
                // Mirror into the dynamic map so layout-less readers (plain
                // functions assigned as methods) can find the value (TR-037).
                LoadIntOperand(instruction.Left.Value, Rax, OperationName(instruction));
                EmitMovMemFromReg(DynObjSlot, Rax);
                EmitLeaString(Rax, internStringBlob(instruction.Name));
                EmitMovMemFromReg(DynKeySlot, Rax);
                EmitStoreDynValue(value, OperationName(instruction));
                EmitDynStore(mayBeString: false);
                MarkLocalLabel(skipLabel);
                return;
            }
            EmitResolveDynObject(instruction.Left.Value, OperationName(instruction));
            EmitLeaString(Rax, internStringBlob(instruction.Name));
            EmitMovMemFromReg(DynKeySlot, Rax);
            EmitStoreDynValue(instruction.Right.Value, OperationName(instruction));
            // Setter intercept (TR-040): a "$setter" wrapper (tag 6) on the
            // chain intercepts the write instead of storing a data property.
            string setterDoneLabel = NewLocalLabel("dyn-setter-done");
            {
                string noSetterLabel = NewLocalLabel("dyn-setter-none");
                EmitLeaString(Rax, internStringBlob(instruction.Name + "$setter"));
                EmitMovMemFromReg(DynKeySlot, Rax);
                EmitDynFindChain(mayBeString: false);
                EmitMovRegFromMem(Rax, DynNodeSlot);
                EmitRegReg(0x85, Rax, Rax);
                EmitJccLocal(0x4, noSetterLabel);          // je noSetter
                EmitMovRegFromMemDisp(Rcx, Rax, 24);
                EmitMovMemFromReg(ArrElemSlot, Rcx);
                EmitRegReg(0x89, Rax, Rcx);
                EmitJumpIfNotHeapShaped(noSetterLabel);
                EmitRegReg(0x89, Rcx, Rax);                // mov rcx, rax (alignment: -1-sized values)
                Emit(0x48, 0x83, 0xE1, 0x07);                  // and rcx, 7
                EmitJccLocal(0x5, noSetterLabel);            // jne noSetter
                EmitMovRegFromMemDisp(Rcx, Rax, 32);       // wrapper tag field
                EmitMovRegImm64(Rdx, 6);
                EmitRegReg(0x39, Rcx, Rdx);
                EmitJccLocal(0x5, noSetterLabel);          // jne noSetter
                EmitMovRegFromMemDisp(R10, Rax, 24);       // env
                EmitMovRegFromMemDisp(Rax, Rax, 16);       // code
                if (IsFloatOperand(instruction.Right.Value))
                    EmitMovsdXmmFromMem(0, DynValueSlot);
                else
                    EmitMovRegFromMem(Rdx, DynValueSlot);
                EmitAccessorReceiver(instruction); // this (super accesses: current $this)
                Emit(0x48, 0x83, 0xEC, 0x20);
                Emit(0xFF, 0xD0);                          // call rax
                Emit(0x48, 0x83, 0xC4, 0x20);
                EmitJmp(setterDoneLabel);
                MarkLocalLabel(noSetterLabel);
                EmitResolveDynObject(instruction.Left.Value, OperationName(instruction));
                EmitLeaString(Rax, internStringBlob(instruction.Name));
                EmitMovMemFromReg(DynKeySlot, Rax);
            }
            EmitDynStore(mayBeString: layout is null);
            MarkLocalLabel(setterDoneLabel);
        }

        private bool TryStaticIndex(IrOperand index, out int staticIndex)
        {
            staticIndex = -1;
            if (index is { Kind: IrOperandKind.Constant, Constant: { Kind: IrConstantKind.Numeric, Number: { } n } }
                && n == Math.Truncate(n) && n >= 0 && n <= int.MaxValue)
            {
                staticIndex = (int)n;
                return true;
            }
            return false;
        }

        private void EmitLoadIndex(IrInstruction instruction)
        {
            if (instruction.Result is null || instruction.Left is null || instruction.Right is null) throw Unsupported(instruction);
            if (OperandLayout(instruction.Left.Value) is { IsString: true } stringLayout)
            {
                string nullZeroLabel = NewLocalLabel("str-idx-nullzero");
                string notNullLabel = NewLocalLabel("str-idx-notnull");
                LoadIntOperand(instruction.Left.Value, Rax, OperationName(instruction));
                EmitRegReg(0x85, Rax, Rax);
                EmitJccLocal(0x4, nullZeroLabel);        // je null (undefined receiver)
                EmitJmp(notNullLabel);
                MarkLocalLabel(nullZeroLabel);
                EmitXor32(Rax);
                MarkLocalLabel(notNullLabel);
                if (TryStaticIndex(instruction.Right.Value, out int sIndex))
                {
                    // Out-of-range reads yield undefined (0), not a trap.
                    if (sIndex >= stringLayout.Capacity) EmitXor32(Rax);
                    else EmitMovzxRegFromMemDisp(Rax, Rax, 16 + sIndex * 2);
                }
                else
                {
                    string zeroLabel = NewLocalLabel("str-idx-zero");
                    string doneLabel = NewLocalLabel("str-idx-done");
                    LoadIntConverted(instruction.Right.Value, Rcx, OperationName(instruction));
                    EmitJumpIfIndexOutOfRange(Rax, Rcx, 0, zeroLabel);
                    EmitMovzxRegFromIndex(Rax, Rax, Rcx, 16);
                    EmitJmp(doneLabel);
                    MarkLocalLabel(zeroLabel);
                    EmitXor32(Rax);
                    MarkLocalLabel(doneLabel);
                }
                EmitMovMemFromReg(SlotOffset(instruction.Result), Rax);
                return;
            }
            AllocLayout? layout = OperandLayout(instruction.Left.Value);
            if (layout is { IsArray: true })
            {
                string zeroLabel = NewLocalLabel("arr-idx-zero");
                string doneLabel = NewLocalLabel("arr-idx-done");
                LoadIntOperand(instruction.Left.Value, Rax, OperationName(instruction));
                EmitRegReg(0x85, Rax, Rax);
                EmitJccLocal(0x4, zeroLabel);            // je zero (undefined receiver)
                if (TryStaticIndex(instruction.Right.Value, out int staticIndex) && staticIndex < layout.Capacity)
                {
                    EmitMovRegFromMemDisp(Rax, Rax, 16 + staticIndex * 8);
                }
                else if (TryStaticIndex(instruction.Right.Value, out int deferredIndex))
                {
                    // Beyond the compile-time capacity (grown at runtime, TR-039):
                    // fall back to the capacity-checked dynamic load.
                    EmitMovRegImm64(Rcx, deferredIndex);
                    EmitJumpIfIndexOutOfRange(Rax, Rcx, 8, zeroLabel);
                    EmitMovRegFromIndex(Rax, Rax, Rcx, 16);
                }
                else
                {
                    LoadIntConverted(instruction.Right.Value, Rcx, OperationName(instruction));
                    EmitJumpIfIndexOutOfRange(Rax, Rcx, 8, zeroLabel);
                    EmitMovRegFromIndex(Rax, Rax, Rcx, 16);
                }
                EmitJmp(doneLabel);
                MarkLocalLabel(zeroLabel);
                EmitXor32(Rax);
                MarkLocalLabel(doneLabel);
                EmitMovMemFromReg(SlotOffset(instruction.Result), Rax);
                return;
            }
            // Computed property access on an object (TR-037): fixed fields match
            // by runtime key first, then the dynamic map + prototype chain.
            int dynResultSlot = SlotOffset(instruction.Result);
            string dynDone = NewLocalLabel("dyn-index-load-done");
            string dynMiss = NewLocalLabel("dyn-index-load-miss");
            EmitResolveDynObject(instruction.Left.Value, OperationName(instruction));
            LoadIntConverted(instruction.Right.Value, Rax, OperationName(instruction));
            EmitMovMemFromReg(DynKeySlot, Rax);
            if (layout is { IsArray: false })
            {
                for (int fi = 0; fi < layout.Fields.Count; fi++)
                {
                    string fieldName = layout.Fields[fi];
                    string foundLabel = NewLocalLabel("dyn-fixed-found");
                    string nextLabel = NewLocalLabel("dyn-fixed-next");
                    EmitKeyEqualsLiteral(fieldName, foundLabel, nextLabel);
                    MarkLocalLabel(foundLabel);
                    EmitMovRegFromMem(Rax, DynObjSlot);
                    EmitMovRegFromMemDisp(Rcx, Rax, 16 + fi * 8);
                    EmitMovMemFromReg(ArrElemSlot, Rcx); // park layout value
                    string keepLayoutLabel = NewLocalLabel("dyn-fixed-keep");
                    string mirrorDoneLabel = NewLocalLabel("dyn-fixed-mirror-done");
                    EmitDynFindOwn(mayBeString: false);
                    EmitMovRegFromMem(Rax, DynNodeSlot);
                    EmitRegReg(0x85, Rax, Rax);
                    EmitJccLocal(0x4, keepLayoutLabel);  // je keep (no mirror)
                    EmitMovRegFromMemDisp(Rcx, Rax, 24); // mirror value wins
                    EmitJmp(mirrorDoneLabel);
                    MarkLocalLabel(keepLayoutLabel);
                    EmitMovRegFromMem(Rcx, ArrElemSlot);
                    MarkLocalLabel(mirrorDoneLabel);
                    EmitMovMemFromReg(dynResultSlot, Rcx);
                    EmitJmp(dynDone);
                    MarkLocalLabel(nextLabel);
                }
            }
            EmitDynFindChain(mayBeString: layout is null);
            EmitMovRegFromMem(Rax, DynNodeSlot);
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0x4, dynMiss);                // je miss (undefined)
            EmitMovRegFromMemDisp(Rcx, Rax, 24);
            // Getter intercept for computed access (TR-040): tagged wrappers invoke.
            {
                string notGetterLabel2 = NewLocalLabel("dyn-idx-get-notgetter");
                EmitMovMemFromReg(ArrElemSlot, Rcx);
                EmitRegReg(0x89, Rax, Rcx);
                EmitJumpIfNotHeapShaped(notGetterLabel2);
                EmitRegReg(0x89, Rcx, Rax);                // mov rcx, rax (alignment: -1-sized values)
                Emit(0x48, 0x83, 0xE1, 0x07);                  // and rcx, 7
                EmitJccLocal(0x5, notGetterLabel2);          // jne notGetter
                EmitMovRegFromMemDisp(Rcx, Rax, 32);       // wrapper tag field
                EmitMovRegImm64(Rdx, 5);
                EmitRegReg(0x39, Rcx, Rdx);
                EmitJccLocal(0x5, notGetterLabel2);        // jne notGetter
                EmitMovRegFromMemDisp(R10, Rax, 24);       // env
                EmitMovRegFromMemDisp(Rax, Rax, 16);       // code
                EmitAccessorReceiver(instruction); // this (super accesses: current $this)
                Emit(0x48, 0x83, 0xEC, 0x20);
                Emit(0xFF, 0xD0);                          // call rax
                Emit(0x48, 0x83, 0xC4, 0x20);
                EmitMovMemFromReg(dynResultSlot, Rax);
                EmitJmp(dynDone);
                MarkLocalLabel(notGetterLabel2);
                EmitMovRegFromMem(Rcx, ArrElemSlot);
            }
            EmitMovMemFromReg(dynResultSlot, Rcx);
            EmitJmp(dynDone);
            MarkLocalLabel(dynMiss);
            {
                // Unannotated receivers (layout unknown): strings yield the char
                // code, arrays the element, both bounded by header[0] length;
                // anything else (or out of range) yields 0 (undefined).
                string notStringLabel = NewLocalLabel("dyn-idx-notstring");
                string zeroLabel = NewLocalLabel("dyn-idx-zero");
                string idxDoneLabel = NewLocalLabel("dyn-idx-done");
                LoadIntOperand(instruction.Left.Value, Rax, OperationName(instruction));
                EmitJumpIfNotStringShaped(notStringLabel);
                EmitMovRegFromMem(Rcx, DynKeySlot);          // index
                EmitMovRegFromMemDisp(Rdx, Rax, 0);          // char length
                EmitRegReg(0x39, Rcx, Rdx);
                EmitJccLocal(0x3, zeroLabel);                // jae out of range
                EmitMovzxRegFromIndex(Rax, Rax, Rcx, 16);    // char code
                EmitJmp(idxDoneLabel);
                MarkLocalLabel(notStringLabel);
                LoadIntOperand(instruction.Left.Value, Rax, OperationName(instruction));
                EmitJumpIfNotHeapShaped(zeroLabel);
                // Buffer receivers (TR-043): header[8] == buffer magic -> byte load.
                string bufferLabel = NewLocalLabel("dyn-idx-buffer");
                string arrayLabel = NewLocalLabel("dyn-idx-array");
                EmitRegReg(0x89, Rcx, Rax);
                Emit(0x48, 0x83, 0xE1, 0x07); // and rcx, 7
                EmitJccLocal(0x5, arrayLabel);
                EmitMovRegFromMemDisp(Rcx, Rax, 8);
                EmitMovRegImm64(Rdx, BufferMagic);
                EmitRegReg(0x39, Rcx, Rdx);
                EmitJccLocal(0x5, arrayLabel); // header8 != buffer magic -> array path
                EmitJmp(bufferLabel);
                MarkLocalLabel(arrayLabel);
                EmitMovRegFromMem(Rcx, DynKeySlot);
                EmitMovRegFromMemDisp(Rdx, Rax, 0);          // element count
                EmitRegReg(0x39, Rcx, Rdx);
                EmitJccLocal(0x3, zeroLabel);                // jae out of range
                EmitMovRegFromIndex(Rax, Rax, Rcx, 16);      // element
                EmitJmp(idxDoneLabel);
                MarkLocalLabel(bufferLabel);
                EmitMovRegFromMem(Rcx, DynKeySlot);
                EmitMovRegFromMemDisp(Rdx, Rax, 0);          // byte length
                EmitRegReg(0x39, Rcx, Rdx);
                EmitJccLocal(0x3, zeroLabel);                // jae out of range
                Emit(0x0F, 0xB6, 0x84, 0x08); EmitInt32(16); // movzx eax, byte [rax+rcx+16]
                EmitJmp(idxDoneLabel);
                MarkLocalLabel(zeroLabel);
                EmitXor32(Rax);
                MarkLocalLabel(idxDoneLabel);
                EmitMovMemFromReg(dynResultSlot, Rax);
                EmitJmp(dynDone);
            }
            MarkLocalLabel(dynDone);
        }

        private void EmitStoreIndex(IrInstruction instruction)
        {
            if (instruction.Left is null || instruction.Right is null || instruction.Arguments.Count == 0) throw Unsupported(instruction);
            IrOperand value = instruction.Arguments[0].Operand;
            AllocLayout? layout = OperandLayout(instruction.Left.Value);
            if (layout is { IsString: true })
                throw Unsupported("StoreIndex on a string value", instruction);
            if (layout is { IsArray: true })
            {
                // Grow to fit index+1 when beyond capacity, store, then bump
                // header[0] length when the index reaches past it (TR-039).
                string bumpDoneLabel = NewLocalLabel("arr-store-bump-done");
                LoadIntOperand(instruction.Left.Value, Rax, OperationName(instruction));
                EmitRegReg(0x85, Rax, Rax);
                EmitJccLocal(0x4, bumpDoneLabel);        // je done (undefined receiver)
                EmitMovMemFromReg(ArrObjSlot, Rax);
                if (TryStaticIndex(instruction.Right.Value, out int staticIndex))
                    EmitMovRegImm64(Rax, staticIndex);
                else
                    LoadIntConverted(instruction.Right.Value, Rax, OperationName(instruction));
                EmitMovMemFromReg(ArrTmpSlot, Rax);      // index
                Emit(0x48, 0xFF, 0xC0);                  // inc rax (required = index+1)
                EmitMovMemFromReg(ArrTmp2Slot, Rax);
                EmitGrowArrayIfNeeded(instruction.Left.Value);
                bool isFloat = IsFloatOperand(value);
                if (isFloat) LoadFloatOperand(value, 1, OperationName(instruction));
                else LoadIntOperand(value, Rdx, OperationName(instruction));
                EmitMovRegFromMem(Rax, ArrObjSlot);
                EmitMovRegFromMem(Rcx, ArrTmpSlot);
                if (isFloat) EmitMovsdMemIndexFromXmm(Rax, Rcx, 1, 16);
                else EmitMovMemIndexFromReg(Rax, Rcx, Rdx, 16);
                // length = max(length, index+1)
                EmitMovRegFromMem(Rax, ArrObjSlot);
                EmitMovRegFromMemDisp(Rdx, Rax, 0);
                EmitMovRegFromMem(Rcx, ArrTmpSlot);
                Emit(0x48, 0xFF, 0xC1);                  // inc rcx
                EmitRegReg(0x39, Rdx, Rcx);              // cmp len, index+1
                EmitJccLocal(0x3, bumpDoneLabel);        // jae done (length already covers)
                EmitMovMemDispFromReg(0, Rax, Rcx);
                MarkLocalLabel(bumpDoneLabel);
                return;
            }
            // Computed property store on an object (TR-037).
            string dynDone = NewLocalLabel("dyn-index-store-done");
            EmitResolveDynObject(instruction.Left.Value, OperationName(instruction));
            LoadIntConverted(instruction.Right.Value, Rax, OperationName(instruction));
            EmitMovMemFromReg(DynKeySlot, Rax);
            EmitStoreDynValue(value, OperationName(instruction));
            // Computed setter intercept (TR-040-D): a "$setter" wrapper
            // (tag 6) for the runtime key intercepts the write, matching
            // named-access semantics (super stores pass the current $this).
            {
                string noSetterLabel = NewLocalLabel("dyn-idx-setter-none");
                EmitMovRegFromMem(Rax, DynKeySlot);
                EmitMovMemFromReg(ArrTmpSlot, Rax);          // park original key
                EmitJumpIfNotStringShaped(noSetterLabel);    // non-string keys can't name accessors
                EmitStringConcat(instruction, instruction.Right.Value,
                    IrOperand.Literal(IrConstant.String("$setter")), ArrTmp2Slot);
                EmitMovRegFromMem(Rax, ArrTmp2Slot);
                EmitMovMemFromReg(DynKeySlot, Rax);
                EmitDynFindChain(mayBeString: false);
                EmitMovRegFromMem(Rax, DynNodeSlot);
                EmitRegReg(0x85, Rax, Rax);
                EmitJccLocal(0x4, noSetterLabel);            // je noSetter (miss)
                EmitMovRegFromMemDisp(Rcx, Rax, 24);
                EmitMovMemFromReg(ArrElemSlot, Rcx);         // park wrapper value
                EmitRegReg(0x89, Rax, Rcx);
                EmitJumpIfNotHeapShaped(noSetterLabel);
                EmitRegReg(0x89, Rcx, Rax);                  // mov rcx, rax (alignment: -1-sized values)
                Emit(0x48, 0x83, 0xE1, 0x07);                // and rcx, 7
                EmitJccLocal(0x5, noSetterLabel);            // jne noSetter
                EmitMovRegFromMemDisp(Rcx, Rax, 32);         // wrapper tag field
                EmitMovRegImm64(Rdx, 6);
                EmitRegReg(0x39, Rcx, Rdx);
                EmitJccLocal(0x5, noSetterLabel);            // jne noSetter
                EmitMovRegFromMemDisp(R10, Rax, 24);         // env
                EmitMovRegFromMemDisp(Rax, Rax, 16);         // code
                if (IsFloatOperand(value))
                    EmitMovsdXmmFromMem(0, DynValueSlot);
                else
                    EmitMovRegFromMem(Rdx, DynValueSlot);
                EmitAccessorReceiver(instruction);          // this (super stores: current $this)
                Emit(0x48, 0x83, 0xEC, 0x20);
                Emit(0xFF, 0xD0);                            // call rax
                Emit(0x48, 0x83, 0xC4, 0x20);
                EmitJmp(dynDone);
                MarkLocalLabel(noSetterLabel);
                // The find chain leaves DynObj at the last object searched;
                // re-resolve the store target before the fixed-field loop.
                EmitResolveDynObject(instruction.Left.Value, OperationName(instruction));
                EmitMovRegFromMem(Rax, ArrTmpSlot);
                EmitMovMemFromReg(DynKeySlot, Rax);          // restore original key
            }
            if (layout is { IsArray: false })
            {
                for (int fi = 0; fi < layout.Fields.Count; fi++)
                {
                    string fieldName = layout.Fields[fi];
                    string foundLabel = NewLocalLabel("dyn-store-fixed-found");
                    string nextLabel = NewLocalLabel("dyn-store-fixed-next");
                    EmitKeyEqualsLiteral(fieldName, foundLabel, nextLabel);
                    MarkLocalLabel(foundLabel);
                    int disp = 16 + fi * 8;
                    bool isFloat = IsFloatOperand(value);
                    if (isFloat) LoadFloatOperand(value, 1, OperationName(instruction));
                    else LoadIntOperand(value, Rdx, OperationName(instruction));
                    EmitMovRegFromMem(Rax, DynObjSlot);
                    if (isFloat) EmitMovsdMemDispFromXmm(disp, Rax, 1);
                    else EmitMovMemDispFromReg(disp, Rax, Rdx);
                    EmitDynStore(mayBeString: false); // mirror for layout-less readers (TR-037)
                    EmitJmp(dynDone);
                    MarkLocalLabel(nextLabel);
                }
            }
            if (layout is null)
            {
                // Unannotated receivers: an existing dynamic property wins;
                // otherwise heap-shaped non-strings take the array store.
                string dynStoreObjectLabel = NewLocalLabel("dyn-store-object2");
                string notStringLabel = NewLocalLabel("dyn-store-notstring");
                string bumpDone2Label = NewLocalLabel("dyn-store-bump-done");
                EmitDynFindChain(mayBeString: true);
                EmitMovRegFromMem(Rax, DynNodeSlot);
                EmitRegReg(0x85, Rax, Rax);
                EmitJccLocal(0x5, dynStoreObjectLabel);  // jne found â†’ dynamic store below
                LoadIntOperand(instruction.Left.Value, Rax, OperationName(instruction));
                EmitMovMemFromReg(ArrObjSlot, Rax);
                EmitJumpIfNotHeapShaped(dynDone);        // primitives: store ignored
                EmitJumpIfNotStringShaped(notStringLabel);
                EmitJmp(dynDone);                        // strings: store ignored (sloppy mode)
                MarkLocalLabel(notStringLabel);
                // Buffer receivers (TR-043 residual): magic header -> byte store.
                {
                    string notBufferLabel = NewLocalLabel("dyn-store-notbuffer");
                    EmitMovRegFromMem(Rax, ArrObjSlot);
                    EmitRegReg(0x89, Rcx, Rax);
                    Emit(0x48, 0x83, 0xE1, 0x07); // and rcx, 7
                    EmitJccLocal(0x5, notBufferLabel);
                    EmitMovRegFromMemDisp(Rcx, Rax, 8);
                    EmitMovRegImm64(Rdx, BufferMagic);
                    EmitRegReg(0x39, Rcx, Rdx);
                    EmitJccLocal(0x5, notBufferLabel); // header8 != buffer magic
                    EmitMovRegFromMem(Rcx, DynKeySlot);
                    EmitMovRegFromMemDisp(Rdx, Rax, 0);
                    EmitRegReg(0x39, Rcx, Rdx);
                    EmitJccLocal(0x3, dynDone); // jae done (out-of-range store ignored)
                    EmitMovRegFromMem(Rdx, DynValueSlot);
                    Emit(0x88, 0x94, 0x08); EmitInt32(16); // mov [rax+rcx+16], dl
                    EmitJmp(dynDone);
                    MarkLocalLabel(notBufferLabel);
                }
                EmitMovRegFromMem(Rax, DynKeySlot);
                EmitMovMemFromReg(ArrTmpSlot, Rax);      // index
                Emit(0x48, 0xFF, 0xC0);                  // inc rax (required)
                EmitMovMemFromReg(ArrTmp2Slot, Rax);
                EmitGrowArrayIfNeeded(instruction.Left.Value);
                EmitMovRegFromMem(Rax, ArrObjSlot);
                EmitMovRegFromMem(Rcx, ArrTmpSlot);
                EmitMovRegFromMem(Rdx, DynValueSlot);
                EmitMovMemIndexFromReg(Rax, Rcx, Rdx, 16);
                EmitMovRegFromMem(Rax, ArrObjSlot);
                EmitMovRegFromMemDisp(Rdx, Rax, 0);
                EmitMovRegFromMem(Rcx, ArrTmpSlot);
                Emit(0x48, 0xFF, 0xC1);                  // inc rcx
                EmitRegReg(0x39, Rdx, Rcx);              // cmp len, index+1
                EmitJccLocal(0x3, bumpDone2Label);       // jae done
                EmitMovMemDispFromReg(0, Rax, Rcx);
                MarkLocalLabel(bumpDone2Label);
                EmitJmp(dynDone);
                MarkLocalLabel(dynStoreObjectLabel);
            }
            EmitDynStore(mayBeString: layout is null);
            MarkLocalLabel(dynDone);
        }

        // ---------- strings (TR-019) ----------
        // Layout: [0]=char length, [8]=byte length, [16..]=UTF-16LE data + null.

        private bool IsStringOperand(IrOperand operand) => OperandLayout(operand)?.IsString == true;

        private int _localLabelCounter;
        private string NewLocalLabel(string prefix) => $"{prefix}-{++_localLabelCounter}";
        private void MarkLocalLabel(string label) => _blockOffsets[label] = _code.Count;

        private void EmitStringConcat(IrInstruction instruction, IrOperand left, IrOperand right, int resultOffset)
        {
            int concatL = SlotOffset("$concatL");
            int concatR = SlotOffset("$concatR");
            LoadIntOperand(left, Rax, OperationName(instruction));
            EmitMovMemFromReg(concatL, Rax);
            LoadIntOperand(right, Rdx, OperationName(instruction));
            EmitMovMemFromReg(concatR, Rdx);

            EmitMovRegFromMemDisp(Rcx, Rax, 0);   // rcx = lenL
            EmitMovRegFromMemDisp(R8, Rdx, 0);    // r8 = lenR
            EmitRegReg(0x01, Rcx, R8);            // rcx = total chars
            EmitRegReg(0x89, Rdx, Rcx);           // rdx = total
            EmitRegReg(0x01, Rdx, Rcx);           // rdx = total*2
            Emit(0x48, 0x83, 0xC2, 0x12);         // add rdx, 18 (header + null terminator)
            EmitXor32(Rcx);
            Emit(0x41, 0xB8); EmitInt32(0x3000);
            Emit(0x41, 0xB9); EmitInt32(0x40);
            EmitCallVirtualAllocRaw();            // rax = new block
            EmitMovMemFromReg(resultOffset, Rax);

            // Header: count = capacity = total chars (recomputed from saved pointers).
            EmitMovRegFromMem(Rax, concatL);
            EmitMovRegFromMemDisp(Rcx, Rax, 0);
            EmitMovRegFromMem(Rdx, concatR);
            EmitMovRegFromMemDisp(R8, Rdx, 0);
            EmitRegReg(0x01, Rcx, R8);
            EmitMovRegFromMem(Rax, resultOffset);
            EmitMovMemDispFromReg(0, Rax, Rcx);          // [0] = char count
            EmitRegReg(0x89, Rdx, Rcx);                  // mov rdx, rcx
            EmitRegReg(0x01, Rdx, Rdx);                  // rdx = chars*2 (byte length)
            EmitMovMemDispFromReg(8, Rax, Rdx);

            // Copy left bytes: rsi = left+16, rdi = dst+16, rcx = lenL*2 (DF=0 by ABI).
            EmitMovRegFromMem(Rsi, concatL);
            Emit(0x48, 0x83, 0xC6, 0x10);         // add rsi, 16
            EmitMovRegFromMem(Rdi, resultOffset);
            Emit(0x48, 0x83, 0xC7, 0x10);         // add rdi, 16
            EmitMovRegFromMem(Rcx, concatL);
            EmitMovRegFromMemDisp(Rcx, Rcx, 0);
            EmitRegReg(0x01, Rcx, Rcx);           // rcx *= 2
            Emit(0xF3, 0xA4);                     // rep movsb

            // Copy right bytes (rdi already advanced past the left data).
            EmitMovRegFromMem(Rsi, concatR);
            Emit(0x48, 0x83, 0xC6, 0x10);
            EmitMovRegFromMem(Rcx, concatR);
            EmitMovRegFromMemDisp(Rcx, Rcx, 0);
            EmitRegReg(0x01, Rcx, Rcx);
            Emit(0xF3, 0xA4);                     // rep movsb
        }

        private void EmitStringEquality(IrInstruction instruction, IrOperand left, IrOperand right, int resultOffset, bool negate)
        {
            int concatL = SlotOffset("$concatL");
            int concatR = SlotOffset("$concatR");
            string notEqualLabel = NewLocalLabel("str-ne");
            string endLabel = NewLocalLabel("str-end");

            LoadIntOperand(left, Rax, OperationName(instruction));
            EmitMovMemFromReg(concatL, Rax);
            LoadIntOperand(right, Rdx, OperationName(instruction));
            EmitMovMemFromReg(concatR, Rdx);

            EmitMovRegFromMemDisp(Rcx, Rax, 0);   // lenL
            EmitMovRegFromMemDisp(R8, Rdx, 0);    // lenR
            EmitRegReg(0x39, Rcx, R8);            // cmp rcx, r8
            EmitJccNotEqual(notEqualLabel);       // lengths differ -> not equal

            EmitRegReg(0x01, Rcx, Rcx);           // rcx = byte count
            EmitMovRegFromMem(Rsi, concatL);
            Emit(0x48, 0x83, 0xC6, 0x10);         // add rsi, 16
            EmitMovRegFromMem(Rdi, concatR);
            Emit(0x48, 0x83, 0xC7, 0x10);         // add rdi, 16
            Emit(0xF3, 0xA6);                     // repe cmpsb (ZF=1 iff all bytes equal)
            EmitJccNotEqual(notEqualLabel);

            // Equal path.
            if (negate) EmitXor32(Rax);
            else { Emit(0xB8); EmitInt32(1); }    // mov eax, 1
            EmitJmp(endLabel);

            MarkLocalLabel(notEqualLabel);
            if (negate) { Emit(0xB8); EmitInt32(1); }
            else EmitXor32(Rax);
            MarkLocalLabel(endLabel);
            EmitMovMemFromReg(resultOffset, Rax);
        }

        /// <summary>Equality when at least one operand is statically a string but
        /// the other has no layout (unannotated params, catch bindings): both
        /// string-shaped â†’ content compare, otherwise integer identity compare.</summary>
        private void EmitBinaryEqualityRuntime(IrInstruction instruction, IrOperand left, IrOperand right, int resultOffset, bool negate)
        {
            string op = OperationName(instruction);
            string intPathLabel = NewLocalLabel("bin-eq-intpath");
            string notEqualLabel = NewLocalLabel("bin-eq-ne");
            string endLabel = NewLocalLabel("bin-eq-end");
            int concatL = SlotOffset("$concatL");
            int concatR = SlotOffset("$concatR");
            LoadIntOperand(left, Rax, op);
            EmitMovMemFromReg(concatL, Rax);
            LoadIntOperand(right, Rax, op);
            EmitMovMemFromReg(concatR, Rax);
            EmitMovRegFromMem(Rax, concatL);
            EmitJumpIfNotStringShaped(intPathLabel);
            EmitMovRegFromMem(Rax, concatR);
            EmitJumpIfNotStringShaped(intPathLabel);
            EmitMovRegFromMem(Rax, concatL);
            EmitMovRegFromMemDisp(Rcx, Rax, 0);          // lenL
            EmitMovRegFromMem(Rdx, concatR);
            EmitMovRegFromMemDisp(R8, Rdx, 0);           // lenR
            EmitRegReg(0x39, Rcx, R8);                   // cmp rcx, r8
            EmitJccNotEqual(notEqualLabel);
            EmitRegReg(0x01, Rcx, Rcx);                  // byte count
            EmitMovRegFromMem(Rsi, concatL);
            Emit(0x48, 0x83, 0xC6, 0x10);                // add rsi, 16
            EmitMovRegFromMem(Rdi, concatR);
            Emit(0x48, 0x83, 0xC7, 0x10);                // add rdi, 16
            Emit(0xF3, 0xA6);                            // repe cmpsb
            EmitJccNotEqual(notEqualLabel);
            if (negate) EmitXor32(Rax);
            else { Emit(0xB8); EmitInt32(1); }           // mov eax, 1
            EmitJmp(endLabel);
            MarkLocalLabel(notEqualLabel);
            if (negate) { Emit(0xB8); EmitInt32(1); }
            else EmitXor32(Rax);
            EmitJmp(endLabel);
            MarkLocalLabel(intPathLabel);
            EmitMovRegFromMem(Rax, concatL);
            EmitMovRegFromMem(Rcx, concatR);
            EmitXor32(R10);
            EmitRegReg(0x39, Rax, Rcx);                  // cmp rax, rcx
            EmitSetcc(negate ? (byte)0x5 : (byte)0x4, R10);
            EmitRegReg(0x89, Rax, R10);                  // mov rax, r10
            MarkLocalLabel(endLabel);
            EmitMovMemFromReg(resultOffset, Rax);
        }

        // ---------- exception handling (TR-021) ----------
        // Handler record (5 qwords in frame slots): [0]=prev handler, [8]=handler
        // code address, [16]=owner rbp, [24]=owner rsp, [32]=address of the
        // owner's exception slot. The chain head + last thrown value live in
        // the reserved handler blob (blob 0: head qword, exception qword).

        private void EmitLeaBlock(int reg, string label)
        {
            Emit(Rex(w: true, r: reg >= 8), 0x8D, ModRm(0, reg, 5)); // lea reg, [rip + disp32]
            _blockFixups.Add((_code.Count, label));
            EmitInt32(0);
        }

        private void EmitLeaRegRspDisp(int reg, int offset)
        {
            Emit(Rex(w: true, r: reg >= 8), 0x8D, ModRm(2, reg, 4), 0x24);
            EmitInt32(offset);
        }

        private void EmitJccEqualLocal(string label)
        {
            Emit(0x0F, 0x84);
            _blockFixups.Add((_code.Count, label));
            EmitInt32(0);
        }

        private void EmitPushHandlerInstruction(IrInstruction instruction)
        {
            if (instruction.Name is null || instruction.TargetBlock is null || instruction.Left is null
                || instruction.Left.Value.Name is null)
                throw Unsupported(instruction);
            string prevSlot = instruction.Name;
            string excSlot = instruction.Left.Value.Name;

            EmitLeaString(Rax, 0);                                   // rax = &head
            EmitMovRegFromMemDisp(Rcx, Rax, 0);                      // rcx = previous head
            EmitMovMemFromReg(SlotOffset(prevSlot), Rcx);            // record.prev = previous
            EmitLeaBlock(Rax, instruction.TargetBlock);
            EmitMovMemFromReg(SlotOffset(prevSlot + "#addr"), Rax);  // record.handler = dispatch
            EmitMovMemFromReg(SlotOffset(prevSlot + "#rbp"), Rbp);
            EmitMovMemFromReg(SlotOffset(prevSlot + "#rsp"), Rsp);
            EmitLeaRegRspDisp(Rax, SlotOffset(excSlot));
            EmitLeaRegRspDisp(Rdx, SlotOffset(prevSlot));
            EmitMovMemDispFromReg(32, Rdx, Rax);                     // record.excSlotAddr = &excSlot
            EmitLeaString(Rax, 0);
            EmitMovRegFromMemDisp(Rcx, Rax, 32);                     // rcx = blob.depth
            EmitLeaRegRspDisp(Rdx, SlotOffset(prevSlot));
            EmitMovMemDispFromReg(40, Rdx, Rcx);                     // record.depth = blob.depth
            EmitLeaString(Rax, 0);
            EmitMovMemDispFromReg(0, Rax, Rdx);                      // head = record
        }

        private void EmitPopHandlerInstruction(IrInstruction instruction)
        {
            // Unlink this specific record wherever it sits in the chain (not just
            // the head): async-function handlers pop on return while user try
            // handlers may still be active above them (TR-034).
            if (instruction.Name is null) throw Unsupported(instruction);
            int recordSlot = SlotOffset(instruction.Name);
            string loopLabel = NewLocalLabel("pop-loop");
            string unlinkLabel = NewLocalLabel("pop-unlink");
            string doneLabel = NewLocalLabel("pop-done");
            string setHeadLabel = NewLocalLabel("pop-set-head");
            EmitLeaRegRspDisp(Rdx, recordSlot);          // rdx = this record
            EmitLeaString(Rax, 0);
            EmitMovRegFromMemDisp(Rcx, Rax, 0);          // rcx = head
            EmitXor32(R8);                               // r8 = previous record (null)
            MarkLocalLabel(loopLabel);
            EmitRegReg(0x85, Rcx, Rcx);
            EmitJccLocal(0x4, doneLabel);                // je done (not found)
            EmitRegReg(0x39, Rcx, Rdx);                  // cmp rcx, rdx
            EmitJccLocal(0x4, unlinkLabel);              // je unlink
            EmitRegReg(0x89, R8, Rcx);                   // mov r8, rcx
            EmitMovRegFromMemDisp(Rcx, Rcx, 0);          // rcx = rcx.prev
            EmitJmp(loopLabel);
            MarkLocalLabel(unlinkLabel);
            EmitMovRegFromMemDisp(R9, Rcx, 0);           // r9 = record.prev
            EmitRegReg(0x85, R8, R8);
            EmitJccLocal(0x4, setHeadLabel);             // je setHead
            EmitMovMemDispFromReg(0, R8, R9);            // prevRecord.nextOwner.prev = record.prev
            EmitJmp(doneLabel);
            MarkLocalLabel(setHeadLabel);
            EmitLeaString(Rax, 0);
            EmitMovMemDispFromReg(0, Rax, R9);           // head = record.prev
            MarkLocalLabel(doneLabel);
        }

        private void EmitThrowUnwind(IrInstruction instruction)
        {
            if (instruction.Left is null) throw Unsupported(instruction);
            LoadIntOperand(instruction.Left.Value, Rax, OperationName(instruction));
            EmitLeaString(Rcx, 0);
            EmitMovMemDispFromReg(8, Rcx, Rax);        // excValue = thrown value
            EmitMovRegFromMemDisp(R10, Rcx, 0);        // r10 = head record

            string loopLabel = NewLocalLabel("unwind");
            string foundLabel = NewLocalLabel("unwind-found");
            string unhandledLabel = NewLocalLabel("unwind-unhandled");

            MarkLocalLabel(loopLabel);
            EmitRegReg(0x85, R10, R10);                // test r10, r10
            EmitJccEqualLocal(unhandledLabel);
            EmitMovRegFromMemDisp(Rcx, R10, 16);       // record.rbp
            EmitRegReg(0x39, Rbp, Rcx);                // cmp rbp, rcx
            EmitJccEqualLocal(foundLabel);
            EmitMovRegFromMemDisp(Rbp, R10, 16);       // rbp = record.rbp
            EmitMovRegFromMemDisp(Rsp, R10, 24);       // rsp = record.rsp
            // Do not pop the record: re-entering the loop now matches this
            // record (rbp restored) and jumps to its handler in `found`.
            EmitJmp(loopLabel);

            MarkLocalLabel(foundLabel);
            EmitMovRegFromMemDisp(Rcx, R10, 32);       // rcx = &ownerExceptionSlot
            EmitLeaString(Rax, 0);
            EmitMovRegFromMemDisp(Rax, Rax, 8);        // rax = thrown value
            EmitMovMemDispFromReg(0, Rcx, Rax);        // ownerExceptionSlot = thrown value
            EmitMovRegFromMemDisp(Rcx, R10, 40);       // rcx = record.depth
            EmitLeaString(Rax, 0);
            EmitMovMemDispFromReg(32, Rax, Rcx);       // blob.depth = record.depth
            EmitMovRegFromMemDisp(Rcx, R10, 8);        // rcx = handler address
            Emit(0xFF, 0xE1);                          // jmp rcx

            MarkLocalLabel(unhandledLabel);
            Emit(0x0F, 0x0B);                          // ud2: unhandled throw terminates execution
        }

        private void EmitConditional(IrInstruction instruction)
        {
            if (instruction.Left is null || instruction.TargetBlock is null || instruction.ElseBlock is null)
                throw Unsupported(instruction);
            if (IsFloatOperand(instruction.Left))
            {
                LoadFloatOperand(instruction.Left.Value, 0, "ConditionalBranch");
                Emit(0x66, 0x0F, 0x57, 0xC9); // xorpd xmm1, xmm1
                Emit(0x66, 0x0F, 0x2F, 0xC1); // comisd xmm0, xmm1
            }
            else
            {
                LoadIntOperand(instruction.Left.Value, Rax, "ConditionalBranch");
                EmitRegReg(0x85, Rax, Rax); // test rax, rax
            }
            EmitJccNotEqual(instruction.TargetBlock);
            EmitJmp(instruction.ElseBlock);
        }

        /// <summary><c>left instanceof Class</c>: walk the prototype chain looking
        /// for the class's prototype object (TR-037).</summary>
        private void EmitInstanceOf(IrInstruction instruction, IrOperand left, IrOperand right, int resultOffset)
        {
            string loopLabel = NewLocalLabel("instanceof-loop");
            string trueLabel = NewLocalLabel("instanceof-true");
            string doneLabel = NewLocalLabel("instanceof-done");
            string badRightLabel = NewLocalLabel("instanceof-bad-right");
            EmitXor32(Rax);
            EmitMovMemFromReg(resultOffset, Rax);             // result = false (preset)
            // Expected prototype into $concatL, by right-operand form (TR-037):
            if (instruction.Name == "proto-right")
            {
                // Lowering already evaluated the right side to the prototype object.
                LoadIntOperand(right, Rax, OperationName(instruction));
                EmitMovMemFromReg(SlotOffset("$concatL"), Rax);
            }
            else if (right.Kind == IrOperandKind.FunctionReference
                && protoSlotByClass.TryGetValue(right.Name!, out string? protoSlotName))
            {
                EmitLoadProtoObject(protoSlotName);
                EmitMovMemFromReg(SlotOffset("$concatL"), Rax);   // expected prototype
            }
            else if (right.Kind is IrOperandKind.Register or IrOperandKind.Variable)
            {
                // Constructor object {code, proto, env, tag=1}: proto at +24.
                LoadIntOperand(right, Rax, OperationName(instruction));
                EmitRegReg(0x85, Rax, Rax);
                EmitJccLocal(0x4, badRightLabel);                // je bad (null)
                EmitMovRegFromMemDisp(Rcx, Rax, 0);
                EmitMovRegImm64(Rdx, 4);
                EmitRegReg(0x39, Rcx, Rdx);                      // cmp rcx, rdx (field count)
                EmitJccLocal(0x5, badRightLabel);                // jne bad (not a ctor object)
                EmitMovRegFromMemDisp(Rcx, Rax, 40);             // tag
                EmitMovRegImm64(Rdx, 1);
                EmitRegReg(0x39, Rcx, Rdx);                      // cmp rcx, rdx
                EmitJccLocal(0x5, badRightLabel);                // jne bad (tag != 1)
                EmitMovRegFromMemDisp(Rax, Rax, 24);             // proto
                EmitMovMemFromReg(SlotOffset("$concatL"), Rax);
            }
            else
            {
                throw Unsupported("instanceof with a non-class right operand", instruction);
            }
            string loadLeftLabel = NewLocalLabel("instanceof-load-left");
            EmitJmp(loadLeftLabel);
            MarkLocalLabel(badRightLabel);
            EmitJmp(doneLabel);
            MarkLocalLabel(loadLeftLabel);
            LoadIntOperand(left, Rax, OperationName(instruction));
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0x4, doneLabel);                     // je done (null)
            EmitJumpIfNotPromiseLike(doneLabel);
            MarkLocalLabel(loopLabel);
            EmitRuntimeDynDisp(true);                            // rcx = proto slot disp
            EmitMovRegFromIndex(Rdx, Rax, Rcx, 0);            // rdx = proto
            EmitRegReg(0x85, Rdx, Rdx);
            EmitJccLocal(0x4, doneLabel);                     // je done (chain ended)
            EmitMovRegFromMem(Rcx, SlotOffset("$concatL"));
            EmitRegReg(0x39, Rdx, Rcx);                       // cmp rdx, rcx
            EmitJccLocal(0x4, trueLabel);                     // je true
            EmitRegReg(0x89, Rax, Rdx);                       // rax = proto
            EmitJmp(loopLabel);
            MarkLocalLabel(trueLabel);
            EmitMovRegImm64(Rax, 1);
            EmitMovMemFromReg(resultOffset, Rax);
            MarkLocalLabel(doneLabel);
        }

        private void EmitBinary(IrInstruction instruction)
        {
            if (instruction.Result is null || instruction.Left is null || instruction.Right is null || instruction.Operator is null)
                throw Unsupported(instruction);
            TokenKind op = instruction.Operator.Value;
            IrOperand left = instruction.Left.Value;
            IrOperand right = instruction.Right.Value;
            int resultOffset = SlotOffset(instruction.Result);

            if (op == TokenKind.KeywordInstanceOf)
            {
                EmitInstanceOf(instruction, left, right, resultOffset);
                return;
            }

            if (IsStringOperand(left) || IsStringOperand(right))
            {
                if (op == TokenKind.Plus && IsStringOperand(left) && IsStringOperand(right))
                {
                    EmitStringConcat(instruction, left, right, resultOffset);
                    return;
                }
                if (op == TokenKind.Plus && IsStringOperand(left) != IsStringOperand(right))
                {
                    // JS string concatenation converts the non-string side (TR-038).
                    if (IsStringOperand(left))
                    {
                        EmitConvertToString(right, SlotOffset("$concatR"), instruction);
                        EmitStringConcat(instruction, left, IrOperand.Variable("$concatR"), resultOffset);
                    }
                    else
                    {
                        EmitConvertToString(left, SlotOffset("$concatL"), instruction);
                        EmitStringConcat(instruction, IrOperand.Variable("$concatL"), right, resultOffset);
                    }
                    return;
                }
                if (op is TokenKind.EqualsEquals or TokenKind.StrictEquals or TokenKind.NotEquals or TokenKind.StrictNotEquals
                    && IsStringOperand(left) && IsStringOperand(right))
                {
                    EmitStringEquality(instruction, left, right, resultOffset,
                        negate: op is TokenKind.NotEquals or TokenKind.StrictNotEquals);
                    return;
                }
                if (op is TokenKind.EqualsEquals or TokenKind.StrictEquals or TokenKind.NotEquals or TokenKind.StrictNotEquals)
                {
                    // One side is statically a string, the other is not known:
                    // dispatch at runtime on string shape (residual cleanup).
                    EmitBinaryEqualityRuntime(instruction, left, right, resultOffset,
                        negate: op is TokenKind.NotEquals or TokenKind.StrictNotEquals);
                    return;
                }
                throw Unsupported(instruction);
            }

            if (BinaryIsFloat(instruction))
            {
                EmitFloatBinary(instruction, op, left, right, resultOffset);
                return;
            }

            // Right first: floatâ†’int conversion of a constant clobbers rax.
            LoadIntConverted(right, Rcx, OperationName(instruction));
            LoadIntConverted(left, Rax, OperationName(instruction));
            switch (op)
            {
                case TokenKind.Plus: EmitRegReg(0x01, Rax, Rcx); break;
                case TokenKind.Minus: EmitRegReg(0x29, Rax, Rcx); break;
                case TokenKind.Star: EmitImul(Rax, Rcx); break;
                case TokenKind.Slash:
                    Emit(0x48, 0x99);       // cqo
                    Emit(0x48, 0xF7, 0xF9); // idiv rcx
                    break;
                case TokenKind.Percent:
                    Emit(0x48, 0x99);
                    Emit(0x48, 0xF7, 0xF9);
                    EmitRegReg(0x89, Rax, Rdx); // mov rax, rdx
                    break;
                case TokenKind.ShiftLeft: EmitShift(4); break;
                case TokenKind.ShiftRight: EmitShift(7); break;
                case TokenKind.ShiftRightUnsigned: EmitShift(5); break;
                case TokenKind.BitAnd: EmitRegReg(0x21, Rax, Rcx); break;
                case TokenKind.BitOr: EmitRegReg(0x09, Rax, Rcx); break;
                case TokenKind.BitXor: EmitRegReg(0x31, Rax, Rcx); break;
                case TokenKind.LogicAnd: EmitRegReg(0x21, Rax, Rcx); break;
                case TokenKind.LogicOr: EmitRegReg(0x09, Rax, Rcx); break;
                case TokenKind.EqualsEquals or TokenKind.StrictEquals or TokenKind.NotEquals or TokenKind.StrictNotEquals
                    or TokenKind.LessThan or TokenKind.GreaterThan or TokenKind.LessThanOrEqual or TokenKind.GreaterThanOrEqual:
                    // Zero the result holder BEFORE cmp (xor clobbers flags), then setcc from cmp flags.
                    EmitXor32(R10);
                    EmitRegReg(0x39, Rax, Rcx); // cmp rax, rcx
                    EmitSetcc(SignedCondition(op), R10);
                    EmitMovMemFromReg(resultOffset, R10);
                    return;
                default:
                    throw Unsupported(instruction);
            }
            EmitMovMemFromReg(resultOffset, Rax);
        }

        private void EmitShift(int digit)
        {
            // shl/shr/sar rax, cl  (D3 /digit, rm=rax)
            Emit(Rex(w: true), 0xD3, ModRm(3, digit, Rax));
        }

        private void EmitFloatBinary(IrInstruction instruction, TokenKind op, IrOperand left, IrOperand right, int resultOffset)
        {
            bool isComparison = IsComparison(op);
            if (!isComparison && op is not (TokenKind.Plus or TokenKind.Minus or TokenKind.Star or TokenKind.Slash))
                throw Unsupported(instruction);
            LoadFloatConverted(left, 0, OperationName(instruction));
            LoadFloatConverted(right, 1, OperationName(instruction));
            if (isComparison)
            {
                Emit(0x31, 0xC0);             // xor eax, eax (before comisd: xor would clobber its flags)
                Emit(0x66, 0x0F, 0x2F, 0xC1); // comisd xmm0, xmm1
                EmitSetcc(FloatCondition(op), Rax);
                EmitMovMemFromReg(resultOffset, Rax);
                return;
            }
            byte opcode = op switch
            {
                TokenKind.Plus => 0x58,
                TokenKind.Minus => 0x5C,
                TokenKind.Star => 0x59,
                TokenKind.Slash => 0x5E,
                _ => throw Unsupported(instruction),
            };
            Emit(0xF2, 0x0F, opcode, 0xC1); // op sd xmm0, xmm1
            EmitMovsdMemFromXmm(resultOffset, 0);
        }

        /// <summary>Await unwrapping (TR-034): non-promises pass through, fulfilled
        /// promises yield their value, rejected promises throw their reason into
        /// the handler chain, pending promises drain the microtask queue until
        /// they settle (trapping if the queue empties first).</summary>
        private void EmitAwaitUnwrap(IrInstruction instruction)
        {
            IrOperand operand = instruction.Left!.Value;
            int resultOffset = SlotOffset(instruction.Result!);
            string loopLabel = NewLocalLabel("await-loop");
            string fulfilledLabel = NewLocalLabel("await-fulfilled");
            string rejectedLabel = NewLocalLabel("await-rejected");
            string notPromiseLabel = NewLocalLabel("await-not-promise");
            string trapLabel = NewLocalLabel("await-deadlock");
            string doneLabel = NewLocalLabel("await-done");

            MarkLocalLabel(loopLabel);
            LoadIntOperand(operand, Rax, OperationName(instruction));
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0x4, notPromiseLabel);        // je notPromise (null/undefined)
            EmitJumpIfNotPromiseLike(notPromiseLabel);
            EmitCmpPromiseMagic(Rax);
            EmitJccLocal(0x5, notPromiseLabel);        // jne notPromise
            EmitMovRegFromMemDisp(Rcx, Rax, 16);       // state
            EmitMovRegImm64(Rdx, 1);
            EmitRegReg(0x39, Rcx, Rdx);
            EmitJccLocal(0x4, fulfilledLabel);         // je fulfilled
            EmitMovRegImm64(Rdx, 2);
            EmitRegReg(0x39, Rcx, Rdx);
            EmitJccLocal(0x4, rejectedLabel);          // je rejected
            // Pending: drain microtasks until settled; when the microtask
            // queue is empty but timers/nextTick may settle it, run the
            // event loop (residual cleanup); no work left = deadlock trap.
            string drainMtLabel = NewLocalLabel("await-drain-mt");
            EmitLeaString(Rcx, 0);
            EmitMovRegFromMemDisp(Rcx, Rcx, 16);       // mt head
            EmitRegReg(0x85, Rcx, Rcx);
            EmitJccLocal(0x5, drainMtLabel);           // jne drainMt
            if (emitEventLoop)
            {
                EmitDrainEventLoop();
                LoadIntOperand(operand, Rax, OperationName(instruction));
                EmitMovRegFromMemDisp(Rcx, Rax, 16);   // state
                EmitRegReg(0x85, Rcx, Rcx);
                EmitJccLocal(0x4, trapLabel);          // je trap (still pending, no work left)
            }
            else EmitJmp(trapLabel);
            EmitJmp(loopLabel);
            MarkLocalLabel(drainMtLabel);
            EmitDrainMicrotasks();
            EmitJmp(loopLabel);

            MarkLocalLabel(fulfilledLabel);
            EmitMovRegFromMemDisp(Rax, Rax, 24);       // value (rax still holds the promise)
            EmitMovMemFromReg(resultOffset, Rax);
            EmitJmp(doneLabel);
            MarkLocalLabel(rejectedLabel);
            EmitMovRegFromMemDisp(Rcx, Rax, 24);       // reason
            EmitMovMemFromReg(resultOffset, Rcx);
            EmitThrowUnwind(new IrInstruction { Opcode = IrOpcode.Throw, Left = IrOperand.Register(instruction.Result!) });
            // Reached only if a handler caught and returned here (never in practice:
            // the unwind jumps straight to the dispatch block).
            EmitJmp(doneLabel);
            MarkLocalLabel(notPromiseLabel);
            EmitMovMemFromReg(resultOffset, Rax);
            EmitJmp(doneLabel);
            MarkLocalLabel(trapLabel);
            Emit(0x0F, 0x0B);                          // ud2: awaited promise can never settle
            EmitJmp(loopLabel);
            MarkLocalLabel(doneLabel);
        }

        /// <summary>typeof (TR-022-D): statically-known operand shapes map
        /// directly; unknown values dispatch on runtime shape (undefined is
        /// 0, closures/ctor objects are "function", strings by shape,
        /// everything else heap-shaped is "object", the rest "number").</summary>
        private void EmitTypeOf(IrInstruction instruction, IrOperand operand, int resultOffset)
        {
            void EmitTypeName(string typeName)
            {
                EmitLeaString(Rax, internStringBlob(typeName));
                EmitMovMemFromReg(resultOffset, Rax);
            }

            // Provenance-marked function values (legacy raw code pointers).
            if (instruction.Result is { } resultReg
                && _regLayouts.GetValueOrDefault(resultReg) is { ClassName: "$typeofFn" })
            {
                EmitTypeName("function");
                return;
            }

            if (operand is { Kind: IrOperandKind.Constant, Constant: { } constant })
            {
                EmitTypeName(constant.Kind switch
                {
                    IrConstantKind.Undefined => "undefined",
                    IrConstantKind.Null => "object",
                    IrConstantKind.String => "string",
                    IrConstantKind.Boolean => "boolean",
                    _ => "number",
                });
                return;
            }
            if (operand.Kind == IrOperandKind.FunctionReference)
            {
                EmitTypeName("function");
                return;
            }
            // Registers produced by constant instructions keep their kind
            // (typeof null is "object", distinct from undefined's 0 bits).
            if (operand is { Kind: IrOperandKind.Register, Name: { } regName }
                && _regConstantKinds.TryGetValue(regName, out var constKind))
            {
                EmitTypeName(constKind switch
                {
                    IrConstantKind.Undefined => "undefined",
                    IrConstantKind.Null => "object",
                    IrConstantKind.String => "string",
                    IrConstantKind.Boolean => "boolean",
                    _ => "number",
                });
                return;
            }
            AllocLayout? operandLayout = OperandLayout(operand);
            if (operandLayout is { IsString: true })
            {
                EmitTypeName("string");
                return;
            }
            if (operandLayout is { IsArray: true })
            {
                EmitTypeName("object");
                return;
            }
            // Plain object layouts (empty ones are string-shaped by the
            // numbers alone, so this must precede runtime dispatch);
            // closure/ctor shapes carry a "code" field and fall through.
            if (operandLayout is not null && !operandLayout.Fields.Contains("code"))
            {
                EmitTypeName("object");
                return;
            }
            // Static numeric/bool answers only without a layout: closure
            // and ctor-object layouts carry a "code" field and must reach
            // the runtime shape dispatch below.
            if (operandLayout is null)
            {
                switch (OperandType(operand))
                {
                    case NumType.Float:
                    case NumType.Int:
                        EmitTypeName("number");
                        return;
                    case NumType.Bool:
                        EmitTypeName("boolean");
                        return;
                }
            }

            string undefinedLabel = NewLocalLabel("typeof-undefined");
            string numberLabel = NewLocalLabel("typeof-number");
            string notStringLabel = NewLocalLabel("typeof-notstring");
            string checkCtorLabel = NewLocalLabel("typeof-check-ctor");
            string functionLabel = NewLocalLabel("typeof-function");
            string objectLabel = NewLocalLabel("typeof-object");
            string doneLabel = NewLocalLabel("typeof-done");
            LoadIntOperand(operand, Rax, OperationName(instruction));
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0x4, undefinedLabel);          // je undefined (0)
            EmitJumpIfNotHeapShaped(numberLabel);       // jb number (numeric bits)
            EmitJumpIfNotStringShaped(notStringLabel);
            EmitLeaString(Rax, internStringBlob("string"));
            EmitMovMemFromReg(resultOffset, Rax);
            EmitJmp(doneLabel);
            MarkLocalLabel(notStringLabel);
            LoadIntOperand(operand, Rax, OperationName(instruction));
            EmitMovRegFromMemDisp(Rcx, Rax, 0);
            EmitMovRegImm64(Rdx, 2);
            EmitRegReg(0x39, Rcx, Rdx);
            EmitJccLocal(0x5, checkCtorLabel);          // jne ctor check (header0 != 2)
            EmitMovRegFromMemDisp(Rcx, Rax, 8);         // closure header8 also 2
            EmitRegReg(0x39, Rcx, Rdx);
            EmitJccLocal(0x4, functionLabel);           // je function (closure)
            EmitJmp(objectLabel);
            MarkLocalLabel(checkCtorLabel);
            EmitMovRegFromMemDisp(Rcx, Rax, 0);
            EmitMovRegImm64(Rdx, 4);
            EmitRegReg(0x39, Rcx, Rdx);
            EmitJccLocal(0x5, objectLabel);             // jne object
            EmitMovRegFromMemDisp(Rcx, Rax, 40);        // ctor tag field
            EmitMovRegImm64(Rdx, 1);
            EmitRegReg(0x39, Rcx, Rdx);
            EmitJccLocal(0x4, functionLabel);           // je function (ctor object tag=1)
            EmitJmp(objectLabel);
            MarkLocalLabel(undefinedLabel);
            EmitTypeName("undefined");
            EmitJmp(doneLabel);
            MarkLocalLabel(numberLabel);
            EmitTypeName("number");
            EmitJmp(doneLabel);
            MarkLocalLabel(functionLabel);
            EmitTypeName("function");
            EmitJmp(doneLabel);
            MarkLocalLabel(objectLabel);
            EmitTypeName("object");
            MarkLocalLabel(doneLabel);
        }

        private void EmitUnary(IrInstruction instruction)
        {
            if (instruction.Result is null || instruction.Left is null)
                throw Unsupported(instruction);
            if (instruction.Name == "await" && instruction.Operator is null)
            {
                EmitAwaitUnwrap(instruction);
                return;
            }
            if (instruction.Name == "length" && instruction.Operator is null)
            {
                // For-of bound (TR-039): header[0] of arrays and strings alike.
                string zeroLabel = NewLocalLabel("length-zero");
                string doneLabel = NewLocalLabel("length-done");
                LoadIntOperand(instruction.Left.Value, Rax, OperationName(instruction));
                EmitRegReg(0x85, Rax, Rax);
                EmitJccLocal(0x4, zeroLabel);            // je zero (nullish iterable)
                EmitMovRegFromMemDisp(Rax, Rax, 0);
                EmitJmp(doneLabel);
                MarkLocalLabel(zeroLabel);
                EmitXor32(Rax);
                MarkLocalLabel(doneLabel);
                EmitMovMemFromReg(SlotOffset(instruction.Result), Rax);
                return;
            }
            if (instruction.Name == "element" && instruction.Operator is null)
            {
                EmitForOfElement(instruction, instruction.Left.Value, SlotOffset(instruction.Result));
                return;
            }
            if (instruction.Operator is null)
                throw Unsupported(instruction);
            TokenKind op = instruction.Operator.Value;
            IrOperand operand = instruction.Left.Value;
            int resultOffset = SlotOffset(instruction.Result);

            if (op == TokenKind.KeywordTypeOf)
            {
                EmitTypeOf(instruction, operand, resultOffset);
                return;
            }

            if (op == TokenKind.Not)
            {
                LoadIntOperand(operand, Rax, OperationName(instruction));
                EmitXor32(Rcx);
                EmitXor32(R10);
                EmitRegReg(0x39, Rax, Rcx); // cmp rax, rcx (rcx == 0)
                EmitSetcc(0x4, R10);        // sete r10b
                EmitMovMemFromReg(resultOffset, R10);
                return;
            }

            if (IsFloatOperand(operand))
            {
                if (op != TokenKind.Minus) throw Unsupported(instruction);
                LoadFloatOperand(operand, 0, OperationName(instruction));
                EmitMovRegImm64(Rax, long.MinValue); // sign bit mask
                EmitMovqXmmFromReg(1, Rax);
                Emit(0x66, 0x0F, 0x57, 0xC1); // xorpd xmm0, xmm1
                EmitMovsdMemFromXmm(resultOffset, 0);
                return;
            }

            LoadIntOperand(operand, Rax, OperationName(instruction));
            switch (op)
            {
                case TokenKind.Minus: Emit(0x48, 0xF7, 0xD8); break; // neg rax
                case TokenKind.Plus: break;                            // identity
                case TokenKind.BitNot: Emit(0x48, 0xF7, 0xD0); break;  // not rax
                default: throw Unsupported(instruction);
            }
            EmitMovMemFromReg(resultOffset, Rax);
        }

        private sealed record ArgPlan(bool IsFloat, int ClassIndex, int StackSlot)
        {
            public bool IsStack => StackSlot >= 0;
        }

        /// <summary>MS x64 argument placement by overall position: positions 0..3 to
        /// their class register, position 4+ to stack slots (overall-4).</summary>
        private List<ArgPlan> PlanArguments(IrInstruction instruction, int overallOffset, int intClassStart)
        {
            int intClass = intClassStart, floatClass = 0;
            var plans = new List<ArgPlan>(instruction.Arguments.Count);
            for (int i = 0; i < instruction.Arguments.Count; i++)
            {
                bool isFloat = IsFloatOperand(instruction.Arguments[i].Operand);
                int classIndex = isFloat ? floatClass++ : intClass++;
                int overall = overallOffset + i;
                int stackSlot = overall >= 4 ? overall - 4 : -1;
                plans.Add(new ArgPlan(isFloat, classIndex, stackSlot));
            }
            return plans;
        }

        /// <summary>Argument plans with callee-known parameter classes
        /// (identity dispatch, residual cleanup P1.2): explicit argument i
        /// takes classes[i] when present, operand inference otherwise.</summary>
        private List<ArgPlan> PlanArgumentsWithClasses(IrInstruction instruction, int overallOffset, int intClassStart, IReadOnlyList<NumType> classes)
        {
            int intClass = intClassStart, floatClass = 0;
            var plans = new List<ArgPlan>(instruction.Arguments.Count);
            for (int i = 0; i < instruction.Arguments.Count; i++)
            {
                bool isFloat = i < classes.Count ? classes[i] == NumType.Float : IsFloatOperand(instruction.Arguments[i].Operand);
                int classIndex = isFloat ? floatClass++ : intClass++;
                int overall = overallOffset + i;
                int stackSlot = overall >= 4 ? overall - 4 : -1;
                plans.Add(new ArgPlan(isFloat, classIndex, stackSlot));
            }
            return plans;
        }

        private void LoadRegisterArguments(IrInstruction instruction, IReadOnlyList<ArgPlan> plans)
        {
            int[] intRegs = [Rcx, Rdx, R8, R9];
            for (int i = 0; i < plans.Count; i++)
            {
                if (plans[i].IsStack) continue;
                if (plans[i].IsFloat) LoadFloatConverted(instruction.Arguments[i].Operand, plans[i].ClassIndex, OperationName(instruction));
                else LoadIntOperand(instruction.Arguments[i].Operand, intRegs[plans[i].ClassIndex], OperationName(instruction));
            }
        }

        /// <summary>Argument loads for indirect callees whose parameter classes
        /// are unknown at the call site (residual cleanup): in addition to the
        /// operand-inferred plans, shadow-load each register argument into
        /// BOTH banks by position, so uniform int or uniform float signatures
        /// bind correctly either way. Int shadows use xmm5 as the conversion
        /// temp so float argument registers are never clobbered.</summary>
        private void LoadRegisterArgumentsDual(IrInstruction instruction, IReadOnlyList<ArgPlan> plans, int overallOffset)
        {
            LoadRegisterArguments(instruction, plans);
            int[] intRegs = [Rcx, Rdx, R8, R9];
            string op = OperationName(instruction);
            // Int bank by overall position (xmm5 temp for float conversions
            // so float argument registers survive until the float loop).
            for (int i = 0; i < plans.Count; i++)
            {
                if (plans[i].IsStack) continue;
                int intPos = overallOffset + i;
                if (intPos > 3) continue;
                if (plans[i].IsFloat)
                {
                    LoadFloatOperand(instruction.Arguments[i].Operand, 5, op);
                    Emit(0xF2, Rex(w: true, r: intRegs[intPos] >= 8), 0x0F, 0x2C, ModRm(3, intRegs[intPos], 5)); // cvttsd2si
                }
                else if (plans[i].ClassIndex != intPos)
                {
                    LoadIntOperand(instruction.Arguments[i].Operand, intRegs[intPos], op);
                }
            }
            // Float bank by explicit position, descending so position reloads
            // never clobber a later argument's sequence-placed register:
            // xmm[i] ends holding argument i's float conversion. (Mixed
            // int-before-float signatures on indirect callees would need
            // identity dispatch; uniform signatures are exact.)
            for (int i = plans.Count - 1; i >= 0; i--)
            {
                if (plans[i].IsStack || i > 3) continue;
                if (plans[i].IsFloat)
                {
                    if (plans[i].ClassIndex != i)
                        LoadFloatOperand(instruction.Arguments[i].Operand, i, op);
                }
                else
                {
                    LoadFloatConverted(instruction.Arguments[i].Operand, i, op);
                }
            }
        }

        private static int CallFrameSubAmount(IReadOnlyList<ArgPlan> plans) =>
            Align16(32 + plans.Count(p => p.IsStack) * 8);

        private void EmitSubRsp(int amount)
        {
            if (amount <= 127) Emit(0x48, 0x83, 0xEC, (byte)amount);
            else { Emit(0x48, 0x81, 0xEC); EmitInt32(amount); }
        }

        private void EmitAddRsp(int amount)
        {
            if (amount <= 127) Emit(0x48, 0x83, 0xC4, (byte)amount);
            else { Emit(0x48, 0x81, 0xC4); EmitInt32(amount); }
        }

        /// <summary>Store stack arguments one at a time: load value (pre-sub addressing),
        /// sub the full call frame, store at [rsp+32+slot*8], add back.</summary>
        private void EmitStackArguments(IrInstruction instruction, IReadOnlyList<ArgPlan> plans, int subAmount)
        {
            for (int i = 0; i < plans.Count; i++)
            {
                if (!plans[i].IsStack) continue;
                IrOperand operand = instruction.Arguments[i].Operand;
                int slotOffset = 32 + plans[i].StackSlot * 8;
                if (plans[i].IsFloat)
                {
                    LoadFloatConverted(operand, 4, OperationName(instruction));
                    EmitSubRsp(subAmount);
                    EmitMovsdMemFromXmm(slotOffset, 4);
                    EmitAddRsp(subAmount);
                }
                else
                {
                    LoadIntOperand(operand, Rax, OperationName(instruction));
                    EmitSubRsp(subAmount);
                    EmitMovMemFromReg(slotOffset, Rax);
                    EmitAddRsp(subAmount);
                }
            }
        }

        // ---------- value-to-string conversion (TR-038) ----------

        private void EmitStoreByteAtIndex(int baseReg, int indexReg, int srcReg)
        {
            Emit(Rex(w: false, r: srcReg >= 8, x: indexReg >= 8, b: baseReg >= 8), 0x88, ModRm(0, srcReg, 4),
                (byte)(((indexReg & 7) << 3) | (baseReg & 7)));
        }

        private void EmitLoadByteAtIndex(int destReg, int baseReg, int indexReg)
        {
            Emit(Rex(w: false, r: destReg >= 8, x: indexReg >= 8, b: baseReg >= 8), 0x0F, 0xB6, ModRm(2, destReg, 4),
                (byte)(((indexReg & 7) << 3) | (baseReg & 7)));
            EmitInt32(0);
        }

        /// <summary>Convert any operand to a runtime string, storing the pointer in destSlot.
        /// Strings pass through; booleans/null/undefined become their literals; numbers
        /// format as decimal (doubles via integer/fraction digit extraction to 17
        /// significant digits with trailing-zero trim, matching JS Number::toString
        /// for ordinary magnitudes; no CRT calls).</summary>
        private void EmitConvertToString(IrOperand operand, int destSlot, IrInstruction instruction)
        {
            if (IsStringOperand(operand))
            {
                LoadIntOperand(operand, Rax, OperationName(instruction));
                EmitMovMemFromReg(destSlot, Rax);
                return;
            }
            if (operand.Constant is { Kind: IrConstantKind.Null })
            {
                EmitLeaString(Rax, internStringBlob("null"));
                EmitMovMemFromReg(destSlot, Rax);
                return;
            }
            if (operand.Constant is { Kind: IrConstantKind.Undefined })
            {
                EmitLeaString(Rax, internStringBlob("undefined"));
                EmitMovMemFromReg(destSlot, Rax);
                return;
            }
            // Runtime-layout recovery: values that lost their static string
            // layout (await continuations, catch bindings, captured vars)
            // pass through when actually string-shaped. Unknown-typed operands
            // only: typed numerics must never be dereferenced as pointers.
            if (OperandType(operand) == NumType.Unknown)
            {
                string notStrLabel = NewLocalLabel("tostr-notstring");
                string shapeDoneLabel = NewLocalLabel("tostr-shaped");
                LoadIntOperand(operand, Rax, OperationName(instruction));
                EmitJumpIfNotStringShaped(notStrLabel);
                EmitMovMemFromReg(destSlot, Rax);
                EmitJmp(shapeDoneLabel);
                MarkLocalLabel(notStrLabel);
                if (OperandType(operand) == NumType.Bool)
                {
                    string falseLabel = NewLocalLabel("tostr-false");
                    string boolDoneLabel = NewLocalLabel("tostr-bool-done");
                    EmitRegReg(0x85, Rax, Rax);
                    EmitJccLocal(0x4, falseLabel);          // je false
                    EmitLeaString(Rax, internStringBlob("true"));
                    EmitMovMemFromReg(destSlot, Rax);
                    EmitJmp(boolDoneLabel);
                    MarkLocalLabel(falseLabel);
                    EmitLeaString(Rax, internStringBlob("false"));
                    EmitMovMemFromReg(destSlot, Rax);
                    MarkLocalLabel(boolDoneLabel);
                    EmitJmp(shapeDoneLabel);
                }
                if (IsFloatOperand(operand))
                    EmitFormatDoubleToBuffer(operand);
                else
                    EmitFormatInt64ToBuffer(operand);
                EmitAsciiBufferToRuntimeString(destSlot);
                MarkLocalLabel(shapeDoneLabel);
                return;
            }
            if (OperandType(operand) == NumType.Bool)
            {
                string falseLabel = NewLocalLabel("tostr-false");
                string doneLabel = NewLocalLabel("tostr-bool-done");
                LoadIntOperand(operand, Rax, OperationName(instruction));
                EmitRegReg(0x85, Rax, Rax);
                EmitJccLocal(0x4, falseLabel);          // je false
                EmitLeaString(Rax, internStringBlob("true"));
                EmitMovMemFromReg(destSlot, Rax);
                EmitJmp(doneLabel);
                MarkLocalLabel(falseLabel);
                EmitLeaString(Rax, internStringBlob("false"));
                EmitMovMemFromReg(destSlot, Rax);
                MarkLocalLabel(doneLabel);
                return;
            }
            if (IsFloatOperand(operand))
                EmitFormatDoubleToBuffer(operand);
            else
                EmitFormatInt64ToBuffer(operand);
            EmitAsciiBufferToRuntimeString(destSlot);
        }

        private void EmitAllocAsciiBuffer()
        {
            EmitXor32(Rcx);
            EmitMovRegImm64(Rdx, 64);
            Emit(0x41, 0xB8); EmitInt32(0x3000);
            Emit(0x41, 0xB9); EmitInt32(0x40);
            EmitCallVirtualAllocRaw();
            EmitMovMemFromReg(SlotOffset("$utf8Buf"), Rax);
        }

        private void EmitFormatInt64ToBuffer(IrOperand operand)
        {
            string posLabel = NewLocalLabel("fmt-pos");
            string digitsLabel = NewLocalLabel("fmt-digits");
            string negDoneLabel = NewLocalLabel("fmt-neg-done");
            EmitAllocAsciiBuffer();
            LoadIntOperand(operand, Rax, "$nodeToString");
            EmitMovMemFromReg(SlotOffset("$strBits"), Rax);
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0xD, posLabel);              // jge pos
            Emit(0x48, 0xF7, 0xD8);                   // neg rax
            EmitMovMemFromReg(SlotOffset("$strBits"), Rax);
            EmitMovRegImm64(Rax, 1);
            EmitMovMemFromReg(SlotOffset("$strNum2"), Rax); // negative flag
            EmitJmp(digitsLabel);
            MarkLocalLabel(posLabel);
            EmitXor32(Rax);
            EmitMovMemFromReg(SlotOffset("$strNum2"), Rax);
            MarkLocalLabel(digitsLabel);
            EmitMovRegFromMem(Rax, SlotOffset("$strBits"));
            EmitMovMemFromReg(SlotOffset("$strNum"), Rax); // remaining value (quotient carries here)
            EmitMovRegImm64(R8, 63);                  // write cursor
            string loopLabel = NewLocalLabel("fmt-loop-again");
            MarkLocalLabel(loopLabel);
            EmitMovRegFromMem(Rax, SlotOffset("$strNum")); // remaining value
            Emit(0x48, 0x31, 0xD2);                   // xor rdx, rdx
            EmitMovRegImm64(Rcx, 10);
            Emit(0x48, 0xF7, 0xF1);                   // div rcx -> rax=quotient, rdx=remainder
            EmitMovMemFromReg(SlotOffset("$strNum"), Rax);  // quotient
            Emit(0x48, 0x83, 0xC2, 0x30);             // add rdx, '0'
            EmitMovRegFromMem(Rax, SlotOffset("$utf8Buf"));
            EmitStoreByteAtIndex(Rax, R8, Rdx);
            Emit(0x49, 0xFF, 0xC8);                   // dec r8
            EmitMovRegFromMem(Rax, SlotOffset("$strNum"));
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0x5, loopLabel);             // jne loop
            EmitMovRegFromMem(Rax, SlotOffset("$strNum2"));
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0x4, negDoneLabel);          // je done (not negative)
            Emit(0x49, 0xFF, 0xC8);                   // dec r8
            EmitMovRegFromMem(Rax, SlotOffset("$utf8Buf"));
            EmitMovRegImm64(Rdx, '-');
            EmitStoreByteAtIndex(Rax, R8, Rdx);
            MarkLocalLabel(negDoneLabel);
            EmitMovRegFromMem(Rax, SlotOffset("$utf8Buf"));
            EmitRegReg(0x01, Rax, R8);                // rax = buf + pos
            Emit(0x48, 0xFF, 0xC0);                   // inc rax (cursor sits below the first digit)
            EmitMovMemFromReg(SlotOffset("$pathSeg"), Rax);
            EmitMovRegImm64(Rax, 63);
            EmitRegReg(0x29, Rax, R8);                // len = 63 - pos (cursor sits below last digit)
            EmitMovMemFromReg(SlotOffset("$pathTotal"), Rax);
        }

        /// <summary>Format a double into $utf8Buf (ASCII) with $pathSeg/$pathTotal set:
        /// sign, integer part via repeated div-by-10, then up to 17 significant
        /// fraction digits with trailing zeros trimmed (no CRT calls).</summary>
        private void EmitFormatDoubleToBuffer(IrOperand operand)
        {
            string nonNegLabel = NewLocalLabel("fmt-dbl-nonneg");
            string candDoneLabel = NewLocalLabel("fmt-dbl-cand-done");
            string naiveLabel = NewLocalLabel("fmt-dbl-naive");
            string expLabel = NewLocalLabel("fmt-dbl-exp");
            string intDoneLabel = NewLocalLabel("fmt-dbl-intdone");
            string fracLoopLabel = NewLocalLabel("fmt-dbl-fracloop");
            string fracDoneLabel = NewLocalLabel("fmt-dbl-fracdone");
            string trimLoopLabel = NewLocalLabel("fmt-dbl-trimloop");
            string trimDoneLabel = NewLocalLabel("fmt-dbl-trimdone");
            int bufSlot = SlotOffset("$utf8Buf");
            int cursorNegSlot = SlotOffset("$strNum2");

            EmitAllocAsciiBuffer();
            EmitXor32(Rax);
            EmitMovMemFromReg(cursorNegSlot, Rax); // negative flag defaults to 0
            LoadFloatOperand(operand, 0, "$nodeToString");
            Emit(0x66, Rex(w: true), 0x0F, 0x7E, ModRm(3, 0, Rax)); // movq rax, xmm0 (original bits)
            EmitMovMemFromReg(SlotOffset("$fsSize"), Rax);          // round-trip reference
            // negativity check: comisd xmm0, xmm1(=0); jb negative
            Emit(0x66, 0x0F, 0x57, 0xC9);              // xorpd xmm1, xmm1 (zero)
            Emit(0x66, 0x0F, 0x2F, 0xC1);              // comisd xmm0, xmm1
            string negJumpLabel = NewLocalLabel("fmt-dbl-negative");
            EmitJccLocal(0x2, negJumpLabel); // jb negative
            EmitJmp(nonNegLabel);
            MarkLocalLabel(negJumpLabel);
            EmitMovRegImm64(Rax, 1);
            EmitMovMemFromReg(cursorNegSlot, Rax);
            EmitMovRegImm64(Rax, long.MinValue);
            EmitMovqXmmFromReg(1, Rax);
            Emit(0x66, 0x0F, 0x57, 0xC1);              // xorpd xmm0, xmm1 (flip sign)
            MarkLocalLabel(nonNegLabel);
            // intPart (uint64) -> $strBits; frac bits -> $dynValue
            Emit(0xF2, 0x48, 0x0F, 0x2C, ModRm(3, 0, Rax));  // cvttsd2si rax, xmm0
            EmitMovMemFromReg(SlotOffset("$strBits"), Rax);
            Emit(0xF2, 0x48, 0x0F, 0x2A, ModRm(3, 1, Rax));  // cvtsi2sd xmm1, rax
            Emit(0xF2, 0x0F, 0x5C, 0xC1);              // subsd xmm0, xmm1
            Emit(0x66, Rex(w: true), 0x0F, 0x7E, ModRm(3, 0, Rax)); // movq rax, xmm0
            EmitMovMemFromReg(SlotOffset("$dynValue"), Rax);

            EmitMovRegFromMem(Rax, cursorNegSlot);
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0x4, intDoneLabel);           // je intDone (skip sign+digits via flag below)
            // (sign char written in the digit phase below using $strNum2)
            MarkLocalLabel(intDoneLabel);

            // Shortest-round-trip candidate attempt (residual cleanup): for
            // precisions 15..17 build a rounded candidate via scaled-integer
            // fraction digits and keep the first that strtod parses back to the
            // identical bits; otherwise fall through to the naive 17-digit path.
            {
                string precLoopLabel = NewLocalLabel("fmt-dbl-prec-loop");
                string precFailLabel = NewLocalLabel("fmt-dbl-prec-fail");
                string candMatchLabel = NewLocalLabel("fmt-dbl-cand-match");
                string powLoopLabel = NewLocalLabel("fmt-dbl-pow-loop");
                string powDoneLabel = NewLocalLabel("fmt-dbl-pow-done");
                string skipSignLabel = NewLocalLabel("fmt-dbl-cand-sign");
                string skipFracLabel = NewLocalLabel("fmt-dbl-cand-nofrac");
                string fracExtractLabel = NewLocalLabel("fmt-dbl-cand-fracextract");
                string trimLoopLabel2 = NewLocalLabel("fmt-dbl-cand-trim");
                string trimDoneLabel2 = NewLocalLabel("fmt-dbl-cand-trimdone");
                string fracCopyLabel = NewLocalLabel("fmt-dbl-cand-fraccopy");
                string fracCopyDoneLabel = NewLocalLabel("fmt-dbl-cand-fraccopydone");
                string intExtractLabel = NewLocalLabel("fmt-dbl-cand-intextract");
                int intDigitsSlot = ArrTmp2Slot;
                int fracScaleSlot = ArrTmpSlot;

                // Gates: zero and huge/tiny magnitudes keep the naive path
                // (exponential notation handled separately below the naive path).
                string candGoLabel = NewLocalLabel("fmt-dbl-cand-go");
                EmitMovRegFromMem(Rax, SlotOffset("$strBits"));
                EmitRegReg(0x85, Rax, Rax);
                EmitJccLocal(0x5, candGoLabel);        // jne go (intPart > 0)
                EmitMovRegFromMem(Rax, SlotOffset("$dynValue"));
                EmitRegReg(0x85, Rax, Rax);
                EmitJccLocal(0x5, candGoLabel);        // jne go (frac > 0)
                EmitJmp(naiveLabel);                   // zero â†’ naive ("0" / "-0" handling)
                MarkLocalLabel(candGoLabel);
                // absX exact from saved bits (sign masked); range gates divert
                // out-of-int64 / tiny / huge magnitudes to the exponential block.
                EmitMovRegFromMem(Rax, SlotOffset("$fsSize"));
                EmitMovRegImm64(Rcx, long.MaxValue);
                Emit(0x48, 0x23, 0xC1);                // and rax, rcx (clear sign)
                EmitMovqXmmFromReg(0, Rax);            // xmm0 = absX
                EmitMovRegImm64(Rax, BitConverter.DoubleToInt64Bits(1e21));
                EmitMovqXmmFromReg(1, Rax);
                Emit(0x66, 0x0F, 0x2F, 0xC1);          // comisd xmm0, xmm1
                EmitJccLocal(0x3, expLabel);           // jae exp (>= 1e21)
                EmitMovRegImm64(Rax, BitConverter.DoubleToInt64Bits(9223372036854775808.0));
                EmitMovqXmmFromReg(1, Rax);
                Emit(0x66, 0x0F, 0x2F, 0xC1);          // comisd xmm0, xmm1
                EmitJccLocal(0x3, expLabel);           // jae exp (>= 2^63: plain form inside)
                EmitMovRegImm64(Rax, BitConverter.DoubleToInt64Bits(1e-6));
                EmitMovqXmmFromReg(1, Rax);
                Emit(0x66, 0x0F, 0x2F, 0xC1);          // comisd xmm0, xmm1
                EmitJccLocal(0x2, expLabel);           // jb exp (< 1e-6)
                EmitMovRegImm64(Rax, 1000000000000000L);
                EmitMovMemFromReg(SlotOffset("$strSearchLen"), Rax); // 10^15 bound (reused as pow10)
                EmitMovRegFromMem(Rax, SlotOffset("$strBits"));
                EmitMovRegFromMem(Rcx, SlotOffset("$strSearchLen"));
                EmitRegReg(0x39, Rax, Rcx);
                EmitJccLocal(0x3, naiveLabel);         // jae naive (intPart >= 1e15)

                // Extract intPart digits backward into temp ($concatL); count them.
                EmitXor32(Rcx);
                EmitMovRegImm64(Rdx, 64);
                Emit(0x41, 0xB8); EmitInt32(0x3000);
                Emit(0x41, 0xB9); EmitInt32(0x40);
                EmitCallVirtualAllocRaw();
                EmitMovMemFromReg(SlotOffset("$concatL"), Rax);
                EmitMovRegFromMem(Rax, SlotOffset("$strBits"));
                EmitMovMemFromReg(SlotOffset("$strNum"), Rax);
                EmitMovRegImm64(R9, 63);
                MarkLocalLabel(intExtractLabel);
                EmitMovRegFromMem(Rax, SlotOffset("$strNum"));
                Emit(0x48, 0x31, 0xD2);                // xor rdx, rdx
                EmitMovRegImm64(Rcx, 10);
                Emit(0x48, 0xF7, 0xF1);                // div rcx
                EmitMovMemFromReg(SlotOffset("$strNum"), Rax);
                Emit(0x48, 0x83, 0xC2, 0x30);          // add rdx, '0'
                EmitMovRegFromMem(Rax, SlotOffset("$concatL"));
                EmitStoreByteAtIndex(Rax, R9, Rdx);
                Emit(0x49, 0xFF, 0xC9);                // dec r9
                EmitMovRegFromMem(Rax, SlotOffset("$strNum"));
                EmitRegReg(0x85, Rax, Rax);
                EmitJccLocal(0x5, intExtractLabel);    // jne extract
                EmitMovRegImm64(Rax, 63);
                EmitRegReg(0x29, Rax, R9);             // intDigits = 63 - r9
                EmitMovMemFromReg(intDigitsSlot, Rax);
                EmitMovRegImm64(Rax, 15);
                EmitMovMemFromReg(SlotOffset("$strJ"), Rax); // prec = 15

                MarkLocalLabel(precLoopLabel);
                // fracScaleExp = prec - intDigits
                EmitMovRegFromMem(Rax, SlotOffset("$strJ"));
                EmitMovRegFromMem(Rcx, intDigitsSlot);
                EmitRegReg(0x29, Rax, Rcx);
                EmitMovMemFromReg(fracScaleSlot, Rax);
                // pow10int + scale double in xmm1
                EmitMovRegImm64(Rax, 1);
                EmitMovMemFromReg(SlotOffset("$strSearchLen"), Rax);
                EmitMovRegImm64(Rax, BitConverter.DoubleToInt64Bits(1.0));
                EmitMovqXmmFromReg(1, Rax);
                EmitXor32(Rax);
                EmitMovMemFromReg(SlotOffset("$fsErr"), Rax); // counter
                MarkLocalLabel(powLoopLabel);
                EmitMovRegFromMem(Rax, SlotOffset("$fsErr"));
                EmitMovRegFromMem(Rcx, fracScaleSlot);
                EmitRegReg(0x39, Rax, Rcx);
                EmitJccLocal(0x3, powDoneLabel);       // jae powDone
                EmitMovRegFromMem(Rax, SlotOffset("$strSearchLen"));
                EmitMovRegImm64(Rcx, 10);
                EmitImul(Rax, Rcx);
                EmitMovMemFromReg(SlotOffset("$strSearchLen"), Rax);
                EmitMovRegImm64(Rax, BitConverter.DoubleToInt64Bits(10.0));
                EmitMovqXmmFromReg(2, Rax);
                Emit(0xF2, 0x0F, 0x59, 0xCA);          // mulsd xmm1, xmm2
                EmitIncSlot("$fsErr");
                EmitJmp(powLoopLabel);
                MarkLocalLabel(powDoneLabel);
                // scaledInt = trunc(frac * scale + 0.5)
                EmitMovRegFromMem(Rax, SlotOffset("$dynValue"));
                EmitMovqXmmFromReg(0, Rax);
                Emit(0xF2, 0x0F, 0x59, 0xC1);          // mulsd xmm0, xmm1
                EmitMovRegImm64(Rax, BitConverter.DoubleToInt64Bits(0.5));
                EmitMovqXmmFromReg(1, Rax);
                Emit(0xF2, 0x0F, 0x58, 0xC1);          // addsd xmm0, xmm1
                Emit(0xF2, 0x48, 0x0F, 0x2C, ModRm(3, 0, Rax)); // cvttsd2si rax, xmm0
                EmitMovMemFromReg(SlotOffset("$strNum"), Rax);
                EmitMovRegFromMem(Rcx, SlotOffset("$strSearchLen"));
                EmitRegReg(0x39, Rax, Rcx);            // cmp scaled, pow10
                EmitJccLocal(0x3, precFailLabel);      // jae precFail (carry)
                // Build candidate in $utf8Buf at cursor r8.
                EmitXor32(R8);
                EmitMovRegFromMem(Rax, cursorNegSlot);
                EmitRegReg(0x85, Rax, Rax);
                EmitJccLocal(0x4, skipSignLabel);      // je skipSign
                EmitMovRegFromMem(Rax, bufSlot);
                EmitMovRegImm64(Rdx, '-');
                EmitStoreByteAtIndex(Rax, R8, Rdx);
                Emit(0x49, 0xFF, 0xC0);                // inc r8
                MarkLocalLabel(skipSignLabel);
                // copy intPart digits from temp (reset cursor: frac extraction
                // of the previous precision iteration leaves r9 at -1)
                EmitMovRegImm64(Rax, 63);
                EmitMovRegFromMem(Rcx, intDigitsSlot);
                EmitRegReg(0x29, Rax, Rcx);            // 63 - intDigits
                EmitRegReg(0x89, R9, Rax);             // mov r9, rax
                string intCopyLoop = NewLocalLabel("fmt-dbl-cand-intcopy");
                string intCopyDone = NewLocalLabel("fmt-dbl-cand-intcopydone");
                MarkLocalLabel(intCopyLoop);
                Emit(0x4D, 0x83, 0xF9, 0x3F);          // cmp r9, 63
                EmitJccLocal(0x3, intCopyDone);        // jae done
                Emit(0x49, 0xFF, 0xC1);                // inc r9
                EmitMovRegFromMem(Rax, SlotOffset("$concatL"));
                EmitLoadByteAtIndex(Rdx, Rax, R9);
                EmitMovRegFromMem(Rax, bufSlot);
                EmitStoreByteAtIndex(Rax, R8, Rdx);
                Emit(0x49, 0xFF, 0xC0);                // inc r8
                EmitJmp(intCopyLoop);
                MarkLocalLabel(intCopyDone);
                // fraction digits when scaledInt != 0
                EmitMovRegFromMem(Rax, SlotOffset("$strNum"));
                EmitRegReg(0x85, Rax, Rax);
                EmitJccLocal(0x4, skipFracLabel);      // je skipFrac (scaled == 0)
                EmitMovRegFromMem(Rax, bufSlot);
                EmitMovRegImm64(Rdx, '.');
                EmitStoreByteAtIndex(Rax, R8, Rdx);
                Emit(0x49, 0xFF, 0xC0);                // inc r8
                // extract exactly fracScaleExp digits (zero-padded) into temp[0..n)
                EmitMovRegFromMem(Rax, SlotOffset("$strNum"));
                EmitMovMemFromReg(SlotOffset("$fsErr"), Rax); // remaining
                EmitMovRegFromMem(R9, fracScaleSlot);
                Emit(0x49, 0xFF, 0xC9);                // dec r9 (last frac index)
                MarkLocalLabel(fracExtractLabel);
                EmitMovRegFromMem(Rax, SlotOffset("$fsErr"));
                Emit(0x48, 0x31, 0xD2);                // xor rdx, rdx
                EmitMovRegImm64(Rcx, 10);
                Emit(0x48, 0xF7, 0xF1);                // div rcx
                EmitMovMemFromReg(SlotOffset("$fsErr"), Rax);
                Emit(0x48, 0x83, 0xC2, 0x30);          // add rdx, '0'
                EmitMovRegFromMem(Rax, SlotOffset("$concatL"));
                EmitStoreByteAtIndex(Rax, R9, Rdx);
                Emit(0x49, 0xFF, 0xC9);                // dec r9
                Emit(0x49, 0x83, 0xF9, 0x00);          // cmp r9, 0
                EmitJccLocal(0xD, fracExtractLabel);   // jge extract
                // trim trailing zeros: effLen in $arrTmp (fracScaleExp slot)
                MarkLocalLabel(trimLoopLabel2);
                EmitMovRegFromMem(Rax, fracScaleSlot);
                EmitRegReg(0x85, Rax, Rax);
                EmitJccLocal(0x4, trimDoneLabel2);     // je trimDone
                EmitMovRegFromMem(Rcx, fracScaleSlot);
                Emit(0x48, 0xFF, 0xC9);                // dec rcx (last index)
                EmitMovRegFromMem(Rax, SlotOffset("$concatL"));
                EmitLoadByteAtIndex(Rdx, Rax, Rcx);
                Emit(0x80, 0xFA, (byte)'0');           // cmp dl, '0'
                EmitJccLocal(0x5, trimDoneLabel2);     // jne trimDone
                EmitDecSlot("$arrTmp");
                EmitJmp(trimLoopLabel2);
                MarkLocalLabel(trimDoneLabel2);
                // copy temp[0..effLen) to buf
                EmitXor32(Rax);
                EmitMovMemFromReg(SlotOffset("$fsErr"), Rax); // copy index
                MarkLocalLabel(fracCopyLabel);
                EmitMovRegFromMem(Rax, SlotOffset("$fsErr"));
                EmitMovRegFromMem(Rcx, fracScaleSlot);
                EmitRegReg(0x39, Rax, Rcx);
                EmitJccLocal(0x3, fracCopyDoneLabel);  // jae copyDone
                EmitMovRegFromMem(Rax, SlotOffset("$concatL"));
                EmitMovRegFromMem(Rcx, SlotOffset("$fsErr"));
                EmitLoadByteAtIndex(Rdx, Rax, Rcx);
                EmitMovRegFromMem(Rax, bufSlot);
                EmitStoreByteAtIndex(Rax, R8, Rdx);
                Emit(0x49, 0xFF, 0xC0);                // inc r8
                EmitIncSlot("$fsErr");
                EmitJmp(fracCopyLabel);
                MarkLocalLabel(fracCopyDoneLabel);
                MarkLocalLabel(skipFracLabel);
                // NUL-terminate and record candidate length
                EmitMovRegFromMem(Rax, bufSlot);
                EmitXor32(Rdx);
                EmitStoreByteAtIndex(Rax, R8, Rdx);
                EmitRegReg(0x89, Rax, R8);
                EmitMovMemFromReg(SlotOffset("$pathTotal"), Rax);
                // strtod(candidate, NULL) == original bits?
                EmitMovRegFromMem(Rcx, bufSlot);
                EmitXor32(Rdx);
                Emit(0x48, 0x83, 0xEC, 0x20);
                EmitBinderCall("strtod");
                Emit(0x48, 0x83, 0xC4, 0x20);
                Emit(0x66, Rex(w: true), 0x0F, 0x7E, ModRm(3, 0, Rax)); // movq rax, xmm0
                EmitMovRegFromMem(Rcx, SlotOffset("$fsSize"));
                EmitRegReg(0x39, Rax, Rcx);
                EmitJccLocal(0x4, candMatchLabel);     // je match
                EmitJmp(precFailLabel);
                MarkLocalLabel(precFailLabel);
                EmitIncSlot("$strJ");
                EmitMovRegFromMem(Rax, SlotOffset("$strJ"));
                EmitMovRegImm64(Rcx, 18);
                EmitRegReg(0x39, Rax, Rcx);
                EmitJccLocal(0x2, precLoopLabel);      // jb precLoop (prec < 18)
                EmitJmp(naiveLabel);
                MarkLocalLabel(candMatchLabel);
                EmitMovRegFromMem(Rax, bufSlot);
                EmitMovMemFromReg(SlotOffset("$pathSeg"), Rax);
                EmitJmp(candDoneLabel);
            }
            MarkLocalLabel(naiveLabel);

            // Extract intPart digits backward into a temp buffer ($concatL).
            EmitXor32(Rcx);
            EmitMovRegImm64(Rdx, 64);
            Emit(0x41, 0xB8); EmitInt32(0x3000);
            Emit(0x41, 0xB9); EmitInt32(0x40);
            EmitCallVirtualAllocRaw();
            EmitMovMemFromReg(SlotOffset("$concatL"), Rax);
            EmitMovRegImm64(R9, 63);                   // temp cursor
            string digitLoopLabel = NewLocalLabel("fmt-dbl-digitloop");
            string digitDoneLabel = NewLocalLabel("fmt-dbl-digitdone");
            EmitMovRegFromMem(Rax, SlotOffset("$strBits"));
            EmitMovMemFromReg(SlotOffset("$strNum"), Rax); // remaining
            MarkLocalLabel(digitLoopLabel);
            EmitMovRegFromMem(Rax, SlotOffset("$strNum"));
            Emit(0x48, 0x31, 0xD2);                    // xor rdx, rdx
            EmitMovRegImm64(Rcx, 10);
            Emit(0x48, 0xF7, 0xF1);                    // div rcx
            EmitMovMemFromReg(SlotOffset("$strNum"), Rax); // quotient
            Emit(0x48, 0x83, 0xC2, 0x30);              // add rdx, '0'
            EmitMovRegFromMem(Rax, SlotOffset("$concatL"));
            EmitStoreByteAtIndex(Rax, R9, Rdx);
            Emit(0x49, 0xFF, 0xC9);                    // dec r9
            EmitMovRegFromMem(Rax, SlotOffset("$strNum"));
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0x5, digitLoopLabel);         // jne digitLoop
            // Copy temp digits [r9+1, 64) to main buffer at cursor r8 (after '-').
            // r8 is zeroed here, after the VirtualAlloc above (volatile arg reg).
            EmitXor32(R8);
            EmitMovRegFromMem(Rax, cursorNegSlot);
            EmitRegReg(0x85, Rax, Rax);
            string noMinusLabel = NewLocalLabel("fmt-dbl-nominus-real");
            EmitJccLocal(0x4, noMinusLabel);             // je noMinus (not negative)
            EmitMovRegFromMem(Rax, bufSlot);
            EmitMovRegImm64(Rdx, '-');
            EmitStoreByteAtIndex(Rax, R8, Rdx);
            Emit(0x49, 0xFF, 0xC0);                    // inc r8
            MarkLocalLabel(noMinusLabel);
            string copyLoopLabel = NewLocalLabel("fmt-dbl-copyloop");
            string copyDoneLabel = NewLocalLabel("fmt-dbl-copydone");
            MarkLocalLabel(copyLoopLabel);
            Emit(0x4D, 0x83, 0xF9, 0x3F);              // cmp r9, 63
            EmitJccLocal(0x3, copyDoneLabel);          // jae copyDone
            Emit(0x49, 0xFF, 0xC1);                    // inc r9 (first digit index)
            EmitMovRegFromMem(Rax, SlotOffset("$concatL"));
            EmitLoadByteAtIndex(Rdx, Rax, R9);
            EmitMovRegFromMem(Rax, bufSlot);
            EmitStoreByteAtIndex(Rax, R8, Rdx);
            Emit(0x49, 0xFF, 0xC0);                    // inc r8
            EmitJmp(copyLoopLabel);
            MarkLocalLabel(copyDoneLabel);
            // Significant digits so far = cursor - (neg?1:0), tracked in $strJ.
            // A zero integer part's '0' is not significant (0.3000...04 needs
            // all 17 fraction digits).
            EmitRegReg(0x89, Rax, R8);
            EmitMovRegFromMem(Rcx, cursorNegSlot);
            EmitRegReg(0x29, Rax, Rcx);
            EmitMovMemFromReg(SlotOffset("$strJ"), Rax);
            string sigDecLabel = NewLocalLabel("fmt-dbl-signonzero");
            EmitMovRegFromMem(Rax, SlotOffset("$strBits"));
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0x5, sigDecLabel);            // jne nonzero (keep count)
            EmitDecSlot("$strJ");
            MarkLocalLabel(sigDecLabel);
            // Dot position defaults to the cursor (trim loop then no-ops).
            EmitMovMemFromReg(SlotOffset("$strArg"), Rax);
            EmitMovRegFromMem(Rax, bufSlot);
            EmitMovMemFromReg(SlotOffset("$pathSeg"), Rax);
            // Fraction loop (max 17 significant digits total).
            EmitMovRegFromMem(Rax, SlotOffset("$dynValue"));
            EmitMovqXmmFromReg(0, Rax);                // xmm0 = frac
            Emit(0x66, 0x0F, 0x57, 0xC9);              // xorpd xmm1, xmm1 (zero)
            Emit(0x66, 0x0F, 0x2F, 0xC1);              // comisd xmm0, xmm1
            EmitJccLocal(0x4, fracDoneLabel);          // je fracDone (frac == 0)
            EmitMovRegFromMem(Rax, bufSlot);
            EmitMovRegImm64(Rdx, '.');
            EmitStoreByteAtIndex(Rax, R8, Rdx);
            Emit(0x49, 0xFF, 0xC0);                    // inc r8
            EmitRegReg(0x89, Rax, R8);
            Emit(0x48, 0xFF, 0xC8);                    // dec rax (dot index)
            EmitMovMemFromReg(SlotOffset("$strArg"), Rax); // dot position for trimming
            MarkLocalLabel(fracLoopLabel);
            // while frac != 0 and sig < 17: digit = trunc(frac*10)
            EmitMovRegFromMem(Rax, SlotOffset("$dynValue"));
            EmitMovqXmmFromReg(0, Rax);
            Emit(0x66, 0x0F, 0x57, 0xC9);              // xorpd xmm1, xmm1 (zero)
            Emit(0x66, 0x0F, 0x2F, 0xC1);              // comisd xmm0, xmm1
            EmitJccLocal(0x4, trimLoopLabel);          // je trimDone-ish (frac == 0)
            EmitMovRegImm64(Rax, unchecked((long)0x4024000000000000)); // 10.0 bits
            EmitMovqXmmFromReg(1, Rax);
            Emit(0xF2, 0x0F, 0x59, 0xC1);              // mulsd xmm0, xmm1
            Emit(0xF2, 0x48, 0x0F, 0x2C, ModRm(3, 0, Rax));  // cvttsd2si rax, xmm0
            EmitMovMemFromReg(SlotOffset("$strNum"), Rax); // digit
            Emit(0x48, 0x83, 0xC0, 0x30);              // add rax, '0'
            EmitMovRegFromMem(Rdx, bufSlot);
            EmitStoreByteAtIndex(Rdx, R8, Rax);
            Emit(0x49, 0xFF, 0xC0);                    // inc r8
            // frac -= digit
            EmitMovRegFromMem(Rax, SlotOffset("$dynValue"));
            EmitMovqXmmFromReg(0, Rax);
            EmitMovRegImm64(Rax, unchecked((long)0x4024000000000000));
            EmitMovqXmmFromReg(1, Rax);
            Emit(0xF2, 0x0F, 0x59, 0xC1);              // mulsd xmm0, xmm1 (frac*10 again)
            EmitMovRegFromMem(Rax, SlotOffset("$strNum")); // digit
            Emit(0xF2, 0x48, 0x0F, 0x2A, ModRm(3, 1, Rax));  // cvtsi2sd xmm1, rax
            Emit(0xF2, 0x0F, 0x5C, 0xC1);              // subsd xmm0, xmm1
            Emit(0x66, Rex(w: true), 0x0F, 0x7E, ModRm(3, 0, Rax)); // movq rax, xmm0
            EmitMovMemFromReg(SlotOffset("$dynValue"), Rax);
            EmitIncSlot("$strJ");
            EmitMovRegFromMem(Rax, SlotOffset("$strJ"));
            EmitMovRegImm64(Rcx, 17);
            EmitRegReg(0x39, Rax, Rcx);
            EmitJccLocal(0x2, fracLoopLabel);          // jb fracLoop (sig < 17)
            EmitJmp(trimLoopLabel);
            MarkLocalLabel(fracDoneLabel);
            // Trim trailing zeros in the fraction (only when a dot was written).
            MarkLocalLabel(trimLoopLabel);
            EmitRegReg(0x89, Rax, R8);
            EmitMovRegFromMem(Rcx, SlotOffset("$strArg"));
            Emit(0x48, 0xFF, 0xC1);                    // inc rcx (dotPos+1 bound)
            EmitRegReg(0x39, Rax, Rcx);                // cmp cursor, bound
            EmitJccLocal(0x6, trimDoneLabel);          // jbe trimDone
            EmitMovRegFromMem(Rax, bufSlot);
            EmitRegReg(0x89, Rcx, R8);
            Emit(0x48, 0xFF, 0xC9);                    // dec rcx (last char index)
            EmitLoadByteAtIndex(Rdx, Rax, Rcx);
            Emit(0x80, 0xFA, (byte)'0');               // cmp dl, '0'
            EmitJccLocal(0x5, trimDoneLabel);          // jne trimDone
            Emit(0x49, 0xFF, 0xC8);                    // dec r8
            EmitJmp(trimLoopLabel);
            MarkLocalLabel(trimDoneLabel);
            // len = cursor (r8), seg = buf
            EmitMovRegFromMem(Rax, bufSlot);
            EmitMovMemFromReg(SlotOffset("$pathSeg"), Rax);
            EmitRegReg(0x89, Rax, R8);
            EmitMovMemFromReg(SlotOffset("$pathTotal"), Rax);
            EmitJmp(candDoneLabel);

            // Exponential / large-integer formatting (residual cleanup): JS uses
            // exponential notation for |x| >= 1e21 or 0 < |x| < 1e-6, plain digits
            // below 1e21. Mantissa scaled into [1,10); candidates at 15..17
            // significant digits are strtod-verified like the decimal path.
            MarkLocalLabel(expLabel);
            {
                string scaleUpLabel = NewLocalLabel("fmt-exp-up");
                string scaleDownCheckLabel = NewLocalLabel("fmt-exp-downcheck");
                string scaleDownLabel = NewLocalLabel("fmt-exp-down");
                string scaleDoneLabel = NewLocalLabel("fmt-exp-scaledone");
                string expModeLabel = NewLocalLabel("fmt-exp-mode");
                string precInitLabel = NewLocalLabel("fmt-exp-precinit");
                string precLoopExpLabel = NewLocalLabel("fmt-exp-prec-loop");
                string precFailExpLabel = NewLocalLabel("fmt-exp-prec-fail");
                string powLoopExpLabel = NewLocalLabel("fmt-exp-pow-loop");
                string powDoneExpLabel = NewLocalLabel("fmt-exp-pow-done");
                string skipSignExpLabel = NewLocalLabel("fmt-exp-sign");
                string plainPadLoopLabel = NewLocalLabel("fmt-exp-pad-loop");
                string plainPadDoneLabel = NewLocalLabel("fmt-exp-pad-done");
                string fracExtractExpLabel = NewLocalLabel("fmt-exp-fracextract");
                string trimLoopExpLabel = NewLocalLabel("fmt-exp-trim");
                string trimDoneExpLabel = NewLocalLabel("fmt-exp-trimdone");
                string fracCopyExpLabel = NewLocalLabel("fmt-exp-fraccopy");
                string fracCopyDoneExpLabel = NewLocalLabel("fmt-exp-fraccopydone");
                string skipFracExpLabel = NewLocalLabel("fmt-exp-nofrac");
                string expExtractLabel = NewLocalLabel("fmt-exp-expdigits");
                string expCopyLoopLabel = NewLocalLabel("fmt-exp-expcopy");
                string expCopyDoneLabel = NewLocalLabel("fmt-exp-expcopydone");
                string expBuildDoneLabel = NewLocalLabel("fmt-exp-builddone");
                string buildDoneCommonLabel = NewLocalLabel("fmt-exp-buildcommon");
                string afterExtractExpLabel = NewLocalLabel("fmt-exp-afterextract");
                string buildCandExpLabel = NewLocalLabel("fmt-exp-buildcand");
                string matchExpLabel = NewLocalLabel("fmt-exp-match");
                int expSlot = ArrTmp2Slot;
                int plainFlagSlot = SlotOffset("$fsErr");
                int powCounterSlot = SlotOffset("$pathWritten");
                int remainingSlot = SlotOffset("$allIndex");

                EmitXor32(Rax);
                EmitMovMemFromReg(expSlot, Rax);         // exp = 0
                MarkLocalLabel(scaleUpLabel);
                EmitMovRegImm64(Rax, BitConverter.DoubleToInt64Bits(10.0));
                EmitMovqXmmFromReg(1, Rax);
                Emit(0x66, 0x0F, 0x2F, 0xC1);            // comisd xmm0, xmm1 (m vs 10)
                EmitJccLocal(0x2, scaleDownCheckLabel);  // jb downCheck (m < 10)
                Emit(0xF2, 0x0F, 0x5E, 0xC1);            // divsd xmm0, xmm1
                EmitIncSlot("$arrTmp2");
                EmitJmp(scaleUpLabel);
                MarkLocalLabel(scaleDownCheckLabel);
                EmitMovRegImm64(Rax, BitConverter.DoubleToInt64Bits(1.0));
                EmitMovqXmmFromReg(1, Rax);
                Emit(0x66, 0x0F, 0x2F, 0xC1);            // comisd xmm0, xmm1 (m vs 1)
                EmitJccLocal(0x3, scaleDoneLabel);       // jae done (m >= 1)
                MarkLocalLabel(scaleDownLabel);
                EmitMovRegImm64(Rax, BitConverter.DoubleToInt64Bits(10.0));
                EmitMovqXmmFromReg(1, Rax);
                Emit(0xF2, 0x0F, 0x59, 0xC1);            // mulsd xmm0, xmm1
                EmitDecSlot("$arrTmp2");
                EmitMovRegImm64(Rax, BitConverter.DoubleToInt64Bits(1.0));
                EmitMovqXmmFromReg(1, Rax);
                Emit(0x66, 0x0F, 0x2F, 0xC1);            // comisd xmm0, xmm1
                EmitJccLocal(0x2, scaleDownLabel);       // jb down (m < 1)
                MarkLocalLabel(scaleDoneLabel);
                // mantissa intPart â†’ $strBits, frac bits â†’ $dynValue
                Emit(0xF2, 0x48, 0x0F, 0x2C, ModRm(3, 0, Rax));
                EmitMovMemFromReg(SlotOffset("$strBits"), Rax);
                Emit(0xF2, 0x48, 0x0F, 0x2A, ModRm(3, 1, Rax));
                Emit(0xF2, 0x0F, 0x5C, 0xC1);            // subsd xmm0, xmm1
                Emit(0x66, Rex(w: true), 0x0F, 0x7E, ModRm(3, 0, Rax));
                EmitMovMemFromReg(SlotOffset("$dynValue"), Rax);
                // temp digit buffer
                EmitXor32(Rcx);
                EmitMovRegImm64(Rdx, 64);
                Emit(0x41, 0xB8); EmitInt32(0x3000);
                Emit(0x41, 0xB9); EmitInt32(0x40);
                EmitCallVirtualAllocRaw();
                EmitMovMemFromReg(SlotOffset("$concatL"), Rax);
                // plainMode = (0 <= exp < 21) into $fsErr
                EmitMovRegFromMem(Rax, expSlot);
                EmitRegReg(0x85, Rax, Rax);
                EmitJccLocal(0x8, expModeLabel);         // js expMode (exp < 0)
                EmitMovRegImm64(Rcx, 21);
                EmitRegReg(0x39, Rax, Rcx);              // cmp exp, 21
                EmitJccLocal(0x3, expModeLabel);         // jae expMode
                EmitMovRegImm64(Rax, 1);
                EmitMovMemFromReg(plainFlagSlot, Rax);
                EmitJmp(precInitLabel);
                MarkLocalLabel(expModeLabel);
                EmitXor32(Rax);
                EmitMovMemFromReg(plainFlagSlot, Rax);
                MarkLocalLabel(precInitLabel);
                // Exponential candidates search from precision 1 (JS shortest
                // forms like 5e-324); plain integers start at 15.
                string prec15Label = NewLocalLabel("fmt-exp-prec15");
                string precSetLabel = NewLocalLabel("fmt-exp-precset");
                EmitMovRegFromMem(Rax, plainFlagSlot);
                EmitRegReg(0x85, Rax, Rax);
                EmitJccLocal(0x5, prec15Label);          // jne prec15 (plain mode)
                EmitMovRegImm64(Rax, 1);
                EmitJmp(precSetLabel);
                MarkLocalLabel(prec15Label);
                EmitMovRegImm64(Rax, 15);
                MarkLocalLabel(precSetLabel);
                EmitMovMemFromReg(SlotOffset("$strJ"), Rax); // prec

                MarkLocalLabel(precLoopExpLabel);
                // Correctly-rounded candidate digits from snprintf("%.*e")
                // (residual cleanup: repeated float scaling mis-rounded
                // extreme magnitudes). Parse digits/exponent back into the
                // slots the layout builder below consumes: $strBits (first
                // digit), temp frac digits, $strNum (scaled frac), expSlot.
                {
                    string parseLoopLabel = NewLocalLabel("fmt-exp-parse-loop");
                    string dotSkipLabel = NewLocalLabel("fmt-exp-parse-dot");
                    string expParseLabel = NewLocalLabel("fmt-exp-parse-exp");
                    string notNegLabel = NewLocalLabel("fmt-exp-parse-notneg");
                    string signDoneLabel = NewLocalLabel("fmt-exp-parse-signdone");
                    string expLoopLabel = NewLocalLabel("fmt-exp-parse-exploop");
                    string expDoneLabel = NewLocalLabel("fmt-exp-parse-expdone");
                    string storeExpLabel = NewLocalLabel("fmt-exp-parse-storeexp");
                    // width = prec - 1 (downstream trim semantics)
                    EmitMovRegFromMem(Rax, SlotOffset("$strJ"));
                    Emit(0x48, 0xFF, 0xC8);                  // dec rax
                    EmitMovMemFromReg(ArrTmpSlot, Rax);
                    // fmt bytes "%.*e\0" at $concatL+40
                    EmitMovRegFromMem(Rax, SlotOffset("$concatL"));
                    EmitMovRegImm64(Rcx, 40);
                    EmitMovRegImm64(Rdx, '%');
                    EmitStoreByteAtIndex(Rax, Rcx, Rdx);
                    Emit(0x48, 0xFF, 0xC1);                  // inc rcx
                    EmitMovRegImm64(Rdx, '.');
                    EmitStoreByteAtIndex(Rax, Rcx, Rdx);
                    Emit(0x48, 0xFF, 0xC1);
                    EmitMovRegImm64(Rdx, '*');
                    EmitStoreByteAtIndex(Rax, Rcx, Rdx);
                    Emit(0x48, 0xFF, 0xC1);
                    EmitMovRegImm64(Rdx, 'e');
                    EmitStoreByteAtIndex(Rax, Rcx, Rdx);
                    Emit(0x48, 0xFF, 0xC1);
                    EmitXor32(Rdx);
                    EmitStoreByteAtIndex(Rax, Rcx, Rdx);
                    // snprintf(buf, 64, "%.*e", prec-1, absValue)
                    EmitMovRegFromMem(Rcx, SlotOffset("$concatL"));
                    EmitMovRegImm64(Rdx, 64);
                    EmitMovRegFromMem(Rax, SlotOffset("$concatL"));
                    Emit(0x48, 0x83, 0xC0, 0x28);            // add rax, 40 (fmt)
                    EmitRegReg(0x89, R8, Rax);              // mov r8, rax
                    EmitMovRegFromMem(R9, SlotOffset("$strJ"));
                    Emit(0x49, 0x83, 0xE9, 0x01);            // sub r9, 1
                    EmitMovRegFromMem(Rax, SlotOffset("$fsSize"));
                    EmitMovRegImm64(R11, long.MaxValue);
                    Emit(0x49, 0x23, 0xC3);                 // and rax, r11 (abs bits; 0x23 dest is reg field)
                    EmitSubRsp(48);
                    EmitMovMemFromReg(32, Rax);             // stack arg5 = value
                    EmitXor32(Rax);
                    EmitMovMemFromReg(40, Rax);             // arg6 pad
                    EmitBinderCall("snprintf");
                    EmitAddRsp(48);
                    // cursor=0, writePos=0, scaled=0
                    EmitXor32(Rax);
                    EmitMovMemFromReg(powCounterSlot, Rax);
                    EmitMovMemFromReg(remainingSlot, Rax);
                    EmitMovMemFromReg(SlotOffset("$strNum"), Rax);
                    // first digit -> $strBits
                    EmitMovRegFromMem(Rax, SlotOffset("$concatL"));
                    EmitXor32(Rcx);
                    EmitLoadByteAtIndex(Rdx, Rax, Rcx);
                    Emit(0x48, 0x83, 0xEA, 0x30);            // sub rdx, '0'
                    EmitMovMemFromReg(SlotOffset("$strBits"), Rdx);
                    EmitMovRegImm64(Rax, 1);
                    EmitMovMemFromReg(powCounterSlot, Rax); // cursor = 1
                    MarkLocalLabel(parseLoopLabel);
                    EmitMovRegFromMem(Rax, SlotOffset("$concatL"));
                    EmitMovRegFromMem(Rcx, powCounterSlot);
                    EmitLoadByteAtIndex(Rdx, Rax, Rcx);     // dl = buf[cursor]
                    Emit(0x80, 0xFA, (byte)'e');             // cmp dl, 'e'
                    EmitJccEqualLocal(expParseLabel);
                    Emit(0x80, 0xFA, (byte)'.');             // cmp dl, '.'
                    EmitJccEqualLocal(dotSkipLabel);
                    EmitMovRegFromMem(Rax, SlotOffset("$concatL"));
                    EmitMovRegFromMem(Rcx, remainingSlot);
                    EmitStoreByteAtIndex(Rax, Rcx, Rdx);    // temp[writePos] = dl
                    Emit(0x48, 0x83, 0xEA, 0x30);            // sub rdx, '0'
                    EmitMovRegFromMem(Rax, SlotOffset("$strNum"));
                    EmitMovRegImm64(Rcx, 10);
                    EmitImul(Rax, Rcx);
                    EmitRegReg(0x01, Rax, Rdx);             // scaled = scaled*10 + digit
                    EmitMovMemFromReg(SlotOffset("$strNum"), Rax);
                    EmitIncSlot("$allIndex");
                    EmitIncSlot("$pathWritten");
                    EmitJmp(parseLoopLabel);
                    MarkLocalLabel(dotSkipLabel);
                    EmitIncSlot("$pathWritten");
                    EmitJmp(parseLoopLabel);
                    MarkLocalLabel(expParseLabel);
                    EmitIncSlot("$pathWritten");            // skip 'e'
                    EmitXor32(Rax);
                    EmitMovMemFromReg(SlotOffset("$pathSegLen"), Rax); // expNeg = 0
                    EmitMovRegFromMem(Rax, SlotOffset("$concatL"));
                    EmitMovRegFromMem(Rcx, powCounterSlot);
                    EmitLoadByteAtIndex(Rdx, Rax, Rcx);
                    Emit(0x80, 0xFA, (byte)'-');             // cmp dl, '-'
                    EmitJccLocal(0x5, notNegLabel);         // jne notNeg
                    EmitMovRegImm64(Rax, 1);
                    EmitMovMemFromReg(SlotOffset("$pathSegLen"), Rax);
                    EmitIncSlot("$pathWritten");
                    EmitJmp(signDoneLabel);
                    MarkLocalLabel(notNegLabel);
                    Emit(0x80, 0xFA, (byte)'+');             // cmp dl, '+'
                    EmitJccLocal(0x5, signDoneLabel);       // jne signDone
                    EmitIncSlot("$pathWritten");
                    MarkLocalLabel(signDoneLabel);
                    EmitXor32(Rax);
                    EmitMovMemFromReg(remainingSlot, Rax);  // expVal = 0 (writePos done)
                    MarkLocalLabel(expLoopLabel);
                    EmitMovRegFromMem(Rax, SlotOffset("$concatL"));
                    EmitMovRegFromMem(Rcx, powCounterSlot);
                    EmitLoadByteAtIndex(Rdx, Rax, Rcx);
                    Emit(0x80, 0xFA, (byte)'0');             // cmp dl, '0'
                    EmitJccLocal(0x2, expDoneLabel);        // jb expDone
                    Emit(0x80, 0xFA, (byte)'9');             // cmp dl, '9'
                    EmitJccLocal(0x7, expDoneLabel);        // ja expDone
                    Emit(0x48, 0x83, 0xEA, 0x30);            // sub rdx, '0'
                    EmitMovRegFromMem(Rax, remainingSlot);
                    EmitMovRegImm64(Rcx, 10);
                    EmitImul(Rax, Rcx);
                    EmitRegReg(0x01, Rax, Rdx);
                    EmitMovMemFromReg(remainingSlot, Rax);
                    EmitIncSlot("$pathWritten");
                    EmitJmp(expLoopLabel);
                    MarkLocalLabel(expDoneLabel);
                    EmitMovRegFromMem(Rax, remainingSlot);
                    EmitMovRegFromMem(Rcx, SlotOffset("$pathSegLen"));
                    EmitRegReg(0x85, Rcx, Rcx);
                    EmitJccLocal(0x4, storeExpLabel);       // je storeExp (positive)
                    Emit(0x48, 0xF7, 0xD8);                  // neg rax
                    MarkLocalLabel(storeExpLabel);
                    EmitMovMemFromReg(expSlot, Rax);
                    EmitJmp(buildCandExpLabel);
                }
                // Build candidate at r8 cursor.
                MarkLocalLabel(buildCandExpLabel);
                EmitXor32(R8);
                EmitMovRegFromMem(Rax, cursorNegSlot);
                EmitRegReg(0x85, Rax, Rax);
                EmitJccLocal(0x4, skipSignExpLabel);     // je skipSign
                EmitMovRegFromMem(Rax, bufSlot);
                EmitMovRegImm64(Rdx, '-');
                EmitStoreByteAtIndex(Rax, R8, Rdx);
                Emit(0x49, 0xFF, 0xC0);                  // inc r8
                MarkLocalLabel(skipSignExpLabel);
                EmitMovRegFromMem(Rax, SlotOffset("$strBits")); // mantissa int digit
                Emit(0x48, 0x83, 0xC0, 0x30);            // add rax, '0'
                EmitMovMemFromReg(ArrElemSlot, Rax); // char park (neg flag slot $strNum2 stays live)
                EmitMovRegFromMem(Rax, bufSlot);
                EmitMovRegFromMem(Rdx, ArrElemSlot);
                EmitStoreByteAtIndex(Rax, R8, Rdx);
                Emit(0x49, 0xFF, 0xC0);                  // inc r8
                // (sign already written; $strNum2 clobbered above is harmless now)
                // Extract frac digits (width = fracScaleExp) into temp[0..n).
                EmitMovRegFromMem(Rax, ArrTmpSlot);
                EmitRegReg(0x85, Rax, Rax);
                EmitJccLocal(0x4, afterExtractExpLabel); // je skip (width 0: nothing to extract)
                EmitMovRegFromMem(Rax, SlotOffset("$strNum"));
                EmitMovMemFromReg(remainingSlot, Rax);
                EmitMovRegFromMem(R9, ArrTmpSlot);
                Emit(0x49, 0xFF, 0xC9);                  // dec r9
                MarkLocalLabel(fracExtractExpLabel);
                EmitMovRegFromMem(Rax, remainingSlot);
                Emit(0x48, 0x31, 0xD2);                  // xor rdx, rdx
                EmitMovRegImm64(Rcx, 10);
                Emit(0x48, 0xF7, 0xF1);                  // div rcx
                EmitMovMemFromReg(remainingSlot, Rax);
                Emit(0x48, 0x83, 0xC2, 0x30);            // add rdx, '0'
                EmitMovRegFromMem(Rax, SlotOffset("$concatL"));
                EmitStoreByteAtIndex(Rax, R9, Rdx);
                Emit(0x49, 0xFF, 0xC9);                  // dec r9
                Emit(0x49, 0x83, 0xF9, 0x00);            // cmp r9, 0
                EmitJccLocal(0xD, fracExtractExpLabel); // jge extract
                MarkLocalLabel(afterExtractExpLabel);
                EmitMovRegFromMem(Rax, plainFlagSlot);
                EmitRegReg(0x85, Rax, Rax);
                string plainModeLabel = NewLocalLabel("fmt-exp-plain");
                EmitJccLocal(0x5, plainModeLabel);       // jne plainMode
                // Exponential form: optional '.' + trimmed frac digits.
                EmitMovRegFromMem(Rax, SlotOffset("$strNum"));
                EmitRegReg(0x85, Rax, Rax);
                EmitJccLocal(0x4, skipFracExpLabel);     // je skipFrac (scaled == 0)
                EmitMovRegFromMem(Rax, bufSlot);
                EmitMovRegImm64(Rdx, '.');
                EmitStoreByteAtIndex(Rax, R8, Rdx);
                Emit(0x49, 0xFF, 0xC0);
                MarkLocalLabel(trimLoopExpLabel);
                EmitMovRegFromMem(Rax, ArrTmpSlot);
                EmitRegReg(0x85, Rax, Rax);
                EmitJccLocal(0x4, trimDoneExpLabel);     // je trimDone
                EmitMovRegFromMem(Rcx, ArrTmpSlot);
                Emit(0x48, 0xFF, 0xC9);                  // dec rcx
                EmitMovRegFromMem(Rax, SlotOffset("$concatL"));
                EmitLoadByteAtIndex(Rdx, Rax, Rcx);
                Emit(0x80, 0xFA, (byte)'0');             // cmp dl, '0'
                EmitJccLocal(0x5, trimDoneExpLabel);     // jne trimDone
                EmitDecSlot("$arrTmp");
                EmitJmp(trimLoopExpLabel);
                MarkLocalLabel(trimDoneExpLabel);
                EmitXor32(Rax);
                EmitMovMemFromReg(remainingSlot, Rax);
                MarkLocalLabel(fracCopyExpLabel);
                EmitMovRegFromMem(Rax, remainingSlot);
                EmitMovRegFromMem(Rcx, ArrTmpSlot);
                EmitRegReg(0x39, Rax, Rcx);
                EmitJccLocal(0x3, fracCopyDoneExpLabel); // jae copyDone
                EmitMovRegFromMem(Rax, SlotOffset("$concatL"));
                EmitMovRegFromMem(Rcx, remainingSlot);
                EmitLoadByteAtIndex(Rdx, Rax, Rcx);
                EmitMovRegFromMem(Rax, bufSlot);
                EmitStoreByteAtIndex(Rax, R8, Rdx);
                Emit(0x49, 0xFF, 0xC0);
                EmitIncSlot("$allIndex");
                EmitJmp(fracCopyExpLabel);
                MarkLocalLabel(fracCopyDoneExpLabel);
                MarkLocalLabel(skipFracExpLabel);
                // 'e' + exponent sign + digits
                EmitMovRegFromMem(Rax, bufSlot);
                EmitMovRegImm64(Rdx, 'e');
                EmitStoreByteAtIndex(Rax, R8, Rdx);
                Emit(0x49, 0xFF, 0xC0);
                EmitMovRegFromMem(Rax, expSlot);
                EmitRegReg(0x85, Rax, Rax);
                string expPosLabel = NewLocalLabel("fmt-exp-pos");
                EmitJccLocal(0xD, expPosLabel);          // jge pos ('+')
                EmitMovRegFromMem(Rax, bufSlot);
                EmitMovRegImm64(Rdx, '-');
                EmitStoreByteAtIndex(Rax, R8, Rdx);
                Emit(0x49, 0xFF, 0xC0);
                EmitMovRegFromMem(Rax, expSlot);
                Emit(0x48, 0xF7, 0xD8);                  // neg rax
                EmitJmp(expBuildDoneLabel);
                MarkLocalLabel(expPosLabel);
                EmitMovRegFromMem(Rax, bufSlot);
                EmitMovRegImm64(Rdx, '+');
                EmitStoreByteAtIndex(Rax, R8, Rdx);
                Emit(0x49, 0xFF, 0xC0);
                EmitMovRegFromMem(Rax, expSlot);
                MarkLocalLabel(expBuildDoneLabel);
                EmitMovMemFromReg(remainingSlot, Rax);   // |exp|
                EmitMovRegImm64(R9, 63);
                MarkLocalLabel(expExtractLabel);
                EmitMovRegFromMem(Rax, remainingSlot);
                Emit(0x48, 0x31, 0xD2);
                EmitMovRegImm64(Rcx, 10);
                Emit(0x48, 0xF7, 0xF1);                  // div rcx
                EmitMovMemFromReg(remainingSlot, Rax);
                Emit(0x48, 0x83, 0xC2, 0x30);
                EmitMovRegFromMem(Rax, SlotOffset("$concatL"));
                EmitStoreByteAtIndex(Rax, R9, Rdx);
                Emit(0x49, 0xFF, 0xC9);                  // dec r9
                EmitMovRegFromMem(Rax, remainingSlot);
                EmitRegReg(0x85, Rax, Rax);
                EmitJccLocal(0x5, expExtractLabel);      // jne extract
                MarkLocalLabel(expCopyLoopLabel);
                Emit(0x4D, 0x83, 0xF9, 0x3F);            // cmp r9, 63
                EmitJccLocal(0x3, expCopyDoneLabel);     // jae done
                Emit(0x49, 0xFF, 0xC1);                  // inc r9
                EmitMovRegFromMem(Rax, SlotOffset("$concatL"));
                EmitLoadByteAtIndex(Rdx, Rax, R9);
                EmitMovRegFromMem(Rax, bufSlot);
                EmitStoreByteAtIndex(Rax, R8, Rdx);
                Emit(0x49, 0xFF, 0xC0);
                EmitJmp(expCopyLoopLabel);
                MarkLocalLabel(expCopyDoneLabel);
                EmitJmp(buildDoneCommonLabel);
                MarkLocalLabel(plainModeLabel);
                // Plain form: all frac digits (no dot), then zero-pad to exp+1 digits.
                EmitXor32(Rax);
                EmitMovMemFromReg(remainingSlot, Rax);
                string plainCopyLoopLabel = NewLocalLabel("fmt-exp-plaincopy");
                string plainCopyDoneLabel = NewLocalLabel("fmt-exp-plaincopydone");
                MarkLocalLabel(plainCopyLoopLabel);
                EmitMovRegFromMem(Rax, remainingSlot);
                EmitMovRegFromMem(Rcx, ArrTmpSlot);
                EmitRegReg(0x39, Rax, Rcx);
                EmitJccLocal(0x3, plainCopyDoneLabel);   // jae copyDone
                EmitMovRegFromMem(Rax, SlotOffset("$concatL"));
                EmitMovRegFromMem(Rcx, remainingSlot);
                EmitLoadByteAtIndex(Rdx, Rax, Rcx);
                EmitMovRegFromMem(Rax, bufSlot);
                EmitStoreByteAtIndex(Rax, R8, Rdx);
                Emit(0x49, 0xFF, 0xC0);
                EmitIncSlot("$allIndex");
                EmitJmp(plainCopyLoopLabel);
                MarkLocalLabel(plainCopyDoneLabel);
                // target cursor = exp + 1 + negFlag (sign char already counted in r8)
                EmitMovRegFromMem(Rax, expSlot);
                EmitMovRegFromMem(Rcx, cursorNegSlot);
                EmitRegReg(0x01, Rax, Rcx);
                Emit(0x48, 0xFF, 0xC0);                  // inc rax (exp+1+neg)
                EmitMovMemFromReg(SlotOffset("$strSearchLen"), Rax);
                MarkLocalLabel(plainPadLoopLabel);
                EmitRegReg(0x89, Rax, R8);               // mov rax, r8 (cursor)
                EmitMovRegFromMem(Rcx, SlotOffset("$strSearchLen"));
                EmitRegReg(0x39, Rax, Rcx);              // cmp cursor, target
                EmitJccLocal(0x3, plainPadDoneLabel);    // jae padDone
                EmitMovRegFromMem(Rax, bufSlot);
                EmitMovRegImm64(Rdx, '0');
                EmitStoreByteAtIndex(Rax, R8, Rdx);
                Emit(0x49, 0xFF, 0xC0);
                EmitJmp(plainPadLoopLabel);
                MarkLocalLabel(plainPadDoneLabel);
                MarkLocalLabel(buildDoneCommonLabel);
                // NUL-terminate, record length, verify round-trip via strtod.
                EmitMovRegFromMem(Rax, bufSlot);
                EmitXor32(Rdx);
                EmitStoreByteAtIndex(Rax, R8, Rdx);
                EmitRegReg(0x89, Rax, R8);
                EmitMovMemFromReg(SlotOffset("$pathTotal"), Rax);
                EmitMovRegFromMem(Rcx, bufSlot);
                EmitXor32(Rdx);
                Emit(0x48, 0x83, 0xEC, 0x20);
                EmitBinderCall("strtod");
                Emit(0x48, 0x83, 0xC4, 0x20);
                Emit(0x66, Rex(w: true), 0x0F, 0x7E, ModRm(3, 0, Rax)); // movq rax, xmm0
                EmitMovRegFromMem(Rcx, SlotOffset("$fsSize"));
                EmitRegReg(0x39, Rax, Rcx);
                EmitJccLocal(0x4, matchExpLabel);        // je match
                EmitJmp(precFailExpLabel);
                MarkLocalLabel(matchExpLabel);
                EmitMovRegFromMem(Rax, bufSlot);
                EmitMovMemFromReg(SlotOffset("$pathSeg"), Rax);
                EmitJmp(candDoneLabel);
                MarkLocalLabel(precFailExpLabel);
                EmitIncSlot("$strJ");
                EmitMovRegFromMem(Rax, SlotOffset("$strJ"));
                EmitMovRegImm64(Rcx, 18);
                EmitRegReg(0x39, Rax, Rcx);
                EmitJccLocal(0x2, precLoopExpLabel);     // jb precLoop (prec < 18)
                // Fallback: last built candidate (prec17, or prec16 on carry) stands.
                EmitMovRegFromMem(Rax, bufSlot);
                EmitMovMemFromReg(SlotOffset("$pathSeg"), Rax);
            }
            MarkLocalLabel(candDoneLabel);
        }


        /// <summary>Convert ASCII bytes at $pathSeg[0..$pathTotal) to a runtime
        /// string stored in destSlot.</summary>
        private void EmitAsciiBufferToRuntimeString(int destSlot)
        {
            EmitMovRegFromMem(Rdx, SlotOffset("$pathTotal"));
            EmitRegReg(0x01, Rdx, Rdx);
            Emit(0x48, 0x83, 0xC2, 0x12);             // add rdx, 18
            EmitXor32(Rcx);
            Emit(0x41, 0xB8); EmitInt32(0x3000);
            Emit(0x41, 0xB9); EmitInt32(0x40);
            EmitCallVirtualAllocRaw();
            EmitMovMemFromReg(SlotOffset("$pathBase"), Rax);
            EmitMovRegFromMem(Rcx, SlotOffset("$pathTotal"));
            EmitMovMemDispFromReg(0, Rax, Rcx);       // header[0] = chars
            EmitRegReg(0x01, Rcx, Rcx);
            EmitMovMemDispFromReg(8, Rax, Rcx);       // header[8] = bytes
            // MultiByteToWideChar(65001, 0, ascii, len, wide+16, len)
            EmitMovRegImm64(Rcx, 65001);
            EmitXor32(Rdx);
            EmitMovRegFromMem(R8, SlotOffset("$pathSeg"));
            EmitMovRegFromMem(R9, SlotOffset("$pathTotal"));
            EmitMovRegFromMem(Rax, SlotOffset("$pathBase"));
            Emit(0x48, 0x83, 0xC0, 0x10);             // add rax, 16
            EmitMovRegFromMem(R10, SlotOffset("$pathTotal"));
            EmitSubRsp(48);
            EmitMovMemFromReg(32, Rax);
            EmitMovMemFromReg(40, R10);
            EmitBinderCall("MultiByteToWideChar");
            EmitAddRsp(48);
            EmitMovRegFromMem(Rax, SlotOffset("$pathBase"));
            EmitMovMemFromReg(destSlot, Rax);
        }

        /// <summary>
        /// console.log(string) via GetStdHandle + WideCharToMultiByte (UTF-8) +
        /// WriteFile, then a newline â€” the path that works for real consoles
        /// and redirected pipes alike (TR-022).
        /// </summary>
        private void EmitConsoleLog(IrInstruction instruction, bool stderr = false, bool newline = true, bool returnTrue = false)
        {
            if (instruction.Arguments.Count == 0)
                throw Unsupported("$nodeConsoleLog (no arguments)", instruction);
            // Handle in $fsHandle: per-argument conversion uses $concatL as a
            // scratch temp (double formatter), which must not destroy it.
            int handleSlot = SlotOffset("$fsHandle");
            int bufSlot = SlotOffset("$utf8Buf");
            int writtenSlot = SlotOffset("$utf8Len");

            // handle = GetStdHandle(STD_OUTPUT_HANDLE = -11 / STD_ERROR_HANDLE = -12)
            EmitMovRegImm64(Rcx, stderr ? -12 : -11);
            Emit(0x48, 0x83, 0xEC, 0x20);
            EmitBinderCall("GetStdHandle");
            Emit(0x48, 0x83, 0xC4, 0x20);
            EmitMovMemFromReg(handleSlot, Rax);

            for (int argIndex = 0; argIndex < instruction.Arguments.Count; argIndex++)
            {
            IrOperand arg = instruction.Arguments[argIndex].Operand;
            if (!IsStringOperand(arg))
            {
                // Non-string values convert via ToString first (TR-038).
                EmitConvertToString(arg, SlotOffset("$concatR"), instruction);
                arg = IrOperand.Variable("$concatR");
            }
            if (argIndex > 0)
            {
                // Separator: WriteFile(handle, " "+16, 1, &written, NULL)
                EmitLeaString(Rax, internStringBlob(" "));
                EmitRegReg(0x89, Rdx, Rax);
                Emit(0x48, 0x83, 0xC2, 0x10);
                EmitMovRegImm64(R8, 1);
                EmitMovRegFromMem(Rcx, handleSlot);
                EmitLeaRegRspDisp(R9, writtenSlot);
                EmitSubRsp(48);
                EmitXor32(Rax);
                EmitMovMemFromReg(32, Rax);
                EmitBinderCall("WriteFile");
                EmitAddRsp(48);
            }

            // capacity = len*4 + 4 in rdx; buffer = VirtualAlloc(0, capacity, ...)
            LoadIntOperand(arg, Rax, "$nodeConsoleLog");
            EmitMovRegFromMemDisp(Rdx, Rax, 0); // rdx = char length
            EmitRegReg(0x01, Rdx, Rdx);         // rdx *= 2
            EmitRegReg(0x01, Rdx, Rdx);         // rdx *= 4
            Emit(0x48, 0x83, 0xC2, 0x04);       // add rdx, 4
            EmitXor32(Rcx);
            Emit(0x41, 0xB8); EmitInt32(0x3000);
            Emit(0x41, 0xB9); EmitInt32(0x40);
            EmitCallVirtualAllocRaw();          // rax = buffer
            EmitMovMemFromReg(bufSlot, Rax);

            // bytesWritten = WideCharToMultiByte(65001, 0, str+16, len, buf, capacity, NULL, NULL)
            EmitMovRegImm64(Rcx, 65001);
            EmitXor32(Rdx);
            LoadIntOperand(arg, R8, "$nodeConsoleLog");
            EmitMovRegFromMemDisp(R9, R8, 0);   // r9 = char length
            Emit(0x49, 0x83, 0xC0, 0x10);       // add r8, 16 (data offset; REX.W+B)
            EmitMovRegFromMem(Rax, bufSlot);    // rax = dst buffer (stack arg 5)
            // capacity = len*4+4 recomputed into r10 from r9 before the call:
            EmitRegReg(0x89, R10, R9);          // mov r10, r9
            EmitRegReg(0x01, R10, R10);
            EmitRegReg(0x01, R10, R10);
            Emit(0x49, 0x83, 0xC2, 0x04);       // add r10, 4
            EmitSubRsp(80);
            EmitMovMemFromReg(32, Rax);         // stack arg5 = dst buffer
            EmitMovMemFromReg(40, R10);         // stack arg6 = capacity
            EmitXor32(Rax);
            EmitMovMemFromReg(48, Rax);         // stack arg7 = NULL
            EmitMovMemFromReg(56, Rax);         // stack arg8 = NULL
            EmitBinderCall("WideCharToMultiByte");
            EmitAddRsp(80);
            // rax = byte count written (DWORD zero-extended by the callee)

            // WriteFile(handle, buf, byteCount, &written, NULL)
            EmitRegReg(0x89, R8, Rax);          // mov r8, rax (bytes to write)
            EmitMovRegFromMem(Rdx, bufSlot);
            EmitMovRegFromMem(Rcx, handleSlot);
            EmitLeaRegRspDisp(R9, writtenSlot);
            EmitSubRsp(48);
            EmitXor32(Rax);
            EmitMovMemFromReg(32, Rax);         // stack arg5 = overlapped NULL
            EmitBinderCall("WriteFile");
            EmitAddRsp(48);
            }

            if (newline)
            {
                // Newline: WriteFile(handle, "\n"+16, 1, &written, NULL)
                EmitLeaString(Rax, internStringBlob(DecodeJsString("\\n")));
                EmitRegReg(0x89, Rdx, Rax);
                Emit(0x48, 0x83, 0xC2, 0x10);       // add rdx, 16
                EmitMovRegImm64(R8, 1);
                EmitMovRegFromMem(Rcx, handleSlot);
                EmitLeaRegRspDisp(R9, writtenSlot);
                EmitSubRsp(48);
                EmitXor32(Rax);
                EmitMovMemFromReg(32, Rax);
                EmitBinderCall("WriteFile");
                EmitAddRsp(48);
            }

            if (instruction.Result is not null)
            {
                // console.* returns undefined; stream writes return true.
                if (returnTrue) EmitMovRegImm64(Rax, 1);
                else EmitXor32(Rax);
                EmitMovMemFromReg(SlotOffset(instruction.Result), Rax);
            }
        }

        /// <summary>Ambient fs sequences (TR-023): runtime strings are UTF-16LE with a
        /// 16-byte header, so Win32 wide APIs take path+16 directly. Sync/promises
        /// failures trap (ud2, the unhandled-throw equivalent); the callback read
        /// reports failure through the $fsErr slot instead.</summary>
        // ---------- path module (TR-024, win32 semantics) ----------
        // Both '/' and '\\' are separators; join normalizes output separators
        // to '\\', dirname/basename preserve interior characters (Node win32).

        private void EmitJccLocal(byte condition, string label)
        {
            Emit(0x0F, (byte)(0x80 + condition));
            _blockFixups.Add((_code.Count, label));
            EmitInt32(0);
        }

        /// <summary>movzx destReg, word ptr [baseReg + indexReg*2 + 16] (string data).</summary>
        private void EmitLoadCharWord(int destReg, int baseReg, int indexReg)
        {
            Emit(Rex(w: false, r: destReg >= 8, x: indexReg >= 8, b: baseReg >= 8), 0x0F, 0xB7, ModRm(2, destReg, 4),
                (byte)((1 << 6) | ((indexReg & 7) << 3) | (baseReg & 7)));
            EmitInt32(16);
        }

        /// <summary>movzx destReg, word ptr [baseReg + indexReg*2] (bare wide string, no header).</summary>
        private void EmitLoadWideCharWord(int destReg, int baseReg, int indexReg)
        {
            Emit(Rex(w: false, r: destReg >= 8, x: indexReg >= 8, b: baseReg >= 8), 0x0F, 0xB7, ModRm(2, destReg, 4),
                (byte)((1 << 6) | ((indexReg & 7) << 3) | (baseReg & 7)));
            EmitInt32(0);
        }

        /// <summary>cmp dx, imm8 (char compare on the low word in rdx).</summary>
        private void EmitCmpDxImm8(byte imm) => Emit(0x66, 0x83, 0xFA, imm);

        private void EmitIncSlot(string slot)
        {
            EmitMovRegFromMem(Rax, SlotOffset(slot));
            Emit(0x48, 0xFF, 0xC0); // inc rax
            EmitMovMemFromReg(SlotOffset(slot), Rax);
        }

        private void EmitDecSlot(string slot)
        {
            EmitMovRegFromMem(Rax, SlotOffset(slot));
            Emit(0x48, 0xFF, 0xC8); // dec rax
            EmitMovMemFromReg(SlotOffset(slot), Rax);
        }

        /// <summary>Scan $pathSeg/$pathSegLen: $pathStart = first non-separator index,
        /// $pathEnd = one past the last non-separator index, $pathEff = end-start.</summary>
        private void EmitScanSegmentBounds()
        {
            int segSlot = SlotOffset("$pathSeg");
            int lenSlot = SlotOffset("$pathSegLen");
            int startSlot = SlotOffset("$pathStart");
            int endSlot = SlotOffset("$pathEnd");
            string loopStart = NewLocalLabel("path-scan-start");
            string nextStart = NewLocalLabel("path-scan-next");
            string doneStart = NewLocalLabel("path-scan-start-done");
            string loopEnd = NewLocalLabel("path-scan-end");
            string decEnd = NewLocalLabel("path-scan-dec");
            string doneEnd = NewLocalLabel("path-scan-end-done");

            EmitXor32(Rax);
            EmitMovMemFromReg(startSlot, Rax);
            MarkLocalLabel(loopStart);
            EmitMovRegFromMem(Rax, startSlot);
            EmitMovRegFromMem(Rcx, lenSlot);
            EmitRegReg(0x39, Rax, Rcx);          // cmp rax, rcx
            EmitJccLocal(0x3, doneStart);        // jae done
            EmitMovRegFromMem(Rax, segSlot);
            EmitMovRegFromMem(Rcx, startSlot);
            EmitLoadCharWord(Rdx, Rax, Rcx);     // dx = char[start]
            EmitCmpDxImm8((byte)'/');
            EmitJccLocal(0x4, nextStart);        // je next
            EmitCmpDxImm8((byte)'\\');
            EmitJccLocal(0x4, nextStart);        // je next
            EmitJmp(doneStart);
            MarkLocalLabel(nextStart);
            EmitIncSlot("$pathStart");
            EmitJmp(loopStart);
            MarkLocalLabel(doneStart);

            EmitMovRegFromMem(Rax, lenSlot);
            EmitMovMemFromReg(endSlot, Rax);
            MarkLocalLabel(loopEnd);
            EmitMovRegFromMem(Rax, endSlot);
            EmitMovRegFromMem(Rcx, startSlot);
            EmitRegReg(0x39, Rax, Rcx);          // cmp rax, rcx
            EmitJccLocal(0x6, doneEnd);          // jbe done
            EmitMovRegFromMem(Rax, segSlot);
            EmitMovRegFromMem(Rcx, endSlot);
            Emit(0x48, 0xFF, 0xC9);              // dec rcx (index = end-1)
            EmitLoadCharWord(Rdx, Rax, Rcx);
            EmitCmpDxImm8((byte)'/');
            EmitJccLocal(0x4, decEnd);
            EmitCmpDxImm8((byte)'\\');
            EmitJccLocal(0x4, decEnd);
            EmitJmp(doneEnd);
            MarkLocalLabel(decEnd);
            EmitDecSlot("$pathEnd");
            EmitJmp(loopEnd);
            MarkLocalLabel(doneEnd);

            EmitMovRegFromMem(Rax, endSlot);
            EmitMovRegFromMem(Rcx, startSlot);
            EmitRegReg(0x29, Rax, Rcx);          // sub rax, rcx
            EmitMovMemFromReg(SlotOffset("$pathEff"), Rax);
        }

        /// <summary>Load segment operand into $pathSeg/$pathSegLen and scan its bounds.</summary>
        private void EmitScanSegment(IrOperand segment)
        {
            LoadIntOperand(segment, Rax, "$nodePath");
            EmitMovMemFromReg(SlotOffset("$pathSeg"), Rax);
            EmitMovRegFromMemDisp(Rcx, Rax, 0);
            EmitMovMemFromReg(SlotOffset("$pathSegLen"), Rcx);
            EmitScanSegmentBounds();
        }

        /// <summary>Allocate a runtime string of $pathTotal chars into $pathBase/$pathDst.</summary>
        private void EmitAllocPathResult(IrInstruction instruction)
        {
            EmitMovRegFromMem(Rdx, SlotOffset("$pathTotal"));
            EmitRegReg(0x01, Rdx, Rdx);
            Emit(0x48, 0x83, 0xC2, 0x12);        // add rdx, 18
            EmitXor32(Rcx);
            Emit(0x41, 0xB8); EmitInt32(0x3000);
            Emit(0x41, 0xB9); EmitInt32(0x40);
            EmitCallVirtualAllocRaw();
            EmitMovMemFromReg(SlotOffset("$pathBase"), Rax);
            if (instruction.Result is not null)
                EmitMovMemFromReg(SlotOffset(instruction.Result), Rax);
            EmitMovRegFromMem(Rcx, SlotOffset("$pathTotal"));
            EmitMovMemDispFromReg(0, Rax, Rcx);  // header[0] = char length
            EmitRegReg(0x01, Rcx, Rcx);
            EmitMovMemDispFromReg(8, Rax, Rcx);  // header[8] = byte length
            EmitMovRegFromMem(Rax, SlotOffset("$pathBase"));
            Emit(0x48, 0x83, 0xC0, 0x10);        // rax = base+16
            EmitMovMemFromReg(SlotOffset("$pathDst"), Rax);
            EmitXor32(Rax);
            EmitMovMemFromReg(SlotOffset("$pathWritten"), Rax);
        }

        /// <summary>Write one normalized separator ('\\') at $pathDst and advance.</summary>
        private void EmitWriteSep()
        {
            EmitMovRegFromMem(Rax, SlotOffset("$pathDst"));
            Emit(0x66, 0xC7, 0x00, (byte)'\\', 0x00); // mov word [rax], '\\'
            Emit(0x48, 0x83, 0xC0, 0x02);             // add rax, 2
            EmitMovMemFromReg(SlotOffset("$pathDst"), Rax);
            EmitIncSlot("$pathWritten");
        }

        private void EmitPathJoin(IrInstruction instruction)
        {
            int writtenSlot = SlotOffset("$pathWritten");
            int totalSlot = SlotOffset("$pathTotal");

            // Pass 1: total length (segment bounds + single separators; empty -> ".").
            EmitXor32(Rax);
            EmitMovMemFromReg(writtenSlot, Rax);
            for (int i = 0; i < instruction.Arguments.Count; i++)
            {
                string nextSegment = NewLocalLabel("path-join-pass1-next");
                EmitScanSegment(instruction.Arguments[i].Operand);
                EmitMovRegFromMem(Rax, SlotOffset("$pathEff"));
                EmitRegReg(0x85, Rax, Rax);
                EmitJccLocal(0x4, nextSegment);      // je next (empty segment)
                if (i == 0)
                {
                    // Leading separator of the first segment collapses to one '\\'.
                    string noLeading = NewLocalLabel("path-join-no-leading");
                    EmitMovRegFromMem(Rax, SlotOffset("$pathStart"));
                    EmitRegReg(0x85, Rax, Rax);
                    EmitJccLocal(0x4, noLeading);    // je noLeading
                    EmitIncSlot("$pathWritten");
                    MarkLocalLabel(noLeading);
                }
                else
                {
                    string noSep = NewLocalLabel("path-join-no-sep");
                    EmitMovRegFromMem(Rax, writtenSlot);
                    EmitRegReg(0x85, Rax, Rax);
                    EmitJccLocal(0x4, noSep);        // je noSep (nothing written yet)
                    EmitIncSlot("$pathWritten");
                    MarkLocalLabel(noSep);
                }
                EmitMovRegFromMem(Rax, writtenSlot);
                EmitMovRegFromMem(Rcx, SlotOffset("$pathEff"));
                EmitRegReg(0x01, Rax, Rcx);
                EmitMovMemFromReg(writtenSlot, Rax);
                MarkLocalLabel(nextSegment);
            }
            EmitMovRegFromMem(Rax, writtenSlot);
            EmitMovMemFromReg(totalSlot, Rax);
            string totalOk = NewLocalLabel("path-join-total-ok");
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0x5, totalOk);              // jne ok
            EmitMovRegImm64(Rax, 1);
            EmitMovMemFromReg(totalSlot, Rax);       // empty join -> "." (length 1)
            MarkLocalLabel(totalOk);

            EmitAllocPathResult(instruction);

            // Pass 2: copy segments with '/' normalized to '\\'.
            for (int i = 0; i < instruction.Arguments.Count; i++)
            {
                string nextSegment = NewLocalLabel("path-join-pass2-next");
                EmitScanSegment(instruction.Arguments[i].Operand);
                EmitMovRegFromMem(Rax, SlotOffset("$pathEff"));
                EmitRegReg(0x85, Rax, Rax);
                EmitJccLocal(0x4, nextSegment);      // je next (empty segment)
                if (i == 0)
                {
                    string noLeading = NewLocalLabel("path-join-copy-no-leading");
                    EmitMovRegFromMem(Rax, SlotOffset("$pathStart"));
                    EmitRegReg(0x85, Rax, Rax);
                    EmitJccLocal(0x4, noLeading);
                    EmitWriteSep();
                    MarkLocalLabel(noLeading);
                }
                else
                {
                    string noSep = NewLocalLabel("path-join-copy-no-sep");
                    EmitMovRegFromMem(Rax, writtenSlot);
                    EmitRegReg(0x85, Rax, Rax);
                    EmitJccLocal(0x4, noSep);
                    EmitWriteSep();
                    MarkLocalLabel(noSep);
                }
                // Copy loop: idx from $pathStart while idx < $pathEnd.
                EmitMovRegFromMem(Rax, SlotOffset("$pathStart"));
                EmitMovMemFromReg(SlotOffset("$pathIdx"), Rax);
                string copyLoop = NewLocalLabel("path-join-copy-loop");
                string copyDone = NewLocalLabel("path-join-copy-done");
                string storeChar = NewLocalLabel("path-join-copy-store");
                MarkLocalLabel(copyLoop);
                EmitMovRegFromMem(Rax, SlotOffset("$pathIdx"));
                EmitMovRegFromMem(Rcx, SlotOffset("$pathEnd"));
                EmitRegReg(0x39, Rax, Rcx);          // cmp rax, rcx
                EmitJccLocal(0x3, copyDone);         // jae done
                EmitMovRegFromMem(Rax, SlotOffset("$pathSeg"));
                EmitMovRegFromMem(Rcx, SlotOffset("$pathIdx"));
                EmitLoadCharWord(Rdx, Rax, Rcx);     // dx = char
                EmitCmpDxImm8((byte)'/');
                EmitJccLocal(0x5, storeChar);        // jne store
                Emit(0x66, 0xBA, (byte)'\\', 0x00);  // mov dx, '\\'
                MarkLocalLabel(storeChar);
                EmitMovRegFromMem(Rax, SlotOffset("$pathDst"));
                Emit(0x66, Rex(w: false), 0x89, ModRm(0, Rdx, Rax)); // mov [rax], dx
                Emit(0x48, 0x83, 0xC0, 0x02);        // add rax, 2
                EmitMovMemFromReg(SlotOffset("$pathDst"), Rax);
                EmitIncSlot("$pathIdx");
                EmitIncSlot("$pathWritten");
                EmitJmp(copyLoop);
                MarkLocalLabel(copyDone);
                MarkLocalLabel(nextSegment);
            }
            // Empty overall result: write '.'.
            string hasChars = NewLocalLabel("path-join-has-chars");
            EmitMovRegFromMem(Rax, writtenSlot);
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0x5, hasChars);             // jne hasChars
            EmitMovRegFromMem(Rax, SlotOffset("$pathDst"));
            Emit(0x66, 0xC7, 0x00, (byte)'.', 0x00); // mov word [rax], '.'
            MarkLocalLabel(hasChars);
        }

        /// <summary>Trim trailing separators into $pathEnd and find the last separator
        /// index before it ($pathFound/$pathSepPos).</summary>
        private void EmitTrimAndFindLastSep()
        {
            int endSlot = SlotOffset("$pathEnd");
            string loopTrim = NewLocalLabel("path-trim-loop");
            string decTrim = NewLocalLabel("path-trim-dec");
            string doneTrim = NewLocalLabel("path-trim-done");
            string loopFind = NewLocalLabel("path-find-loop");
            string foundLabel = NewLocalLabel("path-find-found");
            string doneFind = NewLocalLabel("path-find-done");

            EmitMovRegFromMem(Rax, SlotOffset("$pathSegLen"));
            EmitMovMemFromReg(endSlot, Rax);
            MarkLocalLabel(loopTrim);
            EmitMovRegFromMem(Rax, endSlot);
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0x4, doneTrim);             // je done (end==0)
            EmitMovRegFromMem(Rax, SlotOffset("$pathSeg"));
            EmitMovRegFromMem(Rcx, endSlot);
            Emit(0x48, 0xFF, 0xC9);                  // dec rcx
            EmitLoadCharWord(Rdx, Rax, Rcx);
            EmitCmpDxImm8((byte)'/');
            EmitJccLocal(0x4, decTrim);
            EmitCmpDxImm8((byte)'\\');
            EmitJccLocal(0x4, decTrim);
            EmitJmp(doneTrim);
            MarkLocalLabel(decTrim);
            EmitDecSlot("$pathEnd");
            EmitJmp(loopTrim);
            MarkLocalLabel(doneTrim);

            EmitXor32(Rax);
            EmitMovMemFromReg(SlotOffset("$pathFound"), Rax);
            EmitMovRegFromMem(Rax, endSlot);
            Emit(0x48, 0xFF, 0xC8);                  // dec rax (idx = end-1)
            EmitMovMemFromReg(SlotOffset("$pathIdx"), Rax);
            MarkLocalLabel(loopFind);
            EmitMovRegFromMem(Rax, SlotOffset("$pathIdx"));
            EmitMovRegImm64(Rcx, -1);
            EmitRegReg(0x39, Rax, Rcx);              // cmp rax, -1
            EmitJccLocal(0x4, doneFind);             // je done (idx < 0)
            EmitMovRegFromMem(Rax, SlotOffset("$pathSeg"));
            EmitMovRegFromMem(Rcx, SlotOffset("$pathIdx"));
            EmitLoadCharWord(Rdx, Rax, Rcx);
            EmitCmpDxImm8((byte)'/');
            EmitJccLocal(0x4, foundLabel);
            EmitCmpDxImm8((byte)'\\');
            EmitJccLocal(0x4, foundLabel);
            EmitDecSlot("$pathIdx");
            EmitJmp(loopFind);
            MarkLocalLabel(foundLabel);
            EmitMovRegImm64(Rax, 1);
            EmitMovMemFromReg(SlotOffset("$pathFound"), Rax);
            EmitMovRegFromMem(Rax, SlotOffset("$pathIdx"));
            EmitMovMemFromReg(SlotOffset("$pathSepPos"), Rax);
            MarkLocalLabel(doneFind);
        }

        /// <summary>Copy $pathEff chars starting at index $pathStart (rep movsb, as-is).</summary>
        private void EmitCopyPathSlice()
        {
            EmitMovRegFromMem(Rsi, SlotOffset("$pathSeg"));
            EmitMovRegFromMem(Rax, SlotOffset("$pathStart"));
            EmitRegReg(0x01, Rax, Rax);              // rax = start*2
            EmitRegReg(0x01, Rsi, Rax);              // rsi = seg + start*2
            Emit(0x48, 0x83, 0xC6, 0x10);            // add rsi, 16 (string data)
            EmitMovRegFromMem(Rdi, SlotOffset("$pathDst"));
            EmitMovRegFromMem(Rcx, SlotOffset("$pathEff"));
            EmitRegReg(0x01, Rcx, Rcx);
            Emit(0xF3, 0xA4);                        // rep movsb
        }

        private void EmitPathDirname(IrInstruction instruction)
        {
            if (instruction.Arguments.Count != 1) throw Unsupported(instruction);
            IrOperand path = RequireFsStringOperand(instruction, 0);
            LoadIntOperand(path, Rax, "$nodePathDirname");
            EmitMovMemFromReg(SlotOffset("$pathSeg"), Rax);
            EmitMovRegFromMemDisp(Rcx, Rax, 0);
            EmitMovMemFromReg(SlotOffset("$pathSegLen"), Rcx);
            EmitTrimAndFindLastSep();

            // Result length: len==0 or no sep -> "." (1); sep at 0 -> 1 (root char);
            // sep at pos -> pos chars. All-separators input -> 1 char (the separator).
            int totalSlot = SlotOffset("$pathTotal");
            int startSlot = SlotOffset("$pathStart");
            EmitXor32(Rax);
            EmitMovMemFromReg(startSlot, Rax);
            string lenDone = NewLocalLabel("path-dirname-len-done");
            string noDot = NewLocalLabel("path-dirname-no-dot");
            EmitMovRegFromMem(Rax, SlotOffset("$pathFound"));
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0x4, noDot);                // je noDot?? (found==0 -> dot path below)
            EmitMovRegFromMem(Rax, SlotOffset("$pathSepPos"));
            EmitMovMemFromReg(totalSlot, Rax);
            string sepNonZero = NewLocalLabel("path-dirname-sep-nonzero");
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0x5, sepNonZero);           // jne sepNonZero
            EmitMovRegImm64(Rax, 1);
            EmitMovMemFromReg(totalSlot, Rax);       // root: keep the separator char
            MarkLocalLabel(sepNonZero);
            EmitJmp(lenDone);
            MarkLocalLabel(noDot);
            EmitMovRegImm64(Rax, 1);
            EmitMovMemFromReg(totalSlot, Rax);       // "." or empty-all-seps (len 1)
            MarkLocalLabel(lenDone);
            // $pathEff = total (chars from 0); dot case handled after allocation by
            // checking $pathFound==0 and segLen==0-or-no-sep: copy a '.' instead.
            EmitMovRegFromMem(Rax, totalSlot);
            EmitMovMemFromReg(SlotOffset("$pathEff"), Rax);

            EmitAllocPathResult(instruction);

            // '.' when no separator was found, except for an all-separators input
            // (dirname("/") == "/") and the empty string also yields ".".
            string doCopy = NewLocalLabel("path-dirname-copy");
            string doDot = NewLocalLabel("path-dirname-dot");
            string endLabel = NewLocalLabel("path-dirname-end");
            EmitMovRegFromMem(Rax, SlotOffset("$pathFound"));
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0x5, doCopy);               // jne copy (separator found)
            EmitMovRegFromMem(Rax, SlotOffset("$pathEnd"));
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0x5, doDot);                // jne dot (end > 0: plain name)
            EmitMovRegFromMem(Rax, SlotOffset("$pathSegLen"));
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0x4, doDot);                // je dot (empty input)
            EmitJmp(doCopy);                         // all-separators: copy first char
            MarkLocalLabel(doCopy);
            EmitCopyPathSlice();
            EmitJmp(endLabel);
            MarkLocalLabel(doDot);
            EmitMovRegFromMem(Rax, SlotOffset("$pathDst"));
            Emit(0x66, 0xC7, 0x00, (byte)'.', 0x00);
            MarkLocalLabel(endLabel);
        }

        private void EmitPathBasename(IrInstruction instruction)
        {
            if (instruction.Arguments.Count != 1) throw Unsupported(instruction);
            IrOperand path = RequireFsStringOperand(instruction, 0);
            LoadIntOperand(path, Rax, "$nodePathBasename");
            EmitMovMemFromReg(SlotOffset("$pathSeg"), Rax);
            EmitMovRegFromMemDisp(Rcx, Rax, 0);
            EmitMovMemFromReg(SlotOffset("$pathSegLen"), Rcx);
            EmitTrimAndFindLastSep();

            // start = found ? sepPos+1 : 0; eff = end - start.
            string haveSep = NewLocalLabel("path-base-have-sep");
            string startDone = NewLocalLabel("path-base-start-done");
            EmitMovRegFromMem(Rax, SlotOffset("$pathFound"));
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0x5, haveSep);              // jne haveSep
            EmitXor32(Rax);
            EmitMovMemFromReg(SlotOffset("$pathStart"), Rax);
            EmitJmp(startDone);
            MarkLocalLabel(haveSep);
            EmitMovRegFromMem(Rax, SlotOffset("$pathSepPos"));
            Emit(0x48, 0xFF, 0xC0);                  // inc rax
            EmitMovMemFromReg(SlotOffset("$pathStart"), Rax);
            MarkLocalLabel(startDone);
            EmitMovRegFromMem(Rax, SlotOffset("$pathEnd"));
            EmitMovRegFromMem(Rcx, SlotOffset("$pathStart"));
            EmitRegReg(0x29, Rax, Rcx);
            EmitMovMemFromReg(SlotOffset("$pathTotal"), Rax);
            EmitMovMemFromReg(SlotOffset("$pathEff"), Rax);

            EmitAllocPathResult(instruction);
            EmitCopyPathSlice();
        }

        // ---------- process.argv / env / exit (TR-026) ----------

        private void EmitProcessCall(IrInstruction instruction, string target)
        {
            switch (target)
            {
                case "$nodeProcessArgv": EmitProcessArgv(instruction); break;
                case "$nodeEnvGet": EmitEnvGet(instruction); break;
                case "$nodeProcessExit": EmitProcessExit(instruction); break;
                default: throw Unsupported(target, instruction);
            }
        }

        /// <summary>Convert the wide string in $pathSeg to a runtime string in $argvStr.</summary>
        private void EmitConvertWideToRuntimeString()
        {
            int lenSlot = SlotOffset("$pathSegLen");
            string loopLabel = NewLocalLabel("argv-wlen-loop");
            string doneLabel = NewLocalLabel("argv-wlen-done");
            EmitXor32(Rax);
            EmitMovMemFromReg(lenSlot, Rax);
            MarkLocalLabel(loopLabel);
            EmitMovRegFromMem(Rax, SlotOffset("$pathSeg"));
            EmitMovRegFromMem(Rcx, lenSlot);
            EmitLoadWideCharWord(Rdx, Rax, Rcx);   // bare wide string: no 16-byte header
            EmitCmpDxImm8(0);
            EmitJccLocal(0x4, doneLabel);          // je done (NUL terminator)
            EmitIncSlot("$pathSegLen");
            EmitJmp(loopLabel);
            MarkLocalLabel(doneLabel);

            EmitMovRegFromMem(Rdx, lenSlot);
            EmitRegReg(0x01, Rdx, Rdx);
            Emit(0x48, 0x83, 0xC2, 0x12);          // add rdx, 18
            EmitXor32(Rcx);
            Emit(0x41, 0xB8); EmitInt32(0x3000);
            Emit(0x41, 0xB9); EmitInt32(0x40);
            EmitCallVirtualAllocRaw();
            EmitMovMemFromReg(SlotOffset("$argvStr"), Rax);
            EmitMovRegFromMem(Rcx, lenSlot);
            EmitMovMemDispFromReg(0, Rax, Rcx);    // header[0] = char length
            EmitRegReg(0x01, Rcx, Rcx);
            EmitMovMemDispFromReg(8, Rax, Rcx);    // header[8] = byte length

            // rep movsb from wide source to str+16.
            EmitMovRegFromMem(Rsi, SlotOffset("$pathSeg"));
            EmitMovRegFromMem(Rdi, SlotOffset("$argvStr"));
            Emit(0x48, 0x83, 0xC7, 0x10);          // add rdi, 16
            EmitMovRegFromMem(Rcx, lenSlot);
            EmitRegReg(0x01, Rcx, Rcx);
            Emit(0xF3, 0xA4);
        }

        /// <summary>Linux argv/env strings are UTF-8 C strings (TR-049-E):
        /// convert $pathSeg's bytes to wide chars in a fresh buffer via the
        /// MultiByteToWideChar thunk, NUL-terminate, and leave the wide
        /// pointer in $pathSeg for EmitConvertWideToRuntimeString.</summary>
        private void EmitConvertUtf8SlotToWide()
        {
            int srcSlot = SlotOffset("$concatL");
            int bufSlot = SlotOffset("$concatR");
            EmitMovRegFromMem(Rax, SlotOffset("$pathSeg"));
            EmitMovMemFromReg(srcSlot, Rax);
            EmitMovRegImm64(Rdx, 8192);
            EmitXor32(Rcx);
            Emit(0x41, 0xB8); EmitInt32(0x3000);
            Emit(0x41, 0xB9); EmitInt32(0x40);
            EmitCallVirtualAllocRaw();
            EmitMovMemFromReg(bufSlot, Rax);
            // MultiByteToWideChar(65001, 0, src, -1, buf, 4096, NULL, NULL)
            EmitMovRegImm64(Rcx, 65001);
            EmitXor32(Rdx);
            EmitMovRegFromMem(R8, srcSlot);
            EmitMovRegImm64(R9, -1);
            EmitMovRegFromMem(Rax, bufSlot);
            EmitSubRsp(80);
            EmitMovMemFromReg(32, Rax);
            EmitMovRegImm64(Rax, 4096);
            EmitMovMemFromReg(40, Rax);
            EmitXor32(Rax);
            EmitMovMemFromReg(48, Rax);
            EmitMovMemFromReg(56, Rax);
            EmitBinderCall("MultiByteToWideChar");
            EmitAddRsp(80);
            // NUL-terminate the wide buffer at buf + charsWritten*2.
            EmitMovMemFromReg(SlotOffset("$pathSegLen"), Rax);
            EmitMovRegFromMem(Rcx, bufSlot);
            EmitMovRegFromMem(Rdx, SlotOffset("$pathSegLen"));
            Emit(0x48, 0xC1, 0xE2, 0x01);          // shl rdx, 1
            EmitRegReg(0x01, Rcx, Rdx);            // add rcx, rdx
            Emit(0x66, 0xC7, 0x01, 0x00, 0x00);    // mov word [rcx], 0
            EmitMovRegFromMem(Rax, bufSlot);
            EmitMovMemFromReg(SlotOffset("$pathSeg"), Rax);
        }

        private void EmitProcessArgv(IrInstruction instruction)
        {
            int baseSlot = SlotOffset("$pathBase");
            int totalSlot = SlotOffset("$pathTotal");
            int countSlot = SlotOffset("$argvCount");
            int wideSlot = SlotOffset("$argvWide");
            int indexSlot = SlotOffset("$argvIndex");
            string haveCacheLabel = NewLocalLabel("argv-cache");
            string resultLabel = NewLocalLabel("argv-result");
            string loopLabel = NewLocalLabel("argv-loop");
            string loopDoneLabel = NewLocalLabel("argv-loop-done");

            EmitLeaString(Rax, 0);
            EmitMovRegFromMemDisp(Rcx, Rax, 48);   // cached argv array?
            EmitRegReg(0x85, Rcx, Rcx);
            EmitJccNotEqual(haveCacheLabel);

            if (linuxMode)
            {
                // Linux (TR-049-E): argv/argc from the initial stack stashed
                // by _start at blob+136. wideSlot := char** argv, count := argc;
                // per-arg UTF-8 conversion happens at the convert sites below.
                EmitLeaString(Rax, 0);
                EmitMovRegFromMemDisp(Rcx, Rax, 136);
                EmitMovMemFromReg(wideSlot, Rcx);
                EmitMovRegFromMemDisp(Rcx, Rcx, 0);   // argc = [stack]
                EmitMovMemFromReg(countSlot, Rcx);
            }
            else
            {
                Emit(0x48, 0x83, 0xEC, 0x20);
                EmitBinderCall("GetCommandLineW");
                Emit(0x48, 0x83, 0xC4, 0x20);
                EmitMovMemFromReg(SlotOffset("$concatL"), Rax);
                EmitMovRegFromMem(Rcx, SlotOffset("$concatL"));
                EmitLeaRegRspDisp(Rdx, countSlot);
                Emit(0x48, 0x83, 0xEC, 0x20);
                EmitBinderCall("CommandLineToArgvW");
                Emit(0x48, 0x83, 0xC4, 0x20);
                EmitMovMemFromReg(wideSlot, Rax);
            }

            // total = argc + 1 (Node-style: [exe, script=exe, ...userArgs])
            EmitMovRegFromMem(Rax, countSlot);
            Emit(0x48, 0xFF, 0xC0);                // inc rax
            EmitMovMemFromReg(totalSlot, Rax);

            // alloc array object: header pair + total qwords of elements
            EmitMovRegFromMem(Rdx, totalSlot);
            EmitRegReg(0x01, Rdx, Rdx);
            EmitRegReg(0x01, Rdx, Rdx);
            EmitRegReg(0x01, Rdx, Rdx);            // rdx = total*8
            Emit(0x48, 0x83, 0xC2, 0x10);          // add rdx, 16
            EmitXor32(Rcx);
            Emit(0x41, 0xB8); EmitInt32(0x3000);
            Emit(0x41, 0xB9); EmitInt32(0x40);
            EmitCallVirtualAllocRaw();
            EmitMovMemFromReg(baseSlot, Rax);
            EmitMovRegFromMem(Rcx, totalSlot);
            EmitMovMemDispFromReg(0, Rax, Rcx);    // header[0] = element count
            EmitMovMemDispFromReg(8, Rax, Rcx);    // header[8] = capacity
            EmitLeaString(Rcx, 0);
            EmitMovMemDispFromReg(48, Rcx, Rax);   // cache in blob+48

            // exe string -> elements [0] and [1]
            EmitMovRegFromMem(Rax, wideSlot);
            EmitMovRegFromMemDisp(Rcx, Rax, 0);    // argvW[0]
            EmitMovMemFromReg(SlotOffset("$pathSeg"), Rcx);
            if (linuxMode) EmitConvertUtf8SlotToWide();
            EmitConvertWideToRuntimeString();
            EmitMovRegFromMem(Rax, baseSlot);
            EmitMovRegFromMem(Rcx, SlotOffset("$argvStr"));
            EmitMovMemDispFromReg(16, Rax, Rcx);   // [0] = exe
            EmitMovMemDispFromReg(24, Rax, Rcx);   // [1] = exe (script slot)

            // user args: element i+1 = converted argvW[i] for i in 1..argc-1
            EmitMovRegImm64(Rax, 1);
            EmitMovMemFromReg(indexSlot, Rax);
            MarkLocalLabel(loopLabel);
            EmitMovRegFromMem(Rax, indexSlot);
            EmitMovRegFromMem(Rcx, countSlot);
            EmitRegReg(0x39, Rax, Rcx);            // cmp idx, argc
            EmitJccLocal(0x3, loopDoneLabel);      // jae done
            EmitMovRegFromMem(Rax, wideSlot);
            EmitMovRegFromMem(Rcx, indexSlot);
            EmitMovRegFromIndex(Rdx, Rax, Rcx, 0); // argvW[idx]
            EmitMovMemFromReg(SlotOffset("$pathSeg"), Rdx);
            if (linuxMode) EmitConvertUtf8SlotToWide();
            EmitConvertWideToRuntimeString();
            EmitMovRegFromMem(Rax, baseSlot);
            EmitMovRegFromMem(Rcx, indexSlot);
            Emit(0x48, 0x83, 0xC1, 0x01);          // element index = idx+1 (in rcx)
            EmitMovRegFromMem(Rdx, SlotOffset("$argvStr"));
            EmitMovMemIndexFromReg(Rax, Rcx, Rdx, 16);
            EmitIncSlot("$argvIndex");
            EmitJmp(loopLabel);
            MarkLocalLabel(loopDoneLabel);

            string doneLabel = NewLocalLabel("argv-done");
            MarkLocalLabel(resultLabel);
            if (instruction.Result is not null)
            {
                EmitMovRegFromMem(Rax, baseSlot);
                EmitMovMemFromReg(SlotOffset(instruction.Result), Rax);
            }
            EmitJmp(doneLabel);
            MarkLocalLabel(haveCacheLabel);
            EmitLeaString(Rax, 0);
            EmitMovRegFromMemDisp(Rax, Rax, 48);   // cached array pointer
            if (instruction.Result is not null)
                EmitMovMemFromReg(SlotOffset(instruction.Result), Rax);
            MarkLocalLabel(doneLabel);
        }

        private void EmitEnvGet(IrInstruction instruction)
        {
            if (linuxMode) { EmitEnvGetLinux(instruction); return; }
            if (instruction.Arguments.Count != 1) throw Unsupported(instruction);
            IrOperand name = instruction.Arguments[0].Operand;
            int nameSlot = SlotOffset("$concatR");
            int bufSlot = SlotOffset("$concatL");
            int needSlot = SlotOffset("$pathTotal");
            string missingLabel = NewLocalLabel("env-missing");
            string doneLabel = NewLocalLabel("env-done");

            LoadIntOperand(name, Rax, "$nodeEnvGet");
            EmitMovMemFromReg(nameSlot, Rax);

            // need = GetEnvironmentVariableW(name+16, NULL, 0)
            EmitMovRegFromMem(Rcx, nameSlot);
            Emit(0x48, 0x83, 0xC1, 0x10);          // add rcx, 16
            EmitXor32(Rdx);
            EmitXor32(R8);
            Emit(0x48, 0x83, 0xEC, 0x20);
            EmitBinderCall("GetEnvironmentVariableW");
            Emit(0x48, 0x83, 0xC4, 0x20);
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0x4, missingLabel);       // je missing (returns 0)
            EmitMovMemFromReg(needSlot, Rax);

            // buffer = VirtualAlloc(0, need*2 + 18, ...)
            EmitRegReg(0x89, Rdx, Rax);
            EmitRegReg(0x01, Rdx, Rdx);
            Emit(0x48, 0x83, 0xC2, 0x12);          // add rdx, 18
            EmitXor32(Rcx);
            Emit(0x41, 0xB8); EmitInt32(0x3000);
            Emit(0x41, 0xB9); EmitInt32(0x40);
            EmitCallVirtualAllocRaw();
            EmitMovMemFromReg(bufSlot, Rax);

            // chars = GetEnvironmentVariableW(name+16, buffer+16, need)
            EmitMovRegFromMem(Rcx, nameSlot);
            Emit(0x48, 0x83, 0xC1, 0x10);
            EmitMovRegFromMem(Rdx, bufSlot);
            Emit(0x48, 0x83, 0xC2, 0x10);          // add rdx, 16
            EmitMovRegFromMem(R8, needSlot);
            Emit(0x48, 0x83, 0xEC, 0x20);
            EmitBinderCall("GetEnvironmentVariableW");
            Emit(0x48, 0x83, 0xC4, 0x20);
            EmitMovRegFromMem(Rcx, bufSlot);
            EmitMovMemDispFromReg(0, Rcx, Rax);    // header[0] = chars
            EmitRegReg(0x01, Rax, Rax);
            EmitMovMemDispFromReg(8, Rcx, Rax);    // header[8] = bytes
            EmitMovRegFromMem(Rax, bufSlot);
            EmitJmp(doneLabel);
            MarkLocalLabel(missingLabel);
            EmitXor32(Rax);                        // undefined for missing variables
            MarkLocalLabel(doneLabel);
            if (instruction.Result is not null)
                EmitMovMemFromReg(SlotOffset(instruction.Result), Rax);
        }

        /// <summary>Linux process.env.NAME (TR-049-E): scan the initial
        /// stack envp (stashed at blob+136) for `NAME=`, convert the value
        /// from UTF-8, and yield undefined when absent (mirrors the
        /// Windows EmitEnvGet result contract).</summary>
        private void EmitEnvGetLinux(IrInstruction instruction)
        {
            if (instruction.Arguments.Count != 1) throw Unsupported(instruction);
            IrOperand name = instruction.Arguments[0].Operand;
            int nameSlot = SlotOffset("$concatR");
            int cursorSlot = SlotOffset("$pathBase");
            int nameCursorSlot = SlotOffset("$pathSeg");
            int entryCursorSlot = SlotOffset("$pathDst");
            string loopLabel = NewLocalLabel("env-linux-loop");
            string cmpLabel = NewLocalLabel("env-linux-cmp");
            string nameDoneLabel = NewLocalLabel("env-linux-namedone");
            string nextEntryLabel = NewLocalLabel("env-linux-next");
            string foundLabel = NewLocalLabel("env-linux-found");
            string missingLabel = NewLocalLabel("env-linux-missing");
            string doneLabel = NewLocalLabel("env-linux-done");

            LoadIntOperand(name, Rax, "$nodeEnvGet");
            EmitMovMemFromReg(nameSlot, Rax);

            // envp = stack + (argc + 2) * 8 (skip argc slot, argv[], NULL).
            EmitLeaString(Rax, 0);
            EmitMovRegFromMemDisp(Rcx, Rax, 136);       // initial stack ptr
            EmitMovMemFromReg(cursorSlot, Rcx);
            EmitMovRegFromMemDisp(Rcx, Rcx, 0);         // argc
            Emit(0x48, 0x83, 0xC1, 0x02);               // argc += 2
            Emit(0x48, 0xC1, 0xE1, 0x03);               // shl rcx, 3
            EmitMovRegFromMem(Rax, cursorSlot);
            EmitRegReg(0x01, Rax, Rcx);                 // rax += rcx
            EmitMovMemFromReg(cursorSlot, Rax);

            MarkLocalLabel(loopLabel);
            EmitMovRegFromMem(Rax, cursorSlot);
            EmitMovRegFromMemDisp(Rax, Rax, 0);         // entry ptr
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0x4, missingLabel);            // je missing (envp exhausted)
            EmitMovRegFromMem(Rcx, nameSlot);
            Emit(0x48, 0x83, 0xC1, 0x10);               // name+16 (wide chars)
            EmitMovMemFromReg(nameCursorSlot, Rcx);
            EmitMovRegFromMem(Rcx, cursorSlot);
            EmitMovRegFromMemDisp(Rcx, Rcx, 0);
            EmitMovMemFromReg(entryCursorSlot, Rcx);
            MarkLocalLabel(cmpLabel);
            EmitMovRegFromMem(Rax, nameCursorSlot);
            EmitMovzxRegFromMemDisp(Rax, Rax, 0);       // rax = nameChar (word)
            EmitMovRegFromMem(Rcx, entryCursorSlot);
            Emit(Rex(w: false, r: false, x: false, b: false), 0x0F, 0xB6, ModRm(2, Rdx, Rcx)); // rdx = entryChar (byte)
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0x4, nameDoneLabel);           // je nameDone (name exhausted)
            EmitRegReg(0x39, Rax, Rdx);                 // cmp rax, rdx
            EmitJccLocal(0x5, nextEntryLabel);          // jne next
            EmitMovRegFromMem(Rcx, nameCursorSlot);
            Emit(0x48, 0x83, 0xC1, 0x02);
            EmitMovMemFromReg(nameCursorSlot, Rcx);
            EmitMovRegFromMem(Rcx, entryCursorSlot);
            Emit(0x48, 0x83, 0xC1, 0x01);
            EmitMovMemFromReg(entryCursorSlot, Rcx);
            EmitJmp(cmpLabel);
            MarkLocalLabel(nameDoneLabel);
            Emit(0x48, 0x83, 0xFA, 0x3D);               // cmp rdx, '='
            EmitJccLocal(0x4, foundLabel);              // je found
            EmitJmp(nextEntryLabel);
            MarkLocalLabel(nextEntryLabel);
            EmitMovRegFromMem(Rcx, cursorSlot);
            Emit(0x48, 0x83, 0xC1, 0x08);               // cursor += 8
            EmitMovMemFromReg(cursorSlot, Rcx);
            EmitJmp(loopLabel);
            MarkLocalLabel(foundLabel);
            // value = entryCursor + 1 (past '='), UTF-8 -> runtime string.
            EmitMovRegFromMem(Rcx, entryCursorSlot);
            Emit(0x48, 0x83, 0xC1, 0x01);
            EmitMovMemFromReg(SlotOffset("$pathSeg"), Rcx);
            EmitConvertUtf8SlotToWide();
            EmitConvertWideToRuntimeString();
            EmitMovRegFromMem(Rax, SlotOffset("$argvStr"));
            EmitJmp(doneLabel);
            MarkLocalLabel(missingLabel);
            EmitXor32(Rax);                             // undefined for missing variables
            MarkLocalLabel(doneLabel);
            if (instruction.Result is not null)
                EmitMovMemFromReg(SlotOffset(instruction.Result), Rax);
        }

        private void EmitProcessExit(IrInstruction instruction)
        {
            if (instruction.Arguments.Count == 1)
                LoadIntOperand(instruction.Arguments[0].Operand, Rcx, "$nodeProcessExit");
            else if (instruction.Arguments.Count == 0)
                EmitXor32(Rcx);
            else
                throw Unsupported(instruction);
            Emit(0x48, 0x83, 0xEC, 0x20);
            EmitBinderCall("ExitProcess");
            Emit(0x48, 0x83, 0xC4, 0x20);
            Emit(0x0F, 0x0B);                      // unreachable: ExitProcess does not return
        }

        private void EmitPathCall(IrInstruction instruction, string target)
        {
            switch (target)
            {
                case "$nodePathJoin": EmitPathJoin(instruction); break;
                case "$nodePathDirname": EmitPathDirname(instruction); break;
                case "$nodePathBasename": EmitPathBasename(instruction); break;
                default: throw Unsupported(target, instruction);
            }
        }

        private void EmitFsCall(IrInstruction instruction, string target)
        {
            switch (target)
            {
                case "$nodeFsExists": EmitFsExists(instruction); break;
                case "$nodeFsWrite": EmitFsWrite(instruction, promiseMode: false); break;
                case "$nodeFsWritePromise": EmitFsWrite(instruction, promiseMode: true); break;
                case "$nodeFsAppend": EmitFsWrite(instruction, promiseMode: false, appendMode: true); break;
                case "$nodeFsAppendPromise": EmitFsWrite(instruction, promiseMode: true, appendMode: true); break;
                case "$nodeFsAppendCb": EmitFsWrite(instruction, promiseMode: false, callbackMode: true, appendMode: true); break;
                case "$nodeFsStat": EmitFsStat(instruction, promiseMode: false, callbackMode: false); break;
                case "$nodeFsStatPromise": EmitFsStat(instruction, promiseMode: true, callbackMode: false); break;
                case "$nodeFsStatCb": EmitFsStat(instruction, promiseMode: false, callbackMode: true); break;
                case "$nodeFsReaddir": EmitFsReaddir(instruction, promiseMode: false, callbackMode: false); break;
                case "$nodeFsReaddirPromise": EmitFsReaddir(instruction, promiseMode: true, callbackMode: false); break;
                case "$nodeFsReaddirCb": EmitFsReaddir(instruction, promiseMode: false, callbackMode: true); break;
                case "$nodeFsMkdir": EmitFsMkdir(instruction, promiseMode: false, callbackMode: false); break;
                case "$nodeFsMkdirPromise": EmitFsMkdir(instruction, promiseMode: true, callbackMode: false); break;
                case "$nodeFsMkdirCb": EmitFsMkdir(instruction, promiseMode: false, callbackMode: true); break;
                case "$nodeFsCreateReadStream": EmitFsCreateReadStream(instruction); break;
                case "$nodeFsCreateWriteStream": EmitFsCreateWriteStream(instruction); break;
                case "$nodeFsRm": EmitFsRm(instruction, promiseMode: false, callbackMode: false); break;
                case "$nodeFsRmPromise": EmitFsRm(instruction, promiseMode: true, callbackMode: false); break;
                case "$nodeFsRmCb": EmitFsRm(instruction, promiseMode: false, callbackMode: true); break;
                case "$nodeFsReadUtf8": EmitFsReadUtf8(instruction, callbackMode: false, promiseMode: false); break;
                case "$nodeFsReadCb": EmitFsReadUtf8(instruction, callbackMode: true, promiseMode: false); break;
                case "$nodeFsReadPromise": EmitFsReadUtf8(instruction, callbackMode: false, promiseMode: true); break;
                case "$nodeFsReadBuffer": EmitFsReadUtf8(instruction, callbackMode: false, promiseMode: false, bufferMode: true); break;
                case "$nodeFsReadCbBuffer": EmitFsReadUtf8(instruction, callbackMode: true, promiseMode: false, bufferMode: true); break;
                case "$nodeFsReadBufferPromise": EmitFsReadUtf8(instruction, callbackMode: false, promiseMode: true, bufferMode: true); break;
                default: throw Unsupported(target, instruction);
            }
        }

        private IrOperand RequireFsStringOperand(IrInstruction instruction, int argIndex)
        {
            IrOperand operand = instruction.Arguments[argIndex].Operand;
            return IsStringOperand(operand)
                ? operand
                : throw Unsupported($"{OperationName(instruction)} argument {argIndex} (string required)", instruction);
        }

        /// <summary>Throw a catchable fs error string when rax == INVALID_HANDLE_VALUE
        /// (-1) instead of trapping, so sync fs failures behave like Node throws
        /// (TR-044: the thrown value is an Error object).</summary>
        private void EmitThrowOnInvalidHandle(string message)
        {
            string okLabel = NewLocalLabel("fs-handle-ok");
            Emit(0x48, 0x83, 0xF8, 0xFF); // cmp rax, -1
            EmitJccLocal(0x5, okLabel);   // jne ok
            int colon = message.IndexOf(':');
            EmitFsErrorObject(colon > 0 ? message[..colon] : "Error", message);
            EmitThrowUnwind(new IrInstruction { Opcode = IrOpcode.Throw, Left = IrOperand.Variable("$fsErr") });
            MarkLocalLabel(okLabel);
        }

        /// <summary>Dynamic-object store used by hand-built fs results (stat
        /// objects, error objects): objSlot[key] = [valueSlot].</summary>
        private void EmitFsDynStore(int objSlot, string key, int valueSlot)
        {
            EmitMovRegFromMem(Rax, objSlot);
            EmitMovMemFromReg(DynObjSlot, Rax);
            EmitLeaString(Rax, internStringBlob(key));
            EmitMovMemFromReg(DynKeySlot, Rax);
            EmitMovRegFromMem(Rax, valueSlot);
            EmitMovMemFromReg(DynValueSlot, Rax);
            EmitDynStore(mayBeString: false);
        }

        private void EmitFsDynStoreString(int objSlot, string key, string value)
        {
            EmitLeaString(Rax, internStringBlob(value));
            EmitMovMemFromReg(ArrTmpSlot, Rax);
            EmitFsDynStore(objSlot, key, ArrTmpSlot);
        }

        /// <summary>Build an fs Error object {name:'Error', message, code}
        /// into $fsErr (rax = pointer): failures are delivered as Error
        /// values in every form (TR-044).</summary>
        private void EmitFsErrorObject(string code, string message)
        {
            EmitAllocRaw(0, 0, 32);
            int errSlot = SlotOffset("$fsErr");
            EmitMovMemFromReg(errSlot, Rax);
            EmitFsDynStoreString(errSlot, "name", "Error");
            EmitFsDynStoreString(errSlot, "message", message);
            EmitFsDynStoreString(errSlot, "code", code);
            EmitMovRegFromMem(Rax, errSlot);
        }

        /// <summary>Throw the fs Error object built just now (sync forms).</summary>
        private void EmitFsThrowError() =>
            EmitThrowUnwind(new IrInstruction { Opcode = IrOpcode.Throw, Left = IrOperand.Variable("$fsErr") });

        /// <summary>Build a settled promise in $promPtr (state 1 fulfilled / 2 rejected,
        /// value from rcx) and store its pointer in resultOffset (fs.promises forms).</summary>
        private void EmitSettleFsPromise(int resultOffset, int state, bool valueFromFsErr)
        {
            int promSlot = SlotOffset("$promPtr");
            EmitAllocPromiseToSlot(promSlot);
            EmitMovRegFromMem(Rax, promSlot);
            EmitMovRegImm64(Rcx, state);
            EmitMovMemDispFromReg(16, Rax, Rcx);          // state
            if (valueFromFsErr) EmitMovRegFromMem(Rcx, SlotOffset("$fsErr"));
            else EmitXor32(Rcx);                          // undefined value
            EmitMovMemDispFromReg(24, Rax, Rcx);          // value / reason
            EmitMovMemFromReg(resultOffset, Rax);
        }

        /// <summary>trap (ud2) when rax == INVALID_HANDLE_VALUE (-1).</summary>
        private void EmitTrapOnInvalidHandle()
        {
            Emit(0x48, 0x83, 0xF8, 0xFF); // cmp rax, -1
            Emit(0x0F, 0x85);             // jne ok
            int patchPos = _code.Count;
            EmitInt32(0);
            Emit(0x0F, 0x0B);             // ud2
            int rel = _code.Count - (patchPos + 4);
            byte[] relBytes = BitConverter.GetBytes(rel);
            for (int i = 0; i < 4; i++) _code[patchPos + i] = relBytes[i];
        }

        /// <summary>CreateFileW(path+16, access, share, NULL, disposition, 0x80, NULL); result in rax.</summary>
        private void EmitCreateFileWCall(IrOperand path, long access, long shareMode, long disposition)
        {
            LoadIntOperand(path, Rcx, "$nodeFs");
            Emit(0x48, 0x83, 0xC1, 0x10); // add rcx, 16 (skip string header)
            EmitMovRegImm64(Rdx, access);
            if (shareMode == 0) EmitXor32(R8);
            else EmitMovRegImm64(R8, shareMode);
            EmitXor32(R9);
            EmitMovRegImm64(R10, disposition);
            EmitSubRsp(64);
            EmitMovMemFromReg(32, R10);   // dwCreationDisposition
            EmitMovRegImm64(R10, 0x80);
            EmitMovMemFromReg(40, R10);   // dwFlagsAndAttributes = FILE_ATTRIBUTE_NORMAL
            EmitXor32(Rax);
            EmitMovMemFromReg(48, Rax);   // hTemplateFile = NULL
            EmitBinderCall("CreateFileW");
            EmitAddRsp(64);
        }

        private void EmitCloseFsHandle(int handleSlot)
        {
            EmitMovRegFromMem(Rcx, handleSlot);
            Emit(0x48, 0x83, 0xEC, 0x20);
            EmitBinderCall("CloseHandle");
            Emit(0x48, 0x83, 0xC4, 0x20);
        }

        private void EmitFsExists(IrInstruction instruction)
        {
            if (instruction.Result is null || instruction.Arguments.Count != 1) throw Unsupported(instruction);
            IrOperand path = RequireFsStringOperand(instruction, 0);
            int resultOffset = SlotOffset(instruction.Result);

            LoadIntOperand(path, Rcx, "$nodeFsExists");
            Emit(0x48, 0x83, 0xC1, 0x10); // add rcx, 16 (skip string header)
            Emit(0x48, 0x83, 0xEC, 0x20);
            EmitBinderCall("GetFileAttributesW");
            Emit(0x48, 0x83, 0xC4, 0x20);
            EmitXor32(R10);               // result = 0 (before cmp: xor clobbers flags)
            Emit(0x83, 0xF8, 0xFF);       // cmp eax, INVALID_FILE_ATTRIBUTES (-1, DWORD)
            EmitSetcc(0x5, R10);          // setne r10b
            EmitMovMemFromReg(resultOffset, R10);
        }

        private void EmitFsWrite(IrInstruction instruction, bool promiseMode, bool callbackMode = false, bool appendMode = false)
        {
            if (instruction.Arguments.Count != 2) throw Unsupported(instruction);
            if (promiseMode && instruction.Result is null) throw Unsupported(instruction);
            IrOperand path = RequireFsStringOperand(instruction, 0);
            IrOperand data = RequireFsStringOperand(instruction, 1);
            int handleSlot = SlotOffset("$fsHandle");
            int writtenSlot = SlotOffset("$utf8Len");
            string promiseErrorLabel = NewLocalLabel("fs-write-promise-error");
            string promiseDoneLabel = NewLocalLabel("fs-write-promise-done");
            string cbErrorLabel = NewLocalLabel("fs-write-cb-error");
            string doneLabel = NewLocalLabel("fs-write-done");

            // handle = CreateFileW(path, access, 0, NULL, disposition, 0x80, NULL):
            // write truncates (CREATE_ALWAYS); append opens-or-creates and
            // writes at the end (FILE_APPEND_DATA + OPEN_ALWAYS, TR-044).
            if (appendMode) EmitCreateFileWCall(path, 0x0004, shareMode: 1, disposition: 4);
            else EmitCreateFileWCall(path, 0x40000000, shareMode: 0, disposition: 2);
            if (promiseMode)
            {
                Emit(0x48, 0x83, 0xF8, 0xFF); // cmp rax, -1
                EmitJccLocal(0x4, promiseErrorLabel); // je error â†’ rejected promise
            }
            else if (callbackMode)
            {
                Emit(0x48, 0x83, 0xF8, 0xFF); // cmp rax, -1
                EmitJccLocal(0x4, cbErrorLabel); // je error â†’ error-first callback
            }
            else
            {
                EmitThrowOnInvalidHandle("ENOENT: no such file or directory");
            }
            EmitMovMemFromReg(handleSlot, Rax);

            // Node writes strings as UTF-8: convert WideCharToMultiByte(65001, ...)
            int bufSlot = SlotOffset("$utf8Buf");
            LoadIntOperand(data, Rax, "$nodeFsWrite");
            EmitMovRegFromMemDisp(Rdx, Rax, 0); // rdx = char length
            EmitRegReg(0x01, Rdx, Rdx);
            EmitRegReg(0x01, Rdx, Rdx);
            Emit(0x48, 0x83, 0xC2, 0x04); // add rdx, 4
            EmitXor32(Rcx);
            Emit(0x41, 0xB8); EmitInt32(0x3000);
            Emit(0x41, 0xB9); EmitInt32(0x40);
            EmitCallVirtualAllocRaw();
            EmitMovMemFromReg(bufSlot, Rax);

            // bytes = WideCharToMultiByte(65001, 0, data+16, chars, buf, chars*4+4, NULL, NULL)
            EmitMovRegImm64(Rcx, 65001);
            EmitXor32(Rdx);
            LoadIntOperand(data, R8, "$nodeFsWrite");
            EmitMovRegFromMemDisp(R9, R8, 0);
            Emit(0x49, 0x83, 0xC0, 0x10); // add r8, 16 (data)
            EmitMovRegFromMem(Rax, bufSlot);
            EmitRegReg(0x89, R10, R9);    // r10 = chars*4+4 (capacity)
            EmitRegReg(0x01, R10, R10);
            EmitRegReg(0x01, R10, R10);
            Emit(0x49, 0x83, 0xC2, 0x04); // add r10, 4
            EmitSubRsp(80);
            EmitMovMemFromReg(32, Rax);
            EmitMovMemFromReg(40, R10);
            EmitXor32(Rax);
            EmitMovMemFromReg(48, Rax);
            EmitMovMemFromReg(56, Rax);
            EmitBinderCall("WideCharToMultiByte");
            EmitAddRsp(80);
            Emit(0x89, 0xC0);             // mov eax, eax (zero-extend byte count)

            // WriteFile(handle, utf8Buffer, byteCount, &written, NULL)
            EmitRegReg(0x89, R8, Rax);
            EmitMovRegFromMem(Rdx, bufSlot);
            EmitMovRegFromMem(Rcx, handleSlot);
            EmitLeaRegRspDisp(R9, writtenSlot);
            EmitSubRsp(48);
            EmitXor32(Rax);
            EmitMovMemFromReg(32, Rax);
            EmitBinderCall("WriteFile");
            EmitAddRsp(48);

            EmitCloseFsHandle(handleSlot);

            if (promiseMode)
            {
                EmitSettleFsPromise(SlotOffset(instruction.Result!), state: 1, valueFromFsErr: false);
                EmitJmp(promiseDoneLabel);
                MarkLocalLabel(promiseErrorLabel);
                EmitFsErrorObject("ENOENT", "ENOENT: no such file or directory");
                EmitMovMemFromReg(SlotOffset("$fsErr"), Rax);
                EmitSettleFsPromise(SlotOffset(instruction.Result!), state: 2, valueFromFsErr: true);
                MarkLocalLabel(promiseDoneLabel);
            }
            else if (callbackMode)
            {
                EmitXor32(Rax);
                EmitMovMemFromReg(SlotOffset("$fsErr"), Rax); // err = null
                if (instruction.Result is not null)
                    EmitMovMemFromReg(SlotOffset(instruction.Result), Rax); // data = undefined
                EmitJmp(doneLabel);
                MarkLocalLabel(cbErrorLabel);
                EmitFsErrorObject("ENOENT", "ENOENT: no such file or directory");
                EmitXor32(Rax);
                if (instruction.Result is not null)
                    EmitMovMemFromReg(SlotOffset(instruction.Result), Rax);
                MarkLocalLabel(doneLabel);
            }
            else if (instruction.Result is not null)
            {
                EmitXor32(Rax);
                EmitMovMemFromReg(SlotOffset(instruction.Result), Rax); // writeFile returns undefined
            }
        }

        private void EmitFsReadUtf8(IrInstruction instruction, bool callbackMode, bool promiseMode, bool bufferMode = false)
        {
            if (instruction.Result is null || instruction.Arguments.Count != 1) throw Unsupported(instruction);
            IrOperand path = RequireFsStringOperand(instruction, 0);
            int resultOffset = SlotOffset(instruction.Result);
            int handleSlot = SlotOffset("$fsHandle");
            int sizeSlot = SlotOffset("$fsSize");
            int bufSlot = SlotOffset("$utf8Buf");
            int writtenSlot = SlotOffset("$utf8Len");
            string errorLabel = NewLocalLabel("fs-read-error");
            string promiseErrorLabel = NewLocalLabel("fs-read-promise-error");
            string endLabel = NewLocalLabel("fs-read-end");
            string afterWideLabel = NewLocalLabel("fs-read-wide-done");

            // handle = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0x80, NULL)
            EmitCreateFileWCall(path, unchecked((long)0x80000000), shareMode: 1, disposition: 3);
            if (callbackMode)
            {
                Emit(0x48, 0x83, 0xF8, 0xFF); // cmp rax, -1
                EmitJccEqualLocal(errorLabel);
            }
            else if (promiseMode)
            {
                Emit(0x48, 0x83, 0xF8, 0xFF); // cmp rax, -1
                EmitJccLocal(0x4, promiseErrorLabel); // je error â†’ rejected promise
            }
            else
            {
                EmitThrowOnInvalidHandle("ENOENT: no such file or directory");
            }
            EmitMovMemFromReg(handleSlot, Rax);

            // GetFileSizeEx(handle, &size)
            EmitMovRegFromMem(Rcx, handleSlot);
            EmitLeaRegRspDisp(Rdx, sizeSlot);
            Emit(0x48, 0x83, 0xEC, 0x20);
            EmitBinderCall("GetFileSizeEx");
            Emit(0x48, 0x83, 0xC4, 0x20);

            // utf8Buffer = VirtualAlloc(0, size + 2, MEM_COMMIT|MEM_RESERVE, PAGE_READWRITE)
            EmitMovRegFromMem(Rdx, sizeSlot);
            Emit(0x48, 0x83, 0xC2, 0x02); // add rdx, 2
            EmitXor32(Rcx);
            Emit(0x41, 0xB8); EmitInt32(0x3000);
            Emit(0x41, 0xB9); EmitInt32(0x40);
            EmitCallVirtualAllocRaw();
            EmitMovMemFromReg(bufSlot, Rax);

            // ReadFile(handle, utf8Buffer, (DWORD)size, &written, NULL)
            EmitMovRegFromMem(Rcx, handleSlot);
            EmitMovRegFromMem(Rdx, bufSlot);
            EmitMovRegFromMem(R8, sizeSlot);
            EmitLeaRegRspDisp(R9, writtenSlot);
            EmitSubRsp(48);
            EmitXor32(Rax);
            EmitMovMemFromReg(32, Rax);
            EmitBinderCall("ReadFile");
            EmitAddRsp(48);

            EmitCloseFsHandle(handleSlot);

            if (bufferMode)
            {
                // Buffer result (TR-043): copy the file bytes into a fresh
                // buffer-shaped block (header[0] = header[8] = byte size).
                EmitMovRegFromMem(Rdx, sizeSlot);
                Emit(0x48, 0x83, 0xC2, 0x10); // add rdx, 16
                EmitXor32(Rcx);
                Emit(0x41, 0xB8); EmitInt32(0x3000);
                Emit(0x41, 0xB9); EmitInt32(0x40);
                EmitCallVirtualAllocRaw();
                EmitMovMemFromReg(resultOffset, Rax);
                EmitMovRegFromMem(Rcx, sizeSlot);
                EmitMovMemDispFromReg(0, Rax, Rcx); // header[0] = byte length
                EmitMovRegImm64(Rcx, BufferMagic);
                EmitMovMemDispFromReg(8, Rax, Rcx); // header[8] = buffer magic
                EmitMovRegFromMem(Rsi, bufSlot);
                EmitMovRegFromMem(Rdi, resultOffset);
                Emit(0x48, 0x83, 0xC7, 0x10); // add rdi, 16
                EmitMovRegFromMem(Rcx, sizeSlot);
                Emit(0xF3, 0xA4);             // rep movsb
                EmitJmp(afterWideLabel);
            }

            // wide = VirtualAlloc(0, size*2 + 18, ...) with the runtime string header
            EmitMovRegFromMem(Rdx, sizeSlot);
            EmitRegReg(0x01, Rdx, Rdx);
            Emit(0x48, 0x83, 0xC2, 0x12); // add rdx, 18 (header + null terminator)
            EmitXor32(Rcx);
            Emit(0x41, 0xB8); EmitInt32(0x3000);
            Emit(0x41, 0xB9); EmitInt32(0x40);
            EmitCallVirtualAllocRaw();
            EmitMovMemFromReg(resultOffset, Rax);

            // chars = MultiByteToWideChar(65001, 0, utf8Buffer, size, wide+16, size)
            EmitMovRegImm64(Rcx, 65001);
            EmitXor32(Rdx);
            EmitMovRegFromMem(R8, bufSlot);
            EmitMovRegFromMem(R9, sizeSlot);
            EmitMovRegFromMem(Rax, resultOffset);
            Emit(0x48, 0x83, 0xC0, 0x10); // add rax, 16 (wide data)
            EmitMovRegFromMem(R10, sizeSlot);
            EmitSubRsp(48);
            EmitMovMemFromReg(32, Rax);
            EmitMovMemFromReg(40, R10);
            EmitBinderCall("MultiByteToWideChar");
            EmitAddRsp(48);
            Emit(0x89, 0xC0);             // mov eax, eax (zero-extend char count)
            EmitRegReg(0x89, Rdx, Rax);   // rdx = chars
            EmitMovRegFromMem(Rax, resultOffset);
            EmitMovMemDispFromReg(0, Rax, Rdx); // header[0] = char length
            EmitRegReg(0x01, Rdx, Rdx);
            EmitMovMemDispFromReg(8, Rax, Rdx); // header[8] = byte length
            MarkLocalLabel(afterWideLabel);

            if (promiseMode)
            {
                // Wrap the string in a fulfilled promise; failures settle rejected.
                EmitMovRegFromMem(Rax, resultOffset);
                EmitMovMemFromReg(SlotOffset("$fsErr"), Rax); // string value (reused slot)
                EmitSettleFsPromise(resultOffset, state: 1, valueFromFsErr: true);
                EmitJmp(endLabel);
                MarkLocalLabel(promiseErrorLabel);
                EmitFsErrorObject("ENOENT", "ENOENT: no such file or directory");
                EmitMovMemFromReg(SlotOffset("$fsErr"), Rax);
                EmitSettleFsPromise(resultOffset, state: 2, valueFromFsErr: true);
                MarkLocalLabel(endLabel);
            }
            else if (callbackMode)
            {
                EmitXor32(Rax);
                EmitMovMemFromReg(SlotOffset("$fsErr"), Rax); // err = null on success
                EmitJmp(endLabel);
                MarkLocalLabel(errorLabel);
                EmitXor32(Rax);
                EmitMovMemFromReg(resultOffset, Rax);        // data = undefined on failure
                EmitFsErrorObject("ENOENT", "ENOENT: no such file or directory");
                EmitMovMemFromReg(SlotOffset("$fsErr"), Rax); // err = error value
                MarkLocalLabel(endLabel);
            }
        }

        // ---------- expanded fs ops (TR-044) ----------
        // stat/readdir/mkdir/rm in sync, promises and callback forms.
        // Failures build an Error object in $fsErr (EmitFsErrorObject):
        // sync throws it, promises reject with it, callbacks receive it
        // as the error-first argument. Scratch slots reused: $fsHandle,
        // $fsSize, $utf8Buf (find data), $strArg (path/dir), $strNum,
        // $strNum2, $arrLen, $arrRes, $pathDst (pattern), $pathBase (walk
        // pattern), $arrNew (walk stack), $pathSegLen (dir length).

        private void EmitFsSuccessTail(int resultSlot, bool promiseMode, bool callbackMode, bool hasData)
        {
            if (promiseMode)
            {
                if (hasData)
                {
                    EmitMovRegFromMem(Rax, resultSlot);
                    EmitMovMemFromReg(SlotOffset("$fsErr"), Rax);
                    EmitSettleFsPromise(resultSlot, 1, valueFromFsErr: true);
                }
                else EmitSettleFsPromise(resultSlot, 1, valueFromFsErr: false);
            }
            else if (callbackMode)
            {
                EmitXor32(Rax);
                EmitMovMemFromReg(SlotOffset("$fsErr"), Rax);
                if (!hasData) EmitMovMemFromReg(resultSlot, Rax);
            }
            else if (!hasData)
            {
                EmitXor32(Rax);
                EmitMovMemFromReg(resultSlot, Rax);
            }
        }

        private void EmitFsErrorBlock(int resultSlot, bool promiseMode, bool callbackMode, string code, string message)
        {
            EmitFsErrorObject(code, message);
            if (promiseMode) EmitSettleFsPromise(resultSlot, 2, valueFromFsErr: true);
            else if (callbackMode)
            {
                EmitXor32(Rax);
                EmitMovMemFromReg(resultSlot, Rax);
            }
            else EmitFsThrowError();
        }

        /// <summary>VirtualAlloc a zeroed scratch block of the given size
        /// (size already in rdx) into slot.</summary>
        private void EmitFsAllocScratch(int slot)
        {
            EmitXor32(Rcx);
            Emit(0x41, 0xB8); EmitInt32(0x3000);
            Emit(0x41, 0xB9); EmitInt32(0x40);
            EmitCallVirtualAllocRaw();
            EmitMovMemFromReg(slot, Rax);
        }

        private void EmitFsStatMethod(int objSlot, string key, string functionName)
        {
            EmitAllocRaw(2, 2, 40); // closure {code, env}
            EmitMovMemFromReg(ArrTmpSlot, Rax);
            EmitMovRegFromMem(Rax, ArrTmpSlot);
            EmitLeaFunction(Rcx, functionName);
            EmitMovMemDispFromReg(16, Rax, Rcx);
            EmitXor32(Rcx);
            EmitMovMemDispFromReg(24, Rax, Rcx); // env = null (helpers need none)
            EmitFsDynStore(objSlot, key, ArrTmpSlot);
        }

        private void EmitFsStat(IrInstruction instruction, bool promiseMode, bool callbackMode)
        {
            if (instruction.Result is null || instruction.Arguments.Count != 1) throw Unsupported(instruction);
            IrOperand path = RequireFsStringOperand(instruction, 0);
            int resultSlot = SlotOffset(instruction.Result);
            int bufSlot = SlotOffset("$utf8Buf");
            int modeSlot = StrNumSlot;
            string errorLabel = NewLocalLabel("fs-stat-error");
            string doneLabel = NewLocalLabel("fs-stat-done");
            string dirLabel = NewLocalLabel("fs-stat-dir");
            string modeDoneLabel = NewLocalLabel("fs-stat-modedone");

            EmitMovRegImm64(Rdx, 64);
            EmitFsAllocScratch(bufSlot);
            // GetFileAttributesExW(path+16, GetFileExInfoBasic=0, buf)
            LoadIntOperand(path, Rcx, OperationName(instruction));
            Emit(0x48, 0x83, 0xC1, 0x10); // add rcx, 16
            EmitXor32(Rdx);
            EmitMovRegFromMem(R8, bufSlot);
            Emit(0x48, 0x83, 0xEC, 0x20);
            EmitBinderCall("GetFileAttributesExW");
            Emit(0x48, 0x83, 0xC4, 0x20);
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0x4, errorLabel); // je error (BOOL == 0)
            // mode: 1 directory (attribute 0x10), else 0 file
            EmitMovRegFromMem(Rdx, bufSlot);
            Emit(0x8B, 0x02);                    // mov eax, [rdx] (attributes)
            Emit(0xA9); EmitInt32(0x10);         // test eax, FILE_ATTRIBUTE_DIRECTORY
            EmitJccLocal(0x5, dirLabel);         // jne dir
            EmitXor32(Rax);
            EmitMovMemFromReg(modeSlot, Rax);
            EmitJmp(modeDoneLabel);
            MarkLocalLabel(dirLabel);
            EmitMovRegImm64(Rax, 1);
            EmitMovMemFromReg(modeSlot, Rax);
            MarkLocalLabel(modeDoneLabel);
            // size = low | (high << 32): nFileSizeHigh at +28, nFileSizeLow
            // at +32 (FILETIMEs are 4-byte aligned here, no padding).
            EmitMovRegFromMem(Rdx, bufSlot);
            Emit(0x8B, 0x82); EmitInt32(32);     // mov eax, [rdx+32] (low)
            Emit(0x8B, 0x92); EmitInt32(28);     // mov edx, [rdx+28] (high)
            Emit(0x48, 0xC1, 0xE2, 0x20);        // shl rdx, 32
            EmitRegReg(0x09, Rax, Rdx);          // or rax, rdx
            EmitMovMemFromReg(SlotOffset("$fsSize"), Rax);
            // stat object {size, mode, isFile(), isDirectory()}
            EmitAllocRaw(0, 0, 32);
            EmitMovMemFromReg(resultSlot, Rax);
            EmitFsDynStore(resultSlot, "size", SlotOffset("$fsSize"));
            EmitFsDynStore(resultSlot, "mode", modeSlot);
            EmitFsStatMethod(resultSlot, "isFile", "$statIsFile");
            EmitFsStatMethod(resultSlot, "isDirectory", "$statIsDirectory");
            EmitFsSuccessTail(resultSlot, promiseMode, callbackMode, hasData: true);
            EmitJmp(doneLabel);
            MarkLocalLabel(errorLabel);
            EmitFsErrorBlock(resultSlot, promiseMode, callbackMode, "ENOENT", "ENOENT: no such file or directory");
            MarkLocalLabel(doneLabel);
        }

        private void EmitFsFindFirst(int patternSlot, int findSlot, int handleSlot)
        {
            EmitMovRegFromMem(Rcx, patternSlot);
            EmitMovRegFromMem(Rdx, findSlot);
            Emit(0x48, 0x83, 0xEC, 0x20);
            EmitBinderCall("FindFirstFileW");
            Emit(0x48, 0x83, 0xC4, 0x20);
            EmitMovMemFromReg(handleSlot, Rax);
        }

        private void EmitFsFindNext(int handleSlot, int findSlot)
        {
            EmitMovRegFromMem(Rcx, handleSlot);
            EmitMovRegFromMem(Rdx, findSlot);
            Emit(0x48, 0x83, 0xEC, 0x20);
            EmitBinderCall("FindNextFileW");
            Emit(0x48, 0x83, 0xC4, 0x20);
        }

        private void EmitFsFindClose(int handleSlot)
        {
            EmitMovRegFromMem(Rcx, handleSlot);
            Emit(0x48, 0x83, 0xEC, 0x20);
            EmitBinderCall("FindClose");
            Emit(0x48, 0x83, 0xC4, 0x20);
        }

        /// <summary>Jump to realLabel for a genuine entry name (rdx = find
        /// data ptr), to skipLabel for "." / ".." / empty names.</summary>
        private void EmitFsJumpIfRealName(string realLabel, string skipLabel)
        {
            Emit(0x66, 0x8B, 0x42, 0x2C);            // mov ax, [rdx+44] (cFileName)
            Emit(0x66, 0x83, 0xF8, 0x00);            // cmp ax, 0
            EmitJccLocal(0x4, skipLabel);            // je skip
            Emit(0x66, 0x83, 0xF8, 0x2E);            // cmp ax, '.'
            EmitJccLocal(0x5, realLabel);            // jne real
            Emit(0x66, 0x8B, 0x42, 0x2E);            // mov ax, [rdx+46]
            Emit(0x66, 0x83, 0xF8, 0x00);            // cmp ax, 0
            EmitJccLocal(0x4, skipLabel);            // je skip (".")
            Emit(0x66, 0x83, 0xF8, 0x2E);            // cmp ax, '.'
            EmitJccLocal(0x5, realLabel);            // jne real
            Emit(0x66, 0x8B, 0x42, 0x30);            // mov ax, [rdx+48]
            Emit(0x66, 0x83, 0xF8, 0x00);            // cmp ax, 0
            EmitJccLocal(0x5, realLabel);            // jne real (third char: not "..")
            EmitJmp(skipLabel);
        }

        /// <summary>wcslen of the wide string in rax into lenSlot.</summary>
        private void EmitFsWcsLen(int lenSlot)
        {
            string loopLabel = NewLocalLabel("fs-wcslen-loop");
            string doneLabel = NewLocalLabel("fs-wcslen-done");
            EmitXor32(Rcx);
            MarkLocalLabel(loopLabel);
            Emit(0x66, 0x8B, 0x14, 0x48);            // mov dx, [rax+rcx*2]
            Emit(0x66, 0x85, 0xD2);                  // test dx, dx
            EmitJccLocal(0x4, doneLabel);            // je done
            Emit(0x48, 0x83, 0xC1, 0x01);            // inc rcx
            EmitJmp(loopLabel);
            MarkLocalLabel(doneLabel);
            EmitMovMemFromReg(lenSlot, Rcx);
        }

        private void EmitFsReaddir(IrInstruction instruction, bool promiseMode, bool callbackMode)
        {
            if (instruction.Result is null || instruction.Arguments.Count != 1) throw Unsupported(instruction);
            IrOperand path = RequireFsStringOperand(instruction, 0);
            int resultSlot = SlotOffset(instruction.Result);
            int findSlot = SlotOffset("$utf8Buf");
            int patternSlot = SlotOffset("$pathDst");
            int handleSlot = SlotOffset("$fsHandle");
            int countSlot = StrNum2Slot;
            int fillSlot = StrNumSlot;
            int lenSlot = ArrLenSlot;
            int nameSlot = ArrResSlot;
            string errorLabel = NewLocalLabel("fs-readdir-error");
            string doneLabel = NewLocalLabel("fs-readdir-done");
            string countLoopLabel = NewLocalLabel("fs-readdir-countloop");
            string countItLabel = NewLocalLabel("fs-readdir-countit");
            string countNextLabel = NewLocalLabel("fs-readdir-countnext");
            string countDoneLabel = NewLocalLabel("fs-readdir-countdone");
            string fillLoopLabel = NewLocalLabel("fs-readdir-fillloop");
            string fillItLabel = NewLocalLabel("fs-readdir-fillit");
            string fillNextLabel = NewLocalLabel("fs-readdir-fillnext");
            string fillDoneLabel = NewLocalLabel("fs-readdir-filldone");

            LoadIntOperand(path, Rax, OperationName(instruction));
            EmitMovMemFromReg(StrArgSlot, Rax);
            // find data (1024 bytes) and pattern buffer (pathLen*2 + 8)
            EmitMovRegImm64(Rdx, 1024);
            EmitFsAllocScratch(findSlot);
            EmitMovRegFromMem(Rdx, StrArgSlot);
            EmitMovRegFromMemDisp(Rdx, Rdx, 0);      // charLen
            Emit(0x48, 0xC1, 0xE2, 0x01);            // shl rdx, 1
            Emit(0x48, 0x83, 0xC2, 0x08);            // add rdx, 8
            EmitFsAllocScratch(patternSlot);
            EmitMovRegFromMem(Rsi, StrArgSlot);
            Emit(0x48, 0x83, 0xC6, 0x10);            // add rsi, 16
            EmitMovRegFromMem(Rdi, patternSlot);
            EmitMovRegFromMem(Rcx, StrArgSlot);
            EmitMovRegFromMemDisp(Rcx, Rcx, 0);
            Emit(0x48, 0xC1, 0xE1, 0x01);            // shl rcx, 1 (bytes)
            Emit(0xF3, 0xA4);                        // rep movsb
            EmitMovRegFromMem(Rax, patternSlot);
            EmitMovRegFromMem(Rcx, StrArgSlot);
            EmitMovRegFromMemDisp(Rcx, Rcx, 0);
            Emit(0x48, 0xC1, 0xE1, 0x01);            // rcx = byte offset
            Emit(0x66, 0xC7, 0x04, 0x08, 0x5C, 0x00);        // mov word [rax+rcx], '\\'
            Emit(0x66, 0xC7, 0x44, 0x08, 0x02, 0x2A, 0x00);  // mov word [rax+rcx+2], '*'
            Emit(0x66, 0xC7, 0x44, 0x08, 0x04, 0x00, 0x00);  // mov word [rax+rcx+4], 0
            EmitFsFindFirst(patternSlot, findSlot, handleSlot);
            Emit(0x48, 0x83, 0xF8, 0xFF);            // cmp rax, -1
            EmitJccLocal(0x4, errorLabel);           // je error (INVALID_HANDLE_VALUE)
            // pass 1: count real entries
            EmitXor32(Rax);
            EmitMovMemFromReg(countSlot, Rax);
            MarkLocalLabel(countLoopLabel);
            EmitMovRegFromMem(Rdx, findSlot);
            EmitFsJumpIfRealName(countItLabel, countNextLabel);
            MarkLocalLabel(countItLabel);
            EmitIncSlot("$strNum2");
            MarkLocalLabel(countNextLabel);
            EmitFsFindNext(handleSlot, findSlot);
            Emit(0x85, 0xC0);                        // test eax, eax
            EmitJccLocal(0x5, countLoopLabel);       // jne countLoop
            MarkLocalLabel(countDoneLabel);
            EmitFsFindClose(handleSlot);
            // result array with exact capacity = count
            EmitMovRegFromMem(Rdx, countSlot);
            Emit(0x48, 0xC1, 0xE2, 0x03);            // shl rdx, 3
            Emit(0x48, 0x83, 0xC2, 0x20);            // add rdx, 32 (header + slack)
            EmitFsAllocScratch(resultSlot);
            EmitMovRegFromMem(Rax, resultSlot);
            EmitMovRegFromMem(Rcx, countSlot);
            EmitMovMemDispFromReg(0, Rax, Rcx);
            EmitMovMemDispFromReg(8, Rax, Rcx);
            EmitXor32(Rax);
            EmitMovMemFromReg(fillSlot, Rax);
            EmitFsFindFirst(patternSlot, findSlot, handleSlot);
            Emit(0x48, 0x83, 0xF8, 0xFF);
            EmitJccLocal(0x4, fillDoneLabel);        // je fillDone (raced empty)
            MarkLocalLabel(fillLoopLabel);
            EmitMovRegFromMem(Rdx, findSlot);
            EmitFsJumpIfRealName(fillItLabel, fillNextLabel);
            MarkLocalLabel(fillItLabel);
            // name string: len via wcslen, alloc, copy
            EmitMovRegFromMem(Rax, findSlot);
            Emit(0x48, 0x83, 0xC0, 0x2C);            // add rax, 44 (cFileName)
            EmitFsWcsLen(lenSlot);
            EmitMovRegFromMem(Rdx, lenSlot);
            EmitRegReg(0x01, Rdx, Rdx);
            Emit(0x48, 0x83, 0xC2, 0x12);            // add rdx, 18
            EmitFsAllocScratch(nameSlot);
            EmitMovRegFromMem(Rax, nameSlot);
            EmitMovRegFromMem(Rcx, lenSlot);
            EmitMovMemDispFromReg(0, Rax, Rcx);
            EmitRegReg(0x01, Rcx, Rcx);
            EmitMovMemDispFromReg(8, Rax, Rcx);
            EmitMovRegFromMem(Rsi, findSlot);
            Emit(0x48, 0x83, 0xC6, 0x2C);            // add rsi, 44
            EmitMovRegFromMem(Rdi, nameSlot);
            Emit(0x48, 0x83, 0xC7, 0x10);            // add rdi, 16
            EmitMovRegFromMem(Rcx, lenSlot);
            EmitRegReg(0x01, Rcx, Rcx);
            Emit(0xF3, 0xA4);                        // rep movsb
            EmitMovRegFromMem(Rax, resultSlot);
            EmitMovRegFromMem(Rcx, fillSlot);
            EmitMovRegFromMem(Rdx, nameSlot);
            EmitMovMemIndexFromReg(Rax, Rcx, Rdx, 16);
            EmitIncSlot("$strNum");
            MarkLocalLabel(fillNextLabel);
            EmitFsFindNext(handleSlot, findSlot);
            Emit(0x85, 0xC0);
            EmitJccLocal(0x5, fillLoopLabel);
            MarkLocalLabel(fillDoneLabel);
            EmitFsFindClose(handleSlot);
            EmitFsSuccessTail(resultSlot, promiseMode, callbackMode, hasData: true);
            EmitJmp(doneLabel);
            MarkLocalLabel(errorLabel);
            EmitFsErrorBlock(resultSlot, promiseMode, callbackMode, "ENOENT", "ENOENT: no such file or directory");
            MarkLocalLabel(doneLabel);
        }

        private void EmitFsMkdir(IrInstruction instruction, bool promiseMode, bool callbackMode)
        {
            if (instruction.Result is null || instruction.Arguments.Count != 1) throw Unsupported(instruction);
            IrOperand path = RequireFsStringOperand(instruction, 0);
            int resultSlot = SlotOffset(instruction.Result);
            string errorLabel = NewLocalLabel("fs-mkdir-error");
            string doneLabel = NewLocalLabel("fs-mkdir-done");
            LoadIntOperand(path, Rax, OperationName(instruction));
            EmitMovMemFromReg(StrArgSlot, Rax);
            if (instruction.Name == "fsmkdir:recursive")
            {
                int tempSlot = SlotOffset("$pathDst");
                int iSlot = StrNumSlot;
                EmitMovRegFromMem(Rdx, StrArgSlot);
                EmitMovRegFromMemDisp(Rdx, Rdx, 0);
                Emit(0x48, 0xC1, 0xE2, 0x01);
                Emit(0x48, 0x83, 0xC2, 0x02);
                EmitFsAllocScratch(tempSlot);
                EmitMovRegFromMem(Rsi, StrArgSlot);
                Emit(0x48, 0x83, 0xC6, 0x10);
                EmitMovRegFromMem(Rdi, tempSlot);
                EmitMovRegFromMem(Rcx, StrArgSlot);
                EmitMovRegFromMemDisp(Rcx, Rcx, 0);
                Emit(0x48, 0xC1, 0xE1, 0x01);
                Emit(0xF3, 0xA4); // rep movsb (temp is zero-filled: nul at pathLen)
                EmitXor32(Rax);
                EmitMovMemFromReg(iSlot, Rax);
                string loopLabel = NewLocalLabel("fs-mkdir-rec-loop");
                string createLabel = NewLocalLabel("fs-mkdir-rec-create");
                string nextLabel = NewLocalLabel("fs-mkdir-rec-next");
                string finishLabel = NewLocalLabel("fs-mkdir-rec-finish");
                MarkLocalLabel(loopLabel);
                // dx = temp[i]; jump to create when '\\', '/' or end (word 0 at pathLen)
                EmitMovRegFromMem(Rax, tempSlot);
                EmitMovRegFromMem(Rcx, iSlot);
                Emit(0x66, 0x8B, 0x14, 0x48);            // mov dx, [rax+rcx*2]
                Emit(0x66, 0x83, 0xFA, 0x5C);            // cmp dx, '\\'
                EmitJccLocal(0x4, createLabel);          // je create
                Emit(0x66, 0x83, 0xFA, 0x2F);            // cmp dx, '/'
                EmitJccLocal(0x4, createLabel);          // je create
                EmitMovRegFromMem(Rax, iSlot);
                EmitMovRegFromMem(Rcx, StrArgSlot);
                EmitMovRegFromMemDisp(Rcx, Rcx, 0);
                EmitRegReg(0x39, Rax, Rcx);              // cmp i, pathLen
                EmitJccLocal(0x3, createLabel);          // jae create (final segment)
                EmitJmp(nextLabel);
                MarkLocalLabel(createLabel);
                EmitMovMemFromReg(ArrTmpSlot, Rdx);      // save char
                EmitMovRegFromMem(Rax, tempSlot);
                EmitMovRegFromMem(Rcx, iSlot);
                Emit(0x48, 0xC1, 0xE1, 0x01);            // shl rcx, 1
                Emit(0x66, 0xC7, 0x04, 0x08, 0x00, 0x00); // mov word [rax+rcx], 0
                EmitMovRegFromMem(Rcx, tempSlot);
                EmitXor32(Rdx);
                Emit(0x48, 0x83, 0xEC, 0x20);
                EmitBinderCall("CreateDirectoryW");
                Emit(0x48, 0x83, 0xC4, 0x20);
                EmitMovRegFromMem(Rax, tempSlot);
                EmitMovRegFromMem(Rcx, iSlot);
                Emit(0x48, 0xC1, 0xE1, 0x01);
                EmitMovRegFromMem(Rdx, ArrTmpSlot);
                Emit(0x66, 0x89, 0x14, 0x08);            // mov [rax+rcx], dx (restore; rcx pre-doubled)
                EmitMovRegFromMem(Rax, iSlot);
                EmitMovRegFromMem(Rcx, StrArgSlot);
                EmitMovRegFromMemDisp(Rcx, Rcx, 0);
                EmitRegReg(0x39, Rax, Rcx);
                EmitJccLocal(0x3, finishLabel);          // jae finish (i == pathLen)
                MarkLocalLabel(nextLabel);
                EmitIncSlot("$strNum");
                EmitJmp(loopLabel);
                MarkLocalLabel(finishLabel);
            }
            else
            {
                LoadIntOperand(path, Rcx, OperationName(instruction));
                Emit(0x48, 0x83, 0xC1, 0x10); // add rcx, 16
                EmitXor32(Rdx);
                Emit(0x48, 0x83, 0xEC, 0x20);
                EmitBinderCall("CreateDirectoryW");
                Emit(0x48, 0x83, 0xC4, 0x20);
                EmitRegReg(0x85, Rax, Rax);
                EmitJccLocal(0x4, errorLabel); // je error (EEXIST etc.)
            }
            EmitFsSuccessTail(resultSlot, promiseMode, callbackMode, hasData: false);
            EmitJmp(doneLabel);
            MarkLocalLabel(errorLabel);
            EmitFsErrorBlock(resultSlot, promiseMode, callbackMode, "EEXIST", "EEXIST: file already exists");
            MarkLocalLabel(doneLabel);
        }

        private void EmitFsRm(IrInstruction instruction, bool promiseMode, bool callbackMode)
        {
            if (instruction.Result is null || instruction.Arguments.Count != 1) throw Unsupported(instruction);
            IrOperand path = RequireFsStringOperand(instruction, 0);
            int resultSlot = SlotOffset(instruction.Result);
            bool force = instruction.Name?.Contains("force", StringComparison.Ordinal) == true;
            bool recursive = instruction.Name?.Contains("recursive", StringComparison.Ordinal) == true;
            string errorLabel = NewLocalLabel("fs-rm-error");
            string doneLabel = NewLocalLabel("fs-rm-done");
            string successLabel = NewLocalLabel("fs-rm-success");
            string missingLabel = NewLocalLabel("fs-rm-missing");
            string dirLabel = NewLocalLabel("fs-rm-dir");
            string fileLabel = NewLocalLabel("fs-rm-file");
            string perrLabel = NewLocalLabel("fs-rm-perm");
            string missingErrLabel = NewLocalLabel("fs-rm-missing-err");
            LoadIntOperand(path, Rax, OperationName(instruction));
            EmitMovMemFromReg(StrArgSlot, Rax);
            // attrs = GetFileAttributesW(path+16)
            LoadIntOperand(path, Rcx, OperationName(instruction));
            Emit(0x48, 0x83, 0xC1, 0x10);
            Emit(0x48, 0x83, 0xEC, 0x20);
            EmitBinderCall("GetFileAttributesW");
            Emit(0x48, 0x83, 0xC4, 0x20);
            Emit(0x83, 0xF8, 0xFF); // cmp eax, INVALID_FILE_ATTRIBUTES
            EmitJccLocal(0x4, missingLabel); // je missing
            Emit(0xA9); EmitInt32(0x10);     // test eax, FILE_ATTRIBUTE_DIRECTORY
            EmitJccLocal(0x5, dirLabel);     // jne dir
            EmitJmp(fileLabel);
            MarkLocalLabel(missingLabel);
            if (force) EmitJmp(successLabel);
            EmitJmp(missingErrLabel);
            MarkLocalLabel(fileLabel);
            LoadIntOperand(path, Rcx, OperationName(instruction));
            Emit(0x48, 0x83, 0xC1, 0x10);
            Emit(0x48, 0x83, 0xEC, 0x20);
            EmitBinderCall("DeleteFileW");
            Emit(0x48, 0x83, 0xC4, 0x20);
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0x4, perrLabel); // je perm-error
            EmitJmp(successLabel);
            MarkLocalLabel(dirLabel);
            if (!recursive)
            {
                LoadIntOperand(path, Rcx, OperationName(instruction));
                Emit(0x48, 0x83, 0xC1, 0x10);
                Emit(0x48, 0x83, 0xEC, 0x20);
                EmitBinderCall("RemoveDirectoryW");
                Emit(0x48, 0x83, 0xC4, 0x20);
                EmitRegReg(0x85, Rax, Rax);
                EmitJccLocal(0x4, errorLabel); // je error (ENOTEMPTY)
                EmitJmp(successLabel);
            }
            else
            {
                EmitFsRmRecursive(path);
                EmitJmp(successLabel);
            }
            MarkLocalLabel(perrLabel);
            // share the generic error block by jumping with EPERM via a
            // dedicated tail: fallthrough layout below keeps one error label
            // per code by emitting the EPERM block here and ENOENT/ENOTEMPTY
            // at errorLabel (selected by instruction flow).
            EmitFsErrorBlock(resultSlot, promiseMode, callbackMode, "EPERM", "EPERM: operation not permitted");
            EmitJmp(doneLabel);
            MarkLocalLabel(successLabel);
            EmitFsSuccessTail(resultSlot, promiseMode, callbackMode, hasData: false);
            EmitJmp(doneLabel);
            MarkLocalLabel(errorLabel);
            EmitFsErrorBlock(resultSlot, promiseMode, callbackMode, "ENOTEMPTY", "ENOTEMPTY: directory not empty");
            EmitJmp(doneLabel);
            MarkLocalLabel(missingErrLabel);
            EmitFsErrorBlock(resultSlot, promiseMode, callbackMode, "ENOENT", "ENOENT: no such file or directory");
            MarkLocalLabel(doneLabel);
        }

        /// <summary>Iterative recursive directory removal (TR-044): an explicit
        /// stack of directory string pointers in $arrNew (1024 entries);
        /// files are DeleteFile'd, directories pushed and RemoveDirectory'd
        /// after their contents. Best-effort: failures are ignored.</summary>
        private void EmitFsRmRecursive(IrOperand path)
        {
            int stackSlot = ArrNewSlot;
            int countSlot = StrNum2Slot;
            int findSlot = SlotOffset("$utf8Buf");
            int patternSlot = SlotOffset("$pathBase");
            int handleSlot = SlotOffset("$fsHandle");
            int lenSlot = ArrLenSlot;
            int fullSlot = ArrResSlot;
            int dirLenSlot = SlotOffset("$pathSegLen");
            string mainLoopLabel = NewLocalLabel("fs-rmw-loop");
            string emptyLabel = NewLocalLabel("fs-rmw-empty");
            string entryLoopLabel = NewLocalLabel("fs-rmw-entryloop");
            string entryItLabel = NewLocalLabel("fs-rmw-entryit");
            string entryNextLabel = NewLocalLabel("fs-rmw-entrynext");
            string afterEntriesLabel = NewLocalLabel("fs-rmw-after");
            string removeDirLabel = NewLocalLabel("fs-rmw-remove");
            string pushDirLabel = NewLocalLabel("fs-rmw-pushdir");
            string taggedLabel = NewLocalLabel("fs-rmw-tagged");
            string skipSelfLabel = NewLocalLabel("fs-rmw-skipself");
            string mainDirLabel = NewLocalLabel("fs-rmw-maindir");

            // stack: 1024 string pointers; push the root ($strArg holds it)
            EmitMovRegImm64(Rdx, 8192);
            EmitFsAllocScratch(stackSlot);
            EmitMovRegFromMem(Rax, stackSlot);
            EmitXor32(Rcx);
            EmitMovRegFromMem(Rdx, StrArgSlot);
            EmitMovMemIndexFromReg(Rax, Rcx, Rdx, 0);
            EmitMovRegImm64(Rax, 1);
            EmitMovMemFromReg(countSlot, Rax);
            // find data (1024) and pattern buffer ((rootLen+300)*2 + 8)
            EmitMovRegImm64(Rdx, 1024);
            EmitFsAllocScratch(findSlot);
            EmitMovRegFromMem(Rdx, StrArgSlot);
            EmitMovRegFromMemDisp(Rdx, Rdx, 0);
            Emit(0x48, 0x81, 0xC2); EmitInt32(300); // add rdx, 300
            Emit(0x48, 0xC1, 0xE2, 0x01);            // shl rdx, 1
            Emit(0x48, 0x83, 0xC2, 0x08);            // add rdx, 8
            EmitFsAllocScratch(patternSlot);

            MarkLocalLabel(mainLoopLabel);
            EmitMovRegFromMem(Rax, countSlot);
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0x4, emptyLabel); // je empty (stack drained)
            Emit(0x48, 0x83, 0xE8, 0x01);   // sub rax, 1
            EmitMovMemFromReg(countSlot, Rax);
            EmitRegReg(0x89, Rcx, Rax); // mov rcx, rax (popped index)
            EmitMovRegFromMem(Rax, stackSlot);
            EmitMovRegFromIndex(Rdx, Rax, Rcx, 0);
            EmitMovMemFromReg(StrArgSlot, Rdx); // dir = stack[--count]
            // Post-order marker: tagged entries (low bit) are removed now
            // that their children have been processed.
            Emit(0x48, 0xF7, 0xC2); EmitInt32(1); // test rdx, 1
            EmitJccLocal(0x5, taggedLabel);       // jne tagged
            EmitJmp(mainDirLabel);
            MarkLocalLabel(taggedLabel);
            Emit(0x48, 0x83, 0xE2, 0xFE);         // and rdx, -2 (clear tag)
            EmitMovMemFromReg(StrArgSlot, Rdx);
            EmitJmp(removeDirLabel);
            MarkLocalLabel(mainDirLabel);
            EmitMovRegFromMemDisp(Rax, Rdx, 0);
            EmitMovMemFromReg(dirLenSlot, Rax);
            // pattern = dir + "\\*" + nul
            EmitMovRegFromMem(Rsi, StrArgSlot);
            Emit(0x48, 0x83, 0xC6, 0x10);
            EmitMovRegFromMem(Rdi, patternSlot);
            EmitMovRegFromMem(Rcx, dirLenSlot);
            Emit(0x48, 0xC1, 0xE1, 0x01);
            Emit(0xF3, 0xA4); // rep movsb
            EmitMovRegFromMem(Rax, patternSlot);
            EmitMovRegFromMem(Rcx, dirLenSlot);
            Emit(0x48, 0xC1, 0xE1, 0x01);            // byte offset (rcx = dirLen*2)
            Emit(0x66, 0xC7, 0x04, 0x08, 0x5C, 0x00);        // mov word [rax+rcx], '\\'
            Emit(0x66, 0xC7, 0x44, 0x08, 0x02, 0x2A, 0x00);  // mov word [rax+rcx+2], '*'
            Emit(0x66, 0xC7, 0x44, 0x08, 0x04, 0x00, 0x00);  // mov word [rax+rcx+4], 0
            EmitFsFindFirst(patternSlot, findSlot, handleSlot);
            Emit(0x48, 0x83, 0xF8, 0xFF); // cmp rax, -1
            EmitJccLocal(0x4, removeDirLabel); // je removeDir (empty/unreadable)
            // Push this directory tagged (removed after its children), then
            // the entry loop pushes subdirectories on top of it.
            EmitMovRegFromMem(Rcx, countSlot);
            EmitMovRegImm64(Rdx, 1024);
            EmitRegReg(0x39, Rcx, Rdx);
            EmitJccLocal(0x3, skipSelfLabel); // jae skipSelf (stack full)
            EmitMovRegFromMem(Rax, stackSlot);
            EmitMovRegFromMem(Rcx, countSlot);
            EmitMovRegFromMem(Rdx, StrArgSlot);
            Emit(0x48, 0x83, 0xCA, 0x01); // or rdx, 1
            EmitMovMemIndexFromReg(Rax, Rcx, Rdx, 0);
            EmitIncSlot("$strNum2");
            MarkLocalLabel(skipSelfLabel);
            MarkLocalLabel(entryLoopLabel);
            EmitMovRegFromMem(Rdx, findSlot);
            EmitFsJumpIfRealName(entryItLabel, entryNextLabel);
            MarkLocalLabel(entryItLabel);
            // fullpath = dir + '\\' + name (alloc + copy) into $arrRes
            EmitMovRegFromMem(Rax, findSlot);
            Emit(0x48, 0x83, 0xC0, 0x2C); // add rax, 44 (cFileName)
            EmitFsWcsLen(lenSlot);
            EmitMovRegFromMem(Rax, dirLenSlot);
            Emit(0x48, 0x83, 0xC0, 0x01); // +1 ('\\')
            EmitMovRegFromMem(Rcx, lenSlot);
            EmitRegReg(0x01, Rax, Rcx);  // total chars in rax
            EmitMovMemFromReg(StrNumSlot, Rax); // totalLen scratch
            EmitMovRegFromMem(Rdx, StrNumSlot);
            EmitRegReg(0x01, Rdx, Rdx);
            Emit(0x48, 0x83, 0xC2, 0x12); // add rdx, 18
            EmitFsAllocScratch(fullSlot);
            EmitMovRegFromMem(Rax, fullSlot);
            EmitMovRegFromMem(Rcx, StrNumSlot);
            EmitMovMemDispFromReg(0, Rax, Rcx);
            EmitRegReg(0x01, Rcx, Rcx);
            EmitMovMemDispFromReg(8, Rax, Rcx);
            EmitMovRegFromMem(Rsi, StrArgSlot);
            Emit(0x48, 0x83, 0xC6, 0x10); // add rsi, 16
            EmitMovRegFromMem(Rdi, fullSlot);
            Emit(0x48, 0x83, 0xC7, 0x10); // add rdi, 16
            EmitMovRegFromMem(Rcx, dirLenSlot);
            Emit(0x48, 0xC1, 0xE1, 0x01);
            Emit(0xF3, 0xA4); // rep movsb (dir)
            EmitMovRegFromMem(Rax, fullSlot);
            Emit(0x48, 0x83, 0xC0, 0x10); // add rax, 16
            EmitMovRegFromMem(Rcx, dirLenSlot);
            Emit(0x48, 0xC1, 0xE1, 0x01);
            Emit(0x66, 0xC7, 0x04, 0x08, 0x5C, 0x00); // mov word [rax+rcx], '\\'
            EmitMovRegFromMem(Rdi, fullSlot);
            Emit(0x48, 0x83, 0xC7, 0x10);
            EmitMovRegFromMem(Rcx, dirLenSlot);
            Emit(0x48, 0x83, 0xC1, 0x01); // inc rcx
            Emit(0x48, 0xC1, 0xE1, 0x01); // shl rcx, 1
            EmitRegReg(0x01, Rdi, Rcx);
            EmitMovRegFromMem(Rsi, findSlot);
            Emit(0x48, 0x83, 0xC6, 0x2C); // add rsi, 44
            EmitMovRegFromMem(Rcx, lenSlot);
            Emit(0x48, 0xC1, 0xE1, 0x01);
            Emit(0xF3, 0xA4); // rep movsb (name)
            // attrs = GetFileAttributesW(full+16)
            EmitMovRegFromMem(Rcx, fullSlot);
            Emit(0x48, 0x83, 0xC1, 0x10);
            Emit(0x48, 0x83, 0xEC, 0x20);
            EmitBinderCall("GetFileAttributesW");
            Emit(0x48, 0x83, 0xC4, 0x20);
            Emit(0xA9); EmitInt32(0x10); // test eax, FILE_ATTRIBUTE_DIRECTORY
            EmitJccLocal(0x5, pushDirLabel); // jne pushDir
            // DeleteFileW(full+16)
            EmitMovRegFromMem(Rcx, fullSlot);
            Emit(0x48, 0x83, 0xC1, 0x10);
            Emit(0x48, 0x83, 0xEC, 0x20);
            EmitBinderCall("DeleteFileW");
            Emit(0x48, 0x83, 0xC4, 0x20);
            EmitJmp(entryNextLabel);
            MarkLocalLabel(pushDirLabel);
            EmitMovRegFromMem(Rcx, countSlot);
            EmitMovRegImm64(Rdx, 1024);
            EmitRegReg(0x39, Rcx, Rdx);
            EmitJccLocal(0x3, entryNextLabel); // jae entryNext (stack full: skip)
            EmitMovRegFromMem(Rax, stackSlot);
            EmitMovRegFromMem(Rcx, countSlot);
            EmitMovRegFromMem(Rdx, fullSlot);
            EmitMovMemIndexFromReg(Rax, Rcx, Rdx, 0);
            EmitIncSlot("$strNum2");
            MarkLocalLabel(entryNextLabel);
            EmitFsFindNext(handleSlot, findSlot);
            Emit(0x85, 0xC0); // test eax, eax
            EmitJccLocal(0x5, entryLoopLabel); // jne entryLoop
            EmitJmp(removeDirLabel);
            MarkLocalLabel(removeDirLabel);
            EmitFsFindClose(handleSlot);
            MarkLocalLabel(afterEntriesLabel);
            // RemoveDirectoryW(dir+16) (best effort)
            EmitMovRegFromMem(Rcx, StrArgSlot);
            Emit(0x48, 0x83, 0xC1, 0x10);
            Emit(0x48, 0x83, 0xEC, 0x20);
            EmitBinderCall("RemoveDirectoryW");
            Emit(0x48, 0x83, 0xC4, 0x20);
            EmitJmp(mainLoopLabel);
            MarkLocalLabel(emptyLabel);
            _ = path;
        }

        // ---------- read streams (TR-046) ----------
        // Stream objects are dyn objects ({path, _dataCb, _endCb, _errorCb,
        // _started, _ended, _errorObj}) with header[8] = StreamMagic.
        // .on('data', cb) pumps synchronously: the file is delivered in
        // bounded string chunks (32768 chars = Node's 64 KiB highWaterMark
        // in UTF-16 terms), then 'end' fires (immediately if registered
        // late); open failures deliver 'error' with an fs Error object.

        private const long StreamMagic = 0x53545245414D3101;
        private const long WriteStreamMagic = 0x5753545245414D01;
        // http objects (TR-054): header[8] magics for server/request/response.
        private const long HttpServerMagic = 0x4854545053525601;
        private const long HttpReqMagic = 0x4854545052455141;
        private const long HttpResMagic = 0x4854545052455331;
        private const long HttpClientReqMagic = 0x48545450434C5201;
        private const long HttpClientResMagic = 0x4854545043525301;

        private void EmitFsCreateReadStream(IrInstruction instruction)
        {
            if (instruction.Result is null || instruction.Arguments.Count != 1) throw Unsupported(instruction);
            int resultSlot = SlotOffset(instruction.Result);
            IrOperand path = RequireFsStringOperand(instruction, 0);
            LoadIntOperand(path, Rax, OperationName(instruction));
            EmitMovMemFromReg(StrArgSlot, Rax);
            EmitAllocRaw(0, StreamMagic, 32);
            EmitMovMemFromReg(resultSlot, Rax);
            EmitFsDynStore(resultSlot, "path", StrArgSlot);
            // Chunk mode: 1 = utf8 strings, 0/absent = Buffers (Node default).
            EmitMovRegImm64(Rax, instruction.Name == "bufsenc:utf8" ? 1 : 0);
            EmitMovMemFromReg(SlotOffset("$fsSize"), Rax);
            EmitFsDynStore(resultSlot, "_encMode", SlotOffset("$fsSize"));
        }

        /// <summary>fs.createWriteStream(path): buffered writable stream
        /// (P3.16), header[8] = WriteStreamMagic. Bytes accumulate in a
        /// grow-by-copy buffer (_buf/_len dyn props) and flush on end().</summary>
        private void EmitFsCreateWriteStream(IrInstruction instruction)
        {
            if (instruction.Result is null || instruction.Arguments.Count != 1) throw Unsupported(instruction);
            int resultSlot = SlotOffset(instruction.Result);
            IrOperand path = RequireFsStringOperand(instruction, 0);
            LoadIntOperand(path, Rax, OperationName(instruction));
            EmitMovMemFromReg(StrArgSlot, Rax);
            EmitAllocRaw(0, WriteStreamMagic, 32);
            EmitMovMemFromReg(resultSlot, Rax);
            EmitFsDynStore(resultSlot, "path", StrArgSlot);
            EmitXor32(Rax);
            EmitMovMemFromReg(SlotOffset("$fsSize"), Rax);
            EmitFsDynStore(resultSlot, "_len", SlotOffset("$fsSize"));
        }

        /// <summary>Append chunkSlot's bytes to the write stream in
        /// streamSlot (Buffer chunks raw; strings converted to UTF-8).</summary>
        private void EmitWriteStreamWriteCore(int streamSlot, int chunkSlot)
        {
            int srcPtrSlot = SlotOffset("$pathSeg");
            int srcLenSlot = SlotOffset("$fsSize");
            int oldLenSlot = SlotOffset("$strJ");
            int bufSlot = SlotOffset("$pathDst");
            int tmpSlot = SlotOffset("$arrTmp2");
            string isBufferLabel = NewLocalLabel("ws-write-buffer");
            string convertedLabel = NewLocalLabel("ws-write-converted");
            string doneLabel = NewLocalLabel("ws-write-done");
            // Buffer magic? -> raw bytes at +16 with length header[0].
            EmitMovRegFromMem(Rax, chunkSlot);
            EmitJumpIfNotHeapShaped(doneLabel);
            EmitMovRegFromMemDisp(Rcx, Rax, 8);
            EmitMovRegImm64(Rdx, BufferMagic);
            EmitRegReg(0x39, Rcx, Rdx);
            EmitJccLocal(0x4, isBufferLabel); // je buffer
            // String: convert to UTF-8 into $utf8Buf (scratch).
            {
                int utf8BufSlot = SlotOffset("$utf8Buf");
                EmitMovRegFromMem(Rax, chunkSlot);
                EmitMovRegFromMemDisp(Rdx, Rax, 0);      // char length
                EmitMovMemFromReg(srcLenSlot, Rdx);      // temp: char count
                EmitRegReg(0x01, Rdx, Rdx);
                EmitRegReg(0x01, Rdx, Rdx);
                Emit(0x48, 0x83, 0xC2, 0x04);            // capacity = len*4+4
                EmitXor32(Rcx);
                Emit(0x41, 0xB8); EmitInt32(0x3000);
                Emit(0x41, 0xB9); EmitInt32(0x40);
                EmitCallVirtualAllocRaw();
                EmitMovMemFromReg(utf8BufSlot, Rax);
                EmitMovRegImm64(Rcx, 65001);
                EmitXor32(Rdx);
                EmitMovRegFromMem(R8, chunkSlot);
                EmitMovRegFromMemDisp(R9, R8, 0);
                Emit(0x49, 0x83, 0xC0, 0x10);            // add r8, 16
                EmitMovRegFromMem(Rax, utf8BufSlot);
                EmitMovRegFromMem(R10, srcLenSlot);
                EmitRegReg(0x01, R10, R10);
                EmitRegReg(0x01, R10, R10);
                Emit(0x49, 0x83, 0xC2, 0x04);            // capacity
                EmitSubRsp(80);
                EmitMovMemFromReg(32, Rax);
                EmitMovMemFromReg(40, R10);
                EmitXor32(Rax);
                EmitMovMemFromReg(48, Rax);
                EmitMovMemFromReg(56, Rax);
                EmitBinderCall("WideCharToMultiByte");
                EmitAddRsp(80);
                EmitMovMemFromReg(srcLenSlot, Rax);      // byte length
                EmitMovRegFromMem(Rax, utf8BufSlot);
                EmitMovMemFromReg(srcPtrSlot, Rax);
                EmitJmp(convertedLabel);
            }
            MarkLocalLabel(isBufferLabel);
            EmitMovRegFromMem(Rax, chunkSlot);
            EmitMovRegFromMemDisp(Rcx, Rax, 0);          // byte length
            EmitMovMemFromReg(srcLenSlot, Rcx);
            Emit(0x48, 0x83, 0xC0, 0x10);                // add rax, 16 (payload)
            EmitMovMemFromReg(srcPtrSlot, Rax);
            MarkLocalLabel(convertedLabel);
            // Append: newBuf = alloc(oldLen + srcLen + 16); copy old, copy new.
            EmitStreamLoadProp(streamSlot, "_len", oldLenSlot);
            EmitStreamLoadProp(streamSlot, "_buf", bufSlot);
            EmitMovRegFromMem(Rdx, oldLenSlot);
            EmitMovRegFromMem(Rcx, srcLenSlot);
            EmitRegReg(0x01, Rdx, Rcx);                  // rdx = total
            EmitMovMemFromReg(tmpSlot, Rdx);
            Emit(0x48, 0x83, 0xC2, 0x10);                // add rdx, 16
            EmitXor32(Rcx);
            Emit(0x41, 0xB8); EmitInt32(0x3000);
            Emit(0x41, 0xB9); EmitInt32(0x40);
            EmitCallVirtualAllocRaw();
            int newBufSlot = SlotOffset("$pathBase");    // staging (unused by pump)
            EmitMovMemFromReg(newBufSlot, Rax);
            string skipOldLabel = NewLocalLabel("ws-write-skipold");
            EmitMovRegFromMem(Rax, oldLenSlot);
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0x4, skipOldLabel);             // je skipold
            EmitMovRegFromMem(Rsi, bufSlot);
            EmitMovRegFromMem(Rdi, newBufSlot);
            EmitMovRegFromMem(Rcx, oldLenSlot);
            Emit(0xFC);                                  // cld
            Emit(0xF3, 0xA4);                            // rep movsb
            MarkLocalLabel(skipOldLabel);
            EmitMovRegFromMem(Rsi, srcPtrSlot);
            EmitMovRegFromMem(Rdi, newBufSlot);
            EmitMovRegFromMem(Rdx, oldLenSlot);
            Emit(0x48, 0x01, 0xD7);                      // add rdi, rdx
            EmitMovRegFromMem(Rcx, srcLenSlot);
            Emit(0xFC);                                  // cld
            Emit(0xF3, 0xA4);                            // rep movsb
            EmitFsDynStore(streamSlot, "_buf", newBufSlot);
            EmitFsDynStore(streamSlot, "_len", tmpSlot);
            MarkLocalLabel(doneLabel);
        }

        /// <summary>Flush the write stream in streamSlot to its path and
        /// mark it ended (idempotent). Best-effort like the rm walker.</summary>
        private void EmitWriteStreamEndCore(int streamSlot)
        {
            int tmpSlot = ArrTmp2Slot;
            string endDoneLabel = NewLocalLabel("ws-end-done");
            string skipWriteLabel = NewLocalLabel("ws-end-skipwrite");
            EmitStreamLoadProp(streamSlot, "_ended", tmpSlot);
            EmitMovRegFromMem(Rax, tmpSlot);
            EmitRegReg(0x85, Rax, Rax);
            EmitJccNotEqual(endDoneLabel);
            EmitMovRegImm64(Rax, 1);
            EmitMovMemFromReg(tmpSlot, Rax);
            EmitFsDynStore(streamSlot, "_ended", tmpSlot);
            EmitStreamLoadProp(streamSlot, "path", StrArgSlot);
            EmitStreamLoadProp(streamSlot, "_buf", SlotOffset("$pathDst"));
            EmitStreamLoadProp(streamSlot, "_len", SlotOffset("$fsSize"));
            int handleSlot = SlotOffset("$fsHandle");
            EmitCreateFileWCall(IrOperand.Variable("$strArg"), unchecked((long)0x40000000), shareMode: 0, disposition: 2);
            Emit(0x48, 0x83, 0xF8, 0xFF); // cmp rax, -1
            EmitJccEqualLocal(endDoneLabel);
            EmitMovMemFromReg(handleSlot, Rax);
            EmitMovRegFromMem(Rax, SlotOffset("$fsSize"));
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0x4, skipWriteLabel); // je skip (nothing buffered)
            EmitMovRegFromMem(Rcx, handleSlot);
            EmitMovRegFromMem(Rdx, SlotOffset("$pathDst"));
            EmitMovRegFromMem(R8, SlotOffset("$fsSize"));
            EmitLeaRegRspDisp(R9, SlotOffset("$utf8Len"));
            EmitSubRsp(48);
            EmitXor32(Rax);
            EmitMovMemFromReg(32, Rax);
            EmitBinderCall("WriteFile");
            EmitAddRsp(48);
            MarkLocalLabel(skipWriteLabel);
            EmitCloseFsHandle(handleSlot);
            MarkLocalLabel(endDoneLabel);
        }

        private void EmitWriteStreamWrite(IrInstruction instruction, IrOperand objOperand)
        {
            int streamSlot = ArrObjSlot;
            int chunkSlot = ArrElemSlot;
            LoadIntOperand(objOperand, Rax, OperationName(instruction));
            EmitMovMemFromReg(streamSlot, Rax);
            if (instruction.Arguments.Count > 0)
                LoadIntOperand(instruction.Arguments[0].Operand, Rax, OperationName(instruction));
            else
                EmitXor32(Rax);
            EmitMovMemFromReg(chunkSlot, Rax);
            EmitWriteStreamWriteCore(streamSlot, chunkSlot);
            if (instruction.Result is not null)
            {
                EmitMovRegImm64(Rax, 1);
                EmitMovMemFromReg(SlotOffset(instruction.Result), Rax);
            }
        }

        private void EmitWriteStreamEnd(IrInstruction instruction, IrOperand objOperand)
        {
            int streamSlot = ArrObjSlot;
            LoadIntOperand(objOperand, Rax, OperationName(instruction));
            EmitMovMemFromReg(streamSlot, Rax);
            EmitWriteStreamEndCore(streamSlot);
            if (instruction.Result is not null)
            {
                EmitMovRegFromMem(Rax, streamSlot);
                EmitMovMemFromReg(SlotOffset(instruction.Result), Rax);
            }
        }

        /// <summary>Load a dyn property of a stream object into valueSlot
        /// (0 when absent).</summary>
        private void EmitStreamLoadProp(int objSlot, string key, int valueSlot)
        {
            string missLabel = NewLocalLabel("stream-prop-miss");
            string doneLabel = NewLocalLabel("stream-prop-done");
            EmitMovRegFromMem(Rax, objSlot);
            EmitMovMemFromReg(DynObjSlot, Rax);
            EmitLeaString(Rax, internStringBlob(key));
            EmitMovMemFromReg(DynKeySlot, Rax);
            EmitDynFindChain(mayBeString: false);
            EmitMovRegFromMem(Rax, DynNodeSlot);
            EmitRegReg(0x85, Rax, Rax);
            EmitJccEqualLocal(missLabel);
            EmitMovRegFromMemDisp(Rcx, Rax, 24);
            EmitMovMemFromReg(valueSlot, Rcx);
            EmitJmp(doneLabel);
            MarkLocalLabel(missLabel);
            EmitXor32(Rax);
            EmitMovMemFromReg(valueSlot, Rax);
            MarkLocalLabel(doneLabel);
        }

        /// <summary>Invoke the closure in cbSlot with the value in argSlot
        /// (no-op when cbSlot is 0).</summary>
        private void EmitStreamInvokeCb(int cbSlot, int argSlot)
        {
            string skipLabel = NewLocalLabel("stream-cb-skip");
            EmitMovRegFromMem(Rax, cbSlot);
            EmitRegReg(0x85, Rax, Rax);
            EmitJccEqualLocal(skipLabel);
            EmitMovRegFromMem(Rcx, argSlot);
            EmitMovRegFromMemDisp(R10, Rax, 24);
            EmitMovRegFromMemDisp(Rax, Rax, 16);
            EmitSubRsp(32);
            Emit(0xFF, 0xD0); // call rax
            EmitAddRsp(32);
            MarkLocalLabel(skipLabel);
        }

        private void EmitStreamEventChars(string expected, string badLabel)
        {
            for (int i = 0; i < expected.Length; i++)
            {
                EmitMovRegFromMem(Rax, StrArgSlot);
                EmitMovRegImm64(Rcx, i);
                EmitLoadCharWord(Rdx, Rax, Rcx);
                Emit(0x66, 0x83, 0xFA, (byte)expected[i]); // cmp dx, ch
                EmitJccLocal(0x5, badLabel);               // jne bad
            }
        }

        private void EmitStreamOn(IrInstruction instruction, IrOperand obj)
        {
            if (instruction.Result is null || instruction.Arguments.Count != 2) throw Unsupported(instruction);
            int resultSlot = SlotOffset(instruction.Result);
            int streamSlot = ArrObjSlot;
            int cbSlot = ArrTmpSlot;
            int tmpSlot = ArrTmp2Slot;
            int chunkSlot = ArrResSlot;
            string checkDataLabel = NewLocalLabel("stream-ev-data-check");
            string checkEndLabel = NewLocalLabel("stream-ev-end-check");
            string checkErrorLabel = NewLocalLabel("stream-ev-error-check");
            string dataLabel = NewLocalLabel("stream-on-data");
            string endLabel = NewLocalLabel("stream-on-end");
            string errorLabel = NewLocalLabel("stream-on-error");
            string finishLabel = NewLocalLabel("stream-on-finish");

            LoadIntOperand(obj, Rax, OperationName(instruction));
            EmitMovMemFromReg(streamSlot, Rax);
            LoadIntOperand(instruction.Arguments[0].Operand, Rax, OperationName(instruction));
            EmitMovMemFromReg(StrArgSlot, Rax); // event string
            LoadIntOperand(instruction.Arguments[1].Operand, Rax, OperationName(instruction));
            EmitMovMemFromReg(cbSlot, Rax);
            // classify event by length, then characters
            EmitMovRegFromMem(Rax, StrArgSlot);
            EmitMovRegFromMemDisp(Rcx, Rax, 0);
            EmitMovRegImm64(Rdx, 4);
            EmitRegReg(0x39, Rcx, Rdx);
            EmitJccEqualLocal(checkDataLabel);
            EmitMovRegImm64(Rdx, 3);
            EmitRegReg(0x39, Rcx, Rdx);
            EmitJccEqualLocal(checkEndLabel);
            EmitMovRegImm64(Rdx, 5);
            EmitRegReg(0x39, Rcx, Rdx);
            EmitJccEqualLocal(checkErrorLabel);
            EmitJmp(finishLabel);
            MarkLocalLabel(checkDataLabel);
            EmitStreamEventChars("data", finishLabel);
            EmitJmp(dataLabel);
            MarkLocalLabel(checkEndLabel);
            EmitStreamEventChars("end", finishLabel);
            EmitJmp(endLabel);
            MarkLocalLabel(checkErrorLabel);
            EmitStreamEventChars("error", finishLabel);
            EmitJmp(errorLabel);

            MarkLocalLabel(dataLabel);
            EmitFsDynStore(streamSlot, "_dataCb", cbSlot);
            EmitStreamPump(streamSlot, StreamSinkKind.DataCallback, destSlot: 0, finishLabel);

            MarkLocalLabel(endLabel);
            EmitFsDynStore(streamSlot, "_endCb", cbSlot);
            EmitStreamLoadProp(streamSlot, "_ended", tmpSlot);
            EmitMovRegFromMem(Rax, tmpSlot);
            EmitRegReg(0x85, Rax, Rax);
            EmitJccEqualLocal(finishLabel);
            EmitXor32(Rax);
            EmitMovMemFromReg(tmpSlot, Rax); // undefined arg
            EmitStreamInvokeCb(cbSlot, tmpSlot);
            EmitJmp(finishLabel);

            MarkLocalLabel(errorLabel);
            EmitFsDynStore(streamSlot, "_errorCb", cbSlot);
            EmitStreamLoadProp(streamSlot, "_errorObj", tmpSlot);
            EmitMovRegFromMem(Rax, tmpSlot);
            EmitRegReg(0x85, Rax, Rax);
            EmitJccEqualLocal(finishLabel);
            EmitStreamInvokeCb(cbSlot, tmpSlot);

            MarkLocalLabel(finishLabel);
            EmitMovRegFromMem(Rax, streamSlot);
            EmitMovMemFromReg(resultSlot, Rax);
        }

        /// <summary>Object.keys(obj): own enumerable keys as a string array â€”
        /// statically-known fixed fields first, then dynamic-map entries in
        /// insertion order. Non-objects yield an empty array
        /// (residual cleanup; also backs for-in desugaring).</summary>
        private enum StreamSinkKind { DataCallback, Stdout, Stderr, GenericDest }

        /// <summary>Shared read-stream pump (P3.11): reads the whole file,
        /// then delivers bounded chunks to the sink — 'data' callbacks,
        /// stdio handles, or a pipe destination's write method. Utf8 mode
        /// slices the converted string (32768 chars); default mode slices
        /// raw bytes into 64 KiB Buffers (Node semantics).</summary>
        private void EmitStreamPump(int streamSlot, StreamSinkKind sink, int destSlot, string finishLabel)
        {
            int tmpSlot = ArrTmp2Slot;
            int cbSlot = ArrTmpSlot;
            int chunkSlot = ArrResSlot;
            string pumpErrorLabel = NewLocalLabel("stream-pump-error");
            string stringPumpLabel = NewLocalLabel("stream-pump-string");
            string bufferPumpLabel = NewLocalLabel("stream-pump-buffer");
            string endHandlingLabel = NewLocalLabel("stream-pump-end");

            void EmitChunkSink(int pieceSlot, bool isBuffer)
            {
                switch (sink)
                {
                    case StreamSinkKind.DataCallback:
                        EmitStreamInvokeCb(cbSlot, pieceSlot);
                        break;
                    case StreamSinkKind.Stdout:
                    case StreamSinkKind.Stderr:
                        if (isBuffer)
                        {
                            int handleSlot = SlotOffset("$fsHandle");
                            int writtenSlot = SlotOffset("$utf8Len");
                            EmitMovRegImm64(Rcx, sink == StreamSinkKind.Stderr ? -12 : -11);
                            Emit(0x48, 0x83, 0xEC, 0x20);
                            EmitBinderCall("GetStdHandle");
                            Emit(0x48, 0x83, 0xC4, 0x20);
                            EmitMovMemFromReg(handleSlot, Rax);
                            EmitMovRegFromMem(Rcx, handleSlot);
                            EmitMovRegFromMem(Rdx, pieceSlot);
                            Emit(0x48, 0x83, 0xC2, 0x10); // add rdx, 16
                            EmitMovRegFromMem(R8, pieceSlot);
                            EmitMovRegFromMemDisp(R8, R8, 0); // byte length
                            EmitLeaRegRspDisp(R9, writtenSlot);
                            EmitSubRsp(48);
                            EmitXor32(Rax);
                            EmitMovMemFromReg(32, Rax);
                            EmitBinderCall("WriteFile");
                            EmitAddRsp(48);
                        }
                        else
                        {
                            EmitWriteStderrUtf16(pieceSlot, sink == StreamSinkKind.Stderr ? -12 : -11);
                        }
                        break;
                    case StreamSinkKind.GenericDest:
                        EmitStreamInvokeDestMethod(destSlot, "write", pieceSlot);
                        break;
                }
            }

            EmitStreamLoadProp(streamSlot, "_ended", tmpSlot);
            EmitMovRegFromMem(Rax, tmpSlot);
            EmitRegReg(0x85, Rax, Rax);
            EmitJccNotEqual(finishLabel);
            EmitStreamLoadProp(streamSlot, "_started", tmpSlot);
            EmitMovRegFromMem(Rax, tmpSlot);
            EmitRegReg(0x85, Rax, Rax);
            EmitJccNotEqual(finishLabel);
            EmitMovRegImm64(Rax, 1);
            EmitMovMemFromReg(tmpSlot, Rax);
            EmitFsDynStore(streamSlot, "_started", tmpSlot);
            EmitStreamLoadProp(streamSlot, "path", StrArgSlot);
            {
                int handleSlot = SlotOffset("$fsHandle");
                int sizeSlot = SlotOffset("$fsSize");
                int bufSlot = SlotOffset("$utf8Buf");
                int writtenSlot = SlotOffset("$utf8Len");
                EmitCreateFileWCall(IrOperand.Variable("$strArg"), unchecked((long)0x80000000), shareMode: 1, disposition: 3);
                Emit(0x48, 0x83, 0xF8, 0xFF); // cmp rax, -1
                EmitJccEqualLocal(pumpErrorLabel);
                EmitMovMemFromReg(handleSlot, Rax);
                EmitMovRegFromMem(Rcx, handleSlot);
                EmitLeaRegRspDisp(Rdx, sizeSlot);
                Emit(0x48, 0x83, 0xEC, 0x20);
                EmitBinderCall("GetFileSizeEx");
                Emit(0x48, 0x83, 0xC4, 0x20);
                EmitMovRegFromMem(Rdx, sizeSlot);
                Emit(0x48, 0x83, 0xC2, 0x02); // add rdx, 2
                EmitXor32(Rcx);
                Emit(0x41, 0xB8); EmitInt32(0x3000);
                Emit(0x41, 0xB9); EmitInt32(0x40);
                EmitCallVirtualAllocRaw();
                EmitMovMemFromReg(bufSlot, Rax);
                EmitMovRegFromMem(Rcx, handleSlot);
                EmitMovRegFromMem(Rdx, bufSlot);
                EmitMovRegFromMem(R8, sizeSlot);
                EmitLeaRegRspDisp(R9, writtenSlot);
                EmitSubRsp(48);
                EmitXor32(Rax);
                EmitMovMemFromReg(32, Rax);
                EmitBinderCall("ReadFile");
                EmitAddRsp(48);
                EmitCloseFsHandle(handleSlot);
            }
            // Mode branch: _encMode 1 = utf8 string chunks, else Buffers.
            EmitStreamLoadProp(streamSlot, "_encMode", tmpSlot);
            EmitMovRegFromMem(Rax, tmpSlot);
            EmitRegReg(0x85, Rax, Rax);
            EmitJccNotEqual(stringPumpLabel);
            EmitJmp(bufferPumpLabel);
            MarkLocalLabel(stringPumpLabel);
            {
                int sizeSlot = SlotOffset("$fsSize");
                int bufSlot = SlotOffset("$utf8Buf");
                EmitMovRegFromMem(Rdx, sizeSlot);
                EmitRegReg(0x01, Rdx, Rdx);
                Emit(0x48, 0x83, 0xC2, 0x12); // add rdx, 18
                EmitXor32(Rcx);
                Emit(0x41, 0xB8); EmitInt32(0x3000);
                Emit(0x41, 0xB9); EmitInt32(0x40);
                EmitCallVirtualAllocRaw();
                EmitMovMemFromReg(chunkSlot, Rax);
                EmitMovRegImm64(Rcx, 65001);
                EmitXor32(Rdx);
                EmitMovRegFromMem(R8, bufSlot);
                EmitMovRegFromMem(R9, sizeSlot);
                EmitMovRegFromMem(Rax, chunkSlot);
                Emit(0x48, 0x83, 0xC0, 0x10); // add rax, 16
                EmitMovRegFromMem(R10, sizeSlot);
                EmitSubRsp(48);
                EmitMovMemFromReg(32, Rax);
                EmitMovMemFromReg(40, R10);
                EmitBinderCall("MultiByteToWideChar");
                EmitAddRsp(48);
                Emit(0x89, 0xC0);             // mov eax, eax (char count)
                EmitRegReg(0x89, Rdx, Rax);   // rdx = chars
                EmitMovRegFromMem(Rax, chunkSlot);
                EmitMovMemDispFromReg(0, Rax, Rdx);
                EmitRegReg(0x01, Rdx, Rdx);
                EmitMovMemDispFromReg(8, Rax, Rdx);
            }
            if (sink == StreamSinkKind.DataCallback)
                EmitStreamLoadProp(streamSlot, "_dataCb", cbSlot);
            {
                int pieceSlot = SlotOffset("$allElem");
                int indexSlot = SlotOffset("$strNum");
                int lenSlot = SlotOffset("$strNum2");
                string loopLabel = NewLocalLabel("stream-chunk-loop");
                string lenOkLabel = NewLocalLabel("stream-chunk-len-ok");
                string chunkDoneLabel = NewLocalLabel("stream-chunk-done");
                EmitXor32(Rax);
                EmitMovMemFromReg(indexSlot, Rax);
                MarkLocalLabel(loopLabel);
                EmitMovRegFromMem(Rax, chunkSlot);
                EmitMovRegFromMemDisp(Rcx, Rax, 0);      // total chars
                EmitMovRegFromMem(Rdx, indexSlot);
                EmitRegReg(0x39, Rdx, Rcx);              // cmp idx, total
                EmitJccLocal(0x3, chunkDoneLabel);       // jae done
                EmitRegReg(0x89, Rax, Rcx);              // rax = total
                Emit(0x48, 0x29, 0xD0);                  // sub rax, rdx (remaining)
                EmitMovRegImm64(Rcx, 32768);
                EmitRegReg(0x39, Rax, Rcx);              // cmp remaining, 32768
                EmitJccLocal(0x6, lenOkLabel);           // jbe lenOk
                EmitRegReg(0x89, Rax, Rcx);              // rax = 32768
                MarkLocalLabel(lenOkLabel);
                EmitMovMemFromReg(lenSlot, Rax);
                EmitRegReg(0x01, Rax, Rax);              // byte length
                Emit(0x48, 0x83, 0xC0, 0x12);            // add rax, 18
                EmitRegReg(0x89, Rdx, Rax);              // rdx = size
                EmitXor32(Rcx);
                Emit(0x41, 0xB8); EmitInt32(0x3000);     // r8d = MEM_COMMIT|MEM_RESERVE
                Emit(0x41, 0xB9); EmitInt32(0x40);       // r9d = PAGE_READWRITE
                EmitCallVirtualAllocRaw();
                EmitMovMemFromReg(pieceSlot, Rax);
                EmitMovRegFromMem(Rdx, lenSlot);
                EmitMovMemDispFromReg(0, Rax, Rdx);      // chars
                EmitRegReg(0x01, Rdx, Rdx);
                EmitMovMemDispFromReg(8, Rax, Rdx);      // bytes
                {
                    int copySlot = SlotOffset("$strJ");
                    string copyLoopLabel = NewLocalLabel("stream-chunk-copy-loop");
                    string copyDoneLabel = NewLocalLabel("stream-chunk-copy-done");
                    EmitXor32(Rax);
                    EmitMovMemFromReg(copySlot, Rax);
                    MarkLocalLabel(copyLoopLabel);
                    EmitMovRegFromMem(Rax, copySlot);
                    EmitMovRegFromMem(Rcx, lenSlot);
                    EmitRegReg(0x39, Rax, Rcx);          // cmp j, len
                    EmitJccLocal(0x3, copyDoneLabel);    // jae done
                    EmitMovRegFromMem(Rcx, indexSlot);
                    EmitRegReg(0x01, Rcx, Rax);          // rcx = idx + j
                    EmitMovRegFromMem(Rax, chunkSlot);
                    EmitLoadCharWord(Rdx, Rax, Rcx);     // dx = chunk[idx+j]
                    EmitMovRegFromMem(Rax, pieceSlot);
                    EmitMovRegFromMem(Rcx, copySlot);
                    EmitStoreCharWord(Rdx, Rax, Rcx);    // piece[j] = dx
                    EmitIncSlot("$strJ");
                    EmitJmp(copyLoopLabel);
                    MarkLocalLabel(copyDoneLabel);
                }
                EmitChunkSink(pieceSlot, isBuffer: false);
                EmitMovRegFromMem(Rax, indexSlot);
                EmitMovRegFromMem(Rcx, lenSlot);
                EmitRegReg(0x01, Rax, Rcx);
                EmitMovMemFromReg(indexSlot, Rax);
                EmitJmp(loopLabel);
                MarkLocalLabel(chunkDoneLabel);
            }
            EmitJmp(endHandlingLabel);
            MarkLocalLabel(bufferPumpLabel);
            if (sink == StreamSinkKind.DataCallback)
                EmitStreamLoadProp(streamSlot, "_dataCb", cbSlot);
            {
                int pieceSlot = SlotOffset("$allElem");
                int indexSlot = SlotOffset("$strNum");
                int lenSlot = SlotOffset("$strNum2");
                int sizeSlot = SlotOffset("$fsSize");
                int bufSlot = SlotOffset("$utf8Buf");
                string loopLabel = NewLocalLabel("stream-buf-loop");
                string lenOkLabel = NewLocalLabel("stream-buf-len-ok");
                string chunkDoneLabel = NewLocalLabel("stream-buf-done");
                EmitXor32(Rax);
                EmitMovMemFromReg(indexSlot, Rax);
                MarkLocalLabel(loopLabel);
                EmitMovRegFromMem(Rdx, indexSlot);
                EmitMovRegFromMem(Rcx, sizeSlot);
                EmitRegReg(0x39, Rdx, Rcx);              // cmp offset, total bytes
                EmitJccLocal(0x3, chunkDoneLabel);       // jae done
                EmitRegReg(0x89, Rax, Rcx);              // rax = total
                Emit(0x48, 0x29, 0xD0);                  // sub rax, rdx (remaining)
                EmitMovRegImm64(Rcx, 65536);
                EmitRegReg(0x39, Rax, Rcx);              // cmp remaining, 65536
                EmitJccLocal(0x6, lenOkLabel);           // jbe lenOk
                EmitRegReg(0x89, Rax, Rcx);              // rax = 65536
                MarkLocalLabel(lenOkLabel);
                EmitMovMemFromReg(lenSlot, Rax);
                EmitAllocBufferSized(lenSlot, pieceSlot);
                EmitMovRegFromMem(Rsi, bufSlot);
                EmitMovRegFromMem(Rdx, indexSlot);
                Emit(0x48, 0x01, 0xD6);                  // add rsi, rdx
                EmitMovRegFromMem(Rdi, pieceSlot);
                Emit(0x48, 0x83, 0xC7, 0x10);            // add rdi, 16
                EmitMovRegFromMem(Rcx, lenSlot);
                Emit(0xFC);                              // cld
                Emit(0xF3, 0xA4);                        // rep movsb
                EmitChunkSink(pieceSlot, isBuffer: true);
                EmitMovRegFromMem(Rax, indexSlot);
                EmitMovRegFromMem(Rcx, lenSlot);
                EmitRegReg(0x01, Rax, Rcx);
                EmitMovMemFromReg(indexSlot, Rax);
                EmitJmp(loopLabel);
                MarkLocalLabel(chunkDoneLabel);
            }
            MarkLocalLabel(endHandlingLabel);
            EmitMovRegImm64(Rax, 1);
            EmitMovMemFromReg(tmpSlot, Rax);
            EmitFsDynStore(streamSlot, "_ended", tmpSlot);
            if (sink == StreamSinkKind.DataCallback)
            {
                EmitStreamLoadProp(streamSlot, "_endCb", cbSlot);
                EmitXor32(Rax);
                EmitMovMemFromReg(tmpSlot, Rax); // undefined arg
                EmitStreamInvokeCb(cbSlot, tmpSlot);
            }
            else if (sink == StreamSinkKind.GenericDest)
            {
                EmitStreamInvokeDestMethod(destSlot, "end", argSlot: -1);
            }
            EmitJmp(finishLabel);

            MarkLocalLabel(pumpErrorLabel);
            EmitFsErrorObject("ENOENT", "ENOENT: no such file or directory");
            EmitMovRegFromMem(Rax, SlotOffset("$fsErr"));
            EmitMovMemFromReg(tmpSlot, Rax);
            EmitFsDynStore(streamSlot, "_errorObj", tmpSlot);
            if (sink == StreamSinkKind.DataCallback)
            {
                EmitStreamLoadProp(streamSlot, "_errorCb", cbSlot);
                EmitMovRegFromMem(Rax, SlotOffset("$fsErr"));
                EmitMovMemFromReg(tmpSlot, Rax);
                EmitStreamInvokeCb(cbSlot, tmpSlot);
            }
            EmitJmp(finishLabel);
        }

        /// <summary>Invoke dest[method](arg) for pipe destinations (no-op
        /// when the method is missing). argSlot &lt; 0 passes no argument.</summary>
        private void EmitStreamInvokeDestMethod(int destSlot, string methodName, int argSlot)
        {
            // Write-stream destinations (P3.16): magic-checked shortcut.
            if (methodName is "write" or "end")
            {
                string notWriteLabel = NewLocalLabel("stream-dest-notwrite");
                string wsDoneLabel = NewLocalLabel("stream-dest-wsdone");
                EmitMovRegFromMem(Rax, destSlot);
                EmitJumpIfNotHeapShaped(notWriteLabel);
                EmitMovRegFromMemDisp(Rcx, Rax, 8);
                EmitMovRegImm64(Rdx, WriteStreamMagic);
                EmitRegReg(0x39, Rcx, Rdx);
                EmitJccLocal(0x5, notWriteLabel); // jne notWrite
                if (methodName == "write")
                    EmitWriteStreamWriteCore(destSlot, argSlot);
                else
                    EmitWriteStreamEndCore(destSlot);
                EmitJmp(wsDoneLabel);
                MarkLocalLabel(notWriteLabel);
                EmitStreamInvokeDestMethodCore(destSlot, methodName, argSlot);
                MarkLocalLabel(wsDoneLabel);
                return;
            }
            EmitStreamInvokeDestMethodCore(destSlot, methodName, argSlot);
        }

        private void EmitStreamInvokeDestMethodCore(int destSlot, string methodName, int argSlot)
        {
            string skipLabel = NewLocalLabel("stream-dest-skip");
            string legacyLabel = NewLocalLabel("stream-dest-legacy");
            string readyLabel = NewLocalLabel("stream-dest-ready");
            EmitMovRegFromMem(Rax, destSlot);
            EmitMovMemFromReg(DynObjSlot, Rax);
            EmitLeaString(Rax, internStringBlob(methodName));
            EmitMovMemFromReg(DynKeySlot, Rax);
            EmitDynFindChain(mayBeString: false);
            EmitMovRegFromMem(Rax, DynNodeSlot);
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0x4, skipLabel);              // je skip (no such method)
            EmitMovRegFromMemDisp(Rax, Rax, 24);       // value
            EmitJumpIfNotHeapShaped(skipLabel);
            EmitMovMemFromReg(ArrTmpSlot, Rax);        // park value
            EmitMovRegFromMemDisp(Rcx, Rax, 0);
            EmitMovRegImm64(Rdx, 2);
            EmitRegReg(0x39, Rcx, Rdx);
            EmitJccLocal(0x5, legacyLabel);            // jne legacy (raw code)
            EmitMovRegFromMemDisp(Rcx, Rax, 8);
            EmitRegReg(0x39, Rcx, Rdx);
            EmitJccLocal(0x5, legacyLabel);
            EmitMovRegFromMemDisp(R10, Rax, 24);       // closure env
            EmitMovRegFromMemDisp(Rax, Rax, 16);       // closure code
            EmitJmp(readyLabel);
            MarkLocalLabel(legacyLabel);
            if (_slotOffsets.TryGetValue("$envSelf", out int destEnvOff))
                EmitMovRegFromMem(R10, destEnvOff);
            EmitMovRegFromMem(Rax, ArrTmpSlot);
            MarkLocalLabel(readyLabel);
            // Method-vs-plain dispatch (P3.11): $this-first callees get the
            // destination in rcx and the chunk in rdx; plain functions and
            // arrows get the chunk in rcx.
            EmitMovMemFromReg(ArrTmpSlot, Rax);
            string destThisLabel = NewLocalLabel("stream-dest-this");
            string destCallLabel = NewLocalLabel("stream-dest-call");
            var thisNames = signatureByFunction
                .Where(kv => kv.Value.ExpectsThisParam)
                .Select(kv => kv.Key)
                .ToList();
            EmitJumpIfCallableInGroup(thisNames, destThisLabel);
            if (argSlot >= 0) EmitMovRegFromMem(Rcx, argSlot);
            else EmitXor32(Rcx);
            EmitJmp(destCallLabel);
            MarkLocalLabel(destThisLabel);
            EmitMovRegFromMem(Rcx, destSlot);
            if (argSlot >= 0) EmitMovRegFromMem(Rdx, argSlot);
            MarkLocalLabel(destCallLabel);
            EmitMovRegFromMem(Rax, ArrTmpSlot);
            EmitSubRsp(32);
            Emit(0xFF, 0xD0); // call rax
            EmitAddRsp(32);
            MarkLocalLabel(skipLabel);
        }

        /// <summary>stream.pipe(process.stdout/stderr) specials (P3.11).</summary>
        private void EmitStreamPipeStd(IrInstruction instruction, bool stderr)
        {
            if (instruction.Result is null || instruction.Arguments.Count != 1) throw Unsupported(instruction);
            int resultSlot = SlotOffset(instruction.Result);
            int streamSlot = ArrObjSlot;
            string pipeDoneLabel = NewLocalLabel("stream-pipe-std-done");
            LoadIntOperand(instruction.Arguments[0].Operand, Rax, OperationName(instruction));
            EmitMovMemFromReg(streamSlot, Rax);
            EmitStreamPump(streamSlot, stderr ? StreamSinkKind.Stderr : StreamSinkKind.Stdout, destSlot: 0, pipeDoneLabel);
            MarkLocalLabel(pipeDoneLabel);
            EmitMovRegFromMem(Rax, streamSlot);
            EmitMovMemFromReg(resultSlot, Rax);
        }

        /// <summary>stream.pipe(dest) for generic destinations (P3.11):
        /// pumps chunks into dest.write, then dest.end when present.
        /// Returns the destination, like Node.</summary>
        private void EmitStreamPipeGeneric(IrInstruction instruction, IrOperand objOperand)
        {
            if (instruction.Result is null || instruction.Arguments.Count != 1) throw Unsupported(instruction);
            int resultSlot = SlotOffset(instruction.Result);
            int streamSlot = ArrObjSlot;
            int destSlot = SlotOffset("$pathWritten");
            string pipeDoneLabel = NewLocalLabel("stream-pipe-done");
            LoadIntOperand(objOperand, Rax, OperationName(instruction));
            EmitMovMemFromReg(streamSlot, Rax);
            LoadIntOperand(instruction.Arguments[0].Operand, Rax, OperationName(instruction));
            EmitMovMemFromReg(destSlot, Rax);
            EmitFsDynStore(streamSlot, "_pipeDest", destSlot);
            EmitStreamPump(streamSlot, StreamSinkKind.GenericDest, destSlot, pipeDoneLabel);
            MarkLocalLabel(pipeDoneLabel);
            EmitMovRegFromMem(Rax, destSlot);
            EmitMovMemFromReg(resultSlot, Rax);
        }

        private void EmitObjectKeys(IrInstruction instruction)
        {
            if (instruction.Result is null || instruction.Arguments.Count != 1) throw Unsupported(instruction);
            int resultSlot = SlotOffset(instruction.Result);
            int countSlot = StrNum2Slot;
            int fillSlot = StrNumSlot;
            AllocLayout? layout = OperandLayout(instruction.Arguments[0].Operand);
            IReadOnlyList<string> fixedFields = layout is { IsArray: false } ? layout.Fields : [];
            string allocLabel = NewLocalLabel("objkeys-alloc");
            string countLoopLabel = NewLocalLabel("objkeys-countloop");
            string countDoneLabel = NewLocalLabel("objkeys-countdone");
            string countAdvanceLabel = NewLocalLabel("objkeys-countadvance");
            string countCheckedLabel = NewLocalLabel("objkeys-countchecked");
            string fillLoopLabel = NewLocalLabel("objkeys-fillloop");
            string fillDoneLabel = NewLocalLabel("objkeys-filldone");
            string fillAdvanceLabel = NewLocalLabel("objkeys-filladvance");
            string fillCheckedLabel = NewLocalLabel("objkeys-fillchecked");

            // Fixed-field stores mirror into the dyn map (TR-037), so dyn
            // entries naming a fixed field are duplicates to skip.
            void EmitSkipIfFixedField(string skipLabel, string checkedLabel)
            {
                if (fixedFields.Count == 0) return;
                EmitMovRegFromMem(Rax, DynNodeSlot);
                EmitMovRegFromMemDisp(Rcx, Rax, 16);
                EmitMovMemFromReg(DynKeySlot, Rcx);
                foreach (string fname in fixedFields)
                {
                    string nextLabel = NewLocalLabel("objkeys-dup-next");
                    EmitLeaString(Rax, internStringBlob(fname));
                    EmitMovMemFromReg(DynKeySlot, Rax);
                    EmitDynKeyEquals(skipLabel, nextLabel);
                    MarkLocalLabel(nextLabel);
                }
                EmitJmp(checkedLabel);
            }

            LoadIntOperand(instruction.Arguments[0].Operand, Rax, OperationName(instruction));
            EmitMovMemFromReg(DynObjSlot, Rax);
            EmitMovRegImm64(Rax, fixedFields.Count);
            EmitMovMemFromReg(countSlot, Rax);
            EmitXor32(Rax);
            EmitMovMemFromReg(SlotOffset("$fsSize"), Rax); // walk flag = 0
            EmitDynGuard(allocLabel, mayBeString: true);
            EmitMovRegImm64(Rax, 1);
            EmitMovMemFromReg(SlotOffset("$fsSize"), Rax); // walk flag = 1
            EmitMovRegFromMem(Rax, DynObjSlot);
            EmitRuntimeDynDisp(false);
            EmitMovRegFromIndex(Rdx, Rax, Rcx, 0);
            EmitMovMemFromReg(DynNodeSlot, Rdx);
            MarkLocalLabel(countLoopLabel);
            EmitMovRegFromMem(Rax, DynNodeSlot);
            EmitRegReg(0x85, Rax, Rax);
            EmitJccEqualLocal(countDoneLabel);
            EmitSkipIfFixedField(countAdvanceLabel, countCheckedLabel);
            MarkLocalLabel(countCheckedLabel);
            EmitIncSlot("$strNum2");
            MarkLocalLabel(countAdvanceLabel);
            EmitMovRegFromMem(Rax, DynNodeSlot);
            EmitMovRegFromMemDisp(Rcx, Rax, 32);
            EmitMovMemFromReg(DynNodeSlot, Rcx);
            EmitJmp(countLoopLabel);
            MarkLocalLabel(countDoneLabel);
            MarkLocalLabel(allocLabel);
            EmitMovRegFromMem(Rdx, countSlot);
            Emit(0x48, 0xC1, 0xE2, 0x03);            // shl rdx, 3
            Emit(0x48, 0x83, 0xC2, 0x20);            // add rdx, 32 (header + slack)
            EmitFsAllocScratch(resultSlot);
            EmitMovRegFromMem(Rax, resultSlot);
            EmitMovRegFromMem(Rcx, countSlot);
            EmitMovMemDispFromReg(0, Rax, Rcx);
            EmitMovMemDispFromReg(8, Rax, Rcx);
            EmitXor32(Rax);
            EmitMovMemFromReg(fillSlot, Rax);
            foreach (string field in fixedFields)
            {
                EmitLeaString(Rdx, internStringBlob(field));
                EmitMovRegFromMem(Rax, resultSlot);
                EmitMovRegFromMem(Rcx, fillSlot);
                EmitMovMemIndexFromReg(Rax, Rcx, Rdx, 16);
                EmitIncSlot("$strNum");
            }
            // Dynamic entries (skipped when the guard missed: DynObjSlot may
            // hold a non-heap value then). Dyn maps are head-inserted, so
            // fill backwards from the last index for insertion order (P3.10).
            EmitMovRegFromMem(Rax, SlotOffset("$fsSize"));
            EmitRegReg(0x85, Rax, Rax);
            EmitJccEqualLocal(fillDoneLabel);
            EmitMovRegFromMem(Rax, countSlot);
            Emit(0x48, 0xFF, 0xC8);                    // dec rax
            EmitMovMemFromReg(fillSlot, Rax);
            EmitMovRegFromMem(Rax, DynObjSlot);
            EmitRuntimeDynDisp(false);
            EmitMovRegFromIndex(Rdx, Rax, Rcx, 0);
            EmitMovMemFromReg(DynNodeSlot, Rdx);
            MarkLocalLabel(fillLoopLabel);
            EmitMovRegFromMem(Rax, DynNodeSlot);
            EmitRegReg(0x85, Rax, Rax);
            EmitJccEqualLocal(fillDoneLabel);
            EmitSkipIfFixedField(fillAdvanceLabel, fillCheckedLabel);
            MarkLocalLabel(fillCheckedLabel);
            EmitMovRegFromMem(Rax, DynNodeSlot);
            EmitMovRegFromMemDisp(Rcx, Rax, 16);      // key string
            EmitMovMemFromReg(SlotOffset("$fsErr"), Rcx);
            EmitMovRegFromMem(Rax, resultSlot);
            EmitMovRegFromMem(Rcx, fillSlot);
            EmitMovRegFromMem(Rdx, SlotOffset("$fsErr"));
            EmitMovMemIndexFromReg(Rax, Rcx, Rdx, 16);
            EmitDecSlot("$strNum");
            MarkLocalLabel(fillAdvanceLabel);
            EmitMovRegFromMem(Rax, DynNodeSlot);
            EmitMovRegFromMemDisp(Rcx, Rax, 32);
            EmitMovMemFromReg(DynNodeSlot, Rcx);
            EmitJmp(fillLoopLabel);
            MarkLocalLabel(fillDoneLabel);
        }

        // ---------- Buffer runtime (TR-043) ----------
        // Buffer layout: header[0] = byte length, header[8] = BufferMagic
        // (so dynamic-property lookups can reject buffers instead of
        // interpreting the byte length as a field count), payload at +16.
        // UTF-8 conversions go through WideCharToMultiByte /
        // MultiByteToWideChar (code page 65001); hex/base64 are hand loops
        // over the UTF-16 source / byte payload. Scratch slots reused:
        // $strArg (ptr), $strNum (i), $strNum2 (count), $arrTmp (acc/byte),
        // $arrTmp2 (bits/has), $arrRes (base64 out index), $pathIdx (capacity).

        private const long BufferMagic = 0x4255464652455201;

        private static string BufferEncodingOf(IrInstruction instruction) => instruction.Name switch
        {
            "bufenc:hex" => "hex",
            "bufenc:base64" => "base64",
            _ => "utf8",
        };

        private void EmitBufferCall(IrInstruction instruction, string target)
        {
            switch (target)
            {
                case "$nodeBufferFrom": EmitBufferFrom(instruction); break;
                case "$nodeBufferByteLength": EmitBufferByteLength(instruction); break;
                case "$nodeBufferIsBuffer": EmitBufferIsBuffer(instruction); break;
                case "$nodeBufferAlloc": EmitBufferAlloc(instruction); break;
                default: throw Unsupported(target, instruction);
            }
        }

        /// <summary>Allocate a buffer-shaped block of [lenSlot] bytes into
        /// resultSlot (header[0] = length, header[8] = magic, payload zeroed).</summary>
        private void EmitAllocBufferSized(int lenSlot, int resultSlot)
        {
            EmitMovRegFromMem(Rdx, lenSlot);
            Emit(0x48, 0x83, 0xC2, 0x10); // add rdx, 16
            EmitXor32(Rcx);
            Emit(0x41, 0xB8); EmitInt32(0x3000);
            Emit(0x41, 0xB9); EmitInt32(0x40);
            EmitCallVirtualAllocRaw();
            EmitMovMemFromReg(resultSlot, Rax);
            EmitMovRegFromMem(Rcx, lenSlot);
            EmitMovMemDispFromReg(0, Rax, Rcx);
            EmitMovRegImm64(Rcx, BufferMagic);
            EmitMovMemDispFromReg(8, Rax, Rcx);
        }

        private void EmitBufferFrom(IrInstruction instruction)
        {
            if (instruction.Result is null || instruction.Arguments.Count != 1) throw Unsupported(instruction);
            int resultSlot = SlotOffset(instruction.Result);
            LoadIntOperand(instruction.Arguments[0].Operand, Rax, OperationName(instruction));
            EmitMovMemFromReg(StrArgSlot, Rax);
            string trapLabel = NewLocalLabel("buf-from-trap");
            string notStringLabel = NewLocalLabel("buf-from-notstring");
            string doneLabel = NewLocalLabel("buf-from-done");
            EmitJumpIfNotStringShaped(notStringLabel);
            switch (BufferEncodingOf(instruction))
            {
                case "hex": EmitBufferFromHex(resultSlot); break;
                case "base64": EmitBufferFromBase64(resultSlot); break;
                default: EmitBufferFromUtf8(resultSlot); break;
            }
            EmitJmp(doneLabel);
            // Array input (residual cleanup): copy each element's low byte.
            MarkLocalLabel(notStringLabel);
            EmitMovRegFromMem(Rax, StrArgSlot);
            EmitJumpIfNotHeapShaped(trapLabel);
            EmitMovRegFromMemDisp(Rcx, Rax, 0);
            EmitMovMemFromReg(StrNum2Slot, Rcx); // element count
            EmitAllocBufferSized(StrNum2Slot, resultSlot);
            EmitXor32(Rax);
            EmitMovMemFromReg(StrNumSlot, Rax); // i = 0
            string loopLabel = NewLocalLabel("buf-from-arr-loop");
            MarkLocalLabel(loopLabel);
            EmitMovRegFromMem(Rax, StrArgSlot);
            EmitMovRegFromMem(Rcx, StrNumSlot);
            EmitMovRegFromMemDisp(Rdx, Rax, 0);
            EmitRegReg(0x39, Rcx, Rdx); // cmp i, count
            EmitJccLocal(0x3, doneLabel); // jae done
            EmitMovRegFromMem(Rax, StrArgSlot);
            EmitMovRegFromMem(Rcx, StrNumSlot);
            Emit(0x0F, 0xB6, 0x94, 0xC8); EmitInt32(16); // movzx edx, byte [rax+rcx*8+16]
            EmitMovRegFromMem(Rax, resultSlot);
            Emit(0x88, 0x94, 0x08); EmitInt32(16);       // mov [rax+rcx+16], dl
            EmitIncSlot("$strNum");
            EmitJmp(loopLabel);
            MarkLocalLabel(trapLabel);
            Emit(0x0F, 0x0B); // ud2: Buffer.from on a non-string/non-array value
            MarkLocalLabel(doneLabel);
        }

        private void EmitBufferFromUtf8(int resultSlot)
        {
            // required = WideCharToMultiByte(65001, 0, src+16, chars, NULL, 0, NULL, NULL)
            EmitMovRegFromMem(Rax, StrArgSlot);
            EmitMovRegFromMemDisp(R9, Rax, 0);
            EmitMovRegFromMem(R8, StrArgSlot);
            Emit(0x49, 0x83, 0xC0, 0x10); // add r8, 16
            EmitMovRegImm64(Rcx, 65001);
            EmitXor32(Rdx);
            EmitSubRsp(80);
            EmitXor32(Rax);
            EmitMovMemFromReg(32, Rax);
            EmitMovMemFromReg(40, Rax);
            EmitMovMemFromReg(48, Rax);
            EmitMovMemFromReg(56, Rax);
            EmitBinderCall("WideCharToMultiByte");
            EmitAddRsp(80);
            Emit(0x89, 0xC0); // mov eax, eax
            EmitMovMemFromReg(StrNum2Slot, Rax); // byteLen
            EmitAllocBufferSized(StrNum2Slot, resultSlot);
            // bytes = WideCharToMultiByte(65001, 0, src+16, chars, buf+16, byteLen, NULL, NULL)
            EmitMovRegFromMem(Rax, StrArgSlot);
            EmitMovRegFromMemDisp(R9, Rax, 0);
            EmitMovRegFromMem(R8, StrArgSlot);
            Emit(0x49, 0x83, 0xC0, 0x10);
            EmitMovRegImm64(Rcx, 65001);
            EmitXor32(Rdx);
            EmitMovRegFromMem(R10, resultSlot);
            Emit(0x49, 0x83, 0xC2, 0x10); // add r10, 16
            EmitMovRegFromMem(Rax, StrNum2Slot);
            EmitSubRsp(80);
            EmitMovMemFromReg(32, R10);
            EmitMovMemFromReg(40, Rax);
            EmitXor32(Rax);
            EmitMovMemFromReg(48, Rax);
            EmitMovMemFromReg(56, Rax);
            EmitBinderCall("WideCharToMultiByte");
            EmitAddRsp(80);
        }

        /// <summary>Shared loop head for hex/base64 decoding: jumps to done
        /// when i ($strNum) reaches the source char length.</summary>
        private void EmitBufferDecodeLoopHead(string doneLabel)
        {
            EmitMovRegFromMem(Rax, StrArgSlot);
            EmitMovRegFromMemDisp(Rcx, Rax, 0);
            EmitMovRegFromMem(Rdx, StrNumSlot);
            EmitRegReg(0x39, Rdx, Rcx); // cmp i, charLen
            EmitJccLocal(0x3, doneLabel); // jae done
            EmitMovRegFromMem(Rax, StrArgSlot);
            EmitMovRegFromMem(Rcx, StrNumSlot);
            EmitLoadCharWord(Rdx, Rax, Rcx); // dx = src[i]
        }

        private void EmitBufferFromHex(int resultSlot)
        {
            // Over-allocate charLen bytes; headers shrink to the written count.
            EmitMovRegFromMem(Rax, StrArgSlot);
            EmitMovRegFromMemDisp(Rcx, Rax, 0);
            EmitMovMemFromReg(SlotOffset("$pathIdx"), Rcx);
            EmitAllocBufferSized(SlotOffset("$pathIdx"), resultSlot);
            EmitXor32(Rax);
            EmitMovMemFromReg(StrNumSlot, Rax);   // i = 0
            EmitMovMemFromReg(StrNum2Slot, Rax);  // written = 0
            EmitMovMemFromReg(ArrTmpSlot, Rax);   // pending nibble = 0
            EmitMovMemFromReg(ArrTmp2Slot, Rax);  // hasNibble = 0
            string loopLabel = NewLocalLabel("buf-hex-loop");
            string doneLabel = NewLocalLabel("buf-hex-done");
            string skipLabel = NewLocalLabel("buf-hex-skip");
            string digitLabel = NewLocalLabel("buf-hex-digit");
            string upperLabel = NewLocalLabel("buf-hex-upper");
            string lowerLabel = NewLocalLabel("buf-hex-lower");
            string haveLabel = NewLocalLabel("buf-hex-have");
            string havePendingLabel = NewLocalLabel("buf-hex-pending");
            string nextLabel = NewLocalLabel("buf-hex-next");
            MarkLocalLabel(loopLabel);
            EmitBufferDecodeLoopHead(doneLabel);
            Emit(0x66, 0x83, 0xFA, 0x30); EmitJccLocal(0x2, skipLabel);   // cmp dx,'0'; jb skip
            Emit(0x66, 0x83, 0xFA, 0x39); EmitJccLocal(0x6, digitLabel);  // cmp dx,'9'; jbe digit
            Emit(0x66, 0x83, 0xFA, 0x41); EmitJccLocal(0x2, skipLabel);   // cmp dx,'A'; jb skip
            Emit(0x66, 0x83, 0xFA, 0x46); EmitJccLocal(0x6, upperLabel);  // cmp dx,'F'; jbe upper
            Emit(0x66, 0x83, 0xFA, 0x61); EmitJccLocal(0x2, skipLabel);   // cmp dx,'a'; jb skip
            Emit(0x66, 0x83, 0xFA, 0x66); EmitJccLocal(0x6, lowerLabel);  // cmp dx,'f'; jbe lower
            EmitJmp(skipLabel);
            MarkLocalLabel(digitLabel);
            Emit(0x66, 0x83, 0xEA, 0x30); EmitJmp(haveLabel);             // sub dx, '0'
            MarkLocalLabel(upperLabel);
            Emit(0x66, 0x83, 0xEA, 0x37); EmitJmp(haveLabel);             // sub dx, 55
            MarkLocalLabel(lowerLabel);
            Emit(0x66, 0x83, 0xEA, 0x57);                                  // sub dx, 87
            MarkLocalLabel(haveLabel);
            EmitMovRegFromMem(Rax, ArrTmp2Slot);
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0x5, havePendingLabel);                          // jne havePending
            EmitMovMemFromReg(ArrTmpSlot, Rdx);
            EmitMovRegImm64(Rax, 1);
            EmitMovMemFromReg(ArrTmp2Slot, Rax);
            EmitJmp(nextLabel);
            MarkLocalLabel(havePendingLabel);
            EmitMovRegFromMem(Rax, ArrTmpSlot);
            Emit(0x48, 0xC1, 0xE0, 0x04);                                 // shl rax, 4
            EmitRegReg(0x09, Rax, Rdx);                                   // or rax, rdx
            EmitRegReg(0x89, Rdx, Rax);                                   // mov rdx, rax
            EmitMovRegFromMem(Rax, resultSlot);
            EmitMovRegFromMem(Rcx, StrNum2Slot);
            Emit(0x88, 0x94, 0x08); EmitInt32(16);                        // mov [rax+rcx+16], dl
            EmitIncSlot("$strNum2");
            EmitXor32(Rax);
            EmitMovMemFromReg(ArrTmp2Slot, Rax);
            EmitJmp(nextLabel);
            MarkLocalLabel(skipLabel);
            MarkLocalLabel(nextLabel);
            EmitIncSlot("$strNum");
            EmitJmp(loopLabel);
            MarkLocalLabel(doneLabel);
            EmitMovRegFromMem(Rax, resultSlot);
            EmitMovRegFromMem(Rcx, StrNum2Slot);
            EmitMovMemDispFromReg(0, Rax, Rcx);
            EmitMovRegImm64(Rcx, BufferMagic);
            EmitMovMemDispFromReg(8, Rax, Rcx);
        }

        private void EmitBufferFromBase64(int resultSlot)
        {
            EmitMovRegFromMem(Rax, StrArgSlot);
            EmitMovRegFromMemDisp(Rcx, Rax, 0);
            EmitMovMemFromReg(SlotOffset("$pathIdx"), Rcx);
            EmitAllocBufferSized(SlotOffset("$pathIdx"), resultSlot);
            EmitXor32(Rax);
            EmitMovMemFromReg(StrNumSlot, Rax);   // i = 0
            EmitMovMemFromReg(StrNum2Slot, Rax);  // written = 0
            EmitMovMemFromReg(ArrTmpSlot, Rax);   // acc = 0
            EmitMovMemFromReg(ArrTmp2Slot, Rax);  // bits = 0
            string loopLabel = NewLocalLabel("buf-b64-loop");
            string doneLabel = NewLocalLabel("buf-b64-done");
            string skipLabel = NewLocalLabel("buf-b64-skip");
            string plusLabel = NewLocalLabel("buf-b64-plus");
            string slashLabel = NewLocalLabel("buf-b64-slash");
            string digitLabel = NewLocalLabel("buf-b64-digit");
            string upperLabel = NewLocalLabel("buf-b64-upper");
            string lowerLabel = NewLocalLabel("buf-b64-lower");
            string haveLabel = NewLocalLabel("buf-b64-have");
            string nextLabel = NewLocalLabel("buf-b64-next");
            MarkLocalLabel(loopLabel);
            EmitBufferDecodeLoopHead(doneLabel);
            Emit(0x66, 0x83, 0xFA, 0x2B); EmitJccLocal(0x4, plusLabel);   // cmp dx,'+'; je plus
            Emit(0x66, 0x83, 0xFA, 0x2F); EmitJccLocal(0x4, slashLabel);  // cmp dx,'/'; je slash
            Emit(0x66, 0x83, 0xFA, 0x30); EmitJccLocal(0x2, skipLabel);   // cmp dx,'0'; jb skip
            Emit(0x66, 0x83, 0xFA, 0x39); EmitJccLocal(0x6, digitLabel);  // cmp dx,'9'; jbe digit
            Emit(0x66, 0x83, 0xFA, 0x41); EmitJccLocal(0x2, skipLabel);   // cmp dx,'A'; jb skip (incl '=')
            Emit(0x66, 0x83, 0xFA, 0x5A); EmitJccLocal(0x6, upperLabel);  // cmp dx,'Z'; jbe upper
            Emit(0x66, 0x83, 0xFA, 0x61); EmitJccLocal(0x2, skipLabel);   // cmp dx,'a'; jb skip
            Emit(0x66, 0x83, 0xFA, 0x7A); EmitJccLocal(0x6, lowerLabel);  // cmp dx,'z'; jbe lower
            EmitJmp(skipLabel);
            MarkLocalLabel(plusLabel);
            Emit(0x66, 0xBA, 0x3E, 0x00); EmitJmp(haveLabel);             // mov dx, 62
            MarkLocalLabel(slashLabel);
            Emit(0x66, 0xBA, 0x3F, 0x00); EmitJmp(haveLabel);             // mov dx, 63
            MarkLocalLabel(digitLabel);
            Emit(0x66, 0x83, 0xC2, 0x04); EmitJmp(haveLabel);             // add dx, 4
            MarkLocalLabel(upperLabel);
            Emit(0x66, 0x83, 0xEA, 0x41); EmitJmp(haveLabel);             // sub dx, 'A'
            MarkLocalLabel(lowerLabel);
            Emit(0x66, 0x83, 0xEA, 0x47);                                  // sub dx, 71
            MarkLocalLabel(haveLabel);
            EmitMovRegFromMem(Rax, ArrTmpSlot);
            Emit(0x48, 0xC1, 0xE0, 0x06);                                 // shl rax, 6
            EmitRegReg(0x09, Rax, Rdx);                                   // or rax, rdx
            EmitMovMemFromReg(ArrTmpSlot, Rax);
            EmitMovRegFromMem(Rax, ArrTmp2Slot);
            Emit(0x48, 0x83, 0xC0, 0x06);                                 // add rax, 6 (bits)
            EmitMovMemFromReg(ArrTmp2Slot, Rax);
            Emit(0x48, 0x83, 0xF8, 0x08);
            EmitJccLocal(0x2, nextLabel);                                 // jb next (bits < 8)
            Emit(0x48, 0x83, 0xE8, 0x08);                                 // sub rax, 8
            EmitMovMemFromReg(ArrTmp2Slot, Rax);
            EmitRegReg(0x89, Rcx, Rax);                                   // mov rcx, rax (bits)
            EmitMovRegFromMem(Rax, ArrTmpSlot);
            Emit(0x48, 0xD3, 0xE8);                                       // shr rax, cl
            Emit(0x48, 0x25); EmitInt32(0xFF);                            // and rax, 0xFF
            EmitRegReg(0x89, Rdx, Rax);                                   // mov rdx, rax
            EmitMovRegFromMem(Rax, resultSlot);
            EmitMovRegFromMem(Rcx, StrNum2Slot);
            Emit(0x88, 0x94, 0x08); EmitInt32(16);                        // mov [rax+rcx+16], dl
            EmitIncSlot("$strNum2");
            MarkLocalLabel(skipLabel);
            MarkLocalLabel(nextLabel);
            EmitIncSlot("$strNum");
            EmitJmp(loopLabel);
            MarkLocalLabel(doneLabel);
            EmitMovRegFromMem(Rax, resultSlot);
            EmitMovRegFromMem(Rcx, StrNum2Slot);
            EmitMovMemDispFromReg(0, Rax, Rcx);
            EmitMovRegImm64(Rcx, BufferMagic);
            EmitMovMemDispFromReg(8, Rax, Rcx);
        }

        private void EmitBufferByteLength(IrInstruction instruction)
        {
            if (instruction.Result is null || instruction.Arguments.Count != 1) throw Unsupported(instruction);
            int resultSlot = SlotOffset(instruction.Result);
            LoadIntOperand(instruction.Arguments[0].Operand, Rax, OperationName(instruction));
            EmitMovMemFromReg(StrArgSlot, Rax);
            EmitMovRegFromMem(Rax, StrArgSlot);
            EmitMovRegFromMemDisp(R9, Rax, 0);
            EmitMovRegFromMem(R8, StrArgSlot);
            Emit(0x49, 0x83, 0xC0, 0x10);
            EmitMovRegImm64(Rcx, 65001);
            EmitXor32(Rdx);
            EmitSubRsp(80);
            EmitXor32(Rax);
            EmitMovMemFromReg(32, Rax);
            EmitMovMemFromReg(40, Rax);
            EmitMovMemFromReg(48, Rax);
            EmitMovMemFromReg(56, Rax);
            EmitBinderCall("WideCharToMultiByte");
            EmitAddRsp(80);
            Emit(0x89, 0xC0);
            EmitMovMemFromReg(resultSlot, Rax);
        }

        private void EmitBufferAlloc(IrInstruction instruction)
        {
            if (instruction.Result is null || instruction.Arguments.Count != 1) throw Unsupported(instruction);
            int resultSlot = SlotOffset(instruction.Result);
            string okLabel = NewLocalLabel("buf-alloc-ok");
            LoadIntOperand(instruction.Arguments[0].Operand, Rax, OperationName(instruction));
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0xD, okLabel); // jge ok
            EmitXor32(Rax);
            MarkLocalLabel(okLabel);
            EmitMovMemFromReg(StrNum2Slot, Rax);
            EmitAllocBufferSized(StrNum2Slot, resultSlot);
        }

        private void EmitBufferIsBuffer(IrInstruction instruction)
        {
            if (instruction.Result is null || instruction.Arguments.Count != 1) throw Unsupported(instruction);
            int resultSlot = SlotOffset(instruction.Result);
            string zeroLabel = NewLocalLabel("buf-isbuf-zero");
            string doneLabel = NewLocalLabel("buf-isbuf-done");
            LoadIntOperand(instruction.Arguments[0].Operand, Rax, OperationName(instruction));
            EmitRegReg(0x89, Rcx, Rax);
            Emit(0x48, 0x83, 0xE1, 0x07); // and rcx, 7
            EmitJccLocal(0x5, zeroLabel); // jne zero (unaligned)
            EmitMovRegImm64(Rdx, 0x10000);
            EmitRegReg(0x39, Rax, Rdx);
            EmitJccLocal(0x2, zeroLabel); // jb zero (below heap range)
            EmitMovRegFromMemDisp(Rcx, Rax, 8);
            EmitMovRegImm64(Rdx, BufferMagic);
            EmitRegReg(0x39, Rcx, Rdx);
            EmitJccLocal(0x5, zeroLabel); // jne zero (header8 != buffer magic)
            EmitMovRegImm64(Rax, 1);
            EmitMovMemFromReg(resultSlot, Rax);
            EmitJmp(doneLabel);
            MarkLocalLabel(zeroLabel);
            EmitXor32(Rax);
            EmitMovMemFromReg(resultSlot, Rax);
            MarkLocalLabel(doneLabel);
        }

        /// <summary>Buffer.prototype.toString(enc) dispatch target (TR-043),
        /// reached from the method-call fallback for buffer-shaped receivers.
        /// The result register already holds the method result slot.</summary>
        private void EmitBufferToString(IrInstruction instruction, IrOperand obj)
        {
            if (instruction.Result is null) throw Unsupported(instruction);
            int resultSlot = SlotOffset(instruction.Result);
            LoadIntOperand(obj, Rax, OperationName(instruction));
            EmitMovMemFromReg(StrArgSlot, Rax);
            switch (BufferEncodingOf(instruction))
            {
                case "hex": EmitBufferToHex(resultSlot); break;
                case "base64": EmitBufferToBase64(resultSlot); break;
                default: EmitBufferToUtf8String(resultSlot); break;
            }
        }

        private void EmitBufferToUtf8String(int resultSlot)
        {
            // wide = VirtualAlloc(byteLen*2 + 18); chars = MultiByteToWideChar(...)
            EmitMovRegFromMem(Rdx, StrArgSlot);
            EmitMovRegFromMemDisp(Rdx, Rdx, 0);
            EmitRegReg(0x01, Rdx, Rdx);
            Emit(0x48, 0x83, 0xC2, 0x12); // add rdx, 18
            EmitXor32(Rcx);
            Emit(0x41, 0xB8); EmitInt32(0x3000);
            Emit(0x41, 0xB9); EmitInt32(0x40);
            EmitCallVirtualAllocRaw();
            EmitMovMemFromReg(resultSlot, Rax);
            EmitMovRegImm64(Rcx, 65001);
            EmitXor32(Rdx);
            EmitMovRegFromMem(R8, StrArgSlot);
            Emit(0x49, 0x83, 0xC0, 0x10); // add r8, 16
            EmitMovRegFromMem(R9, StrArgSlot);
            EmitMovRegFromMemDisp(R9, R9, 0);
            EmitMovRegFromMem(Rax, resultSlot);
            Emit(0x48, 0x83, 0xC0, 0x10); // add rax, 16
            EmitMovRegFromMem(R10, StrArgSlot);
            EmitMovRegFromMemDisp(R10, R10, 0);
            EmitSubRsp(48);
            EmitMovMemFromReg(32, Rax);
            EmitMovMemFromReg(40, R10);
            EmitBinderCall("MultiByteToWideChar");
            EmitAddRsp(48);
            Emit(0x89, 0xC0);             // mov eax, eax (char count)
            EmitRegReg(0x89, Rdx, Rax);   // rdx = chars
            EmitMovRegFromMem(Rax, resultSlot);
            EmitMovMemDispFromReg(0, Rax, Rdx);
            EmitRegReg(0x01, Rdx, Rdx);
            EmitMovMemDispFromReg(8, Rax, Rdx);
        }

        private void EmitBufferToHex(int resultSlot)
        {
            // chars = byteLen*2 in $arrTmp2; byteLen in $strNum2
            EmitMovRegFromMem(Rax, StrArgSlot);
            EmitMovRegFromMemDisp(Rcx, Rax, 0);
            EmitMovMemFromReg(StrNum2Slot, Rcx);
            EmitRegReg(0x01, Rcx, Rcx);
            EmitMovMemFromReg(ArrTmp2Slot, Rcx); // outChars
            // alloc string: total = 16 + outChars*2 + 2
            EmitMovRegFromMem(Rdx, ArrTmp2Slot);
            Emit(0x48, 0xC1, 0xE2, 0x01); // shl rdx, 1
            Emit(0x48, 0x83, 0xC2, 0x12); // add rdx, 18
            EmitXor32(Rcx);
            Emit(0x41, 0xB8); EmitInt32(0x3000);
            Emit(0x41, 0xB9); EmitInt32(0x40);
            EmitCallVirtualAllocRaw();
            EmitMovMemFromReg(resultSlot, Rax);
            EmitMovRegFromMem(Rcx, ArrTmp2Slot);
            EmitMovMemDispFromReg(0, Rax, Rcx);
            EmitRegReg(0x01, Rcx, Rcx);
            EmitMovMemDispFromReg(8, Rax, Rcx);
            EmitXor32(Rax);
            EmitMovMemFromReg(StrNumSlot, Rax); // i = 0
            string loopLabel = NewLocalLabel("buf-tohex-loop");
            string doneLabel = NewLocalLabel("buf-tohex-done");
            string hiDigitLabel = NewLocalLabel("buf-tohex-hidigit");
            string hiDoneLabel = NewLocalLabel("buf-tohex-hidone");
            string loDigitLabel = NewLocalLabel("buf-tohex-lodigit");
            string loDoneLabel = NewLocalLabel("buf-tohex-lodone");
            MarkLocalLabel(loopLabel);
            EmitMovRegFromMem(Rax, StrArgSlot);
            EmitMovRegFromMem(Rcx, StrNumSlot);
            EmitMovRegFromMemDisp(Rdx, Rax, 0);
            EmitRegReg(0x39, Rcx, Rdx); // cmp i, byteLen... (rcx already i? reload below)
            EmitMovRegFromMem(Rcx, StrNumSlot);
            EmitRegReg(0x39, Rcx, Rdx);
            EmitJccLocal(0x3, doneLabel); // jae done
            // byte -> $arrTmp
            EmitMovRegFromMem(Rax, StrArgSlot);
            EmitMovRegFromMem(Rcx, StrNumSlot);
            Emit(0x0F, 0xB6, 0x94, 0x08); EmitInt32(16); // movzx edx, byte [rax+rcx+16]
            EmitMovMemFromReg(ArrTmpSlot, Rdx);
            // hi nibble char in r8
            EmitRegReg(0x89, R8, Rdx);
            Emit(0x49, 0xC1, 0xE8, 0x04); // shr r8, 4
            Emit(0x49, 0x83, 0xF8, 0x09); // cmp r8, 9
            EmitJccLocal(0x6, hiDigitLabel); // jbe hiDigit
            Emit(0x49, 0x83, 0xC0, 0x57); // add r8, 0x57
            EmitJmp(hiDoneLabel);
            MarkLocalLabel(hiDigitLabel);
            Emit(0x49, 0x83, 0xC0, 0x30); // add r8, 0x30
            MarkLocalLabel(hiDoneLabel);
            EmitMovRegFromMem(Rax, resultSlot);
            EmitMovRegFromMem(Rcx, StrNumSlot);
            Emit(0x48, 0xC1, 0xE1, 0x01); // shl rcx, 1
            EmitStoreCharWord(R8, Rax, Rcx);
            // lo nibble char in r8
            EmitMovRegFromMem(R8, ArrTmpSlot);
            Emit(0x49, 0x83, 0xE0, 0x0F); // and r8, 15
            Emit(0x49, 0x83, 0xF8, 0x09);
            EmitJccLocal(0x6, loDigitLabel);
            Emit(0x49, 0x83, 0xC0, 0x57);
            EmitJmp(loDoneLabel);
            MarkLocalLabel(loDigitLabel);
            Emit(0x49, 0x83, 0xC0, 0x30);
            MarkLocalLabel(loDoneLabel);
            EmitMovRegFromMem(Rax, resultSlot);
            EmitMovRegFromMem(Rcx, StrNumSlot);
            Emit(0x48, 0xC1, 0xE1, 0x01); // shl rcx, 1
            Emit(0x48, 0x83, 0xC1, 0x01); // inc rcx
            EmitStoreCharWord(R8, Rax, Rcx);
            EmitIncSlot("$strNum");
            EmitJmp(loopLabel);
            MarkLocalLabel(doneLabel);
        }

        /// <summary>Emit one base64 alphabet char for the 6-bit value in rax
        /// (0..63) at ($arrRes), advancing the out index.</summary>
        private void EmitBufferBase64StoreChar(int resultSlot, string outSlotName)
        {
            string upperLabel = NewLocalLabel("buf-b64e-upper");
            string lowerLabel = NewLocalLabel("buf-b64e-lower");
            string digitLabel = NewLocalLabel("buf-b64e-digit");
            string plusLabel = NewLocalLabel("buf-b64e-plus");
            string slashLabel = NewLocalLabel("buf-b64e-slash");
            string storeLabel = NewLocalLabel("buf-b64e-store");
            EmitRegReg(0x89, Rdx, Rax); // mov rdx, rax
            Emit(0x48, 0x83, 0xFA, 0x1A); EmitJccLocal(0x2, upperLabel); // cmp rdx,26; jb upper
            Emit(0x48, 0x83, 0xFA, 0x34); EmitJccLocal(0x2, lowerLabel); // cmp rdx,52; jb lower
            Emit(0x48, 0x83, 0xFA, 0x3E); EmitJccLocal(0x2, digitLabel); // cmp rdx,62; jb digit
            Emit(0x48, 0x83, 0xFA, 0x3F); EmitJccLocal(0x4, slashLabel); // cmp rdx,63; je slash
            EmitJmp(plusLabel);
            MarkLocalLabel(upperLabel);
            Emit(0x48, 0x83, 0xC2, 0x41); EmitJmp(storeLabel); // add rdx, 'A'
            MarkLocalLabel(lowerLabel);
            Emit(0x48, 0x83, 0xC2, 0x47); EmitJmp(storeLabel); // add rdx, 71
            MarkLocalLabel(digitLabel);
            Emit(0x48, 0x83, 0xEA, 0x34); // sub rdx, 52
            Emit(0x48, 0x83, 0xC2, 0x30); EmitJmp(storeLabel); // add rdx, '0'
            MarkLocalLabel(plusLabel);
            EmitMovRegImm64(Rdx, 0x2B); EmitJmp(storeLabel); // '+'
            MarkLocalLabel(slashLabel);
            EmitMovRegImm64(Rdx, 0x2F); // '/'
            MarkLocalLabel(storeLabel);
            EmitMovRegFromMem(Rax, resultSlot);
            EmitMovRegFromMem(Rcx, SlotOffset(outSlotName));
            EmitStoreCharWord(Rdx, Rax, Rcx);
            EmitIncSlot(outSlotName);
        }

        private void EmitBufferToBase64(int resultSlot)
        {
            int outLenSlot = SlotOffset("$pathIdx");
            // outLen = ((byteLen+2)/3)*4
            EmitMovRegFromMem(Rax, StrArgSlot);
            EmitMovRegFromMemDisp(Rax, Rax, 0);
            Emit(0x48, 0x83, 0xC0, 0x02); // add rax, 2
            EmitXor32(Rdx);
            EmitMovRegImm64(Rcx, 3);
            Emit(0x48, 0xF7, 0xF1);       // div rcx
            Emit(0x48, 0xC1, 0xE0, 0x02); // shl rax, 2
            EmitMovMemFromReg(outLenSlot, Rax);
            // alloc string: total = 16 + outLen*2 + 2
            EmitMovRegFromMem(Rdx, outLenSlot);
            Emit(0x48, 0xC1, 0xE2, 0x01);
            Emit(0x48, 0x83, 0xC2, 0x12);
            EmitXor32(Rcx);
            Emit(0x41, 0xB8); EmitInt32(0x3000);
            Emit(0x41, 0xB9); EmitInt32(0x40);
            EmitCallVirtualAllocRaw();
            EmitMovMemFromReg(resultSlot, Rax);
            EmitMovRegFromMem(Rcx, outLenSlot);
            EmitMovMemDispFromReg(0, Rax, Rcx);
            EmitRegReg(0x01, Rcx, Rcx);
            EmitMovMemDispFromReg(8, Rax, Rcx);
            EmitXor32(Rax);
            EmitMovMemFromReg(StrNumSlot, Rax);  // i = 0
            EmitMovMemFromReg(ArrTmpSlot, Rax);  // acc = 0
            EmitMovMemFromReg(ArrTmp2Slot, Rax); // bits = 0
            EmitMovMemFromReg(ArrResSlot, Rax);  // out = 0
            string loopLabel = NewLocalLabel("buf-b64e-loop");
            string emitLoopLabel = NewLocalLabel("buf-b64e-emit");
            string emitDoneLabel = NewLocalLabel("buf-b64e-emitdone");
            string finishLabel = NewLocalLabel("buf-b64e-finish");
            string padLoopLabel = NewLocalLabel("buf-b64e-padloop");
            string padDoneLabel = NewLocalLabel("buf-b64e-paddone");
            MarkLocalLabel(loopLabel);
            EmitMovRegFromMem(Rax, StrArgSlot);
            EmitMovRegFromMemDisp(Rdx, Rax, 0);
            EmitMovRegFromMem(Rcx, StrNumSlot);
            EmitRegReg(0x39, Rcx, Rdx);
            EmitJccLocal(0x3, finishLabel); // jae finish
            // acc = (acc << 8) | byte[i]
            EmitMovRegFromMem(Rax, StrArgSlot);
            EmitMovRegFromMem(Rcx, StrNumSlot);
            Emit(0x0F, 0xB6, 0x94, 0x08); EmitInt32(16); // movzx edx, byte [rax+rcx+16]
            EmitMovRegFromMem(Rax, ArrTmpSlot);
            Emit(0x48, 0xC1, 0xE0, 0x08); // shl rax, 8
            EmitRegReg(0x09, Rax, Rdx);
            EmitMovMemFromReg(ArrTmpSlot, Rax);
            EmitMovRegFromMem(Rax, ArrTmp2Slot);
            Emit(0x48, 0x83, 0xC0, 0x08); // add rax, 8 (bits)
            EmitMovMemFromReg(ArrTmp2Slot, Rax);
            MarkLocalLabel(emitLoopLabel);
            EmitMovRegFromMem(Rax, ArrTmp2Slot);
            Emit(0x48, 0x83, 0xF8, 0x06); // cmp rax, 6
            EmitJccLocal(0x2, emitDoneLabel); // jb emitDone
            Emit(0x48, 0x83, 0xE8, 0x06); // sub rax, 6 (bits)
            EmitMovMemFromReg(ArrTmp2Slot, Rax);
            EmitRegReg(0x89, Rcx, Rax); // mov rcx, rax (bits)
            EmitMovRegFromMem(Rax, ArrTmpSlot);
            Emit(0x48, 0xD3, 0xE8);     // shr rax, cl
            Emit(0x48, 0x83, 0xE0, 0x3F); // and rax, 63
            EmitBufferBase64StoreChar(resultSlot, "$arrRes");
            EmitJmp(emitLoopLabel);
            MarkLocalLabel(emitDoneLabel);
            EmitIncSlot("$strNum");
            EmitJmp(loopLabel);
            MarkLocalLabel(finishLabel);
            // leftover bits -> one final char
            EmitMovRegFromMem(Rax, ArrTmp2Slot);
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0x4, padLoopLabel); // je padLoop (bits == 0)
            EmitMovRegImm64(Rcx, 6);
            EmitMovRegFromMem(Rax, ArrTmp2Slot);
            EmitRegReg(0x29, Rcx, Rax); // sub rcx, rax (6 - bits)
            EmitMovRegFromMem(Rax, ArrTmpSlot);
            Emit(0x48, 0xD3, 0xE0);     // shl rax, cl
            Emit(0x48, 0x83, 0xE0, 0x3F); // and rax, 63
            EmitBufferBase64StoreChar(resultSlot, "$arrRes");
            MarkLocalLabel(padLoopLabel);
            EmitMovRegFromMem(Rax, ArrResSlot);
            Emit(0x48, 0x83, 0xE0, 0x03); // and rax, 3
            EmitJccLocal(0x4, padDoneLabel); // je padDone
            EmitMovRegImm64(Rdx, 0x3D); // '='
            EmitMovRegFromMem(Rax, resultSlot);
            EmitMovRegFromMem(Rcx, ArrResSlot);
            EmitStoreCharWord(Rdx, Rax, Rcx);
            EmitIncSlot("$arrRes");
            EmitJmp(padLoopLabel);
            MarkLocalLabel(padDoneLabel);
        }

        /// <summary>Global heap environment (TR-036): built once (env object with one
        /// single-field cell per canonical field), cached at blob+56.</summary>
        private void EmitEnvGlobal(IrInstruction instruction)
        {
            if (instruction.Result is null) throw Unsupported(instruction);
            int resultSlot = SlotOffset(instruction.Result);
            string haveLabel = NewLocalLabel("env-global-have");
            string buildLabel = NewLocalLabel("env-global-build");
            string storeLabel = NewLocalLabel("env-global-store");

            EmitLeaString(Rax, 0);
            EmitMovRegFromMemDisp(Rcx, Rax, 56);   // cached global env?
            EmitRegReg(0x85, Rcx, Rcx);
            EmitJccLocal(0x4, buildLabel);         // je build when cache is null
            EmitRegReg(0x89, Rax, Rcx);
            EmitJmp(storeLabel);
            MarkLocalLabel(buildLabel);
            // +2 trailing slots (dyn head, prototype): dyn walks on the
            // global env (env-init cell copies go through the dyn path)
            // read the head at 16+count*8, which must be inside the alloc.
            EmitAllocRaw(envFields.Count, envFields.Count, 16 + (envFields.Count + 2) * 8);
            EmitMovMemFromReg(SlotOffset("$pathBase"), Rax);
            for (int i = 0; i < envFields.Count; i++)
            {
                EmitAllocRaw(1, 1, 24);            // cell { value }
                EmitMovMemFromReg(SlotOffset("$concatR"), Rax);
                EmitMovRegFromMem(Rax, SlotOffset("$pathBase"));
                EmitMovRegFromMem(Rcx, SlotOffset("$concatR"));
                EmitMovMemDispFromReg(16 + i * 8, Rax, Rcx);
            }
            EmitLeaString(Rcx, 0);
            EmitMovRegFromMem(Rax, SlotOffset("$pathBase"));
            EmitMovMemDispFromReg(56, Rcx, Rax);   // cache blob.globalEnv
            MarkLocalLabel(storeLabel);
            EmitMovMemFromReg(resultSlot, Rax);
        }

        // ---------- promise runtime (TR-033) ----------
        // Promise object: header[0]=4, header[8]=magic; fields state(+16),
        // value(+24), then-head(+32), then-tail(+40). Handler object fields:
        // onFulfilled(+16), onRejected(+24), child(+32), next(+40), kind(+48;
        // 0=then, 1=adopt, 2=finally, 3=finally-wait, 4=all-element, 5=race),
        // auxState(+56; all-element index), auxValue(+64), auxPromise(+72; all state).
        // Task object fields: promise(+16), handler(+24), nextTask(+32), queued
        // in blob0[16..24]. Blob0: +0 handler head, +8 thrown value, +16 mt head,
        // +24 mt tail, +32 call depth, +40 draining flag.

        private const long PromiseMagic = 0x50524F4D49534544; // "PROMISET"

        private int PromPtrSlot => SlotOffset("$promPtr");
        private int PromValueSlot => SlotOffset("$promValue");
        private int PromStateSlot => SlotOffset("$promState");
        private int PromParentSlot => SlotOffset("$promParent");
        private int PromHandlerSlot => SlotOffset("$promHandler");
        private int PromTaskSlot => SlotOffset("$promTask");
        private int PromCurSlot => SlotOffset("$promCur");
        private int PromNextSlot => SlotOffset("$promNext");
        private int MtTaskSlot => SlotOffset("$mtTask");
        private int MtPromiseSlot => SlotOffset("$mtPromise");
        private int MtHandlerSlot => SlotOffset("$mtHandler");
        private int MtChildSlot => SlotOffset("$mtChild");
        private int MtCbSlot => SlotOffset("$mtCb");
        private int MtCbResultSlot => SlotOffset("$mtCbResult");
        private int MtKindSlot => SlotOffset("$mtKind");
        private int MtStateSlot => SlotOffset("$mtState");
        private int MtValueSlot => SlotOffset("$mtValue");
        private int MtThrewSlot => SlotOffset("$mtThrew");

        /// <summary>VirtualAlloc a zeroed object; rax = pointer (traps on failure).</summary>
        private void EmitAllocRaw(long header0, long header8, int totalSize)
        {
            EmitXor32(Rcx);
            EmitMovRegImm64(Rdx, totalSize);
            Emit(0x41, 0xB8); EmitInt32(0x3000);
            Emit(0x41, 0xB9); EmitInt32(0x40);
            EmitCallVirtualAllocRaw();
            Emit(0x48, 0xC7, 0x00); EmitInt32((int)header0);          // [rax] = header0
            if (header8 is >= int.MinValue and <= int.MaxValue)
            {
                Emit(0x48, 0xC7, 0x40, 0x08); EmitInt32((int)header8); // [rax+8] = header8
            }
            else
            {
                EmitMovRegImm64(Rcx, header8);
                EmitMovMemDispFromReg(8, Rax, Rcx);
            }
        }

        private void EmitAllocPromiseToSlot(int slot)
        {
            // Promise layout: fields state(+16), value(+24), then-head(+32),
            // then-tail(+40), handled flag(+48), registry next(+56) (TR-048).
            EmitAllocRaw(4, PromiseMagic, 64);
            EmitMovMemFromReg(slot, Rax);
            // Link into the blob registry (+128) for unhandled scanning.
            EmitLeaString(Rcx, 0);
            EmitMovRegFromMemDisp(Rdx, Rcx, 128);
            EmitMovMemDispFromReg(56, Rax, Rdx);
            EmitMovMemDispFromReg(128, Rcx, Rax);
        }

        /// <summary>Jump to notPromiseLabel unless rax could be a heap promise pointer.
        /// Values are untagged, so small/unaligned integers must never be dereferenced
        /// as promise objects during adoption/await checks (TR-034).</summary>
        private void EmitJumpIfNotPromiseLike(string notPromiseLabel)
        {
            EmitRegReg(0x89, Rcx, Rax);              // mov rcx, rax
            Emit(0x48, 0x83, 0xE1, 0x07);            // and rcx, 7
            EmitJccLocal(0x5, notPromiseLabel);      // jne notPromise (unaligned)
            EmitMovRegImm64(Rdx, 0x10000);
            EmitRegReg(0x39, Rax, Rdx);              // cmp rax, rdx
            EmitJccLocal(0x2, notPromiseLabel);      // jb notPromise (below heap range)
        }

        /// <summary>cmp [ptrReg+8] against the promise magic (flags set; ptrReg not rcx/rdx).</summary>
        private void EmitCmpPromiseMagic(int ptrReg)
        {
            EmitMovRegFromMemDisp(Rcx, ptrReg, 8);
            EmitMovRegImm64(Rdx, PromiseMagic);
            EmitRegReg(0x39, Rcx, Rdx); // cmp rcx, rdx
        }

        /// <summary>Enqueue a microtask for (promiseSlot, handlerSlot); inputs are slot offsets.</summary>
        private void EmitEnqueueTask(int promiseSlot, int handlerSlot)
        {
            string nonemptyLabel = NewLocalLabel("mt-enqueue-tail");
            string doneLabel = NewLocalLabel("mt-enqueue-done");
            EmitAllocRaw(3, 3, 40);
            EmitMovMemFromReg(PromTaskSlot, Rax);
            EmitMovRegFromMem(Rcx, promiseSlot);
            EmitMovMemDispFromReg(16, Rax, Rcx);   // task.promise
            EmitMovRegFromMem(Rcx, handlerSlot);
            EmitMovMemDispFromReg(24, Rax, Rcx);   // task.handler
            EmitLeaString(Rcx, 0);                  // rcx = &blob
            EmitMovRegFromMemDisp(Rdx, Rcx, 24);   // rdx = tail
            EmitRegReg(0x85, Rdx, Rdx);
            EmitJccNotEqual(nonemptyLabel);
            EmitMovRegFromMem(Rax, PromTaskSlot);
            EmitMovMemDispFromReg(16, Rcx, Rax);   // head = task
            EmitMovMemDispFromReg(24, Rcx, Rax);   // tail = task
            EmitJmp(doneLabel);
            MarkLocalLabel(nonemptyLabel);
            EmitMovMemDispFromReg(32, Rdx, Rax);   // tail.nextTask = task (rax still task)
            EmitMovMemDispFromReg(24, Rcx, Rax);   // tail = task
            MarkLocalLabel(doneLabel);
        }

        /// <summary>Append handler to the promise's handler list; enqueue a task if already settled.
        /// Registration marks the promise handled for unhandled-rejection
        /// reporting (TR-048).</summary>
        private void EmitRegisterHandler(int parentSlot, int handlerSlot)
        {
            string handledDoneLabel = NewLocalLabel("prom-handled-done");
            EmitMovRegFromMem(Rax, parentSlot);
            EmitRegReg(0x89, Rcx, Rax);
            Emit(0x48, 0x83, 0xE1, 0x07); // and rcx, 7
            EmitJccLocal(0x5, handledDoneLabel); // jne done (unaligned)
            EmitMovRegImm64(Rdx, 0x10000);
            EmitRegReg(0x39, Rax, Rdx);
            EmitJccLocal(0x2, handledDoneLabel); // jb done (below heap range)
            EmitMovRegImm64(Rdx, 1);
            EmitMovMemDispFromReg(48, Rax, Rdx); // handled = 1
            MarkLocalLabel(handledDoneLabel);
            string tailLabel = NewLocalLabel("prom-tail");
            string appendedLabel = NewLocalLabel("prom-appended");
            string doneLabel = NewLocalLabel("prom-registered");
            EmitMovRegFromMem(Rax, parentSlot);
            EmitMovRegFromMem(Rcx, handlerSlot);
            EmitMovRegFromMemDisp(Rdx, Rax, 40);   // tail
            EmitRegReg(0x85, Rdx, Rdx);
            EmitJccNotEqual(tailLabel);
            EmitMovMemDispFromReg(32, Rax, Rcx);   // head = handler
            EmitJmp(appendedLabel);
            MarkLocalLabel(tailLabel);
            EmitMovMemDispFromReg(40, Rdx, Rcx);   // tail.next = handler
            MarkLocalLabel(appendedLabel);
            EmitMovRegFromMem(Rax, parentSlot);
            EmitMovRegFromMem(Rcx, handlerSlot);
            EmitMovMemDispFromReg(40, Rax, Rcx);   // tail = handler
            EmitMovRegFromMem(Rax, parentSlot);
            EmitMovRegFromMemDisp(Rcx, Rax, 16);   // state
            EmitRegReg(0x85, Rcx, Rcx);
            EmitJccEqualLocal(doneLabel);
            EmitEnqueueTask(parentSlot, handlerSlot);
            MarkLocalLabel(doneLabel);
        }

        /// <summary>Settle $promPtr to the given state with $promValue (first settlement wins),
        /// enqueueing a task per registered handler.</summary>
        private void EmitSettlePromise(int? immediateState)
        {
            string loopLabel = NewLocalLabel("prom-settle-loop");
            string doneLabel = NewLocalLabel("prom-settled");
            EmitMovRegFromMem(Rax, PromPtrSlot);
            EmitMovRegFromMemDisp(Rcx, Rax, 16);
            EmitRegReg(0x85, Rcx, Rcx);
            EmitJccNotEqual(doneLabel);            // already settled: no-op
            if (immediateState is { } state)
            {
                Emit(0x48, 0xC7, 0x40, 0x10); EmitInt32(state); // [rax+16] = state
            }
            else
            {
                EmitMovRegFromMem(Rcx, PromStateSlot);
                EmitMovMemDispFromReg(16, Rax, Rcx);
            }
            EmitMovRegFromMem(Rcx, PromValueSlot);
            EmitMovMemDispFromReg(24, Rax, Rcx);   // [rax+24] = value
            EmitMovRegFromMemDisp(Rcx, Rax, 32);
            EmitMovMemFromReg(PromCurSlot, Rcx);   // cur = head
            MarkLocalLabel(loopLabel);
            EmitMovRegFromMem(Rax, PromCurSlot);
            EmitRegReg(0x85, Rax, Rax);
            EmitJccEqualLocal(doneLabel);
            EmitMovRegFromMemDisp(Rcx, Rax, 40);
            EmitMovMemFromReg(PromNextSlot, Rcx);  // next = cur.next
            EmitEnqueueTask(PromPtrSlot, PromCurSlot);
            EmitMovRegFromMem(Rcx, PromNextSlot);
            EmitMovMemFromReg(PromCurSlot, Rcx);
            EmitJmp(loopLabel);
            MarkLocalLabel(doneLabel);
        }

        /// <summary>Resolve $promPtr with $promValue, adopting it if it is a promise.</summary>
        private void EmitResolvePromise()
        {
            string plainLabel = NewLocalLabel("prom-plain");
            string doneLabel = NewLocalLabel("prom-resolved");
            EmitMovRegFromMem(Rax, PromPtrSlot);
            EmitMovRegFromMemDisp(Rcx, Rax, 16);
            EmitRegReg(0x85, Rcx, Rcx);
            EmitJccNotEqual(doneLabel);            // already settled: no-op
            EmitMovRegFromMem(Rax, PromValueSlot);
            EmitRegReg(0x85, Rax, Rax);
            EmitJccEqualLocal(plainLabel);
            EmitJumpIfNotPromiseLike(plainLabel);
            EmitCmpPromiseMagic(Rax);
            EmitJccNotEqual(plainLabel);
            // Adopt: register a kind=1 handler on the value promise.
            EmitAllocRaw(8, 8, 80);
            EmitMovMemFromReg(PromHandlerSlot, Rax);
            EmitMovRegFromMem(Rcx, PromPtrSlot);
            EmitMovMemDispFromReg(32, Rax, Rcx);   // handler.child = $promPtr (rax still handler)
            Emit(0x48, 0xC7, 0x40, 0x30); EmitInt32(1); // handler.kind = 1 (adopt)
            EmitMovRegFromMem(Rcx, PromValueSlot);
            EmitMovMemFromReg(PromParentSlot, Rcx);
            EmitRegisterHandler(PromParentSlot, PromHandlerSlot);
            EmitJmp(doneLabel);
            MarkLocalLabel(plainLabel);
            EmitSettlePromise(1);
            MarkLocalLabel(doneLabel);
        }

        private void EmitPromiseCall(IrInstruction instruction, string target)
        {
            switch (target)
            {
                case "$promiseNew":
                {
                    if (instruction.Result is null) throw Unsupported(instruction);
                    EmitAllocPromiseToSlot(SlotOffset(instruction.Result));
                    break;
                }
                case "$promiseResolveStatic":
                {
                    if (instruction.Arguments.Count != 1) throw Unsupported(instruction);
                    LoadIntOperand(instruction.Arguments[0].Operand, Rax, "$promiseResolve");
                    EmitMovMemFromReg(PromValueSlot, Rax);
                    EmitAllocPromiseToSlot(PromPtrSlot);
                    EmitResolvePromise();
                    if (instruction.Result is not null)
                    {
                        EmitMovRegFromMem(Rax, PromPtrSlot);
                        EmitMovMemFromReg(SlotOffset(instruction.Result), Rax);
                    }
                    break;
                }
                case "$promiseRejectStatic":
                {
                    if (instruction.Arguments.Count != 1) throw Unsupported(instruction);
                    LoadIntOperand(instruction.Arguments[0].Operand, Rax, "$promiseReject");
                    EmitMovMemFromReg(PromValueSlot, Rax);
                    EmitAllocPromiseToSlot(PromPtrSlot);
                    EmitSettlePromise(2);
                    if (instruction.Result is not null)
                    {
                        EmitMovRegFromMem(Rax, PromPtrSlot);
                        EmitMovMemFromReg(SlotOffset(instruction.Result), Rax);
                    }
                    break;
                }
                case "$promiseThen": EmitPromiseThen(instruction); break;
                case "$promiseAll": EmitPromiseAllRace(instruction, combinator: 0); break;
                case "$promiseRace": EmitPromiseAllRace(instruction, combinator: 1); break;
                case "$promiseAllSettled": EmitPromiseAllRace(instruction, combinator: 2); break;
                case "$promiseAny": EmitPromiseAllRace(instruction, combinator: 3); break;
                case "$promiseSettleResolve":
                {
                    if (instruction.Arguments.Count != 2) throw Unsupported(instruction);
                    LoadIntOperand(instruction.Arguments[0].Operand, Rax, "$promiseSettleResolve");
                    EmitMovMemFromReg(PromPtrSlot, Rax);
                    LoadIntOperand(instruction.Arguments[1].Operand, Rax, "$promiseSettleResolve");
                    EmitMovMemFromReg(PromValueSlot, Rax);
                    EmitResolvePromise();
                    break;
                }
                case "$promiseSettleReject":
                {
                    if (instruction.Arguments.Count != 2) throw Unsupported(instruction);
                    LoadIntOperand(instruction.Arguments[0].Operand, Rax, "$promiseSettleReject");
                    EmitMovMemFromReg(PromPtrSlot, Rax);
                    LoadIntOperand(instruction.Arguments[1].Operand, Rax, "$promiseSettleReject");
                    EmitMovMemFromReg(PromValueSlot, Rax);
                    EmitSettlePromise(2);
                    break;
                }
                case "$promiseSettleBound":
                {
                    // Bound resolve/reject object {promise(+16), fulfilled(+24)} (TR-034).
                    if (instruction.Arguments.Count != 2) throw Unsupported(instruction);
                    string resolveLabel = NewLocalLabel("prom-bound-resolve");
                    string doneLabel = NewLocalLabel("prom-bound-done");
                    LoadIntOperand(instruction.Arguments[0].Operand, Rax, "$promiseSettleBound");
                    EmitMovMemFromReg(PromParentSlot, Rax);
                    EmitMovRegFromMemDisp(Rcx, Rax, 16);
                    EmitMovMemFromReg(PromPtrSlot, Rcx);
                    EmitMovRegFromMemDisp(Rcx, Rax, 24);
                    EmitMovMemFromReg(PromStateSlot, Rcx);
                    LoadIntOperand(instruction.Arguments[1].Operand, Rax, "$promiseSettleBound");
                    EmitMovMemFromReg(PromValueSlot, Rax);
                    EmitMovRegFromMem(Rax, PromStateSlot);
                    EmitMovRegImm64(Rdx, 1);
                    EmitRegReg(0x39, Rax, Rdx);
                    EmitJccLocal(0x4, resolveLabel);   // je resolve
                    EmitSettlePromise(2);
                    EmitJmp(doneLabel);
                    MarkLocalLabel(resolveLabel);
                    EmitResolvePromise();
                    MarkLocalLabel(doneLabel);
                    break;
                }
                default: throw Unsupported(target, instruction);
            }
        }

        /// <summary>Promise.all / Promise.race (TR-035) over a runtime array:
        /// each element gets an internal kind=4/5 handler (or settles immediately
        /// when it is not a promise); all() fulfils with a fresh results array.</summary>
        /// <summary>allSettled status object {status, value|reason} (dyn
        /// object) into $promCur (TR-048).</summary>
        private void EmitSettledStatusObject(bool fulfilled, int valueSlot)
        {
            EmitAllocRaw(0, 0, 32);
            EmitMovMemFromReg(PromCurSlot, Rax);
            EmitFsDynStoreString(PromCurSlot, "status", fulfilled ? "fulfilled" : "rejected");
            EmitFsDynStore(PromCurSlot, fulfilled ? "value" : "reason", valueSlot);
        }

        /// <summary>AggregateError object {name,message,errors} for Promise.any
        /// exhaustion (TR-048); pointer left in rax.</summary>
        private void EmitAggregateError(int errorsSlot)
        {
            EmitAllocRaw(0, 0, 32);
            EmitMovMemFromReg(PromCurSlot, Rax);
            EmitFsDynStoreString(PromCurSlot, "name", "AggregateError");
            EmitFsDynStoreString(PromCurSlot, "message", "All promises were rejected");
            EmitFsDynStore(PromCurSlot, "errors", errorsSlot);
            EmitMovRegFromMem(Rax, PromCurSlot);
        }

        /// <summary>Promise combinators (TR-035/TR-048): combinator 0=all,
        /// 1=race, 2=allSettled, 3=any. Handler kinds: 4=all-element,
        /// 5=race-element, 6=allSettled-element, 7=any-element.</summary>
        private void EmitPromiseAllRace(IrInstruction instruction, int combinator)
        {
            if (instruction.Arguments.Count != 2) throw Unsupported(instruction);
            int stateSlot = SlotOffset("$allState");
            int resultsSlot = SlotOffset("$allResults");
            int indexSlot = SlotOffset("$allIndex");
            int elemSlot = SlotOffset("$allElem");
            int totalSlot = SlotOffset("$pathTotal");
            string loopTopLabel = NewLocalLabel("prom-all-top");
            string doneLabel = NewLocalLabel("prom-all-done");
            string notPromiseLabel = NewLocalLabel("prom-all-not-promise");
            string nextElemLabel = NewLocalLabel("prom-all-next");

            LoadIntOperand(instruction.Arguments[0].Operand, Rax, "$promiseAllRace");
            EmitMovMemFromReg(PromPtrSlot, Rax);            // result promise
            LoadIntOperand(instruction.Arguments[1].Operand, Rax, "$promiseAllRace");
            EmitMovMemFromReg(PromParentSlot, Rax);         // input array
            EmitMovRegFromMemDisp(Rcx, Rax, 0);
            EmitMovMemFromReg(totalSlot, Rcx);              // count

            if (combinator != 1)
            {
                // results = fresh array of count elements
                EmitMovRegFromMem(Rdx, totalSlot);
                EmitRegReg(0x01, Rdx, Rdx);
                EmitRegReg(0x01, Rdx, Rdx);
                EmitRegReg(0x01, Rdx, Rdx);
                // +48: header plus slack so dyn-find walks on the array
                // (unknown-layout element loads) land in zeroed capacity.
                Emit(0x48, 0x83, 0xC2, 0x30);               // add rdx, 48
                EmitXor32(Rcx);
                Emit(0x41, 0xB8); EmitInt32(0x3000);
                Emit(0x41, 0xB9); EmitInt32(0x40);
                EmitCallVirtualAllocRaw();
                EmitMovMemFromReg(resultsSlot, Rax);
                EmitMovRegFromMem(Rcx, totalSlot);
                EmitMovMemDispFromReg(0, Rax, Rcx);
                EmitMovMemDispFromReg(8, Rax, Rcx);
                // state = { remaining: count, results, resultPromise }
                EmitAllocRaw(3, 3, 40);
                EmitMovMemFromReg(stateSlot, Rax);
                EmitMovRegFromMem(Rcx, totalSlot);
                EmitMovMemDispFromReg(16, Rax, Rcx);
                EmitMovRegFromMem(Rcx, resultsSlot);
                EmitMovMemDispFromReg(24, Rax, Rcx);
                EmitMovRegFromMem(Rcx, PromPtrSlot);
                EmitMovMemDispFromReg(32, Rax, Rcx);
                EmitXor32(Rax);
                EmitMovMemFromReg(indexSlot, Rax);          // index = 0 (before the jump below)
                // count == 0: fulfil immediately with the empty results array
                EmitMovRegFromMem(Rax, totalSlot);
                EmitRegReg(0x85, Rax, Rax);
                EmitJccLocal(0x5, loopTopLabel);            // jne loop (index initialized below)
                if (combinator == 3)
                {
                    // Promise.any([]) rejects with an AggregateError.
                    EmitAggregateError(resultsSlot);
                    EmitMovMemFromReg(PromValueSlot, Rax);
                    EmitSettlePromise(2);
                }
                else
                {
                    EmitMovRegFromMem(Rax, resultsSlot);
                    EmitMovMemFromReg(PromValueSlot, Rax);
                    EmitSettlePromise(1);
                }
                EmitJmp(doneLabel);
            }

            EmitXor32(Rax);
            EmitMovMemFromReg(indexSlot, Rax);
            MarkLocalLabel(loopTopLabel);
            EmitMovRegFromMem(Rax, indexSlot);
            EmitMovRegFromMem(Rcx, totalSlot);
            EmitRegReg(0x39, Rax, Rcx);
            EmitJccLocal(0x3, doneLabel);                   // jae done
            EmitMovRegFromMem(Rax, PromParentSlot);
            EmitMovRegFromMem(Rcx, indexSlot);
            EmitMovRegFromIndex(Rdx, Rax, Rcx, 16);         // element
            EmitMovMemFromReg(elemSlot, Rdx);
            EmitRegReg(0x85, Rax, Rax);                     // (rax holds array; reload elem below)
            EmitMovRegFromMem(Rax, elemSlot);
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0x4, notPromiseLabel);             // je notPromise (null)
            EmitJumpIfNotPromiseLike(notPromiseLabel);
            EmitCmpPromiseMagic(Rax);
            EmitJccLocal(0x5, notPromiseLabel);             // jne notPromise

            // Promise element: register an internal handler.
            EmitAllocRaw(8, 8, 80);
            EmitMovMemFromReg(PromHandlerSlot, Rax);
            EmitMovRegFromMem(Rcx, PromPtrSlot);
            EmitMovMemDispFromReg(32, Rax, Rcx);            // child = result promise
            Emit(0x48, 0xC7, 0x40, 0x30); EmitInt32(combinator switch { 1 => 5, 2 => 6, 3 => 7, _ => 4 }); // kind
            if (combinator != 1)
            {
                EmitMovRegFromMem(Rcx, indexSlot);
                EmitMovMemDispFromReg(56, Rax, Rcx);        // auxState = index
                EmitMovRegFromMem(Rcx, stateSlot);
                EmitMovMemDispFromReg(72, Rax, Rcx);        // auxPromise = state object
            }
            EmitRegisterHandler(elemSlot, PromHandlerSlot);
            EmitJmp(nextElemLabel);

            MarkLocalLabel(notPromiseLabel);
            if (combinator is 1 or 3)
            {
                // race/any: a non-promise element fulfils immediately
                // (settle-once makes later settlements no-ops).
                EmitMovRegFromMem(Rax, elemSlot);
                EmitMovMemFromReg(PromValueSlot, Rax);
                EmitSettlePromise(1);
            }
            else
            {
                // all/allSettled: results[index] = element (wrapped for
                // allSettled); remaining--; settle at zero.
                if (combinator == 2)
                {
                    EmitSettledStatusObject(fulfilled: true, elemSlot);
                    EmitMovRegFromMem(Rdx, PromCurSlot);
                    EmitMovRegFromMem(Rax, resultsSlot);
                    EmitMovRegFromMem(Rcx, indexSlot);
                }
                else
                {
                    EmitMovRegFromMem(Rax, resultsSlot);
                    EmitMovRegFromMem(Rcx, indexSlot);
                    EmitMovRegFromMem(Rdx, elemSlot);
                }
                EmitMovMemIndexFromReg(Rax, Rcx, Rdx, 16);
                EmitMovRegFromMem(Rax, stateSlot);
                EmitMovRegFromMemDisp(Rcx, Rax, 16);
                Emit(0x48, 0xFF, 0xC9);                     // dec rcx
                EmitMovMemDispFromReg(16, Rax, Rcx);
                EmitRegReg(0x85, Rcx, Rcx);
                EmitJccLocal(0x5, nextElemLabel);           // jne next
                EmitMovRegFromMem(Rax, resultsSlot);
                EmitMovMemFromReg(PromValueSlot, Rax);
                EmitSettlePromise(1);
            }

            MarkLocalLabel(nextElemLabel);
            EmitIncSlot("$allIndex");
            EmitJmp(loopTopLabel);
            MarkLocalLabel(doneLabel);
        }

        private void EmitPromiseThen(IrInstruction instruction)
        {
            if (instruction.Arguments.Count != 5) throw Unsupported(instruction);
            int kind = (int)(instruction.Arguments[4].Operand.Constant?.Number ?? 0);
            LoadIntOperand(instruction.Arguments[0].Operand, Rax, "$promiseThen");
            EmitMovMemFromReg(PromParentSlot, Rax);
            LoadIntOperand(instruction.Arguments[1].Operand, Rax, "$promiseThen");
            EmitMovMemFromReg(MtCbSlot, Rax);      // onFulfilled (scratch)
            LoadIntOperand(instruction.Arguments[2].Operand, Rax, "$promiseThen");
            EmitMovMemFromReg(MtValueSlot, Rax);   // onRejected (scratch)
            LoadIntOperand(instruction.Arguments[3].Operand, Rax, "$promiseThen");
            EmitMovMemFromReg(MtChildSlot, Rax);   // child (scratch)
            EmitAllocRaw(8, 8, 80);
            EmitMovMemFromReg(PromHandlerSlot, Rax);
            EmitMovRegFromMem(Rcx, MtCbSlot);
            EmitMovMemDispFromReg(16, Rax, Rcx);   // onFulfilled
            EmitMovRegFromMem(Rcx, MtValueSlot);
            EmitMovMemDispFromReg(24, Rax, Rcx);   // onRejected
            EmitMovRegFromMem(Rcx, MtChildSlot);
            EmitMovMemDispFromReg(32, Rax, Rcx);   // child
            Emit(0x48, 0xC7, 0x40, 0x30); EmitInt32(kind); // kind
            EmitRegisterHandler(PromParentSlot, PromHandlerSlot);
        }

        /// <summary>Invoke $mtCb (with $mtValue as its argument when passValue) under a
        /// native handler record; sets $mtThrew/$mtCbResult (reason lands in $mtValue).</summary>
        private void EmitInvokeMicrotaskCallback(bool passValue)
        {
            int recSlot = SlotOffset("$mtRec");
            string catchLabel = NewLocalLabel("mt-catch");
            string afterLabel = NewLocalLabel("mt-after");
            EmitXor32(Rax);
            EmitMovMemFromReg(MtThrewSlot, Rax);
            EmitLeaString(Rax, 0);
            EmitMovRegFromMemDisp(Rcx, Rax, 0);
            EmitMovMemFromReg(recSlot, Rcx);                       // record.prev
            EmitLeaBlock(Rax, catchLabel);
            EmitMovMemFromReg(SlotOffset("$mtRec#addr"), Rax);     // record.handler
            EmitMovMemFromReg(SlotOffset("$mtRec#rbp"), Rbp);
            EmitMovMemFromReg(SlotOffset("$mtRec#rsp"), Rsp);
            EmitLeaRegRspDisp(Rax, SlotOffset("$mtExc"));
            EmitLeaRegRspDisp(Rdx, recSlot);
            EmitMovMemDispFromReg(32, Rdx, Rax);                   // record.excSlotAddr
            EmitLeaString(Rax, 0);
            EmitMovRegFromMemDisp(Rcx, Rax, 32);
            EmitLeaRegRspDisp(Rdx, recSlot);
            EmitMovMemDispFromReg(40, Rdx, Rcx);                   // record.depth
            EmitLeaString(Rax, 0);
            EmitLeaRegRspDisp(Rdx, recSlot);
            EmitMovMemDispFromReg(0, Rax, Rdx);                    // head = record
            // Closures carry {code(+16), env(+24)}; env goes in r10 (TR-036).
            EmitMovRegFromMem(Rax, MtCbSlot);
            EmitMovRegFromMemDisp(R10, Rax, 24);
            EmitMovRegFromMemDisp(Rax, Rax, 16);
            if (passValue) EmitMovRegFromMem(Rcx, MtValueSlot);
            EmitSubRsp(32);
            Emit(0xFF, 0xD0);                                      // call rax
            EmitAddRsp(32);
            EmitMovMemFromReg(MtCbResultSlot, Rax);
            EmitLeaString(Rax, 0);
            EmitMovRegFromMem(Rcx, recSlot);
            EmitMovMemDispFromReg(0, Rax, Rcx);                    // head = record.prev
            EmitJmp(afterLabel);
            MarkLocalLabel(catchLabel);
            EmitLeaString(Rax, 0);
            EmitMovRegFromMemDisp(Rcx, Rax, 8);                    // thrown reason
            EmitMovMemFromReg(MtValueSlot, Rcx);
            EmitMovRegImm64(Rax, 1);
            EmitMovMemFromReg(MtThrewSlot, Rax);
            EmitLeaString(Rax, 0);
            EmitMovRegFromMem(Rcx, recSlot);
            EmitMovMemDispFromReg(0, Rax, Rcx);                    // pop record
            MarkLocalLabel(afterLabel);
        }

        private void EmitPromiseSettleChildFromMt()
        {
            EmitMovRegFromMem(Rax, MtChildSlot);
            EmitMovMemFromReg(PromPtrSlot, Rax);
            EmitMovRegFromMem(Rax, MtValueSlot);
            EmitMovMemFromReg(PromValueSlot, Rax);
            EmitMovRegFromMem(Rax, MtStateSlot);
            EmitMovMemFromReg(PromStateSlot, Rax);
            EmitSettlePromise(null);
        }

        /// <summary>Execute the microtask in $mtTask (head handler of a settled promise).</summary>
        private void EmitExecuteMicrotask()
        {
            string endLabel = NewLocalLabel("mt-end");
            string adoptLabel = NewLocalLabel("mt-adopt");
            string finallyWaitLabel = NewLocalLabel("mt-finally-wait");
            string finallyLabel = NewLocalLabel("mt-finally");
            string thenLabel = NewLocalLabel("mt-then");
            string finallyPassLabel = NewLocalLabel("mt-finally-pass");
            string finallyRejectLabel = NewLocalLabel("mt-finally-reject");
            string finallyRejectResultLabel = NewLocalLabel("mt-finally-reject-result");
            string finallyRegisterLabel = NewLocalLabel("mt-finally-register");
            string allElementLabel = NewLocalLabel("mt-all-element");
            string allRejectLabel = NewLocalLabel("mt-all-reject");
            string settledElementLabel = NewLocalLabel("mt-settled-element");
            string settledRejectedLabel = NewLocalLabel("mt-settled-rejected");
            string settledStoreLabel = NewLocalLabel("mt-settled-store");
            string anyElementLabel = NewLocalLabel("mt-any-element");
            string anyFulfilledLabel = NewLocalLabel("mt-any-fulfilled");
            string thenFulfilledLabel = NewLocalLabel("mt-then-fulfilled");
            string thenHaveCbLabel = NewLocalLabel("mt-then-have-cb");
            string thenPassLabel = NewLocalLabel("mt-then-pass");
            string thenRejectLabel = NewLocalLabel("mt-then-reject");

            EmitMovRegFromMem(Rax, MtTaskSlot);
            EmitMovRegFromMemDisp(Rcx, Rax, 16);
            EmitMovMemFromReg(MtPromiseSlot, Rcx);
            EmitMovRegFromMemDisp(Rcx, Rax, 24);
            EmitMovMemFromReg(MtHandlerSlot, Rcx);
            EmitMovRegFromMem(Rax, MtHandlerSlot);
            EmitMovRegFromMemDisp(Rcx, Rax, 32);
            EmitMovMemFromReg(MtChildSlot, Rcx);
            EmitMovRegFromMemDisp(Rcx, Rax, 48);
            EmitMovMemFromReg(MtKindSlot, Rcx);
            EmitMovRegFromMem(Rax, MtPromiseSlot);
            EmitMovRegFromMemDisp(Rcx, Rax, 16);
            EmitMovMemFromReg(MtStateSlot, Rcx);
            EmitMovRegFromMemDisp(Rcx, Rax, 24);
            EmitMovMemFromReg(MtValueSlot, Rcx);

            // kind == 1 (adopt)
            EmitMovRegFromMem(Rcx, MtKindSlot);
            EmitMovRegImm64(Rdx, 1);
            EmitRegReg(0x39, Rcx, Rdx);
            EmitJccEqualLocal(adoptLabel);
            // kind == 3 (finally-wait)
            EmitMovRegFromMem(Rcx, MtKindSlot);
            EmitMovRegImm64(Rdx, 3);
            EmitRegReg(0x39, Rcx, Rdx);
            EmitJccEqualLocal(finallyWaitLabel);
            // kind == 2 (finally)
            EmitMovRegFromMem(Rcx, MtKindSlot);
            EmitMovRegImm64(Rdx, 2);
            EmitRegReg(0x39, Rcx, Rdx);
            EmitJccEqualLocal(finallyLabel);
            // kind == 5 (race): first settlement wins, same as adopt.
            EmitMovRegFromMem(Rcx, MtKindSlot);
            EmitMovRegImm64(Rdx, 5);
            EmitRegReg(0x39, Rcx, Rdx);
            EmitJccEqualLocal(adoptLabel);
            // kind == 4 (all-element)
            EmitMovRegFromMem(Rcx, MtKindSlot);
            EmitMovRegImm64(Rdx, 4);
            EmitRegReg(0x39, Rcx, Rdx);
            EmitJccEqualLocal(allElementLabel);
            // kind == 6 (allSettled-element, TR-048)
            EmitMovRegFromMem(Rcx, MtKindSlot);
            EmitMovRegImm64(Rdx, 6);
            EmitRegReg(0x39, Rcx, Rdx);
            EmitJccEqualLocal(settledElementLabel);
            // kind == 7 (any-element, TR-048)
            EmitMovRegFromMem(Rcx, MtKindSlot);
            EmitMovRegImm64(Rdx, 7);
            EmitRegReg(0x39, Rcx, Rdx);
            EmitJccEqualLocal(anyElementLabel);
            EmitJmp(thenLabel);

            MarkLocalLabel(adoptLabel);
            EmitPromiseSettleChildFromMt();
            EmitJmp(endLabel);

            MarkLocalLabel(finallyWaitLabel);
            EmitMovRegFromMem(Rax, MtHandlerSlot);
            EmitMovRegFromMemDisp(Rcx, Rax, 56);
            EmitMovMemFromReg(PromStateSlot, Rcx);  // auxState
            EmitMovRegFromMemDisp(Rcx, Rax, 64);
            EmitMovMemFromReg(PromValueSlot, Rcx);  // auxValue
            EmitMovRegFromMem(Rax, MtChildSlot);
            EmitMovMemFromReg(PromPtrSlot, Rax);
            EmitSettlePromise(null);
            EmitJmp(endLabel);

            MarkLocalLabel(finallyLabel);
            EmitMovRegFromMem(Rax, MtHandlerSlot);
            EmitMovRegFromMemDisp(Rcx, Rax, 16);
            EmitMovMemFromReg(MtCbSlot, Rcx);       // finally callback
            EmitRegReg(0x85, Rcx, Rcx);
            EmitJccEqualLocal(finallyPassLabel);
            EmitInvokeMicrotaskCallback(passValue: false);
            EmitMovRegFromMem(Rax, MtThrewSlot);
            EmitRegReg(0x85, Rax, Rax);
            EmitJccNotEqual(finallyRejectLabel);
            EmitMovRegFromMem(Rax, MtCbResultSlot);
            EmitRegReg(0x85, Rax, Rax);
            EmitJccEqualLocal(finallyPassLabel);
            EmitJumpIfNotPromiseLike(finallyPassLabel);
            EmitCmpPromiseMagic(Rax);
            EmitJccNotEqual(finallyPassLabel);
            EmitMovRegFromMemDisp(Rcx, Rax, 16);   // result promise state
            EmitMovRegImm64(Rdx, 1);
            EmitRegReg(0x39, Rcx, Rdx);
            EmitJccEqualLocal(finallyPassLabel);
            EmitMovRegImm64(Rdx, 2);
            EmitRegReg(0x39, Rcx, Rdx);
            EmitJccEqualLocal(finallyRejectResultLabel);
            EmitJmp(finallyRegisterLabel);
            MarkLocalLabel(finallyPassLabel);
            EmitPromiseSettleChildFromMt();
            EmitJmp(endLabel);
            MarkLocalLabel(finallyRejectLabel);
            EmitMovRegFromMem(Rax, MtChildSlot);
            EmitMovMemFromReg(PromPtrSlot, Rax);
            EmitMovRegFromMem(Rax, MtValueSlot);
            EmitMovMemFromReg(PromValueSlot, Rax);
            EmitSettlePromise(2);
            EmitJmp(endLabel);
            MarkLocalLabel(finallyRejectResultLabel);
            EmitMovRegFromMem(Rax, MtCbResultSlot);
            EmitMovRegFromMemDisp(Rcx, Rax, 24);
            EmitMovMemFromReg(PromValueSlot, Rcx);
            EmitMovRegFromMem(Rax, MtChildSlot);
            EmitMovMemFromReg(PromPtrSlot, Rax);
            EmitSettlePromise(2);
            EmitJmp(endLabel);
            MarkLocalLabel(finallyRegisterLabel);
            // Register a finally-wait handler on the callback's pending promise.
            EmitAllocRaw(8, 8, 80);
            EmitMovMemFromReg(PromHandlerSlot, Rax);
            EmitMovRegFromMem(Rcx, MtChildSlot);
            EmitMovMemDispFromReg(32, Rax, Rcx);   // child
            Emit(0x48, 0xC7, 0x40, 0x30); EmitInt32(3); // kind = 3
            EmitMovRegFromMem(Rcx, MtStateSlot);
            EmitMovMemDispFromReg(56, Rax, Rcx);   // auxState
            EmitMovRegFromMem(Rcx, MtValueSlot);
            EmitMovMemDispFromReg(64, Rax, Rcx);   // auxValue
            EmitMovRegFromMem(Rcx, MtCbResultSlot);
            EmitMovMemFromReg(PromParentSlot, Rcx);
            EmitRegisterHandler(PromParentSlot, PromHandlerSlot);
            EmitJmp(endLabel);

            MarkLocalLabel(allElementLabel);
            EmitMovRegFromMem(Rax, MtStateSlot);
            EmitMovRegImm64(Rdx, 2);
            EmitRegReg(0x39, Rax, Rdx);
            EmitJccEqualLocal(allRejectLabel);       // je rejected
            // stateObj = handler.auxPromise; remaining--
            EmitMovRegFromMem(Rax, MtHandlerSlot);
            EmitMovRegFromMemDisp(Rcx, Rax, 72);
            EmitMovMemFromReg(PromParentSlot, Rcx);  // stateObj scratch
            EmitMovRegFromMem(Rax, PromParentSlot);
            EmitMovRegFromMemDisp(Rcx, Rax, 16);
            Emit(0x48, 0xFF, 0xC9);                  // dec rcx
            EmitMovMemDispFromReg(16, Rax, Rcx);
            EmitMovMemFromReg(PromStateSlot, Rcx);   // remaining after decrement
            // results[handler.auxState] = value
            EmitMovRegFromMem(Rax, PromParentSlot);
            EmitMovRegFromMemDisp(Rax, Rax, 24);     // results array
            EmitMovMemFromReg(PromCurSlot, Rax);
            EmitMovRegFromMem(Rax, MtHandlerSlot);
            EmitMovRegFromMemDisp(Rcx, Rax, 56);     // index
            EmitMovRegFromMem(Rax, PromCurSlot);
            EmitMovRegFromMem(Rdx, MtValueSlot);
            EmitMovMemIndexFromReg(Rax, Rcx, Rdx, 16);
            EmitMovRegFromMem(Rax, PromStateSlot);
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0x5, endLabel);             // jne end (still remaining)
            EmitMovRegFromMem(Rax, MtChildSlot);
            EmitMovMemFromReg(PromPtrSlot, Rax);
            EmitMovRegFromMem(Rax, PromCurSlot);
            EmitMovMemFromReg(PromValueSlot, Rax);
            EmitSettlePromise(1);
            EmitJmp(endLabel);
            MarkLocalLabel(allRejectLabel);
            EmitMovRegFromMem(Rax, MtChildSlot);
            EmitMovMemFromReg(PromPtrSlot, Rax);
            EmitMovRegFromMem(Rax, MtValueSlot);
            EmitMovMemFromReg(PromValueSlot, Rax);
            EmitSettlePromise(2);
            EmitJmp(endLabel);

            // allSettled element (TR-048): record {status,value|reason} at
            // the handler index; fulfil the child when all are recorded.
            MarkLocalLabel(settledElementLabel);
            EmitMovRegFromMem(Rax, MtHandlerSlot);
            EmitMovRegFromMemDisp(Rcx, Rax, 72);
            EmitMovMemFromReg(PromParentSlot, Rcx);  // stateObj scratch
            EmitMovRegFromMem(Rax, MtStateSlot);
            EmitMovRegImm64(Rdx, 2);
            EmitRegReg(0x39, Rax, Rdx);
            EmitJccEqualLocal(settledRejectedLabel); // je rejected
            EmitSettledStatusObject(fulfilled: true, MtValueSlot);
            EmitJmp(settledStoreLabel);
            MarkLocalLabel(settledRejectedLabel);
            EmitSettledStatusObject(fulfilled: false, MtValueSlot);
            MarkLocalLabel(settledStoreLabel);
            EmitMovRegFromMem(Rax, PromParentSlot);
            EmitMovRegFromMemDisp(Rax, Rax, 24);     // results array
            EmitMovMemFromReg(PromStateSlot, Rax);
            EmitMovRegFromMem(Rax, MtHandlerSlot);
            EmitMovRegFromMemDisp(Rcx, Rax, 56);     // index
            EmitMovRegFromMem(Rax, PromStateSlot);
            EmitMovRegFromMem(Rdx, PromCurSlot);     // status object
            EmitMovMemIndexFromReg(Rax, Rcx, Rdx, 16);
            EmitMovRegFromMem(Rax, PromParentSlot);
            EmitMovRegFromMemDisp(Rcx, Rax, 16);
            Emit(0x48, 0xFF, 0xC9);                  // dec rcx (remaining)
            EmitMovMemDispFromReg(16, Rax, Rcx);
            EmitRegReg(0x85, Rcx, Rcx);
            EmitJccLocal(0x5, endLabel);             // jne end (still remaining)
            EmitMovRegFromMem(Rax, MtChildSlot);
            EmitMovMemFromReg(PromPtrSlot, Rax);
            EmitMovRegFromMem(Rax, PromParentSlot);
            EmitMovRegFromMemDisp(Rax, Rax, 24);
            EmitMovMemFromReg(PromValueSlot, Rax);
            EmitSettlePromise(1);
            EmitJmp(endLabel);

            // any element (TR-048): first fulfilment wins; rejections are
            // collected and reject with AggregateError when exhausted.
            MarkLocalLabel(anyElementLabel);
            EmitMovRegFromMem(Rax, MtStateSlot);
            EmitMovRegImm64(Rdx, 1);
            EmitRegReg(0x39, Rax, Rdx);
            EmitJccEqualLocal(anyFulfilledLabel);    // je fulfilled
            EmitMovRegFromMem(Rax, MtHandlerSlot);
            EmitMovRegFromMemDisp(Rcx, Rax, 72);
            EmitMovMemFromReg(PromParentSlot, Rcx);  // stateObj scratch
            EmitMovRegFromMem(Rax, PromParentSlot);
            EmitMovRegFromMemDisp(Rax, Rax, 24);     // errors array
            EmitMovMemFromReg(SlotOffset("$allResults"), Rax);
            EmitMovRegFromMem(Rax, MtHandlerSlot);
            EmitMovRegFromMemDisp(Rcx, Rax, 56);     // index
            EmitMovRegFromMem(Rax, SlotOffset("$allResults"));
            EmitMovRegFromMem(Rdx, MtValueSlot);
            EmitMovMemIndexFromReg(Rax, Rcx, Rdx, 16);
            EmitMovRegFromMem(Rax, PromParentSlot);
            EmitMovRegFromMemDisp(Rcx, Rax, 16);
            Emit(0x48, 0xFF, 0xC9);                  // dec rcx (remaining)
            EmitMovMemDispFromReg(16, Rax, Rcx);
            EmitRegReg(0x85, Rcx, Rcx);
            EmitJccLocal(0x5, endLabel);             // jne end (still remaining)
            EmitAggregateError(SlotOffset("$allResults"));
            EmitMovMemFromReg(PromValueSlot, Rax);
            EmitMovRegFromMem(Rax, MtChildSlot);
            EmitMovMemFromReg(PromPtrSlot, Rax);
            EmitSettlePromise(2);
            EmitJmp(endLabel);
            MarkLocalLabel(anyFulfilledLabel);
            EmitMovRegFromMem(Rax, MtChildSlot);
            EmitMovMemFromReg(PromPtrSlot, Rax);
            EmitMovRegFromMem(Rax, MtValueSlot);
            EmitMovMemFromReg(PromValueSlot, Rax);
            EmitSettlePromise(1);
            EmitJmp(endLabel);

            MarkLocalLabel(thenLabel);
            EmitMovRegFromMem(Rax, MtStateSlot);
            EmitMovRegImm64(Rdx, 1);
            EmitRegReg(0x39, Rax, Rdx);
            EmitJccEqualLocal(thenFulfilledLabel);
            EmitMovRegFromMem(Rax, MtHandlerSlot);
            EmitMovRegFromMemDisp(Rcx, Rax, 24);   // onRejected
            EmitMovMemFromReg(MtCbSlot, Rcx);
            EmitJmp(thenHaveCbLabel);
            MarkLocalLabel(thenFulfilledLabel);
            EmitMovRegFromMem(Rax, MtHandlerSlot);
            EmitMovRegFromMemDisp(Rcx, Rax, 16);   // onFulfilled
            EmitMovMemFromReg(MtCbSlot, Rcx);
            MarkLocalLabel(thenHaveCbLabel);
            EmitMovRegFromMem(Rax, MtCbSlot);
            EmitRegReg(0x85, Rax, Rax);
            EmitJccEqualLocal(thenPassLabel);
            EmitInvokeMicrotaskCallback(passValue: true);
            EmitMovRegFromMem(Rax, MtThrewSlot);
            EmitRegReg(0x85, Rax, Rax);
            EmitJccNotEqual(thenRejectLabel);
            EmitMovRegFromMem(Rax, MtChildSlot);
            EmitMovMemFromReg(PromPtrSlot, Rax);
            EmitMovRegFromMem(Rax, MtCbResultSlot);
            EmitMovMemFromReg(PromValueSlot, Rax);
            EmitResolvePromise();
            EmitJmp(endLabel);
            MarkLocalLabel(thenPassLabel);
            EmitPromiseSettleChildFromMt();
            EmitJmp(endLabel);
            MarkLocalLabel(thenRejectLabel);
            EmitMovRegFromMem(Rax, MtChildSlot);
            EmitMovMemFromReg(PromPtrSlot, Rax);
            EmitMovRegFromMem(Rax, MtValueSlot);
            EmitMovMemFromReg(PromValueSlot, Rax);
            EmitSettlePromise(2);
            EmitJmp(endLabel);

            MarkLocalLabel(endLabel);
        }

        /// <summary>Write the UTF-16 string whose pointer is in strSlot to
        /// stderr as UTF-8 (unhandled-rejection diagnostics, TR-048).</summary>
        private void EmitWriteStderrUtf16(int strSlot, int handleConst = -12)
        {
            int handleSlot = SlotOffset("$fsHandle");
            int bufSlot = SlotOffset("$utf8Buf");
            int writtenSlot = SlotOffset("$utf8Len");
            EmitMovRegImm64(Rcx, handleConst); // STD_OUTPUT_HANDLE (-11) / STD_ERROR_HANDLE (-12)
            Emit(0x48, 0x83, 0xEC, 0x20);
            EmitBinderCall("GetStdHandle");
            Emit(0x48, 0x83, 0xC4, 0x20);
            EmitMovMemFromReg(handleSlot, Rax);
            EmitMovRegFromMem(Rax, strSlot);
            EmitMovRegFromMemDisp(Rdx, Rax, 0); // char length
            EmitRegReg(0x01, Rdx, Rdx);
            EmitRegReg(0x01, Rdx, Rdx);
            Emit(0x48, 0x83, 0xC2, 0x04); // capacity = len*4+4
            EmitXor32(Rcx);
            Emit(0x41, 0xB8); EmitInt32(0x3000);
            Emit(0x41, 0xB9); EmitInt32(0x40);
            EmitCallVirtualAllocRaw();
            EmitMovMemFromReg(bufSlot, Rax);
            EmitMovRegImm64(Rcx, 65001);
            EmitXor32(Rdx);
            EmitMovRegFromMem(R8, strSlot);
            EmitMovRegFromMemDisp(R9, R8, 0);
            Emit(0x49, 0x83, 0xC0, 0x10); // add r8, 16
            EmitMovRegFromMem(Rax, bufSlot);
            EmitRegReg(0x89, R10, R9);
            EmitRegReg(0x01, R10, R10);
            EmitRegReg(0x01, R10, R10);
            Emit(0x49, 0x83, 0xC2, 0x04); // add r10, 4
            EmitSubRsp(80);
            EmitMovMemFromReg(32, Rax);
            EmitMovMemFromReg(40, R10);
            EmitXor32(Rax);
            EmitMovMemFromReg(48, Rax);
            EmitMovMemFromReg(56, Rax);
            EmitBinderCall("WideCharToMultiByte");
            EmitAddRsp(80);
            EmitRegReg(0x89, R8, Rax); // byte count
            EmitMovRegFromMem(Rdx, bufSlot);
            EmitMovRegFromMem(Rcx, handleSlot);
            EmitLeaRegRspDisp(R9, writtenSlot);
            EmitSubRsp(48);
            EmitXor32(Rax);
            EmitMovMemFromReg(32, Rax);
            EmitBinderCall("WriteFile");
            EmitAddRsp(48);
        }

        /// <summary>Report promises rejected with no handler by drain time
        /// (TR-048): walk the registry (blob+128), write a diagnostic per
        /// unhandled rejection to stderr, and in standalone executables exit
        /// with code 1. Runs at most once per process (blob+136 flag).</summary>
        private void EmitReportUnhandledRejections()
        {
            string doneLabel = NewLocalLabel("unhandled-done");
            string loopLabel = NewLocalLabel("unhandled-loop");
            string nextLabel = NewLocalLabel("unhandled-next");
            string stringReasonLabel = NewLocalLabel("unhandled-string");
            string skipReasonLabel = NewLocalLabel("unhandled-skip-reason");
            string finishLabel = NewLocalLabel("unhandled-finish");
            int strSlot = SlotOffset("$strArg");
            int valueSlot = ArrTmpSlot;
            // No once-per-process flag (P3.12): each reported promise is
            // marked handled below, so later drains in the same process
            // (in-process hosts calling repeatedly) rescan correctly.
            EmitXor32(Rax);
            EmitMovMemFromReg(PromStateSlot, Rax); // found = 0
            EmitLeaString(Rax, 0);
            EmitMovRegFromMemDisp(Rcx, Rax, 128);
            EmitMovMemFromReg(PromCurSlot, Rcx); // cur = registry head
            MarkLocalLabel(loopLabel);
            EmitMovRegFromMem(Rax, PromCurSlot);
            EmitRegReg(0x85, Rax, Rax);
            EmitJccEqualLocal(finishLabel);
            EmitMovRegFromMemDisp(Rcx, Rax, 16); // state
            EmitMovRegImm64(Rdx, 2);
            EmitRegReg(0x39, Rcx, Rdx);
            EmitJccLocal(0x5, nextLabel); // jne next (not rejected)
            EmitMovRegFromMemDisp(Rcx, Rax, 48); // handled
            EmitRegReg(0x85, Rcx, Rcx);
            EmitJccNotEqual(nextLabel);
            EmitMovRegFromMem(Rax, PromCurSlot);
            EmitMovRegFromMemDisp(Rcx, Rax, 24); // reason value
            EmitMovMemFromReg(valueSlot, Rcx);
            EmitMovRegImm64(Rax, 1);
            EmitMovMemFromReg(PromStateSlot, Rax); // found = 1
            EmitMovRegFromMem(Rax, PromCurSlot);
            EmitMovRegImm64(Rcx, 1);
            EmitMovMemDispFromReg(48, Rax, Rcx); // handled = reported (scan once per promise)
            EmitLeaString(Rax, internStringBlob("UnhandledPromiseRejection: "));
            EmitMovMemFromReg(strSlot, Rax);
            EmitWriteStderrUtf16(strSlot);
            // reason: string directly, else its dyn "message" property
            EmitMovRegFromMem(Rax, valueSlot);
            EmitRegReg(0x85, Rax, Rax);
            EmitJccEqualLocal(skipReasonLabel);
            EmitJumpIfNotStringShaped(skipReasonLabel);
            EmitMovMemFromReg(strSlot, Rax);
            EmitWriteStderrUtf16(strSlot);
            EmitJmp(nextLabel);
            MarkLocalLabel(skipReasonLabel);
            EmitMovRegFromMem(Rax, valueSlot);
            EmitMovMemFromReg(DynObjSlot, Rax);
            EmitLeaString(Rax, internStringBlob("message"));
            EmitMovMemFromReg(DynKeySlot, Rax);
            EmitDynFindChain(mayBeString: false);
            EmitMovRegFromMem(Rax, DynNodeSlot);
            EmitRegReg(0x85, Rax, Rax);
            EmitJccEqualLocal(nextLabel);
            EmitMovRegFromMemDisp(Rax, Rax, 24); // message value
            EmitMovMemFromReg(strSlot, Rax);
            EmitJumpIfNotStringShaped(nextLabel);
            EmitWriteStderrUtf16(strSlot);
            MarkLocalLabel(nextLabel);
            EmitMovRegFromMem(Rax, PromCurSlot);
            EmitMovRegFromMemDisp(Rax, Rax, 56);
            EmitMovMemFromReg(PromCurSlot, Rax);
            EmitJmp(loopLabel);
            MarkLocalLabel(finishLabel);
            EmitMovRegFromMem(Rax, PromStateSlot);
            EmitRegReg(0x85, Rax, Rax);
            EmitJccEqualLocal(doneLabel); // nothing unhandled
            EmitLeaString(Rax, internStringBlob("\n"));
            EmitMovMemFromReg(strSlot, Rax);
            EmitWriteStderrUtf16(strSlot);
            if (StandaloneExecutable)
            {
                // Standalone executables exit nonzero like Node (TR-048);
                // in-process hosts must not be terminated.
                EmitMovRegImm64(Rcx, 1);
                Emit(0x48, 0x83, 0xEC, 0x20);
                EmitBinderCall("ExitProcess");
                Emit(0x48, 0x83, 0xC4, 0x20);
            }
            MarkLocalLabel(doneLabel);
        }

        /// <summary>Drain the microtask queue until empty (called from the epilogue).</summary>
        private void EmitDrainMicrotasks()
        {
            string loopLabel = NewLocalLabel("mt-loop");
            string doneLabel = NewLocalLabel("mt-done");
            string tailOkLabel = NewLocalLabel("mt-tail-ok");
            string afterTailLabel = NewLocalLabel("mt-after-tail");
            MarkLocalLabel(loopLabel);
            EmitLeaString(Rax, 0);
            EmitMovRegFromMemDisp(Rcx, Rax, 16);   // head
            EmitRegReg(0x85, Rcx, Rcx);
            EmitJccEqualLocal(doneLabel);
            EmitMovMemFromReg(MtTaskSlot, Rcx);
            EmitMovRegFromMemDisp(Rdx, Rcx, 32);   // nextTask
            EmitLeaString(Rax, 0);
            EmitMovMemDispFromReg(16, Rax, Rdx);   // head = nextTask
            EmitRegReg(0x85, Rdx, Rdx);
            EmitJccNotEqual(tailOkLabel);
            EmitMovMemDispFromReg(24, Rax, Rdx);   // tail = 0
            EmitJmp(afterTailLabel);
            MarkLocalLabel(tailOkLabel);
            MarkLocalLabel(afterTailLabel);
            EmitExecuteMicrotask();
            EmitJmp(loopLabel);
            MarkLocalLabel(doneLabel);
        }

        // ---------- timers and event loop (TR-045) ----------
        // Blob: +96 nextTick head, +104 tail, +112 timer list head (sorted
        // by expiry), +120 next timer id. Timer/task object: +0 id, +8
        // expiry tick, +16 callback closure, +24 period ms (0 = one-shot;
        // nextTick tasks leave id/expiry/period meaningless), +32 next,
        // +40 argc (<=8), +48.. args. The epilogue event loop drains
        // nextTick, then microtasks, then fires due timers (sleeping until
        // the earliest expiry), looping until all queues are empty.

        private void EmitTimerCall(IrInstruction instruction, string target)
        {
            switch (target)
            {
                case "$nodeSetTimeout": EmitTimerSchedule(instruction, isInterval: false); break;
                case "$nodeSetInterval": EmitTimerSchedule(instruction, isInterval: true); break;
                case "$nodeClearTimeout": EmitClearTimer(instruction); break;
                case "$nodeProcessNextTick": EmitNextTick(instruction); break;
                default: throw Unsupported(target, instruction);
            }
        }

        private void EmitTimerInsertSorted(int taskSlot)
        {
            string loopLabel = NewLocalLabel("timer-ins-loop");
            string insertLabel = NewLocalLabel("timer-ins-before");
            string insertHeadLabel = NewLocalLabel("timer-ins-head");
            string appendLabel = NewLocalLabel("timer-ins-append");
            string doneLabel = NewLocalLabel("timer-ins-done");
            EmitXor32(Rax);
            EmitMovMemFromReg(PromNextSlot, Rax);   // prev = 0
            EmitLeaString(Rax, 0);
            EmitMovRegFromMemDisp(Rcx, Rax, 112);
            EmitMovMemFromReg(PromCurSlot, Rcx);    // cur = head
            MarkLocalLabel(loopLabel);
            EmitMovRegFromMem(Rax, PromCurSlot);
            EmitRegReg(0x85, Rax, Rax);
            EmitJccEqualLocal(appendLabel);
            EmitMovRegFromMem(Rax, taskSlot);
            EmitMovRegFromMemDisp(Rax, Rax, 8);     // new expiry
            EmitMovRegFromMem(Rcx, PromCurSlot);
            EmitMovRegFromMemDisp(Rcx, Rcx, 8);     // cur expiry
            EmitRegReg(0x39, Rax, Rcx);
            EmitJccLocal(0x2, insertLabel);         // jb insert (new < cur)
            EmitMovRegFromMem(Rax, PromCurSlot);
            EmitMovMemFromReg(PromNextSlot, Rax);   // prev = cur
            EmitMovRegFromMem(Rax, PromCurSlot);
            EmitMovRegFromMemDisp(Rax, Rax, 32);
            EmitMovMemFromReg(PromCurSlot, Rax);    // cur = cur.next
            EmitJmp(loopLabel);
            MarkLocalLabel(insertLabel);
            EmitMovRegFromMem(Rax, taskSlot);
            EmitMovRegFromMem(Rcx, PromCurSlot);
            EmitMovMemDispFromReg(32, Rax, Rcx);    // task.next = cur
            EmitMovRegFromMem(Rax, PromNextSlot);
            EmitRegReg(0x85, Rax, Rax);
            EmitJccEqualLocal(insertHeadLabel);
            EmitMovRegFromMem(Rcx, taskSlot);
            EmitMovMemDispFromReg(32, Rax, Rcx);    // prev.next = task
            EmitJmp(doneLabel);
            MarkLocalLabel(appendLabel);
            EmitMovRegFromMem(Rax, taskSlot);
            EmitXor32(Rcx);
            EmitMovMemDispFromReg(32, Rax, Rcx);    // task.next = 0
            EmitMovRegFromMem(Rax, PromNextSlot);
            EmitRegReg(0x85, Rax, Rax);
            EmitJccEqualLocal(insertHeadLabel);
            EmitMovRegFromMem(Rcx, taskSlot);
            EmitMovMemDispFromReg(32, Rax, Rcx);    // prev.next = task
            EmitJmp(doneLabel);
            MarkLocalLabel(insertHeadLabel);
            EmitLeaString(Rax, 0);
            EmitMovRegFromMem(Rcx, taskSlot);
            EmitMovMemDispFromReg(112, Rax, Rcx);   // head = task
            MarkLocalLabel(doneLabel);
        }

        private void EmitTimerSchedule(IrInstruction instruction, bool isInterval)
        {
            if (instruction.Result is null || instruction.Arguments.Count < 1) throw Unsupported(instruction);
            int resultSlot = SlotOffset(instruction.Result);
            int delaySlot = SlotOffset("$fsSize");
            int expirySlot = ArrTmpSlot;
            int idSlot = StrNumSlot;
            string okLabel = NewLocalLabel("timer-delay-ok");
            // delay (default 0, clamped >= 0)
            if (instruction.Arguments.Count >= 2)
                LoadIntConverted(instruction.Arguments[1].Operand, Rax, OperationName(instruction));
            else
                EmitXor32(Rax);
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0xD, okLabel); // jge ok
            EmitXor32(Rax);
            MarkLocalLabel(okLabel);
            EmitMovMemFromReg(delaySlot, Rax);
            // expiry = GetTickCount64() + delay
            Emit(0x48, 0x83, 0xEC, 0x20);
            EmitBinderCall("GetTickCount64");
            Emit(0x48, 0x83, 0xC4, 0x20);
            EmitMovRegFromMem(Rcx, delaySlot);
            EmitRegReg(0x01, Rax, Rcx); // rax = now + delay
            EmitMovMemFromReg(expirySlot, Rax);
            // task object into $mtTask
            EmitAllocRaw(0, 0, 120);
            EmitMovMemFromReg(MtTaskSlot, Rax);
            // id = ++blob.nextId (+120)
            EmitLeaString(Rax, 0);
            EmitMovRegFromMemDisp(Rcx, Rax, 120);
            Emit(0x48, 0xFF, 0xC1); // inc rcx
            EmitMovMemDispFromReg(120, Rax, Rcx);
            EmitMovMemFromReg(idSlot, Rcx);
            EmitMovRegFromMem(Rax, MtTaskSlot);
            EmitMovMemDispFromReg(0, Rax, Rcx); // id
            EmitMovRegFromMem(Rcx, expirySlot);
            EmitMovMemDispFromReg(8, Rax, Rcx); // expiry
            LoadIntOperand(instruction.Arguments[0].Operand, Rcx, OperationName(instruction));
            EmitMovMemDispFromReg(16, Rax, Rcx); // callback
            if (isInterval)
            {
                EmitMovRegFromMem(Rcx, delaySlot);
                EmitMovMemDispFromReg(24, Rax, Rcx); // period = delay
            }
            int stored = Math.Min(Math.Max(instruction.Arguments.Count - 2, 0), 8);
            EmitMovRegImm64(Rcx, stored);
            EmitMovMemDispFromReg(40, Rax, Rcx); // argc
            for (int i = 0; i < stored; i++)
            {
                LoadIntOperand(instruction.Arguments[2 + i].Operand, Rcx, OperationName(instruction));
                EmitMovMemDispFromReg(48 + i * 8, Rax, Rcx);
            }
            EmitTimerInsertSorted(MtTaskSlot);
            EmitMovRegFromMem(Rax, idSlot);
            EmitMovMemFromReg(resultSlot, Rax);
        }

        private void EmitClearTimer(IrInstruction instruction)
        {
            if (instruction.Arguments.Count != 1) throw Unsupported(instruction);
            string loopLabel = NewLocalLabel("timer-clear-loop");
            string foundLabel = NewLocalLabel("timer-clear-found");
            string foundHeadLabel = NewLocalLabel("timer-clear-head");
            string doneLabel = NewLocalLabel("timer-clear-done");
            LoadIntOperand(instruction.Arguments[0].Operand, Rax, OperationName(instruction));
            EmitMovMemFromReg(SlotOffset("$fsSize"), Rax); // wanted id
            EmitXor32(Rax);
            EmitMovMemFromReg(PromNextSlot, Rax); // prev = 0
            EmitLeaString(Rax, 0);
            EmitMovRegFromMemDisp(Rcx, Rax, 112);
            EmitMovMemFromReg(PromCurSlot, Rcx);
            MarkLocalLabel(loopLabel);
            EmitMovRegFromMem(Rax, PromCurSlot);
            EmitRegReg(0x85, Rax, Rax);
            EmitJccEqualLocal(doneLabel);
            EmitMovRegFromMem(Rax, PromCurSlot);
            EmitMovRegFromMemDisp(Rcx, Rax, 0);   // cur.id
            EmitMovRegFromMem(Rdx, SlotOffset("$fsSize"));
            EmitRegReg(0x39, Rcx, Rdx);
            EmitJccEqualLocal(foundLabel);        // je found
            EmitMovRegFromMem(Rax, PromCurSlot);
            EmitMovMemFromReg(PromNextSlot, Rax); // prev = cur
            EmitMovRegFromMem(Rax, PromCurSlot);
            EmitMovRegFromMemDisp(Rax, Rax, 32);
            EmitMovMemFromReg(PromCurSlot, Rax);  // cur = cur.next
            EmitJmp(loopLabel);
            MarkLocalLabel(foundLabel);
            EmitMovRegFromMem(Rcx, PromCurSlot);
            EmitMovRegFromMemDisp(Rcx, Rcx, 32);  // rcx = cur.next
            EmitMovRegFromMem(Rax, PromNextSlot);
            EmitRegReg(0x85, Rax, Rax);
            EmitJccEqualLocal(foundHeadLabel);
            EmitMovMemDispFromReg(32, Rax, Rcx);  // prev.next = cur.next
            EmitJmp(doneLabel);
            MarkLocalLabel(foundHeadLabel);
            EmitLeaString(Rax, 0);
            EmitMovMemDispFromReg(112, Rax, Rcx); // head = cur.next
            MarkLocalLabel(doneLabel);
            if (instruction.Result is not null)
            {
                EmitXor32(Rax);
                EmitMovMemFromReg(SlotOffset(instruction.Result), Rax);
            }
        }

        private void EmitNextTick(IrInstruction instruction)
        {
            if (instruction.Arguments.Count < 1) throw Unsupported(instruction);
            int stored = Math.Min(instruction.Arguments.Count - 1, 8);
            EmitAllocRaw(0, 0, 120);
            EmitMovMemFromReg(MtTaskSlot, Rax);
            LoadIntOperand(instruction.Arguments[0].Operand, Rcx, OperationName(instruction));
            EmitMovMemDispFromReg(16, Rax, Rcx); // callback
            EmitMovRegImm64(Rcx, stored);
            EmitMovMemDispFromReg(40, Rax, Rcx); // argc
            for (int i = 0; i < stored; i++)
            {
                LoadIntOperand(instruction.Arguments[1 + i].Operand, Rcx, OperationName(instruction));
                EmitMovMemDispFromReg(48 + i * 8, Rax, Rcx);
            }
            string linkTailLabel = NewLocalLabel("nt-link-tail");
            string setTailLabel = NewLocalLabel("nt-set-tail");
            EmitLeaString(Rax, 0);
            EmitMovRegFromMemDisp(Rcx, Rax, 104); // tail
            EmitRegReg(0x85, Rcx, Rcx);
            EmitJccNotEqual(linkTailLabel);
            EmitMovRegFromMem(Rdx, MtTaskSlot);
            EmitMovMemDispFromReg(96, Rax, Rdx);  // head = task
            EmitJmp(setTailLabel);
            MarkLocalLabel(linkTailLabel);
            EmitMovRegFromMem(Rdx, MtTaskSlot);
            EmitMovMemDispFromReg(24, Rcx, Rdx);  // tail.next = task
            MarkLocalLabel(setTailLabel);
            EmitLeaString(Rax, 0);
            EmitMovRegFromMem(Rdx, MtTaskSlot);
            EmitMovMemDispFromReg(104, Rax, Rdx); // tail = task
            if (instruction.Result is not null)
            {
                EmitXor32(Rax);
                EmitMovMemFromReg(SlotOffset(instruction.Result), Rax);
            }
        }

        /// <summary>Invoke the callback of the task in $mtTask (closure at
        /// +16, up to 8 stored args at +48..) under a handler record whose
        /// catch swallows (uncaught timer exceptions end the loop turn).</summary>
        private void EmitInvokeTimerCallback()
        {
            int recSlot = SlotOffset("$mtRec");
            string catchLabel = NewLocalLabel("timer-catch");
            string afterLabel = NewLocalLabel("timer-after");
            EmitLeaString(Rax, 0);
            EmitMovRegFromMemDisp(Rcx, Rax, 0);
            EmitMovMemFromReg(recSlot, Rcx);
            EmitLeaBlock(Rax, catchLabel);
            EmitMovMemFromReg(SlotOffset("$mtRec#addr"), Rax);
            EmitMovMemFromReg(SlotOffset("$mtRec#rbp"), Rbp);
            EmitMovMemFromReg(SlotOffset("$mtRec#rsp"), Rsp);
            EmitLeaRegRspDisp(Rax, SlotOffset("$mtExc"));
            EmitLeaRegRspDisp(Rdx, recSlot);
            EmitMovMemDispFromReg(32, Rdx, Rax);
            EmitLeaString(Rax, 0);
            EmitMovRegFromMemDisp(Rcx, Rax, 32);
            EmitLeaRegRspDisp(Rdx, recSlot);
            EmitMovMemDispFromReg(40, Rdx, Rcx);
            EmitLeaString(Rax, 0);
            EmitLeaRegRspDisp(Rdx, recSlot);
            EmitMovMemDispFromReg(0, Rax, Rdx); // head = record
            // load args first (rax = task), then closure code/env
            EmitMovRegFromMem(Rax, MtTaskSlot);
            EmitMovRegFromMemDisp(Rcx, Rax, 48);
            EmitMovRegFromMemDisp(Rdx, Rax, 56);
            EmitMovRegFromMemDisp(R8, Rax, 64);
            EmitMovRegFromMemDisp(R9, Rax, 72);
            EmitMovRegFromMemDisp(Rsi, Rax, 16);
            // Bound promise settlers (header 3,3) passed as callbacks settle
            // their promise with undefined instead of being called (TR-045).
            {
                string notSettlerLabel = NewLocalLabel("timer-notsettler");
                string settlerResolveLabel = NewLocalLabel("timer-settler-resolve");
                string settlerDoneLabel = NewLocalLabel("timer-settler-done");
                // (r11/r10 scratch: rcx/rdx/r8/r9 already hold callback args)
                EmitMovRegFromMemDisp(R11, Rsi, 0);
                EmitMovRegImm64(R10, 3);
                EmitRegReg(0x39, R11, R10);
                EmitJccLocal(0x5, notSettlerLabel); // jne notSettler
                EmitMovRegFromMemDisp(R11, Rsi, 8);
                EmitRegReg(0x39, R11, R10);
                EmitJccLocal(0x5, notSettlerLabel); // jne notSettler
                EmitMovRegFromMemDisp(Rcx, Rsi, 16);
                EmitMovMemFromReg(PromPtrSlot, Rcx);
                EmitMovRegFromMemDisp(Rcx, Rsi, 24);
                EmitMovMemFromReg(PromStateSlot, Rcx);
                EmitXor32(Rax);
                EmitMovMemFromReg(PromValueSlot, Rax); // undefined value
                EmitMovRegFromMem(Rax, PromStateSlot);
                EmitMovRegImm64(Rdx, 1);
                EmitRegReg(0x39, Rax, Rdx);
                EmitJccEqualLocal(settlerResolveLabel);
                EmitSettlePromise(2);
                EmitJmp(settlerDoneLabel);
                MarkLocalLabel(settlerResolveLabel);
                EmitResolvePromise();
                MarkLocalLabel(settlerDoneLabel);
                EmitLeaString(Rax, 0);
                EmitMovRegFromMem(Rcx, recSlot);
                EmitMovMemDispFromReg(0, Rax, Rcx); // head = record.prev
                EmitJmp(afterLabel);
                MarkLocalLabel(notSettlerLabel);
            }
            EmitMovRegFromMemDisp(R10, Rsi, 24);
            EmitMovRegFromMemDisp(Rax, Rsi, 16);
            // Shadow space plus stack slots for stored args 4..7 (task +80..).
            // Load the task pointer before sub: slot offsets are pre-sub.
            EmitMovRegFromMem(R11, MtTaskSlot);
            EmitSubRsp(64);
            for (int i = 0; i < 4; i++)
            {
                EmitMovRegFromMemDisp(Rax, R11, 80 + i * 8);
                EmitMovMemFromReg(32 + i * 8, Rax);
            }
            EmitMovRegFromMemDisp(Rax, Rsi, 16); // reload code (clobbered above)
            Emit(0xFF, 0xD0); // call rax
            EmitAddRsp(64);
            EmitLeaString(Rax, 0);
            EmitMovRegFromMem(Rcx, recSlot);
            EmitMovMemDispFromReg(0, Rax, Rcx); // head = record.prev
            EmitJmp(afterLabel);
            MarkLocalLabel(catchLabel);
            EmitLeaString(Rax, 0);
            EmitMovRegFromMem(Rcx, recSlot);
            EmitMovMemDispFromReg(0, Rax, Rcx);
            // Uncaught timer/nextTick exceptions report like Node (residual
            // cleanup): write the reason to stderr and exit nonzero in
            // standalone executables; in-process hosts survive.
            {
                string skipWriteLabel = NewLocalLabel("timer-throw-skip");
                EmitMovRegFromMem(Rax, SlotOffset("$mtExc"));
                EmitMovMemFromReg(ArrTmpSlot, Rax);
                EmitJumpIfNotStringShaped(skipWriteLabel);
                EmitWriteStderrUtf16(ArrTmpSlot);
                EmitLeaString(Rax, internStringBlob("\n"));
                EmitMovMemFromReg(StrArgSlot, Rax);
                EmitWriteStderrUtf16(StrArgSlot);
                MarkLocalLabel(skipWriteLabel);
                if (StandaloneExecutable)
                {
                    EmitMovRegImm64(Rcx, 1);
                    Emit(0x48, 0x83, 0xEC, 0x20);
                    EmitBinderCall("ExitProcess");
                    Emit(0x48, 0x83, 0xC4, 0x20);
                }
            }
            MarkLocalLabel(afterLabel);
        }

        /// <summary>Event-loop drain (TR-045): nextTick queue, then
        /// microtasks, then the earliest due timer (sleeping until its
        /// expiry), looping until every queue is empty.</summary>
        // ---------- http server (TR-054) ----------

        /// <summary>http.createServer(handler): server dyn object (magic
        /// header) with _handler/_sock/_port/_listenCb dynamic props.</summary>
        private void EmitHttpCreateServer(IrInstruction instruction)
        {
            if (instruction.Result is null || instruction.Arguments.Count != 1) throw Unsupported(instruction);
            int resultSlot = SlotOffset(instruction.Result);
            int serverSlot = ArrObjSlot;
            int zeroSlot = SlotOffset("$fsSize");
            LoadIntOperand(instruction.Arguments[0].Operand, Rax, OperationName(instruction));
            EmitMovMemFromReg(ArrElemSlot, Rax);
            EmitAllocRaw(0, HttpServerMagic, 32);
            EmitMovMemFromReg(serverSlot, Rax);
            EmitFsDynStore(serverSlot, "_handler", ArrElemSlot);
            EmitXor32(Rax);
            EmitMovMemFromReg(zeroSlot, Rax);
            EmitFsDynStore(serverSlot, "_sock", zeroSlot);
            EmitFsDynStore(serverSlot, "_port", zeroSlot);
            EmitFsDynStore(serverSlot, "_listenCb", zeroSlot);
            EmitMovRegFromMem(Rax, serverSlot);
            EmitMovMemFromReg(resultSlot, Rax);
        }

        /// <summary>server.listen(port[, host][, backlog][, callback]) and
        /// the listen half of server.close/address resolution: binds via
        /// Winsock/socket thunks, links the listen node into the blob list
        /// (+160), stores _sock/_port/_listenCb, invokes the callback.
        /// Returns the server object (Node semantics).</summary>
        private void EmitHttpListen(IrInstruction instruction, IrOperand objOperand)
        {
            string op = OperationName(instruction);
            int serverSlot = ArrObjSlot;
            int sockSlot = SlotOffset("$fsHandle");
            int hostSlot = SlotOffset("$pathSeg");
            int cbSlot = SlotOffset("$pathDst");
            string errLabel = NewLocalLabel("http-listen-error");
            LoadIntOperand(objOperand, Rax, op);
            EmitMovMemFromReg(serverSlot, Rax);

            // Classify extra args at runtime: string-shaped => host,
            // heap-shaped => callback, small int => backlog (ignored).
            EmitXor32(Rax);
            EmitMovMemFromReg(hostSlot, Rax);
            EmitMovMemFromReg(cbSlot, Rax);
            for (int ai = 1; ai < instruction.Arguments.Count; ai++)
            {
                IrOperand arg = instruction.Arguments[ai].Operand;
                string isCbLabel = NewLocalLabel("http-listen-cb");
                string nextLabel = NewLocalLabel("http-listen-next");
                LoadIntOperand(arg, Rax, op);
                EmitMovMemFromReg(SlotOffset("$concatL"), Rax);
                EmitJumpIfNotStringShaped(isCbLabel);
                EmitMovRegFromMem(Rax, SlotOffset("$concatL"));
                EmitMovMemFromReg(hostSlot, Rax);
                EmitJmp(nextLabel);
                MarkLocalLabel(isCbLabel);
                EmitMovRegFromMem(Rax, SlotOffset("$concatL"));
                EmitJumpIfNotHeapShaped(nextLabel);
                EmitMovMemFromReg(cbSlot, Rax);
                MarkLocalLabel(nextLabel);
            }

            // WSAStartup(0x0202, stack data) — no-op thunk on Linux.
            EmitSubRsp(416);
            EmitMovRegImm64(Rcx, 0x0202);
            EmitLeaRegRspDisp(Rdx, 32);
            EmitBinderCall("WSAStartup");
            EmitAddRsp(416);

            // sock = socket(AF_INET=2, SOCK_STREAM=1, 0)
            EmitMovRegImm64(Rcx, 2);
            EmitMovRegImm64(Rdx, 1);
            EmitXor32(R8);
            Emit(0x48, 0x83, 0xEC, 0x20);
            EmitBinderCall("socket");
            Emit(0x48, 0x83, 0xC4, 0x20);
            EmitMovMemFromReg(sockSlot, Rax);
            Emit(0x48, 0x83, 0xF8, 0xFF);              // cmp rax, -1
            EmitJccLocal(0x4, errLabel);               // je error

            // setsockopt(sock, SOL_SOCKET=1, SO_REUSEADDR=2, &one, 4)
            EmitMovRegFromMem(Rcx, sockSlot);          // load before subbing (frame-relative slots)
            EmitSubRsp(72);
            EmitMovRegImm64(Rax, 1);
            EmitMovMemFromReg(40, Rax);                // one at [rsp+40]
            EmitMovRegImm64(Rdx, 1);
            EmitMovRegImm64(R8, 2);
            EmitLeaRegRspDisp(R9, 40);
            EmitMovRegImm64(Rax, 4);
            EmitMovMemFromReg(32, Rax);                // optlen stack arg
            EmitBinderCall("setsockopt");
            EmitAddRsp(72);

            // sockaddr_in scratch (heap buffer in $pathBase).
            int bufSlot = SlotOffset("$pathBase");
            EmitMovRegImm64(Rdx, 64);
            EmitXor32(Rcx);
            Emit(0x41, 0xB8); EmitInt32(0x3000);
            Emit(0x41, 0xB9); EmitInt32(0x40);
            EmitCallVirtualAllocRaw();
            EmitMovMemFromReg(bufSlot, Rax);
            EmitMovRegFromMem(Rax, bufSlot);
            Emit(0x66, 0xC7, 0x00, 0x02, 0x00);        // mov word [rax], AF_INET
            LoadIntOperand(instruction.Arguments[0].Operand, Rax, op);
            Emit(0x66, 0xC1, 0xC0, 0x08);              // rol ax, 8 (port BE)
            EmitMovRegFromMem(Rcx, bufSlot);
            Emit(0x66, 0x89, 0x41, 0x02);              // mov [rcx+2], ax
            Emit(0xC7, 0x41, 0x04, 0, 0, 0, 0);        // mov dword [rcx+4], 0 (addr, maybe overwritten)
            Emit(0xC7, 0x41, 0x08, 0, 0, 0, 0);        // mov dword [rcx+8], 0
            Emit(0xC7, 0x41, 0x0C, 0, 0, 0, 0);        // mov dword [rcx+12], 0
            // host: inet_addr(host+16) when a host string was supplied.
            string anyAddrLabel = NewLocalLabel("http-listen-anyaddr");
            EmitMovRegFromMem(Rax, hostSlot);
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0x4, anyAddrLabel);           // je anyAddr (INADDR_ANY already stored)
            Emit(0x48, 0x83, 0xC0, 0x10);              // add rax, 16
            EmitRegReg(0x89, Rcx, Rax);                // mov rcx, rax
            Emit(0x48, 0x83, 0xEC, 0x20);
            EmitBinderCall("inet_addr");
            Emit(0x48, 0x83, 0xC4, 0x20);
            EmitMovRegFromMem(Rcx, bufSlot);
            EmitMovMemDispFromReg(4, Rcx, Rax);        // [buf+4] = addr
            MarkLocalLabel(anyAddrLabel);
            // bind(sock, buf, 16)
            EmitMovRegFromMem(Rcx, sockSlot);
            EmitMovRegFromMem(Rdx, bufSlot);
            EmitMovRegImm64(R8, 16);
            Emit(0x48, 0x83, 0xEC, 0x20);
            EmitBinderCall("bind");
            Emit(0x48, 0x83, 0xC4, 0x20);
            Emit(0x83, 0xF8, 0xFF);                    // cmp eax, -1 (SOCKET_ERROR)
            EmitJccLocal(0x4, errLabel);               // je error
            // listen(sock, 128)
            EmitMovRegFromMem(Rcx, sockSlot);
            EmitMovRegImm64(Rdx, 128);
            Emit(0x48, 0x83, 0xEC, 0x20);
            EmitBinderCall("listen");
            Emit(0x48, 0x83, 0xC4, 0x20);
            Emit(0x83, 0xF8, 0xFF);                    // cmp eax, -1
            EmitJccLocal(0x4, errLabel);               // je error

            // _sock + _port (getsockname when port arg is 0).
            EmitFsDynStore(serverSlot, "_sock", sockSlot);
            LoadIntOperand(instruction.Arguments[0].Operand, Rax, op);
            EmitMovMemFromReg(SlotOffset("$fsSize"), Rax);
            EmitRegReg(0x85, Rax, Rax);
            string portKnownLabel = NewLocalLabel("http-listen-portknown");
            EmitJccLocal(0x5, portKnownLabel);         // jne portKnown
            // getsockname(sock, buf, &len): len at [rsp+40] within a 72-byte frame.
            // Load register args BEFORE subbing (slot offsets are frame-relative).
            EmitMovRegFromMem(Rcx, sockSlot);
            EmitMovRegFromMem(Rdx, bufSlot);
            EmitSubRsp(72);
            EmitMovRegImm64(Rax, 16);
            EmitMovMemFromReg(40, Rax);                // len = 16
            EmitLeaRegRspDisp(R8, 40);
            EmitBinderCall("getsockname");
            EmitAddRsp(72);
            EmitMovRegFromMem(Rax, bufSlot);
            EmitMovzxRegFromMemDisp(Rax, Rax, 2);      // port BE word
            Emit(0x66, 0xC1, 0xC0, 0x08);              // rol ax, 8
            EmitMovMemFromReg(SlotOffset("$fsSize"), Rax);
            MarkLocalLabel(portKnownLabel);
            EmitFsDynStore(serverSlot, "_port", SlotOffset("$fsSize"));
            EmitFsDynStore(serverSlot, "_listenCb", cbSlot);

            // Link listen node {server@16, next@24} at blob+160.
            EmitAllocRaw(0, 0, 32);
            EmitMovMemFromReg(SlotOffset("$arrTmp2"), Rax);
            EmitMovRegFromMem(Rax, serverSlot);
            EmitMovMemFromReg(SlotOffset("$concatL"), Rax);
            EmitMovRegFromMem(Rax, SlotOffset("$arrTmp2"));
            EmitMovRegFromMem(Rcx, SlotOffset("$concatL"));
            EmitMovMemDispFromReg(16, Rax, Rcx);
            EmitLeaString(Rax, 0);
            EmitMovRegFromMemDisp(Rcx, Rax, 160);      // old head
            EmitMovRegFromMem(Rax, SlotOffset("$arrTmp2"));
            EmitMovMemDispFromReg(24, Rax, Rcx);       // node.next = old head
            EmitLeaString(Rax, 0);
            EmitMovRegFromMem(Rcx, SlotOffset("$arrTmp2"));
            EmitMovMemDispFromReg(160, Rax, Rcx);      // head = node

            // Invoke listen callback (if any) with this = server.
            EmitMovRegFromMem(Rax, cbSlot);
            EmitRegReg(0x85, Rax, Rax);
            string skipCbLabel = NewLocalLabel("http-listen-nocb");
            EmitJccLocal(0x4, skipCbLabel);            // je skipCb
            EmitInvokeHttpHandler(cbSlot, serverSlot, -1, -1);
            MarkLocalLabel(skipCbLabel);

            if (instruction.Result is not null)
            {
                EmitMovRegFromMem(Rax, serverSlot);
                EmitMovMemFromReg(SlotOffset(instruction.Result), Rax);
            }
            string doneLabel = NewLocalLabel("http-listen-done");
            EmitJmp(doneLabel);
            MarkLocalLabel(errLabel);
            EmitFsErrorBlock(instruction.Result is { } errResult ? SlotOffset(errResult) : ArrResSlot,
                promiseMode: false, callbackMode: false,
                "EADDRINUSE", "listen EADDRINUSE: address already in use");
            MarkLocalLabel(doneLabel);
        }

        /// <summary>Invoke a stored http handler/callback value (closure or
        /// legacy code pointer) with (this, arg0, arg1) placement by
        /// $this-expectation identity dispatch (TR-054). Slots hold values;
        /// -1 selects a zero argument.</summary>
        private void EmitInvokeHttpHandler(int handlerSlot, int thisSlot, int arg0Slot, int arg1Slot)
        {
            int envOff = _slotOffsets.GetValueOrDefault("$envSelf", -1);
            string legacyLabel = NewLocalLabel("http-invoke-legacy");
            string storeLabel = NewLocalLabel("http-invoke-store");
            string trapLabel = NewLocalLabel("http-invoke-trap");
            string shiftedLabel = NewLocalLabel("http-invoke-shifted");
            string doneLabel = NewLocalLabel("http-invoke-done");
            EmitMovRegFromMem(Rax, handlerSlot);
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0x4, trapLabel);            // je trap (null handler)
            EmitMovRegFromMemDisp(Rcx, Rax, 0);
            EmitMovRegImm64(Rdx, 2);
            EmitRegReg(0x39, Rcx, Rdx);
            EmitJccLocal(0x5, legacyLabel);          // jne legacy
            EmitMovRegFromMemDisp(Rcx, Rax, 8);
            EmitRegReg(0x39, Rcx, Rdx);
            EmitJccLocal(0x5, legacyLabel);          // jne legacy
            EmitMovRegFromMemDisp(R10, Rax, 24);     // closure env
            EmitMovRegFromMemDisp(Rax, Rax, 16);     // closure code
            EmitJmp(storeLabel);
            MarkLocalLabel(legacyLabel);
            if (envOff >= 0) EmitMovRegFromMem(R10, envOff);
            MarkLocalLabel(storeLabel);
            EmitMovMemFromReg(ArrTmpSlot, Rax);      // park code pointer
            EmitJumpIfCallableExpectsThis(shiftedLabel);
            // plain: rcx=arg0, rdx=arg1
            if (arg0Slot >= 0) EmitMovRegFromMem(Rcx, arg0Slot); else EmitXor32(Rcx);
            if (arg1Slot >= 0) EmitMovRegFromMem(Rdx, arg1Slot); else EmitXor32(Rdx);
            EmitMovRegFromMem(Rax, ArrTmpSlot);
            Emit(0x48, 0x83, 0xEC, 0x20);
            Emit(0xFF, 0xD0);                        // call rax
            Emit(0x48, 0x83, 0xC4, 0x20);
            EmitJmp(doneLabel);
            MarkLocalLabel(shiftedLabel);
            // $this-first: rcx=this, rdx=arg0, r8=arg1
            EmitMovRegFromMem(Rcx, thisSlot);
            if (arg0Slot >= 0) EmitMovRegFromMem(Rdx, arg0Slot); else EmitXor32(Rdx);
            if (arg1Slot >= 0) EmitMovRegFromMem(R8, arg1Slot); else EmitXor32(R8);
            EmitMovRegFromMem(Rax, ArrTmpSlot);
            Emit(0x48, 0x83, 0xEC, 0x20);
            Emit(0xFF, 0xD0);                        // call rax
            Emit(0x48, 0x83, 0xC4, 0x20);
            MarkLocalLabel(doneLabel);
            string afterTrapLabel = NewLocalLabel("http-invoke-aftertrap");
            EmitJmp(afterTrapLabel);
            MarkLocalLabel(trapLabel);
            Emit(0x0F, 0x0B);                        // ud2: null http handler
            MarkLocalLabel(afterTrapLabel);
        }

        /// <summary>server.close([callback]): unlink the listen node,
        /// close the socket, invoke the optional callback. Returns server.</summary>
        private void EmitHttpClose(IrInstruction instruction, IrOperand objOperand)
        {
            string op = OperationName(instruction);
            int serverSlot = ArrObjSlot;
            int prevSlot = SlotOffset("$pathBase");
            int cursorSlot = SlotOffset("$pathDst");
            string loopLabel = NewLocalLabel("http-close-loop");
            string doneLabel = NewLocalLabel("http-close-done");
            LoadIntOperand(objOperand, Rax, op);
            EmitMovMemFromReg(serverSlot, Rax);
            EmitXor32(Rax);
            EmitMovMemFromReg(prevSlot, Rax);
            EmitLeaString(Rax, 0);
            EmitMovRegFromMemDisp(Rcx, Rax, 160);
            EmitMovMemFromReg(cursorSlot, Rcx);
            MarkLocalLabel(loopLabel);
            EmitMovRegFromMem(Rax, cursorSlot);
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0x4, doneLabel);            // je done (list exhausted)
            EmitMovRegFromMem(Rax, cursorSlot);
            EmitMovRegFromMemDisp(Rcx, Rax, 16);     // node.server
            EmitMovRegFromMem(Rdx, serverSlot);
            EmitRegReg(0x39, Rcx, Rdx);
            string unlinkLabel = NewLocalLabel("http-close-unlink");
            EmitJccLocal(0x4, unlinkLabel);          // je unlink
            EmitMovRegFromMem(Rax, cursorSlot);
            EmitMovMemFromReg(prevSlot, Rax);
            EmitMovRegFromMem(Rax, cursorSlot);
            EmitMovRegFromMemDisp(Rax, Rax, 24);     // next
            EmitMovMemFromReg(cursorSlot, Rax);
            EmitJmp(loopLabel);
            MarkLocalLabel(unlinkLabel);
            EmitMovRegFromMem(Rax, cursorSlot);
            EmitMovRegFromMemDisp(Rcx, Rax, 24);     // next
            EmitMovRegFromMem(Rax, prevSlot);
            EmitRegReg(0x85, Rax, Rax);
            string setPrevLabel = NewLocalLabel("http-close-setprev");
            EmitJccLocal(0x5, setPrevLabel);         // jne setPrev
            EmitLeaString(Rax, 0);
            EmitMovMemDispFromReg(160, Rax, Rcx);    // head = next
            EmitJmp(doneLabel);
            MarkLocalLabel(setPrevLabel);
            EmitMovRegFromMem(Rax, prevSlot);
            EmitMovMemDispFromReg(24, Rax, Rcx);     // prev.next = next
            MarkLocalLabel(doneLabel);
            // closesocket(_sock) when open
            EmitStreamLoadProp(serverSlot, "_sock", SlotOffset("$fsHandle"));
            EmitMovRegFromMem(Rax, SlotOffset("$fsHandle"));
            EmitRegReg(0x85, Rax, Rax);
            string skipCloseLabel = NewLocalLabel("http-close-skip");
            EmitJccLocal(0x4, skipCloseLabel);       // je skipClose (0 = already closed)
            EmitMovRegFromMem(Rcx, SlotOffset("$fsHandle"));
            Emit(0x48, 0x83, 0xEC, 0x20);
            EmitBinderCall("closesocket");
            Emit(0x48, 0x83, 0xC4, 0x20);
            MarkLocalLabel(skipCloseLabel);
            EmitXor32(Rax);
            EmitMovMemFromReg(SlotOffset("$fsSize"), Rax);
            EmitFsDynStore(serverSlot, "_sock", SlotOffset("$fsSize"));
            // optional callback(argument) with this = server
            if (instruction.Arguments.Count > 0)
            {
                LoadIntOperand(instruction.Arguments[0].Operand, Rax, op);
                EmitMovMemFromReg(SlotOffset("$concatL"), Rax);
                EmitInvokeHttpHandler(SlotOffset("$concatL"), serverSlot, -1, -1);
            }
            if (instruction.Result is not null)
            {
                EmitMovRegFromMem(Rax, serverSlot);
                EmitMovMemFromReg(SlotOffset(instruction.Result), Rax);
            }
        }

        /// <summary>server.address(): {address, family, port} from
        /// getsockname, or null when not listening.</summary>
        private void EmitHttpAddress(IrInstruction instruction, IrOperand objOperand)
        {
            string op = OperationName(instruction);
            int serverSlot = ArrObjSlot;
            int bufSlot = SlotOffset("$pathBase");
            string nullLabel = NewLocalLabel("http-address-null");
            string doneLabel = NewLocalLabel("http-address-done");
            LoadIntOperand(objOperand, Rax, op);
            EmitMovMemFromReg(serverSlot, Rax);
            EmitStreamLoadProp(serverSlot, "_sock", SlotOffset("$fsHandle"));
            EmitMovRegFromMem(Rax, SlotOffset("$fsHandle"));
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0x4, nullLabel);            // je null (not listening)
            // buf = VirtualAllocRaw(64)
            EmitMovRegImm64(Rdx, 64);
            EmitXor32(Rcx);
            Emit(0x41, 0xB8); EmitInt32(0x3000);
            Emit(0x41, 0xB9); EmitInt32(0x40);
            EmitCallVirtualAllocRaw();
            EmitMovMemFromReg(bufSlot, Rax);
            // getsockname(sock, buf, &len16) with len at [rsp+40] in a 72-byte frame.
            // Load register args BEFORE subbing (slot offsets are frame-relative).
            EmitMovRegFromMem(Rcx, SlotOffset("$fsHandle"));
            EmitMovRegFromMem(Rdx, bufSlot);
            EmitSubRsp(72);
            EmitMovRegImm64(Rax, 16);
            EmitMovMemFromReg(40, Rax);
            EmitLeaRegRspDisp(R8, 40);
            EmitBinderCall("getsockname");
            EmitAddRsp(72);
            Emit(0x83, 0xF8, 0xFF);                    // cmp eax, -1
            string failLabel = NewLocalLabel("http-address-fail");
            EmitJccLocal(0x4, failLabel);              // je fail (null)
            // result object
            EmitAllocRaw(0, 0, 32);
            EmitMovMemFromReg(ArrResSlot, Rax);
            // port = swapped word at buf+2
            EmitMovRegFromMem(Rax, bufSlot);
            EmitMovzxRegFromMemDisp(Rax, Rax, 2);
            Emit(0x66, 0xC1, 0xC0, 0x08);              // rol ax, 8
            EmitMovMemFromReg(SlotOffset("$fsSize"), Rax);
            EmitFsDynStore(ArrResSlot, "port", SlotOffset("$fsSize"));
            // family = "IPv4"
            EmitLeaString(Rax, internStringBlob("IPv4"));
            EmitMovMemFromReg(SlotOffset("$fsSize"), Rax);
            EmitFsDynStore(ArrResSlot, "family", SlotOffset("$fsSize"));
            // address = inet_ntop(AF_INET, buf+4, stackbuf, 16) -> C string -> wide convert
            // Load the sockaddr ptr BEFORE subbing (frame-relative slots).
            EmitMovRegFromMem(Rdx, bufSlot);
            Emit(0x48, 0x83, 0xC2, 0x04);              // rdx = buf+4 (addr bytes)
            EmitSubRsp(96);
            EmitMovRegImm64(Rcx, 2);                   // AF_INET
            EmitLeaRegRspDisp(R8, 32);
            EmitMovRegImm64(R9, 16);
            EmitBinderCall("inet_ntop");
            EmitLeaRegRspDisp(Rax, 32);
            EmitAddRsp(96);
            EmitMovMemFromReg(SlotOffset("$pathSeg"), Rax);
            EmitConvertUtf8SlotToWide();
            EmitConvertWideToRuntimeString();
            EmitMovRegFromMem(Rax, SlotOffset("$argvStr"));
            EmitMovMemFromReg(SlotOffset("$fsSize"), Rax);
            EmitFsDynStore(ArrResSlot, "address", SlotOffset("$fsSize"));
            EmitMovRegFromMem(Rax, ArrResSlot);
            if (instruction.Result is not null)
                EmitMovMemFromReg(SlotOffset(instruction.Result), Rax);
            EmitJmp(doneLabel);
            MarkLocalLabel(failLabel);
            MarkLocalLabel(nullLabel);
            EmitXor32(Rax);
            if (instruction.Result is not null)
                EmitMovMemFromReg(SlotOffset(instruction.Result), Rax);
            MarkLocalLabel(doneLabel);
        }

        /// <summary>Send all bytes (looping over partial sends); sock in
        /// sockSlot, buffer ptr in bufSlot, length in lenSlot.</summary>
        private void EmitHttpSendAll(int sockSlot, int bufSlot, int lenSlot)
        {
            string loopLabel = NewLocalLabel("http-send-loop");
            string doneLabel = NewLocalLabel("http-send-done");
            int cursorSlot = SlotOffset("$pathSeg");
            int remainSlot = SlotOffset("$pathTotal");
            EmitMovRegFromMem(Rax, bufSlot);
            EmitMovMemFromReg(cursorSlot, Rax);
            EmitMovRegFromMem(Rax, lenSlot);
            EmitMovMemFromReg(remainSlot, Rax);
            MarkLocalLabel(loopLabel);
            EmitMovRegFromMem(Rax, remainSlot);
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0xE, doneLabel);            // jle done
            EmitMovRegFromMem(Rcx, sockSlot);
            EmitMovRegFromMem(Rdx, cursorSlot);
            EmitMovRegFromMem(R8, remainSlot);
            EmitXor32(R9);
            Emit(0x48, 0x83, 0xEC, 0x20);
            EmitBinderCall("send");
            Emit(0x48, 0x83, 0xC4, 0x20);
            EmitRegReg(0x85, Rax, Rax);
            string advLabel = NewLocalLabel("http-send-adv");
            EmitJccLocal(0x5, advLabel);             // jne adv (sent > 0)
            EmitJmp(doneLabel);                      // <= 0: stop (error/closed)
            MarkLocalLabel(advLabel);
            EmitMovRegFromMem(Rcx, cursorSlot);
            EmitRegReg(0x01, Rcx, Rax);              // cursor += sent (rcx currently holds ?? corrected below)
            EmitMovMemFromReg(cursorSlot, Rcx);
            EmitMovRegFromMem(Rcx, remainSlot);
            EmitRegReg(0x29, Rcx, Rax);              // remain -= sent
            EmitMovMemFromReg(remainSlot, Rcx);
            EmitJmp(loopLabel);
            MarkLocalLabel(doneLabel);
        }

        /// <summary>Append an ASCII literal to the buffer at $pathBase
        /// (cursor slot value advanced per byte).</summary>
        private void EmitAppendAscii(string literal)
        {
            int cursorSlot = SlotOffset("$pathBase");
            foreach (char ch in literal)
            {
                EmitMovRegFromMem(Rax, cursorSlot);
                Emit(0xC6, 0x00, (byte)ch);          // mov byte [rax], imm8
                EmitIncSlot("$pathBase");
            }
        }

        /// <summary>Convert the runtime string in strSlot to UTF-8 into a
        /// fresh scratch buffer ($pathSeg = ptr, $pathSegLen = byte count).</summary>
        private void EmitWideCharToScratch(int strSlot)
        {
            int scratchSlot = SlotOffset("$pathSeg");
            EmitMovRegImm64(Rdx, 8192);
            EmitXor32(Rcx);
            Emit(0x41, 0xB8); EmitInt32(0x3000);
            Emit(0x41, 0xB9); EmitInt32(0x40);
            EmitCallVirtualAllocRaw();
            EmitMovMemFromReg(scratchSlot, Rax);
            EmitMovRegImm64(Rcx, 65001);
            EmitXor32(Rdx);
            EmitMovRegFromMem(R8, strSlot);
            Emit(0x49, 0x83, 0xC0, 0x10);            // add r8, 16
            EmitMovRegFromMem(R9, strSlot);
            EmitMovRegFromMemDisp(R9, R9, 0);        // char count
            EmitMovRegFromMem(Rax, scratchSlot);
            EmitSubRsp(80);
            EmitMovMemFromReg(32, Rax);
            EmitMovRegImm64(Rax, 4096);
            EmitMovMemFromReg(40, Rax);
            EmitXor32(Rax);
            EmitMovMemFromReg(48, Rax);
            EmitMovMemFromReg(56, Rax);
            EmitBinderCall("WideCharToMultiByte");
            EmitAddRsp(80);
            EmitMovMemFromReg(SlotOffset("$pathSegLen"), Rax);
        }

        /// <summary>Send the runtime string in strSlot as UTF-8 bytes on the
        /// socket in sockSlot (via the WideChar scratch conversion).</summary>
        private void EmitHttpSendRuntimeString(int sockSlot, int strSlot)
        {
            EmitWideCharToScratch(strSlot);
            EmitHttpSendAll(sockSlot, SlotOffset("$pathSeg"), SlotOffset("$pathSegLen"));
        }

        /// <summary>Append the runtime string in strSlot (as UTF-8) at the
        /// $pathBase cursor used by header assembly.</summary>
        private void EmitAppendRuntimeString(int strSlot)
        {
            EmitWideCharToScratch(strSlot);
            int cursorSlot = SlotOffset("$pathBase");
            EmitMovRegFromMem(Rsi, SlotOffset("$pathSeg"));
            EmitMovRegFromMem(Rdi, cursorSlot);
            EmitMovRegFromMem(Rcx, SlotOffset("$pathSegLen"));
            Emit(0xFC);                              // cld
            Emit(0xF3, 0xA4);                        // rep movsb
            EmitMovMemFromReg(cursorSlot, Rdi);
        }

        /// <summary>res.writeHead(status[, reason][, headers]): stores
        /// statusCode (dyn mirror), optional reason, and merges a headers
        /// object argument into the response header store.</summary>
        private void EmitHttpWriteHead(IrInstruction instruction, IrOperand objOperand)
        {
            string op = OperationName(instruction);
            int resSlot = ArrObjSlot;
            int headersObjSlot = SlotOffset("$pathDst");
            LoadIntOperand(objOperand, Rax, op);
            EmitMovMemFromReg(resSlot, Rax);
            // statusCode mirror prop
            LoadIntOperand(instruction.Arguments[0].Operand, Rax, op);
            EmitMovMemFromReg(SlotOffset("$fsSize"), Rax);
            EmitFsDynStore(resSlot, "statusCode", SlotOffset("$fsSize"));
            // ensure _headersObj exists
            EmitStreamLoadProp(resSlot, "_headersObj", headersObjSlot);
            EmitMovRegFromMem(Rax, headersObjSlot);
            EmitRegReg(0x85, Rax, Rax);
            string haveHeadersLabel = NewLocalLabel("http-wh-haveheaders");
            EmitJccLocal(0x5, haveHeadersLabel);     // jne haveHeaders
            EmitAllocRaw(0, 0, 32);
            EmitMovMemFromReg(headersObjSlot, Rax);
            EmitFsDynStore(resSlot, "_headersObj", headersObjSlot);
            MarkLocalLabel(haveHeadersLabel);
            // remaining args: string => reason, object => headers merge
            for (int ai = 1; ai < instruction.Arguments.Count; ai++)
            {
                IrOperand arg = instruction.Arguments[ai].Operand;
                string isHeadersLabel = NewLocalLabel("http-wh-isheaders");
                string nextLabel = NewLocalLabel("http-wh-next");
                LoadIntOperand(arg, Rax, op);
                EmitMovMemFromReg(SlotOffset("$concatL"), Rax);
                EmitJumpIfNotStringShaped(isHeadersLabel);
                // string-shaped => reason phrase (stored as-is)
                EmitMovRegFromMem(Rax, SlotOffset("$concatL"));
                EmitMovMemFromReg(SlotOffset("$fsSize"), Rax);
                EmitFsDynStore(resSlot, "_reason", SlotOffset("$fsSize"));
                EmitJmp(nextLabel);
                MarkLocalLabel(isHeadersLabel);
                // object => walk its dyn chain into _headersObj
                EmitMovRegFromMem(Rax, SlotOffset("$concatL"));
                EmitJumpIfNotHeapShaped(nextLabel);
                EmitRuntimeDynDisp(false);
                EmitMovRegFromIndex(Rdx, Rax, Rcx, 0);
                EmitMovMemFromReg(SlotOffset("$strArg"), Rdx); // cursor
                string mergeLoop = NewLocalLabel("http-wh-merge");
                string mergeNext = NewLocalLabel("http-wh-mergenext");
                MarkLocalLabel(mergeLoop);
                EmitMovRegFromMem(Rax, SlotOffset("$strArg"));
                EmitRegReg(0x85, Rax, Rax);
                EmitJccLocal(0x4, nextLabel);        // je done merging
                EmitMovRegFromMemDisp(Rax, Rax, 16);
                EmitMovMemFromReg(DynKeySlot, Rax);
                EmitMovRegFromMem(Rax, SlotOffset("$strArg"));
                EmitMovRegFromMemDisp(Rax, Rax, 24);
                EmitMovMemFromReg(DynValueSlot, Rax);
                EmitMovRegFromMem(Rax, headersObjSlot);
                EmitMovMemFromReg(DynObjSlot, Rax);
                EmitDynStore(mayBeString: false);
                EmitMovRegFromMem(Rax, SlotOffset("$strArg"));
                EmitMovRegFromMemDisp(Rax, Rax, 32);
                EmitMovMemFromReg(SlotOffset("$strArg"), Rax);
                EmitJmp(mergeLoop);
                MarkLocalLabel(nextLabel);
            }
            if (instruction.Result is not null)
            {
                EmitMovRegFromMem(Rax, resSlot);
                EmitMovMemFromReg(SlotOffset(instruction.Result), Rax);
            }
        }

        /// <summary>Send status line + headers once (idempotent).</summary>
        private void EmitHttpSendHeaders(int resSlot, IrInstruction instruction)
        {
            string doneLabel = NewLocalLabel("http-sendheaders-done");
            int cursorSlot = SlotOffset("$pathBase");
            int baseSlot = SlotOffset("$pathDst");
            int statusSlot = SlotOffset("$arrAcc");
            EmitStreamLoadProp(resSlot, "_headersSent", SlotOffset("$fsSize"));
            EmitMovRegFromMem(Rax, SlotOffset("$fsSize"));
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0x5, doneLabel);            // jne done (already sent)
            // buffer
            EmitMovRegImm64(Rdx, 8192);
            EmitXor32(Rcx);
            Emit(0x41, 0xB8); EmitInt32(0x3000);
            Emit(0x41, 0xB9); EmitInt32(0x40);
            EmitCallVirtualAllocRaw();
            EmitMovMemFromReg(baseSlot, Rax);
            EmitMovMemFromReg(cursorSlot, Rax);
            EmitAppendAscii("HTTP/1.1 ");
            // status decimal (itoa into a 32-byte stack temp)
            EmitStreamLoadProp(resSlot, "statusCode", statusSlot);
            EmitMovRegFromMem(Rax, statusSlot);      // load BEFORE subbing (frame-relative slots)
            EmitSubRsp(32);
            EmitLeaRegRspDisp(Rsi, 32);              // write cursor from end
            EmitXor32(R9);                           // index base 0 for stores
            string itoaLoop = NewLocalLabel("http-status-itoa");
            string itoaDone = NewLocalLabel("http-status-itoa-done");
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0x5, itoaLoop);             // jne itoaLoop (nonzero)
            Emit(0x48, 0x83, 0xEE, 0x01);            // dec rsi
            EmitMovRegImm64(Rdx, '0');
            EmitStoreByteAtIndex(Rsi, R9, Rdx);
            EmitJmp(itoaDone);
            MarkLocalLabel(itoaLoop);
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0x4, itoaDone);             // je itoaDone
            EmitXor32(Rdx);
            EmitMovRegImm64(Rcx, 10);
            Emit(0x48, 0xF7, 0xF1);                  // div rcx
            Emit(0x80, 0xC2, (byte)'0');             // add dl, '0'
            Emit(0x48, 0x83, 0xEE, 0x01);            // dec rsi
            EmitStoreByteAtIndex(Rsi, R9, Rdx);
            EmitJmp(itoaLoop);
            MarkLocalLabel(itoaDone);
            // copy digits [rsi, rsp+32) to cursor (slot offset +32: rsp is subbed by 32)
            EmitMovRegFromMem(Rdi, cursorSlot + 32);
            EmitRegReg(0x89, Rcx, Rsp);
            Emit(0x48, 0x83, 0xC1, 0x20);            // rcx = rsp+32
            EmitRegReg(0x29, Rcx, Rsi);              // rcx -= rsi (count)
            Emit(0xFC);                              // cld
            Emit(0xF3, 0xA4);                        // rep movsb
            EmitMovMemFromReg(cursorSlot + 32, Rdi); // +32: rsp still subbed here
            EmitAddRsp(32);
            EmitAppendAscii(" ");
            // reason: _reason prop or table (parked in $pathTotal: the
            // append helper uses $pathSeg as its scratch pointer)
            EmitStreamLoadProp(resSlot, "_reason", SlotOffset("$pathTotal"));
            EmitMovRegFromMem(Rax, SlotOffset("$pathTotal"));
            EmitRegReg(0x85, Rax, Rax);
            string reasonTableLabel = NewLocalLabel("http-reason-table");
            EmitJccLocal(0x4, reasonTableLabel);     // je reasonTable (no custom reason)
            EmitAppendRuntimeString(SlotOffset("$pathTotal"));
            string reasonDoneLabel = NewLocalLabel("http-reason-done");
            EmitJmp(reasonDoneLabel);
            MarkLocalLabel(reasonTableLabel);
            EmitHttpReasonTable(statusSlot);
            MarkLocalLabel(reasonDoneLabel);
            EmitAppendAscii("\r\n");
            // headers walk
            EmitStreamLoadProp(resSlot, "_headersObj", SlotOffset("$arrRes"));
            EmitMovRegFromMem(Rax, SlotOffset("$arrRes"));
            EmitRegReg(0x85, Rax, Rax);
            string noHeadersLabel = NewLocalLabel("http-headers-none");
            EmitJccLocal(0x4, noHeadersLabel);       // je noHeaders
            EmitMovRegFromMemDisp(Rax, Rax, 16);     // dyn head (dyn obj header0=0)
            EmitMovMemFromReg(SlotOffset("$strArg"), Rax);
            string hLoop = NewLocalLabel("http-headers-loop");
            string hNext = NewLocalLabel("http-headers-next");
            MarkLocalLabel(hLoop);
            EmitMovRegFromMem(Rax, SlotOffset("$strArg"));
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0x4, noHeadersLabel);       // je done
            EmitMovRegFromMemDisp(Rax, Rax, 24);     // value
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0x4, hNext);                // je next (removed header)
            EmitMovRegFromMem(Rax, SlotOffset("$strArg"));
            EmitMovRegFromMemDisp(Rax, Rax, 16);     // key
            EmitMovMemFromReg(SlotOffset("$concatL"), Rax);
            EmitAppendRuntimeString(SlotOffset("$concatL"));
            EmitAppendAscii(": ");
            EmitMovRegFromMem(Rax, SlotOffset("$strArg"));
            EmitMovRegFromMemDisp(Rax, Rax, 24);
            EmitMovMemFromReg(SlotOffset("$concatL"), Rax);
            // stringify non-string values
            EmitMovRegFromMem(Rax, SlotOffset("$concatL"));
            string isStrLabel = NewLocalLabel("http-hdr-isstr");
            EmitJumpIfNotStringShaped(isStrLabel);
            EmitAppendRuntimeString(SlotOffset("$concatL"));
            EmitJmp(hNext);
            MarkLocalLabel(isStrLabel);
            EmitConvertToString(IrOperand.Variable("$concatL"), SlotOffset("$concatR"), instruction);
            EmitAppendRuntimeString(SlotOffset("$concatR"));
            MarkLocalLabel(hNext);
            EmitAppendAscii("\r\n");
            EmitMovRegFromMem(Rax, SlotOffset("$strArg"));
            EmitMovRegFromMemDisp(Rax, Rax, 32);     // next node
            EmitMovMemFromReg(SlotOffset("$strArg"), Rax);
            EmitJmp(hLoop);
            MarkLocalLabel(noHeadersLabel);
            EmitAppendAscii("Connection: close\r\n\r\n");
            // sendAll(sock=_sock): length = cursor - base
            EmitStreamLoadProp(resSlot, "_sock", SlotOffset("$fsHandle"));
            EmitMovRegFromMem(Rax, cursorSlot);
            EmitMovRegFromMem(Rcx, baseSlot);
            EmitRegReg(0x29, Rax, Rcx);              // sub rax, rcx
            EmitMovMemFromReg(SlotOffset("$fsSize"), Rax);
            EmitHttpSendAll(SlotOffset("$fsHandle"), baseSlot, SlotOffset("$fsSize"));
            // _headersSent = 1
            EmitMovRegImm64(Rax, 1);
            EmitMovMemFromReg(SlotOffset("$fsSize"), Rax);
            EmitFsDynStore(resSlot, "_headersSent", SlotOffset("$fsSize"));
            MarkLocalLabel(doneLabel);
        }

        private void EmitHttpReasonTable(int statusSlot)
        {
            // Runtime compare chain over common status codes; unknown -> empty reason.
            (int Code, string Reason)[] table =
            [
                (200, "OK"), (201, "Created"), (202, "Accepted"), (204, "No Content"),
                (301, "Moved Permanently"), (302, "Found"), (304, "Not Modified"),
                (400, "Bad Request"), (401, "Unauthorized"), (403, "Forbidden"),
                (404, "Not Found"), (405, "Method Not Allowed"), (500, "Internal Server Error"),
                (501, "Not Implemented"), (502, "Bad Gateway"), (503, "Service Unavailable"),
            ];
            string doneLabel = NewLocalLabel("http-reason-table-done");
            foreach ((int code, string reason) in table)
            {
                string hitLabel = NewLocalLabel($"http-reason-{code}");
                EmitMovRegFromMem(Rax, statusSlot);
                Emit(0x48, 0x81, 0xF8);
                EmitInt32(code);
                EmitJccLocal(0x4, hitLabel);         // je hit
                string nextLabel = NewLocalLabel($"http-reason-{code}-next");
                EmitJmp(nextLabel);
                MarkLocalLabel(hitLabel);
                EmitAppendAscii(reason);
                EmitJmp(doneLabel);
                MarkLocalLabel(nextLabel);
            }
            MarkLocalLabel(doneLabel);
        }

        private void EmitLoadByteDisp(int dstReg, int baseReg, int disp)
        {
            Emit(Rex(w: false, r: dstReg >= 8, x: false, b: baseReg >= 8), 0x0F, 0xB6, ModRm(2, dstReg, baseReg));
            if ((baseReg & 7) == 4) Emit(0x24);
            EmitInt32(disp);
        }

        /// <summary>Unlink the connection node for resSlot from the blob
        /// connection list (+168) and closesocket it.</summary>
        private void EmitHttpUnlinkConnByRes(int resSlot)
        {
            int prevSlot = SlotOffset("$pathBase");
            int cursorSlot = SlotOffset("$pathDst");
            string loopLabel = NewLocalLabel("http-unlink-loop");
            string advanceLabel = NewLocalLabel("http-unlink-advance");
            string doneLabel = NewLocalLabel("http-unlink-done");
            EmitXor32(Rax);
            EmitMovMemFromReg(prevSlot, Rax);
            EmitLeaString(Rax, 0);
            EmitMovRegFromMemDisp(Rcx, Rax, 168);
            EmitMovMemFromReg(cursorSlot, Rcx);
            MarkLocalLabel(loopLabel);
            EmitMovRegFromMem(Rax, cursorSlot);
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0x4, doneLabel);            // je done (list exhausted)
            EmitMovRegFromMem(Rax, cursorSlot);
            EmitMovRegFromMemDisp(Rcx, Rax, 24);     // node.res
            EmitMovRegFromMem(Rdx, resSlot);
            EmitRegReg(0x39, Rcx, Rdx);
            EmitJccLocal(0x5, advanceLabel);         // jne advance
            // unlink + close
            EmitMovRegFromMem(Rax, cursorSlot);
            EmitMovRegFromMemDisp(Rcx, Rax, 40);     // next
            EmitMovRegFromMem(Rax, prevSlot);
            EmitRegReg(0x85, Rax, Rax);
            string setPrevLabel = NewLocalLabel("http-unlink-setprev");
            EmitJccLocal(0x5, setPrevLabel);         // jne setPrev
            EmitLeaString(Rax, 0);
            EmitMovMemDispFromReg(168, Rax, Rcx);    // head = next
            EmitJmp(doneLabel);
            MarkLocalLabel(setPrevLabel);
            EmitMovRegFromMem(Rax, prevSlot);
            EmitMovMemDispFromReg(40, Rax, Rcx);     // prev.next = next
            EmitJmp(doneLabel);
            MarkLocalLabel(advanceLabel);
            EmitMovRegFromMem(Rax, cursorSlot);
            EmitMovMemFromReg(prevSlot, Rax);
            EmitMovRegFromMem(Rax, cursorSlot);
            EmitMovRegFromMemDisp(Rax, Rax, 40);
            EmitMovMemFromReg(cursorSlot, Rax);
            EmitJmp(loopLabel);
            MarkLocalLabel(doneLabel);
            // closesocket(sock): node slot value was in cursor at match time;
            // recover sock from res._sock instead (survives unlink order).
            EmitStreamLoadProp(resSlot, "_sock", SlotOffset("$fsHandle"));
            EmitMovRegFromMem(Rcx, SlotOffset("$fsHandle"));
            Emit(0x48, 0x83, 0xEC, 0x20);
            EmitBinderCall("closesocket");
            Emit(0x48, 0x83, 0xC4, 0x20);
        }

        /// <summary>Close every connection whose response has ended.</summary>
        private void EmitHttpSweepConns()
        {
            int prevSlot = SlotOffset("$pathBase");
            int cursorSlot = SlotOffset("$pathDst");
            string loopLabel = NewLocalLabel("http-sweep-loop");
            string advanceLabel = NewLocalLabel("http-sweep-advance");
            string doneLabel = NewLocalLabel("http-sweep-done");
            EmitXor32(Rax);
            EmitMovMemFromReg(prevSlot, Rax);
            EmitLeaString(Rax, 0);
            EmitMovRegFromMemDisp(Rcx, Rax, 168);
            EmitMovMemFromReg(cursorSlot, Rcx);
            MarkLocalLabel(loopLabel);
            EmitMovRegFromMem(Rax, cursorSlot);
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0x4, doneLabel);            // je done
            EmitMovRegFromMem(Rax, cursorSlot);
            EmitMovRegFromMemDisp(Rax, Rax, 24);     // res
            EmitMovMemFromReg(SlotOffset("$concatL"), Rax);
            EmitStreamLoadProp(SlotOffset("$concatL"), "_ended", SlotOffset("$fsSize"));
            EmitMovRegFromMem(Rax, SlotOffset("$fsSize"));
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0x4, advanceLabel);         // je advance (not ended)
            // unlink + close this node, then continue from next (same prev)
            EmitMovRegFromMem(Rax, cursorSlot);
            EmitMovRegFromMemDisp(Rcx, Rax, 40);     // next
            EmitMovMemFromReg(SlotOffset("$concatR"), Rcx); // park next (close call clobbers rcx)
            EmitMovRegFromMem(Rax, prevSlot);
            EmitRegReg(0x85, Rax, Rax);
            string setPrevLabel = NewLocalLabel("http-sweep-setprev");
            string closeNodeLabel = NewLocalLabel("http-sweep-close");
            EmitJccLocal(0x5, setPrevLabel);         // jne setPrev
            EmitLeaString(Rax, 0);
            EmitMovRegFromMem(Rcx, SlotOffset("$concatR"));
            EmitMovMemDispFromReg(168, Rax, Rcx);    // head = next
            EmitJmp(closeNodeLabel);
            MarkLocalLabel(setPrevLabel);
            EmitMovRegFromMem(Rax, prevSlot);
            EmitMovRegFromMem(Rcx, SlotOffset("$concatR"));
            EmitMovMemDispFromReg(40, Rax, Rcx);     // prev.next = next
            MarkLocalLabel(closeNodeLabel);
            EmitStreamLoadProp(SlotOffset("$concatL"), "_sock", SlotOffset("$fsHandle"));
            EmitMovRegFromMem(Rcx, SlotOffset("$fsHandle"));
            Emit(0x48, 0x83, 0xEC, 0x20);
            EmitBinderCall("closesocket");
            Emit(0x48, 0x83, 0xC4, 0x20);
            EmitMovRegFromMem(Rax, SlotOffset("$concatR"));
            EmitMovMemFromReg(cursorSlot, Rax);      // cursor = next
            EmitJmp(loopLabel);
            MarkLocalLabel(advanceLabel);
            EmitMovRegFromMem(Rax, cursorSlot);
            EmitMovMemFromReg(prevSlot, Rax);
            EmitMovRegFromMem(Rax, cursorSlot);
            EmitMovRegFromMemDisp(Rax, Rax, 40);
            EmitMovMemFromReg(cursorSlot, Rax);
            EmitJmp(loopLabel);
            MarkLocalLabel(doneLabel);
        }

        /// <summary>Accept-time request handling (TR-054): blocking recv of
        /// headers + content-length body, parse into req/res dyn objects,
        /// link the connection, invoke the handler, replay data/end to
        /// registered callbacks, and close when the response ended.
        /// Exits via jmp to epilogueLoopLabel on every path.</summary>
        private void EmitHttpHandleRequest(string epilogueLoopLabel)
        {
            string op = "http-handle";
            int sockSlot = SlotOffset("$fsHandle");
            int serverSlot = ArrObjSlot;
            int bufSlot = SlotOffset("$pathBase");
            int totalSlot = ArrLenSlot;
            int headerEndSlot = ArrTmp2Slot;
            int parsedSlot = ArrAccSlot;
            int cursorSlot = ArrIdxSlot;
            int tokSlot = SlotOffset("$strRepl");
            int headersObjSlot = ArrResSlot;
            int reqSlot = SlotOffset("$strArg");
            int resSlot = SlotOffset("$pathDst");
            string recvLoopLabel = NewLocalLabel("http-recv-loop");
            string scanLabel = NewLocalLabel("http-scan");
            string scanLoopLabel = NewLocalLabel("http-scan-loop");
            string scanAdvLabel = NewLocalLabel("http-scan-adv");
            string parseLabel = NewLocalLabel("http-parse");
            string buildLabel = NewLocalLabel("http-build");
            string abortLabel = NewLocalLabel("http-abort");
            string doneLabel = NewLocalLabel("http-handle-done");
            string recvMoreLabel = NewLocalLabel("http-recv-more");
            string parseDoneLabel = NewLocalLabel("http-parse-done");
            string recvOrBuildLabel = NewLocalLabel("http-recv-or-build");
            string recvDoneLabel = NewLocalLabel("http-recv-done");

            // buf = alloc 16384; total=0; headerEnd=0 (unknown; found value is >=4); parsed=0
            EmitMovRegImm64(Rdx, 16384);
            EmitXor32(Rcx);
            Emit(0x41, 0xB8); EmitInt32(0x3000);
            Emit(0x41, 0xB9); EmitInt32(0x40);
            EmitCallVirtualAllocRaw();
            EmitMovMemFromReg(bufSlot, Rax);
            EmitXor32(Rax);
            EmitMovMemFromReg(totalSlot, Rax);
            EmitMovMemFromReg(parsedSlot, Rax);
            EmitMovMemFromReg(headerEndSlot, Rax);
            // req + headers objects (dyn, magics)
            EmitAllocRaw(0, 0, 32);
            EmitMovMemFromReg(headersObjSlot, Rax);
            EmitAllocRaw(0, HttpReqMagic, 32);
            EmitMovMemFromReg(reqSlot, Rax);
            EmitFsDynStore(reqSlot, "headers", headersObjSlot);
            EmitXor32(Rax);
            EmitMovMemFromReg(SlotOffset("$fsSize"), Rax);
            EmitFsDynStore(reqSlot, "_dataCb", SlotOffset("$fsSize"));
            EmitFsDynStore(reqSlot, "_endCb", SlotOffset("$fsSize"));
            EmitFsDynStore(reqSlot, "_errorCb", SlotOffset("$fsSize"));

            MarkLocalLabel(recvLoopLabel);
            // scan for CRLFCRLF when headerEnd unknown
            EmitMovRegFromMem(Rax, headerEndSlot);
            EmitRegReg(0x85, Rax, Rax);
            string headerKnownLabel = NewLocalLabel("http-header-known");
            EmitJccLocal(0x5, headerKnownLabel);     // jne headerKnown
            EmitMovRegFromMem(Rax, totalSlot);
            Emit(0x48, 0x83, 0xF8, 0x04);            // cmp rax, 4
            EmitJccLocal(0x2, recvMoreLabel);      // jb recvMore (too short to scan)
            EmitMovRegFromMem(Rax, bufSlot);
            EmitMovMemFromReg(cursorSlot, Rax);
            EmitMovRegFromMem(Rax, totalSlot);
            Emit(0x48, 0x83, 0xE8, 0x03);            // remaining = total-3
            EmitMovMemFromReg(SlotOffset("$pathSegLen"), Rax);
            MarkLocalLabel(scanLabel);
            MarkLocalLabel(scanLoopLabel);
            EmitMovRegFromMem(Rax, SlotOffset("$pathSegLen"));
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0x4, recvMoreLabel);        // je recvMore (headers incomplete: recv more data)
            EmitMovRegFromMem(Rcx, cursorSlot);
            EmitLoadByteDisp(Rax, Rcx, 0);
            EmitCmpRegImm8ForHttp(Rax, 0x0D);
            EmitJccLocal(0x5, scanAdvLabel);         // jne adv
            EmitLoadByteDisp(Rax, Rcx, 1);
            EmitCmpRegImm8ForHttp(Rax, 0x0A);
            EmitJccLocal(0x5, scanAdvLabel);         // jne adv
            EmitLoadByteDisp(Rax, Rcx, 2);
            EmitCmpRegImm8ForHttp(Rax, 0x0D);
            EmitJccLocal(0x5, scanAdvLabel);         // jne adv
            EmitLoadByteDisp(Rax, Rcx, 3);
            EmitCmpRegImm8ForHttp(Rax, 0x0A);
            EmitJccLocal(0x5, scanAdvLabel);         // jne adv
            // found: headerEnd = (cursor - buf) + 4
            EmitMovRegFromMem(Rax, cursorSlot);
            EmitMovRegFromMem(Rcx, bufSlot);
            EmitRegReg(0x29, Rax, Rcx);              // sub rax, rcx
            Emit(0x48, 0x83, 0xC0, 0x04);            // +4
            EmitMovMemFromReg(headerEndSlot, Rax);
            EmitJmp(headerKnownLabel);
            MarkLocalLabel(scanAdvLabel);
            EmitMovRegFromMem(Rax, cursorSlot);
            Emit(0x48, 0x83, 0xC0, 0x01);            // cursor++
            EmitMovMemFromReg(cursorSlot, Rax);
            EmitMovRegFromMem(Rax, SlotOffset("$pathSegLen"));
            Emit(0x48, 0x83, 0xE8, 0x01);            // remaining--
            EmitMovMemFromReg(SlotOffset("$pathSegLen"), Rax);
            EmitJmp(scanLoopLabel);
            MarkLocalLabel(headerKnownLabel);
            // parse once when headers complete
            EmitMovRegFromMem(Rax, parsedSlot);
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0x5, recvOrBuildLabel);   // jne recvOrBuild (already parsed)
            EmitHttpParseRequestHead(reqSlot, headersObjSlot, bufSlot, cursorSlot, tokSlot, parseDoneLabel);
            MarkLocalLabel(parseDoneLabel);
            EmitMovRegImm64(Rax, 1);
            EmitMovMemFromReg(parsedSlot, Rax);
            MarkLocalLabel(recvOrBuildLabel);
            // complete? total >= headerEnd + contentLength($fsSize)
            EmitMovRegFromMem(Rax, headerEndSlot);
            EmitMovRegFromMem(Rcx, SlotOffset("$fsSize"));
            EmitRegReg(0x01, Rax, Rcx);              // rax = headerEnd + CL
            EmitMovRegFromMem(Rcx, totalSlot);
            EmitRegReg(0x39, Rcx, Rax);              // cmp total, needed
            EmitJccLocal(0x3, buildLabel);           // jae build (total >= needed)
            EmitMovRegFromMem(Rax, totalSlot);
            Emit(0x48, 0x81, 0xF8);
            EmitInt32(16384);
            EmitJccLocal(0x3, buildLabel);           // jae build (buffer full: truncate)
            EmitJmp(recvMoreLabel);
            MarkLocalLabel(recvMoreLabel);
            // recv more (blocking)
            EmitMovRegFromMem(Rcx, sockSlot);
            EmitMovRegFromMem(Rdx, bufSlot);
            EmitMovRegFromMem(Rax, totalSlot);
            EmitRegReg(0x01, Rdx, Rax);              // rdx = buf + total
            EmitMovRegImm64(R8, 16384);
            EmitMovRegFromMem(Rax, totalSlot);
            EmitRegReg(0x29, R8, Rax);               // r8 = 16384 - total
            EmitXor32(R9);
            Emit(0x48, 0x83, 0xEC, 0x20);
            EmitBinderCall("recv");
            Emit(0x48, 0x83, 0xC4, 0x20);
            EmitRegReg(0x85, Rax, Rax);
            string recvOkLabel = NewLocalLabel("http-recv-ok");
            EmitJccLocal(0x5, recvOkLabel);          // jne recvOk (rax > 0 or < 0 handled below)
            EmitJmp(recvDoneLabel);                // rax == 0: EOF
            MarkLocalLabel(recvOkLabel);
            EmitRegReg(0x85, Rax, Rax);
            string recvPosLabel = NewLocalLabel("http-recv-pos");
            EmitJccLocal(0x5, recvPosLabel);         // jne recvPos (rax != 0; sign checked next)
            MarkLocalLabel(recvPosLabel);
            EmitCmpRegImm8ForHttp(Rax, 0);
            string recvNegLabel = NewLocalLabel("http-recv-neg");
            EmitJccLocal(0xC, recvNegLabel);         // jl recvNeg (error)
            EmitMovRegFromMem(Rcx, totalSlot);
            EmitRegReg(0x01, Rcx, Rax);              // total += rax
            EmitMovMemFromReg(totalSlot, Rcx);
            EmitJmp(recvLoopLabel);
            MarkLocalLabel(recvDoneLabel);
            MarkLocalLabel(recvNegLabel);
            // EOF/error: build if parsed, else abort
            EmitMovRegFromMem(Rax, parsedSlot);
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0x4, abortLabel);           // je abort
            EmitJmp(buildLabel);
            MarkLocalLabel(abortLabel);
            EmitMovRegFromMem(Rcx, sockSlot);
            Emit(0x48, 0x83, 0xEC, 0x20);
            EmitBinderCall("closesocket");
            Emit(0x48, 0x83, 0xC4, 0x20);
            EmitJmp(epilogueLoopLabel);

            MarkLocalLabel(buildLabel);
            EmitHttpBuildInvoke(reqSlot, resSlot, bufSlot, headerEndSlot, serverSlot, sockSlot, epilogueLoopLabel);
            MarkLocalLabel(doneLabel);
        }

        private void EmitCmpRegImm8ForHttp(int reg, int imm) =>
            Emit(0x48, 0x83, (byte)(0xF8 + (reg & 7)), (byte)imm);

        /// <summary>Parse the request head (request line + headers) from the
        /// recv buffer at bufSlot into req/headers dyn objects; leaves the
        /// content-length in $fsSize. Cursor slot holds the parse pointer.</summary>
        private void EmitHttpParseRequestHead(int reqSlot, int headersObjSlot, int bufSlot, int cursorSlot, int tokSlot, string doneLabel)
        {
            int colonSlot = SlotOffset("$pathTotal");
            int namePtrSlot = SlotOffset("$pathDst");
            string tokDone = NewLocalLabel("http-parse-tokdone");
            string tokLoop = NewLocalLabel("http-parse-tokloop");
            string verDone = NewLocalLabel("http-parse-verdone");
            string verLoop = NewLocalLabel("http-parse-verloop");
            string hLoop = NewLocalLabel("http-parse-hloop");
            string hNext = NewLocalLabel("http-parse-hnext");
            string lcLoop = NewLocalLabel("http-parse-lcloop");
            string lcNext = NewLocalLabel("http-parse-lcnext");
            string lcDone = NewLocalLabel("http-parse-lcdone");
            string skipSpaceLoop = NewLocalLabel("http-parse-skipsp");
            string skipSpaceDone = NewLocalLabel("http-parse-skipspdone");
            string skipSpaceAdv = NewLocalLabel("http-parse-skipspadv");
            string lcDone2 = NewLocalLabel("http-parse-lcdone2");
            string valScan = NewLocalLabel("http-parse-valscan");
            string valDone = NewLocalLabel("http-parse-valdone");
            string headersDone = NewLocalLabel("http-parse-hdone");

            void InitCursorFromBuf()
            {
                EmitMovRegFromMem(Rax, bufSlot);
                EmitMovMemFromReg(cursorSlot, Rax);
            }
            void LoadCursorToRcx()
            {
                EmitMovRegFromMem(Rcx, cursorSlot);
            }
            void IncCursor()
            {
                EmitMovRegFromMem(Rax, cursorSlot);
                Emit(0x48, 0x83, 0xC0, 0x01);        // add rax, 1
                EmitMovMemFromReg(cursorSlot, Rax);
            }
            void StoreNulAtCursor()
            {
                EmitMovRegFromMem(Rax, cursorSlot);
                Emit(0xC6, 0x00, 0x00);              // mov byte [rax], 0
            }
            void ConvertTokenAndStore(string prop)
            {
                // $pathSeg := tokSlot value; convert; dyn-store $argvStr.
                EmitMovRegFromMem(Rax, tokSlot);
                EmitMovMemFromReg(SlotOffset("$pathSeg"), Rax);
                EmitConvertUtf8SlotToWide();
                EmitConvertWideToRuntimeString();
                EmitFsDynStore(reqSlot, prop, SlotOffset("$argvStr"));
            }

            InitCursorFromBuf();
            // method
            EmitMovRegFromMem(Rax, cursorSlot);
            EmitMovMemFromReg(tokSlot, Rax);
            MarkLocalLabel(tokLoop);
            LoadCursorToRcx();
            EmitLoadByteDisp(Rax, Rcx, 0);
            EmitCmpRegImm8ForHttp(Rax, ' ');
            EmitJccLocal(0x4, tokDone);              // je tokDone
            IncCursor();
            EmitJmp(tokLoop);
            MarkLocalLabel(tokDone);
            StoreNulAtCursor();
            ConvertTokenAndStore("method");
            IncCursor();                             // skip space
            // url
            EmitMovRegFromMem(Rax, cursorSlot);
            EmitMovMemFromReg(tokSlot, Rax);
            string urlLoop = NewLocalLabel("http-parse-urlloop");
            string urlDone = NewLocalLabel("http-parse-urldone");
            MarkLocalLabel(urlLoop);
            LoadCursorToRcx();
            EmitLoadByteDisp(Rax, Rcx, 0);
            EmitCmpRegImm8ForHttp(Rax, ' ');
            EmitJccLocal(0x4, urlDone);              // je urlDone
            IncCursor();
            EmitJmp(urlLoop);
            MarkLocalLabel(urlDone);
            StoreNulAtCursor();
            ConvertTokenAndStore("url");
            IncCursor();                             // skip space
            // version to CR
            EmitMovRegFromMem(Rax, cursorSlot);
            EmitMovMemFromReg(tokSlot, Rax);
            MarkLocalLabel(verLoop);
            LoadCursorToRcx();
            EmitLoadByteDisp(Rax, Rcx, 0);
            EmitCmpRegImm8ForHttp(Rax, 0x0D);
            EmitJccLocal(0x4, verDone);              // je verDone
            IncCursor();
            EmitJmp(verLoop);
            MarkLocalLabel(verDone);
            StoreNulAtCursor();
            ConvertTokenAndStore("httpVersion");
            // cursor += 2 (skip CRLF)
            EmitMovRegFromMem(Rax, cursorSlot);
            Emit(0x48, 0x83, 0xC0, 0x02);
            EmitMovMemFromReg(cursorSlot, Rax);
            // headers loop
            MarkLocalLabel(hLoop);
            LoadCursorToRcx();
            EmitLoadByteDisp(Rax, Rcx, 0);
            EmitCmpRegImm8ForHttp(Rax, 0x0D);
            EmitJccLocal(0x4, headersDone);          // je headersDone (empty line)
            // name until ':'
            EmitMovRegFromMem(Rax, cursorSlot);
            EmitMovMemFromReg(tokSlot, Rax);         // nameStart
            string colonScan = NewLocalLabel("http-parse-colon");
            MarkLocalLabel(colonScan);
            LoadCursorToRcx();
            EmitLoadByteDisp(Rax, Rcx, 0);
            EmitCmpRegImm8ForHttp(Rax, ':');
            EmitJccLocal(0x4, lcDone);               // je lcDone (colon found; lowercase next)
            IncCursor();
            EmitJmp(colonScan);
            MarkLocalLabel(lcDone);
            // colonPtr = cursor (park in colonSlot); lowercase name in place
            EmitMovRegFromMem(Rax, cursorSlot);
            EmitMovMemFromReg(colonSlot, Rax);
            EmitMovRegFromMem(Rax, tokSlot);
            EmitMovMemFromReg(namePtrSlot, Rax);     // lc cursor = nameStart
            MarkLocalLabel(lcLoop);
            EmitMovRegFromMem(Rcx, namePtrSlot);
            EmitMovRegFromMem(Rdx, colonSlot);
            EmitRegReg(0x39, Rcx, Rdx);              // cmp ptr, colon
            EmitJccLocal(0x4, lcDone2);              // je lcDone2 (name exhausted)
            EmitLoadByteDisp(Rax, Rcx, 0);
            EmitCmpRegImm8ForHttp(Rax, 'A');
            EmitJccLocal(0x2, lcNext);               // jb lcNext (not upper)
            EmitCmpRegImm8ForHttp(Rax, 'Z');
            EmitJccLocal(0x7, lcNext);               // ja lcNext
            Emit(0x80, 0xC0, 0x20);                  // add al, 32
            Emit(0x88, 0x01);                        // mov [rcx], al
            MarkLocalLabel(lcNext);
            EmitMovRegFromMem(Rax, namePtrSlot);
            Emit(0x48, 0x83, 0xC0, 0x01);
            EmitMovMemFromReg(namePtrSlot, Rax);
            EmitJmp(lcLoop);
            MarkLocalLabel(lcDone2);
            // [colon] = 0; convert name, park name string in tokSlot
            EmitMovRegFromMem(Rax, colonSlot);
            Emit(0xC6, 0x00, 0x00);                  // mov byte [rax], 0
            EmitMovRegFromMem(Rax, tokSlot);
            EmitMovMemFromReg(SlotOffset("$pathSeg"), Rax);
            EmitConvertUtf8SlotToWide();
            EmitConvertWideToRuntimeString();
            EmitMovRegFromMem(Rax, SlotOffset("$argvStr"));
            EmitMovMemFromReg(tokSlot, Rax);         // park name string
            // value: cursor = colon+1, skip spaces/tabs
            EmitMovRegFromMem(Rax, colonSlot);
            Emit(0x48, 0x83, 0xC0, 0x01);
            EmitMovMemFromReg(cursorSlot, Rax);
            MarkLocalLabel(skipSpaceLoop);
            LoadCursorToRcx();
            EmitLoadByteDisp(Rax, Rcx, 0);
            EmitCmpRegImm8ForHttp(Rax, ' ');
            EmitJccLocal(0x4, skipSpaceAdv);
            EmitCmpRegImm8ForHttp(Rax, 0x09);
            EmitJccLocal(0x5, skipSpaceDone);        // jne skipSpaceDone
            MarkLocalLabel(skipSpaceAdv);
            IncCursor();
            EmitJmp(skipSpaceLoop);
            MarkLocalLabel(skipSpaceDone);
            // valStart in cursor; scan to CR (cursor ends at valEnd), NUL it,
            // then convert from valStart (parked in $pathSeg via tok-independent slot $strSearchLen? use $fsErr slot as valStart park)
            EmitMovRegFromMem(Rax, cursorSlot);
            EmitMovMemFromReg(SlotOffset("$fsErr"), Rax); // valStart park
            MarkLocalLabel(valScan);
            LoadCursorToRcx();
            EmitLoadByteDisp(Rax, Rcx, 0);
            EmitCmpRegImm8ForHttp(Rax, 0x0D);
            EmitJccLocal(0x4, valDone);              // je valDone
            IncCursor();
            EmitJmp(valScan);
            MarkLocalLabel(valDone);
            StoreNulAtCursor();                      // [valEnd] = 0 (cursor at valEnd)
            EmitMovRegFromMem(Rax, SlotOffset("$fsErr"));
            EmitMovMemFromReg(SlotOffset("$pathSeg"), Rax);
            EmitConvertUtf8SlotToWide();
            EmitConvertWideToRuntimeString();
            // dyn store headersObj[name] = value ($argvStr)
            EmitMovRegFromMem(Rax, headersObjSlot);
            EmitMovMemFromReg(DynObjSlot, Rax);
            EmitMovRegFromMem(Rax, tokSlot);
            EmitMovMemFromReg(DynKeySlot, Rax);
            EmitMovRegFromMem(Rax, SlotOffset("$argvStr"));
            EmitMovMemFromReg(DynValueSlot, Rax);
            EmitDynStore(mayBeString: false);
            // cursor = valEnd + 2
            EmitMovRegFromMem(Rax, cursorSlot);
            Emit(0x48, 0x83, 0xC0, 0x02);
            EmitMovMemFromReg(cursorSlot, Rax);
            EmitJmp(hLoop);
            MarkLocalLabel(headersDone);
            // content-length -> $fsSize (digit parse; 0 when absent)
            EmitStreamLoadProp(headersObjSlot, "content-length", SlotOffset("$fsSize"));
            EmitMovRegFromMem(Rax, SlotOffset("$fsSize"));
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0x4, doneLabel);            // je done (absent -> CL stays 0)
            EmitMovMemFromReg(SlotOffset("$pathSeg"), Rax); // string ptr for digit scan
            EmitXor32(Rax);                          // acc
            string clLoop = NewLocalLabel("http-cl-loop");
            string clDone = NewLocalLabel("http-cl-done");
            MarkLocalLabel(clLoop);
            EmitMovRegFromMem(Rcx, SlotOffset("$pathSeg"));
            EmitMovzxRegFromMemDisp(Rcx, Rcx, 16);   // first UTF-16 char at string+16 (dest=base rcx)
            EmitCmpRegImm8ForHttp(Rcx, '0');
            EmitJccLocal(0x2, clDone);               // jb clDone
            EmitCmpRegImm8ForHttp(Rcx, '9');
            EmitJccLocal(0x7, clDone);               // ja clDone
            Emit(0x48, 0x83, 0xE9, 0x30);            // sub rcx, '0'
            Emit(0x48, 0x69, 0xC0, 0x0A, 0, 0, 0);   // imul rax, rax, 10
            EmitRegReg(0x01, Rax, Rcx);
            EmitMovRegFromMem(Rcx, SlotOffset("$pathSeg"));
            Emit(0x48, 0x83, 0xC1, 0x02);            // ptr += 2
            EmitMovMemFromReg(SlotOffset("$pathSeg"), Rcx);
            EmitJmp(clLoop);
            MarkLocalLabel(clDone);
            EmitMovMemFromReg(SlotOffset("$fsSize"), Rax);
            MarkLocalLabel(doneLabel);
        }

        /// <summary>Build req body buffer + res object, link the connection,
        /// invoke the handler, replay data/end, close if ended.</summary>
        private void EmitHttpBuildInvoke(int reqSlot, int resSlot, int bufSlot, int headerEndSlot, int serverSlot, int sockSlot, string epilogueLoopLabel)
        {
            string doneLabel = NewLocalLabel("http-build-done");
            string useAvailLabel = NewLocalLabel("http-build-avail");
            int bodyBufSlot = SlotOffset("$concatL");
            // bodyLen = min(CL, total - headerEnd) -> $fsSize
            EmitMovRegFromMem(Rax, ArrLenSlot);
            EmitMovRegFromMem(Rcx, headerEndSlot);
            EmitRegReg(0x29, Rax, Rcx);              // avail = total - headerEnd
            EmitMovRegFromMem(Rcx, SlotOffset("$fsSize")); // CL
            EmitRegReg(0x39, Rax, Rcx);              // cmp avail, CL
            EmitJccLocal(0x2, useAvailLabel);        // jb useAvail (avail < CL)
            EmitRegReg(0x89, Rax, Rcx);              // bodyLen = CL
            MarkLocalLabel(useAvailLabel);
            EmitMovMemFromReg(SlotOffset("$fsSize"), Rax);
            // Buffer alloc: size = bodyLen + 16
            EmitMovRegFromMem(Rdx, SlotOffset("$fsSize"));
            Emit(0x48, 0x83, 0xC2, 0x10);            // add rdx, 16
            EmitXor32(Rcx);
            Emit(0x41, 0xB8); EmitInt32(0x3000);
            Emit(0x41, 0xB9); EmitInt32(0x40);
            EmitCallVirtualAllocRaw();
            EmitMovMemFromReg(bodyBufSlot, Rax);
            EmitMovRegFromMem(Rcx, SlotOffset("$fsSize"));
            EmitMovMemDispFromReg(0, Rax, Rcx);      // header[0] = len
            EmitMovRegImm64(Rcx, BufferMagic);
            EmitMovMemDispFromReg(8, Rax, Rcx);      // header[8] = BufferMagic
            // copy body bytes
            EmitMovRegFromMem(Rsi, bufSlot);
            EmitMovRegFromMem(Rax, headerEndSlot);
            EmitRegReg(0x01, Rsi, Rax);              // rsi = buf + headerEnd
            EmitMovRegFromMem(Rdi, bodyBufSlot);
            Emit(0x48, 0x83, 0xC7, 0x10);            // +16
            EmitMovRegFromMem(Rcx, SlotOffset("$fsSize"));
            Emit(0xFC);                              // cld
            Emit(0xF3, 0xA4);                        // rep movsb
            EmitFsDynStore(reqSlot, "_bodyBuf", bodyBufSlot);
            EmitFsDynStore(reqSlot, "_bodyLen", SlotOffset("$fsSize"));
            // res object
            EmitAllocRaw(0, HttpResMagic, 32);
            EmitMovMemFromReg(resSlot, Rax);
            EmitFsDynStore(resSlot, "_sock", sockSlot);
            EmitMovRegImm64(Rax, 200);
            EmitMovMemFromReg(SlotOffset("$fsSize"), Rax);
            EmitFsDynStore(resSlot, "statusCode", SlotOffset("$fsSize"));
            EmitAllocRaw(0, 0, 32);
            EmitMovMemFromReg(SlotOffset("$concatR"), Rax);
            EmitFsDynStore(resSlot, "_headersObj", SlotOffset("$concatR"));
            EmitXor32(Rax);
            EmitMovMemFromReg(SlotOffset("$fsSize"), Rax);
            EmitFsDynStore(resSlot, "_headersSent", SlotOffset("$fsSize"));
            EmitFsDynStore(resSlot, "_ended", SlotOffset("$fsSize"));
            EmitFsDynStore(resSlot, "_reason", SlotOffset("$fsSize"));
            // conn node {server@16,res@24,sock@32,next@40} -> blob+168 head
            EmitAllocRaw(0, 0, 48);
            EmitMovMemFromReg(ArrTmp2Slot, Rax);
            EmitMovRegFromMem(Rcx, serverSlot);
            EmitMovMemDispFromReg(16, Rax, Rcx);
            EmitMovRegFromMem(Rcx, resSlot);
            EmitMovMemDispFromReg(24, Rax, Rcx);
            EmitMovRegFromMem(Rcx, sockSlot);
            EmitMovMemDispFromReg(32, Rax, Rcx);
            EmitLeaString(Rdx, 0);
            EmitMovRegFromMemDisp(Rcx, Rdx, 168);    // old head
            EmitMovMemDispFromReg(40, Rax, Rcx);     // node.next = old head
            EmitLeaString(Rdx, 0);
            EmitMovRegFromMem(Rcx, ArrTmp2Slot);
            EmitMovMemDispFromReg(168, Rdx, Rcx);    // head = node
            // invoke handler(req, res)
            EmitStreamLoadProp(serverSlot, "_handler", SlotOffset("$concatL"));
            EmitInvokeHttpHandler(SlotOffset("$concatL"), serverSlot, reqSlot, resSlot);
            // replay data
            string skipDataLabel = NewLocalLabel("http-replay-nodata");
            EmitStreamLoadProp(reqSlot, "_dataCb", SlotOffset("$fsSize"));
            EmitMovRegFromMem(Rax, SlotOffset("$fsSize"));
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0x4, skipDataLabel);        // je skipData
            EmitStreamLoadProp(reqSlot, "_bodyBuf", SlotOffset("$concatL"));
            EmitInvokeHttpHandler(SlotOffset("$fsSize"), reqSlot, SlotOffset("$concatL"), -1);
            MarkLocalLabel(skipDataLabel);
            // replay end
            string skipEndLabel = NewLocalLabel("http-replay-noend");
            EmitStreamLoadProp(reqSlot, "_endCb", SlotOffset("$fsSize"));
            EmitMovRegFromMem(Rax, SlotOffset("$fsSize"));
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0x4, skipEndLabel);         // je skipEnd
            EmitInvokeHttpHandler(SlotOffset("$fsSize"), reqSlot, -1, -1);
            MarkLocalLabel(skipEndLabel);
            // close now if the response already ended synchronously
            EmitStreamLoadProp(resSlot, "_ended", SlotOffset("$fsSize"));
            EmitMovRegFromMem(Rax, SlotOffset("$fsSize"));
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0x4, doneLabel);            // je done (still open; sweep closes later)
            EmitHttpUnlinkConnByRes(resSlot);
            MarkLocalLabel(doneLabel);
            EmitJmp(epilogueLoopLabel);
        }

        /// <summary>Epilogue socket step (TR-054): sweep ended connections,
        /// select on listening sockets (with timer-derived timeout), accept
        /// one connection and handle it. Falls back to a 1ms sleep poll
        /// when only async-ended connections remain.</summary>
        private void EmitHttpEpilogueStep(string loopLabel, string doneLabel)
        {
            string noWorkLabel = NewLocalLabel("http-step-nowork");
            string sleepPollLabel = NewLocalLabel("http-step-sleeppoll");
            string haveListenLabel = NewLocalLabel("http-step-havelisten");
            string builtLabel = NewLocalLabel("http-step-built");
            string timeoutDoneLabel = NewLocalLabel("http-step-tdone");
            string errorLabel = NewLocalLabel("http-step-error");
            string readyLoopLabel = NewLocalLabel("http-step-readyloop");
            string matchLoopLabel = NewLocalLabel("http-step-matchloop");
            string nextFdLabel = NewLocalLabel("http-step-nextfd");
            string clientWalkLabel = NewLocalLabel("http-step-cwalkstart");
            string clientProcessLabel = NewLocalLabel("http-step-clientprocess");
            int fdSetSlot = SlotOffset("$pathBase");       // heap fd_set buffer (640B)
            int countSlot = SlotOffset("$pathTotal");
            int cursorSlot = SlotOffset("$pathDst");
            int fdCursorSlot = SlotOffset("$pathSeg");
            int remainSlot = SlotOffset("$fsSize");
            int matchCursorSlot = ArrTmp2Slot;
            int fdSlot = SlotOffset("$concatL");

            EmitHttpSweepConns();
            EmitHttpClientDeliverErrors();
            EmitLeaString(Rax, 0);
            EmitMovRegFromMemDisp(Rcx, Rax, 160);
            EmitRegReg(0x85, Rcx, Rcx);
            EmitJccLocal(0x5, haveListenLabel);      // jne haveListen
            EmitLeaString(Rax, 0);
            EmitMovRegFromMemDisp(Rcx, Rax, 168);
            EmitRegReg(0x85, Rcx, Rcx);
            string connEmptyLabel = NewLocalLabel("http-step-connempty");
            EmitJccLocal(0x4, connEmptyLabel);       // je connEmpty
            EmitLeaString(Rax, 0);
            EmitMovRegFromMemDisp(Rcx, Rax, 176);    // client head? (TR-055)
            EmitRegReg(0x85, Rcx, Rcx);
            EmitJccLocal(0x4, sleepPollLabel);       // je sleepPoll (conns only)
            EmitJmp(haveListenLabel);
            MarkLocalLabel(connEmptyLabel);
            EmitLeaString(Rax, 0);
            EmitMovRegFromMemDisp(Rcx, Rax, 176);    // client head?
            EmitRegReg(0x85, Rcx, Rcx);
            EmitJccLocal(0x4, noWorkLabel);          // je noWork (all lists empty)
            EmitJmp(haveListenLabel);
            // connections pending but nothing listening: sleep-poll so async
            // completions (microtasks/timers handled at loop top) can end them
            MarkLocalLabel(sleepPollLabel);
            EmitMovRegImm64(Rcx, 1);
            Emit(0x48, 0x83, 0xEC, 0x20);
            EmitBinderCall("Sleep");
            Emit(0x48, 0x83, 0xC4, 0x20);
            EmitJmp(loopLabel);
            MarkLocalLabel(noWorkLabel);
            EmitJmp(doneLabel);
            MarkLocalLabel(haveListenLabel);
            // fd_set buffer in heap: count@+0 (dword), fds@+8 (64×8), timeval@+520.
            EmitMovRegImm64(Rdx, 640);
            EmitXor32(Rcx);
            Emit(0x41, 0xB8); EmitInt32(0x3000);
            Emit(0x41, 0xB9); EmitInt32(0x40);
            EmitCallVirtualAllocRaw();
            EmitMovMemFromReg(fdSetSlot, Rax);
            EmitXor32(Rax);
            EmitMovMemFromReg(countSlot, Rax);
            EmitLeaString(Rax, 0);
            EmitMovRegFromMemDisp(Rcx, Rax, 160);
            EmitMovMemFromReg(cursorSlot, Rcx);
            string walkLoopLabel = NewLocalLabel("http-step-walk");
            string walkNextLabel = NewLocalLabel("http-step-walknext");
            MarkLocalLabel(walkLoopLabel);
            EmitMovRegFromMem(Rax, cursorSlot);
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0x4, clientWalkLabel);      // je clientWalk (listen walk done)
            EmitMovRegFromMem(Rax, cursorSlot);
            EmitMovRegFromMemDisp(Rax, Rax, 16);     // server
            EmitMovMemFromReg(SlotOffset("$concatR"), Rax);
            EmitStreamLoadProp(SlotOffset("$concatR"), "_sock", SlotOffset("$fsSize"));
            EmitMovRegFromMem(Rax, SlotOffset("$fsSize"));
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0x4, walkNextLabel);        // je walkNext (closed server)
            EmitMovRegFromMem(Rax, countSlot);
            Emit(0x48, 0x83, 0xF8, 0x40);            // cmp rax, 64
            EmitJccLocal(0x3, builtLabel);           // jae built (fd_set full)
            // store fd at buf+8+count*8
            EmitMovRegFromMem(Rax, fdSetSlot);
            Emit(0x48, 0x83, 0xC0, 0x08);            // rax += 8
            EmitMovRegFromMem(Rcx, countSlot);
            Emit(0x48, 0xC1, 0xE1, 0x03);            // shl rcx, 3
            EmitRegReg(0x01, Rax, Rcx);
            EmitMovRegFromMem(Rcx, SlotOffset("$fsSize"));
            Emit(0x48, 0x89, 0x08);                  // mov [rax], rcx
            EmitMovRegFromMem(Rax, countSlot);
            Emit(0x48, 0x83, 0xC0, 0x01);
            EmitMovMemFromReg(countSlot, Rax);
            MarkLocalLabel(walkNextLabel);
            EmitMovRegFromMem(Rax, cursorSlot);
            EmitMovRegFromMemDisp(Rax, Rax, 24);     // next node
            EmitMovMemFromReg(cursorSlot, Rax);
            EmitJmp(walkLoopLabel);
            // Client walk (TR-055): append socks of state 2/3 client reqs.
            MarkLocalLabel(clientWalkLabel);
            EmitLeaString(Rax, 0);
            EmitMovRegFromMemDisp(Rcx, Rax, 176);
            EmitMovMemFromReg(cursorSlot, Rcx);
            string cwalkLoopLabel = NewLocalLabel("http-step-cwalk");
            string cwalkNextLabel = NewLocalLabel("http-step-cwalknext");
            string cwalkAdd = NewLocalLabel("http-step-cwalkadd");
            MarkLocalLabel(cwalkLoopLabel);
            EmitMovRegFromMem(Rax, cursorSlot);
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0x4, builtLabel);           // je built
            EmitMovRegFromMem(Rax, cursorSlot);
            EmitMovRegFromMemDisp(Rax, Rax, 16);     // req
            EmitMovMemFromReg(SlotOffset("$concatR"), Rax);
            EmitStreamLoadProp(SlotOffset("$concatR"), "_state", SlotOffset("$fsSize"));
            EmitMovRegFromMem(Rax, SlotOffset("$fsSize"));
            Emit(0x48, 0x83, 0xE8, 0x02);            // sub rax, 2
            EmitCmpRegImm8ForHttp(Rax, 1);
            EmitJccLocal(0x6, cwalkAdd);             // jbe cwalkAdd (state 2/3)
            EmitJmp(cwalkNextLabel);
            MarkLocalLabel(cwalkAdd);
            EmitStreamLoadProp(SlotOffset("$concatR"), "_sock", SlotOffset("$fsSize"));
            EmitMovRegFromMem(Rax, SlotOffset("$fsSize"));
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0x4, cwalkNextLabel);       // je next (no sock)
            EmitMovRegFromMem(Rax, countSlot);
            Emit(0x48, 0x83, 0xF8, 0x40);            // cmp rax, 64
            EmitJccLocal(0x3, builtLabel);           // jae built (fd_set full)
            EmitMovRegFromMem(Rax, fdSetSlot);
            Emit(0x48, 0x83, 0xC0, 0x08);
            EmitMovRegFromMem(Rcx, countSlot);
            Emit(0x48, 0xC1, 0xE1, 0x03);
            EmitRegReg(0x01, Rax, Rcx);
            EmitMovRegFromMem(Rcx, SlotOffset("$fsSize"));
            Emit(0x48, 0x89, 0x08);                  // mov [rax], rcx
            EmitMovRegFromMem(Rax, countSlot);
            Emit(0x48, 0x83, 0xC0, 0x01);
            EmitMovMemFromReg(countSlot, Rax);
            MarkLocalLabel(cwalkNextLabel);
            EmitMovRegFromMem(Rax, cursorSlot);
            EmitMovRegFromMemDisp(Rax, Rax, 24);
            EmitMovMemFromReg(cursorSlot, Rax);
            EmitJmp(cwalkLoopLabel);
            MarkLocalLabel(builtLabel);
            // store count dword at fd_set+0 (buffer MEMORY, not the slot holding its ptr)
            EmitMovRegFromMem(Rax, countSlot);
            EmitMovRegFromMem(Rcx, fdSetSlot);
            EmitMovMemDispFromReg(0, Rcx, Rax);
            // timeout: timers pending -> timeval(wait) at buf+520, else NULL.
            string noTimeoutLabel = NewLocalLabel("http-step-notimeout");
            string timeoutPtrLabel = NewLocalLabel("http-step-timeoutptr");
            EmitLeaString(Rax, 0);
            EmitMovRegFromMemDisp(Rcx, Rax, 112);    // timer head
            EmitRegReg(0x85, Rcx, Rcx);
            EmitJccLocal(0x4, noTimeoutLabel);       // je noTimeout
            Emit(0x48, 0x83, 0xEC, 0x20);
            EmitBinderCall("GetTickCount64");
            Emit(0x48, 0x83, 0xC4, 0x20);
            EmitMovMemFromReg(SlotOffset("$concatR"), Rax); // now
            EmitLeaString(Rax, 0);
            EmitMovRegFromMemDisp(Rcx, Rax, 112);
            EmitMovRegFromMemDisp(Rax, Rcx, 8);      // expiry
            EmitMovRegFromMem(Rcx, SlotOffset("$concatR"));
            EmitRegReg(0x29, Rax, Rcx);              // wait = expiry - now
            EmitCmpRegImm8ForHttp(Rax, 0);
            string waitClampLabel = NewLocalLabel("http-step-waitpos");
            EmitJccLocal(0xD, waitClampLabel);       // jge waitClamp
            EmitXor32(Rax);
            MarkLocalLabel(waitClampLabel);
            // tv = {wait/1000, (wait%1000)*1000} at buf+520
            // tv_sec = wait/1000 at [fdset+520], tv_usec = (wait%1000)*1000 at +528;
            // rax currently holds wait (ms).
            EmitXor32(Rdx);
            EmitMovRegImm64(R8, 1000);
            Emit(0x49, 0xF7, 0xF0);                  // div r8 (rax=sec, rdx=rem)
            EmitMovRegFromMem(Rcx, fdSetSlot);
            Emit(0x48, 0x81, 0xC1, 0x08, 0x02, 0x00, 0x00); // rcx = buf+520
            EmitMovMemDispFromReg(0, Rcx, Rax);      // [buf+520] = sec
            EmitRegReg(0x89, Rax, Rdx);              // rax = rem
            Emit(0x48, 0x69, 0xC0, 0xE8, 0x03, 0x00, 0x00); // imul rax, rax, 1000
            EmitMovMemDispFromReg(8, Rcx, Rax);      // [buf+528] = usec
            string tvDoneLabel = NewLocalLabel("http-step-tv");
            EmitJmp(tvDoneLabel);
            MarkLocalLabel(noTimeoutLabel);
            EmitXor32(Rax);
            EmitMovMemFromReg(SlotOffset("$concatR"), Rax); // timeoutPtr = NULL marker in $concatR (0)
            EmitJmp(timeoutPtrLabel);
            MarkLocalLabel(tvDoneLabel);
            EmitLeaString(Rax, 0);
            EmitMovRegFromMem(Rcx, fdSetSlot);
            Emit(0x48, 0x81, 0xC1, 0x08, 0x02, 0x00, 0x00); // rcx = buf+520
            EmitRegReg(0x89, Rax, Rcx);
            EmitMovMemFromReg(SlotOffset("$concatR"), Rax);
            MarkLocalLabel(timeoutPtrLabel);
            // select(0, fdset, NULL, NULL, timeoutPtr)
            EmitXor32(Rcx);
            EmitMovRegFromMem(Rdx, fdSetSlot);
            EmitXor32(R8);
            EmitXor32(R9);
            EmitMovRegFromMem(Rax, SlotOffset("$concatR")); // timeout ptr (BEFORE subbing)
            Emit(0x48, 0x83, 0xEC, 0x20);
            EmitMovMemFromReg(32, Rax);              // stack arg5 timeout
            EmitBinderCall("select");
            Emit(0x48, 0x83, 0xC4, 0x20);
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0x4, timeoutDoneLabel);     // je timeout (loop)
            EmitCmpRegImm8ForHttp(Rax, 0);
            EmitJccLocal(0xC, errorLabel);           // jl error
            // walk ready fds: cursor = fdset+8 (slot $pathSeg), remaining = count
            EmitMovRegFromMem(Rax, fdSetSlot);
            Emit(0x48, 0x83, 0xC0, 0x08);
            EmitMovMemFromReg(fdCursorSlot, Rax);
            EmitMovRegFromMem(Rax, countSlot);
            EmitMovMemFromReg(remainSlot, Rax);
            MarkLocalLabel(readyLoopLabel);
            EmitMovRegFromMem(Rax, remainSlot);
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0x4, clientProcessLabel);   // je clientProcess (no listen match left)
            EmitMovRegFromMem(Rax, fdCursorSlot);
            EmitMovRegFromMemDisp(Rdx, Rax, 0);      // fd
            EmitMovMemFromReg(fdSlot, Rdx);
            // match listen nodes
            EmitLeaString(Rax, 0);
            EmitMovRegFromMemDisp(Rcx, Rax, 160);
            EmitMovMemFromReg(matchCursorSlot, Rcx);
            MarkLocalLabel(matchLoopLabel);
            EmitMovRegFromMem(Rax, matchCursorSlot);
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0x4, nextFdLabel);          // je nextFd (not a listen fd)
            EmitMovRegFromMem(Rax, matchCursorSlot);
            EmitMovRegFromMemDisp(Rax, Rax, 16);     // server
            EmitMovMemFromReg(SlotOffset("$concatR"), Rax);
            EmitStreamLoadProp(SlotOffset("$concatR"), "_sock", SlotOffset("$arrAcc"));
            EmitMovRegFromMem(Rax, fdSlot);
            EmitMovRegFromMem(Rcx, ArrAccSlot);
            EmitRegReg(0x39, Rax, Rcx);
            string acceptFoundLabel = NewLocalLabel("http-step-accept");
            EmitJccLocal(0x4, acceptFoundLabel);     // je acceptFound
            EmitMovRegFromMem(Rax, matchCursorSlot);
            EmitMovRegFromMemDisp(Rax, Rax, 24);
            EmitMovMemFromReg(matchCursorSlot, Rax);
            EmitJmp(matchLoopLabel);
            MarkLocalLabel(nextFdLabel);
            EmitMovRegFromMem(Rax, fdCursorSlot);
            Emit(0x48, 0x83, 0xC0, 0x08);            // cursor += 8
            EmitMovMemFromReg(fdCursorSlot, Rax);
            EmitMovRegFromMem(Rax, remainSlot);
            Emit(0x48, 0x83, 0xE8, 0x01);            // remaining--
            EmitMovMemFromReg(remainSlot, Rax);
            EmitJmp(readyLoopLabel);
            MarkLocalLabel(acceptFoundLabel);
            // accept(fd, NULL, NULL)
            EmitMovRegFromMem(Rcx, fdSlot);
            EmitXor32(Rdx);
            EmitXor32(R8);
            Emit(0x48, 0x83, 0xEC, 0x20);
            EmitBinderCall("accept");
            Emit(0x48, 0x83, 0xC4, 0x20);
            EmitMovMemFromReg(SlotOffset("$fsHandle"), Rax);
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0x4, timeoutDoneLabel);     // je timeoutDone (spurious)
            EmitCmpRegImm8ForHttp(Rax, 0);
            EmitJccLocal(0xC, timeoutDoneLabel);     // jl timeoutDone
            // server = [matchNode+16] -> ArrObjSlot
            EmitMovRegFromMem(Rax, matchCursorSlot);
            EmitMovRegFromMemDisp(Rax, Rax, 16);
            EmitMovMemFromReg(ArrObjSlot, Rax);
            EmitHttpHandleRequest(loopLabel);
            MarkLocalLabel(clientProcessLabel);
            EmitHttpClientProcessReady(fdSetSlot, loopLabel);
            MarkLocalLabel(timeoutDoneLabel);
            EmitJmp(loopLabel);
            MarkLocalLabel(errorLabel);
            EmitMovRegImm64(Rcx, 1);
            Emit(0x48, 0x83, 0xEC, 0x20);
            EmitBinderCall("Sleep");
            Emit(0x48, 0x83, 0xC4, 0x20);
            EmitJmp(loopLabel);
        }

        /// <summary>Send one chunk (Buffer raw, otherwise stringified UTF-8)
        /// on res's socket. Headers must already be sent by the caller.</summary>
        private void EmitHttpWriteChunk(int resSlot, IrOperand chunkOperand, IrInstruction instruction)
        {
            string op = OperationName(instruction);
            int sockSlot = SlotOffset("$fsHandle");
            int chunkSlot = SlotOffset("$concatL");
            string notBufferLabel = NewLocalLabel("http-chunk-notbuffer");
            string doneLabel = NewLocalLabel("http-chunk-done");
            LoadIntOperand(chunkOperand, Rax, op);
            EmitMovMemFromReg(chunkSlot, Rax);
            EmitStreamLoadProp(resSlot, "_sock", sockSlot);
            EmitMovRegFromMem(Rax, chunkSlot);
            EmitJumpIfNotHeapShaped(notBufferLabel);
            EmitRegReg(0x89, Rcx, Rax);
            Emit(0x48, 0x83, 0xE1, 0x07);              // and rcx, 7
            EmitJccLocal(0x5, notBufferLabel);
            EmitMovRegFromMemDisp(Rcx, Rax, 8);
            EmitMovRegImm64(Rdx, BufferMagic);
            EmitRegReg(0x39, Rcx, Rdx);
            EmitJccLocal(0x5, notBufferLabel);        // header8 != BufferMagic
            EmitMovRegFromMem(Rax, chunkSlot);
            EmitMovRegFromMemDisp(Rcx, Rax, 0);       // byte length
            EmitMovMemFromReg(SlotOffset("$fsSize"), Rcx);
            Emit(0x48, 0x83, 0xC0, 0x10);             // add rax, 16 (payload)
            EmitMovMemFromReg(SlotOffset("$pathSeg"), Rax);
            EmitHttpSendAll(sockSlot, SlotOffset("$pathSeg"), SlotOffset("$fsSize"));
            EmitJmp(doneLabel);
            MarkLocalLabel(notBufferLabel);
            EmitConvertToString(IrOperand.Variable("$concatL"), SlotOffset("$concatR"), instruction);
            EmitHttpSendRuntimeString(sockSlot, SlotOffset("$concatR"));
            MarkLocalLabel(doneLabel);
        }

        private void EmitHttpResWrite(IrInstruction instruction, IrOperand objOperand)
        {
            string op = OperationName(instruction);
            int resSlot = ArrObjSlot;
            LoadIntOperand(objOperand, Rax, op);
            EmitMovMemFromReg(resSlot, Rax);
            EmitHttpSendHeaders(resSlot, instruction);
            if (instruction.Arguments.Count > 0)
                EmitHttpWriteChunk(resSlot, instruction.Arguments[0].Operand, instruction);
            if (instruction.Result is not null)
            {
                EmitMovRegImm64(Rax, 1);              // write() returns true
                EmitMovMemFromReg(SlotOffset(instruction.Result), Rax);
            }
        }

        private void EmitHttpResEnd(IrInstruction instruction, IrOperand objOperand)
        {
            string op = OperationName(instruction);
            int resSlot = ArrObjSlot;
            LoadIntOperand(objOperand, Rax, op);
            EmitMovMemFromReg(resSlot, Rax);
            EmitHttpSendHeaders(resSlot, instruction);
            if (instruction.Arguments.Count > 0)
                EmitHttpWriteChunk(resSlot, instruction.Arguments[0].Operand, instruction);
            EmitMovRegImm64(Rax, 1);
            EmitMovMemFromReg(SlotOffset("$fsSize"), Rax);
            EmitFsDynStore(resSlot, "_ended", SlotOffset("$fsSize"));
            if (instruction.Result is not null)
            {
                EmitMovRegFromMem(Rax, resSlot);
                EmitMovMemFromReg(SlotOffset(instruction.Result), Rax);
            }
        }

        /// <summary>Ensure res._headersObj exists; its ptr lands in slot.</summary>
        private void EmitHttpEnsureHeadersObj(int resSlot, int headersObjSlot)
        {
            EmitStreamLoadProp(resSlot, "_headersObj", headersObjSlot);
            EmitMovRegFromMem(Rax, headersObjSlot);
            EmitRegReg(0x85, Rax, Rax);
            string haveLabel = NewLocalLabel("http-headers-have");
            EmitJccLocal(0x5, haveLabel);            // jne have
            EmitAllocRaw(0, 0, 32);
            EmitMovMemFromReg(headersObjSlot, Rax);
            EmitFsDynStore(resSlot, "_headersObj", headersObjSlot);
            MarkLocalLabel(haveLabel);
        }

        private void EmitHttpSetHeader(IrInstruction instruction, IrOperand objOperand)
        {
            string op = OperationName(instruction);
            int resSlot = ArrObjSlot;
            int headersObjSlot = SlotOffset("$pathDst");
            LoadIntOperand(objOperand, Rax, op);
            EmitMovMemFromReg(resSlot, Rax);
            EmitHttpEnsureHeadersObj(resSlot, headersObjSlot);
            EmitMovRegFromMem(Rax, headersObjSlot);
            EmitMovMemFromReg(DynObjSlot, Rax);
            LoadIntOperand(instruction.Arguments[0].Operand, Rax, op);
            EmitMovMemFromReg(DynKeySlot, Rax);
            LoadIntOperand(instruction.Arguments[1].Operand, Rax, op);
            EmitMovMemFromReg(DynValueSlot, Rax);
            EmitDynStore(mayBeString: false);
            if (instruction.Result is not null)
            {
                EmitMovRegFromMem(Rax, resSlot);
                EmitMovMemFromReg(SlotOffset(instruction.Result), Rax);
            }
        }

        private void EmitHttpGetHeader(IrInstruction instruction, IrOperand objOperand, bool hasOnly)
        {
            string op = OperationName(instruction);
            int resSlot = ArrObjSlot;
            int headersObjSlot = SlotOffset("$pathDst");
            string missLabel = NewLocalLabel("http-getheader-miss");
            string doneLabel = NewLocalLabel("http-getheader-done");
            LoadIntOperand(objOperand, Rax, op);
            EmitMovMemFromReg(resSlot, Rax);
            EmitStreamLoadProp(resSlot, "_headersObj", headersObjSlot);
            EmitMovRegFromMem(Rax, headersObjSlot);
            EmitMovMemFromReg(DynObjSlot, Rax);
            LoadIntOperand(instruction.Arguments[0].Operand, Rax, op);
            EmitMovMemFromReg(DynKeySlot, Rax);
            EmitDynFindOwn(mayBeString: false);
            EmitMovRegFromMem(Rax, DynNodeSlot);
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0x4, missLabel);            // je miss
            if (hasOnly)
            {
                EmitMovRegImm64(Rax, 1);
            }
            else
            {
                EmitMovRegFromMemDisp(Rax, Rax, 24); // node value
            }
            EmitJmp(doneLabel);
            MarkLocalLabel(missLabel);
            EmitXor32(Rax);
            MarkLocalLabel(doneLabel);
            if (instruction.Result is not null)
                EmitMovMemFromReg(SlotOffset(instruction.Result), Rax);
        }

        private void EmitHttpRemoveHeader(IrInstruction instruction, IrOperand objOperand)
        {
            string op = OperationName(instruction);
            int resSlot = ArrObjSlot;
            int headersObjSlot = SlotOffset("$pathDst");
            string doneLabel = NewLocalLabel("http-removeheader-done");
            LoadIntOperand(objOperand, Rax, op);
            EmitMovMemFromReg(resSlot, Rax);
            EmitStreamLoadProp(resSlot, "_headersObj", headersObjSlot);
            EmitMovRegFromMem(Rax, headersObjSlot);
            EmitMovMemFromReg(DynObjSlot, Rax);
            LoadIntOperand(instruction.Arguments[0].Operand, Rax, op);
            EmitMovMemFromReg(DynKeySlot, Rax);
            EmitDynFindOwn(mayBeString: false);
            EmitMovRegFromMem(Rax, DynNodeSlot);
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0x4, doneLabel);            // je done (absent)
            EmitXor32(Rcx);
            EmitMovMemDispFromReg(24, Rax, Rcx);     // value = 0 (skipped at send)
            MarkLocalLabel(doneLabel);
            if (instruction.Result is not null)
            {
                EmitMovRegFromMem(Rax, resSlot);
                EmitMovMemFromReg(SlotOffset(instruction.Result), Rax);
            }
        }

        /// <summary>req.on(event, callback): registers _dataCb/_endCb/_errorCb
        /// by runtime event-name dispatch ('d' → data; 'e' + 'n' → end;
        /// 'e' + 'r' → error). Unknown events are ignored (return req).</summary>
        private void EmitHttpReqOn(IrInstruction instruction, IrOperand objOperand)
        {
            string op = OperationName(instruction);
            int reqSlot = ArrObjSlot;
            string dataLabel = NewLocalLabel("http-reqon-data");
            string endLabel = NewLocalLabel("http-reqon-end");
            string errorLabel = NewLocalLabel("http-reqon-error");
            string doneLabel = NewLocalLabel("http-reqon-done");
            LoadIntOperand(objOperand, Rax, op);
            EmitMovMemFromReg(reqSlot, Rax);
            LoadIntOperand(instruction.Arguments[1].Operand, Rax, op);
            EmitMovMemFromReg(SlotOffset("$fsSize"), Rax); // callback value park
            LoadIntOperand(instruction.Arguments[0].Operand, Rax, op);
            EmitMovMemFromReg(SlotOffset("$concatL"), Rax);
            EmitMovRegFromMem(Rax, SlotOffset("$concatL"));
            EmitMovzxRegFromMemDisp(Rax, Rax, 16);   // first char
            EmitCmpRegImm8ForHttp(Rax, 'd');
            EmitJccLocal(0x4, dataLabel);            // je data
            EmitCmpRegImm8ForHttp(Rax, 'e');
            EmitJccLocal(0x5, doneLabel);            // jne done (unknown)
            EmitMovRegFromMem(Rax, SlotOffset("$concatL"));
            EmitMovzxRegFromMemDisp(Rax, Rax, 18);   // second char
            EmitCmpRegImm8ForHttp(Rax, 'n');
            EmitJccLocal(0x4, endLabel);             // je end
            EmitCmpRegImm8ForHttp(Rax, 'r');
            EmitJccLocal(0x5, doneLabel);            // jne done
            EmitJmp(errorLabel);
            MarkLocalLabel(dataLabel);
            EmitFsDynStore(reqSlot, "_dataCb", SlotOffset("$fsSize"));
            EmitJmp(doneLabel);
            MarkLocalLabel(endLabel);
            EmitFsDynStore(reqSlot, "_endCb", SlotOffset("$fsSize"));
            EmitJmp(doneLabel);
            MarkLocalLabel(errorLabel);
            EmitFsDynStore(reqSlot, "_errorCb", SlotOffset("$fsSize"));
            MarkLocalLabel(doneLabel);
            if (instruction.Result is not null)
            {
                EmitMovRegFromMem(Rax, reqSlot);
                EmitMovMemFromReg(SlotOffset(instruction.Result), Rax);
            }
        }

        // ---------- http client (TR-055) ----------

        /// <summary>Slice a runtime string: dst = src[start .. start+len)
        /// (UTF-16 units). Slots are caller scratch (sequential use).</summary>
        private void EmitHttpSliceString(int srcSlot, int startSlot, int lenSlot, int dstSlot)
        {
            string loopLabel = NewLocalLabel("http-slice-loop");
            string doneLabel = NewLocalLabel("http-slice-done");
            int iSlot = SlotOffset("$pathSegLen");
            EmitMovRegFromMem(Rdx, lenSlot);
            Emit(0x48, 0xC1, 0xE2, 0x01);              // shl rdx, 1 (UTF-16 bytes)
            Emit(0x48, 0x83, 0xC2, 0x10);              // add rdx, 16 (header)
            EmitXor32(Rcx);
            Emit(0x41, 0xB8); EmitInt32(0x3000);
            Emit(0x41, 0xB9); EmitInt32(0x40);
            EmitCallVirtualAllocRaw();
            EmitMovMemFromReg(dstSlot, Rax);
            EmitMovRegFromMem(Rcx, lenSlot);
            EmitMovMemDispFromReg(0, Rax, Rcx);       // header[0] = char len
            EmitXor32(Rcx);
            EmitMovMemDispFromReg(8, Rax, Rcx);       // header[8] = 0
            EmitXor32(Rax);
            EmitMovMemFromReg(iSlot, Rax);
            MarkLocalLabel(loopLabel);
            EmitMovRegFromMem(Rax, iSlot);
            EmitMovRegFromMem(Rcx, lenSlot);
            EmitRegReg(0x39, Rax, Rcx);               // cmp i, len
            EmitJccLocal(0x3, doneLabel);             // jae done
            EmitMovRegFromMem(Rcx, startSlot);
            EmitMovRegFromMem(Rax, iSlot);
            EmitRegReg(0x01, Rcx, Rax);               // rcx = start + i
            EmitMovRegFromMem(Rax, srcSlot);
            EmitLoadCharWord(Rdx, Rax, Rcx);          // dx = src[start+i]
            EmitMovRegFromMem(Rax, dstSlot);
            Emit(0x48, 0x83, 0xC0, 0x10);             // rax = dst + 16
            EmitMovRegFromMem(Rcx, iSlot);
            Emit(0x48, 0xC1, 0xE1, 0x01);             // shl rcx, 1
            EmitRegReg(0x01, Rax, Rcx);               // rax += i*2
            Emit(0x66, 0x89, 0x10);                   // mov [rax], dx
            EmitIncSlot("$pathSegLen");
            EmitJmp(loopLabel);
            MarkLocalLabel(doneLabel);
        }

        /// <summary>Append the decimal of *valueSlot* to the head buffer
        /// ($pathBase cursor / $pathDst base convention of EmitAppendAscii).</summary>
        private void EmitHttpAppendDecimal(int valueSlot)
        {
            string itoaLoop = NewLocalLabel("http-append-dec-loop");
            string itoaDone = NewLocalLabel("http-append-dec-done");
            string zeroDigit = NewLocalLabel("http-append-dec-zero");
            string copyDone = NewLocalLabel("http-append-dec-copied");
            EmitMovRegFromMem(Rax, valueSlot);        // load BEFORE subbing (frame-relative slots)
            EmitSubRsp(32);
            EmitLeaRegRspDisp(Rsi, 32);               // write cursor from end
            EmitXor32(R9);                            // index base 0 for stores
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0x5, itoaLoop);              // jne itoaLoop
            EmitJmp(zeroDigit);
            MarkLocalLabel(itoaLoop);
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0x4, copyDone);              // je copyDone
            EmitXor32(Rdx);
            EmitMovRegImm64(Rcx, 10);
            Emit(0x48, 0xF7, 0xF1);                   // div rcx
            Emit(0x80, 0xC2, (byte)'0');              // add dl, '0'
            Emit(0x48, 0x83, 0xEE, 0x01);             // dec rsi
            EmitStoreByteAtIndex(Rsi, R9, Rdx);
            EmitJmp(itoaLoop);
            MarkLocalLabel(zeroDigit);
            Emit(0x48, 0x83, 0xEE, 0x01);             // dec rsi
            EmitMovRegImm64(Rdx, '0');
            EmitStoreByteAtIndex(Rsi, R9, Rdx);
            MarkLocalLabel(copyDone);
            // copy digits [rsi, rsp+32) to head cursor (slot offset +32: rsp subbed)
            EmitMovRegFromMem(Rdi, SlotOffset("$pathBase") + 32);
            EmitRegReg(0x89, Rcx, Rsp);
            Emit(0x48, 0x83, 0xC1, 0x20);             // rcx = rsp+32
            EmitRegReg(0x29, Rcx, Rsi);               // rcx -= rsi (count)
            Emit(0xFC);                               // cld
            Emit(0xF3, 0xA4);                         // rep movsb
            EmitMovMemFromReg(SlotOffset("$pathBase") + 32, Rdi);
            EmitAddRsp(32);
        }

        /// <summary>http.get(urlOrOptions[, cb]) / http.request(options[, cb])
        /// (TR-055): allocate the client request dyn object, parse the
        /// target (URL string or options object), store the result; get
        /// sends immediately.</summary>
        private void EmitHttpRequestCreate(IrInstruction instruction)
        {
            if (instruction.Result is null || instruction.Arguments.Count != 2) throw Unsupported(instruction);
            string op = OperationName(instruction);
            bool isGet = instruction.Left is { Name: "$nodeHttpGet" };
            int reqSlot = ArrObjSlot;
            int resultSlot = SlotOffset(instruction.Result);
            int targetSlot = SlotOffset("$concatL");
            int tmpSlot = SlotOffset("$pathTotal");
            int intSlot = SlotOffset("$fsSize");
            int strSlot = SlotOffset("$pathDst");
            int headersSlot = SlotOffset("$arrAcc");

            LoadIntOperand(instruction.Arguments[1].Operand, Rax, op);
            EmitMovMemFromReg(SlotOffset("$concatR"), Rax); // callback park
            EmitAllocRaw(0, HttpClientReqMagic, 32);
            EmitMovMemFromReg(reqSlot, Rax);
            EmitFsDynStore(reqSlot, "_cb", SlotOffset("$concatR"));
            // Zero-valued scalar props.
            EmitXor32(Rax);
            EmitMovMemFromReg(intSlot, Rax);
            foreach (string prop in new[] { "_respCb", "_errCb", "_sock", "_state", "_outLen", "_inTotal", "_inPos", "_bodyLen", "_parsed", "_headerEnd", "_mode", "_cl", "_chunkState", "_chunkRemaining", "_res", "_done", "_eof", "_statusCode", "_errObj" })
                EmitFsDynStore(reqSlot, prop, intSlot);
            // Buffers: out 4096, in 16384, body 4096.
            EmitMovRegImm64(Rdx, 4096);
            EmitXor32(Rcx);
            Emit(0x41, 0xB8); EmitInt32(0x3000);
            Emit(0x41, 0xB9); EmitInt32(0x40);
            EmitCallVirtualAllocRaw();
            EmitMovMemFromReg(tmpSlot, Rax);
            EmitFsDynStore(reqSlot, "_outBuf", tmpSlot);
            EmitMovRegImm64(Rax, 4096);
            EmitMovMemFromReg(intSlot, Rax);
            EmitFsDynStore(reqSlot, "_outCap", intSlot);
            EmitMovRegImm64(Rdx, 16384);
            EmitXor32(Rcx);
            Emit(0x41, 0xB8); EmitInt32(0x3000);
            Emit(0x41, 0xB9); EmitInt32(0x40);
            EmitCallVirtualAllocRaw();
            EmitMovMemFromReg(tmpSlot, Rax);
            EmitFsDynStore(reqSlot, "_inBuf", tmpSlot);
            EmitMovRegImm64(Rdx, 4096);
            EmitXor32(Rcx);
            Emit(0x41, 0xB8); EmitInt32(0x3000);
            Emit(0x41, 0xB9); EmitInt32(0x40);
            EmitCallVirtualAllocRaw();
            EmitMovMemFromReg(tmpSlot, Rax);
            EmitFsDynStore(reqSlot, "_bodyBuf", tmpSlot);
            EmitMovRegImm64(Rax, 4096);
            EmitMovMemFromReg(intSlot, Rax);
            EmitFsDynStore(reqSlot, "_bodyCap", intSlot);
            // Empty headers object (options form may replace it below).
            EmitAllocRaw(0, 0, 32);
            EmitMovMemFromReg(headersSlot, Rax);
            EmitFsDynStore(reqSlot, "_headersObj", headersSlot);

            LoadIntOperand(instruction.Arguments[0].Operand, Rax, op);
            EmitMovMemFromReg(targetSlot, Rax);
            string optionsLabel = NewLocalLabel("http-req-options");
            string targetDoneLabel = NewLocalLabel("http-req-targetdone");
            EmitJumpIfNotStringShaped(optionsLabel);
            // URL form: scheme://host[:port][/path] (falls through). Index-based
            // scan over UTF-16 units via EmitLoadCharWord; strictly linear
            // fallthrough blocks (each label marked exactly once).
            {
                int lenSlot = intSlot;                    // $fsSize: total char len
                int idxSlot = SlotOffset("$strArg");      // absolute char index
                int hostStartSlot = SlotOffset("$arrRes");
                int hostLenSlot = tmpSlot;                // $pathTotal
                int portSlot = SlotOffset("$concatR");    // callback already stored: free
                int pathLenSlot = SlotOffset("$strRepl"); // scratch (req is in ArrObjSlot)
                string colonScan = NewLocalLabel("http-url-colonscan");
                string afterColon = NewLocalLabel("http-url-aftercolon");
                string hostScan = NewLocalLabel("http-url-hostscan");
                string afterHost = NewLocalLabel("http-url-afterhost");
                string afterPort = NewLocalLabel("http-url-afterport");
                string portLoop = NewLocalLabel("http-url-portloop");
                string noPath = NewLocalLabel("http-url-nopath");
                string hostPart = NewLocalLabel("http-url-hostpart");
                string hostSlice = NewLocalLabel("http-url-hostslice");
                string hostStore = NewLocalLabel("http-url-hoststore");

                void LoadCharAtIdx()
                {
                    EmitMovRegFromMem(Rcx, idxSlot);
                    EmitMovRegFromMem(Rax, targetSlot);
                    EmitLoadCharWord(Rdx, Rax, Rcx);   // dx = url[idx]
                }
                void IdxAtLeastLenJump(string label)
                {
                    EmitMovRegFromMem(Rax, idxSlot);
                    EmitMovRegFromMem(Rcx, lenSlot);
                    EmitRegReg(0x39, Rax, Rcx);        // cmp idx, len
                    EmitJccLocal(0x3, label);          // jae label
                }

                EmitMovRegFromMem(Rax, targetSlot);
                EmitMovRegFromMemDisp(Rax, Rax, 0);
                EmitMovMemFromReg(lenSlot, Rax);
                EmitXor32(Rax);
                EmitMovMemFromReg(idxSlot, Rax);
                MarkLocalLabel(colonScan);
                IdxAtLeastLenJump(afterColon);
                LoadCharAtIdx();
                EmitCmpDxImm8((byte)':');
                EmitJccLocal(0x4, afterColon);         // je afterColon
                EmitIncSlot("$strArg");
                EmitJmp(colonScan);
                MarkLocalLabel(afterColon);
                // hostStart = min(idx+3, len); idx = hostStart
                string hsOk = NewLocalLabel("http-url-hsok");
                EmitMovRegFromMem(Rax, idxSlot);
                Emit(0x48, 0x83, 0xC0, 0x03);          // add rax, 3
                EmitMovRegFromMem(Rcx, lenSlot);
                EmitRegReg(0x39, Rcx, Rax);            // cmp len, rax
                EmitJccLocal(0x3, hsOk);               // jae hsOk (len >= idx+3: keep rax)
                EmitMovRegFromMem(Rax, lenSlot);
                MarkLocalLabel(hsOk);
                EmitMovMemFromReg(hostStartSlot, Rax);
                EmitMovMemFromReg(idxSlot, Rax);
                // Host scan: count chars until ':', '/' or end.
                EmitXor32(Rax);
                EmitMovMemFromReg(hostLenSlot, Rax);
                MarkLocalLabel(hostScan);
                IdxAtLeastLenJump(afterHost);
                LoadCharAtIdx();
                EmitCmpDxImm8((byte)':');
                EmitJccLocal(0x4, afterHost);
                EmitCmpDxImm8((byte)'/');
                EmitJccLocal(0x4, afterHost);
                EmitIncSlot("$strArg");
                EmitIncSlot("$pathTotal");
                EmitJmp(hostScan);
                MarkLocalLabel(afterHost);
                // Port: default 80; ':' then digits.
                EmitMovRegImm64(Rax, 80);
                EmitMovMemFromReg(portSlot, Rax);
                IdxAtLeastLenJump(afterPort);
                LoadCharAtIdx();
                EmitCmpDxImm8((byte)':');
                EmitJccLocal(0x5, afterPort);          // jne afterPort
                EmitXor32(Rax);
                EmitMovMemFromReg(portSlot, Rax);
                EmitIncSlot("$strArg");
                MarkLocalLabel(portLoop);
                IdxAtLeastLenJump(afterPort);
                LoadCharAtIdx();
                EmitCmpDxImm8((byte)'0');
                EmitJccLocal(0x2, afterPort);          // jb afterPort
                EmitCmpDxImm8((byte)'9');
                EmitJccLocal(0x7, afterPort);          // ja afterPort
                Emit(0x48, 0x83, 0xEA, 0x30);          // sub rdx, '0'
                EmitMovRegFromMem(Rax, portSlot);
                Emit(0x48, 0x69, 0xC0, 0x0A, 0, 0, 0); // imul rax, rax, 10
                EmitRegReg(0x01, Rax, Rdx);
                EmitMovMemFromReg(portSlot, Rax);
                EmitIncSlot("$strArg");
                EmitJmp(portLoop);
                MarkLocalLabel(afterPort);
                EmitFsDynStore(reqSlot, "_port", portSlot);
                // _path: idx<len && url[idx]=='/' -> slice(idx, len-idx) else "/".
                IdxAtLeastLenJump(noPath);
                LoadCharAtIdx();
                EmitCmpDxImm8((byte)'/');
                EmitJccLocal(0x5, noPath);             // jne noPath
                EmitMovRegFromMem(Rax, lenSlot);
                EmitMovRegFromMem(Rcx, idxSlot);
                EmitRegReg(0x29, Rax, Rcx);            // pathLen = len - idx
                EmitMovMemFromReg(pathLenSlot, Rax);
                EmitHttpSliceString(targetSlot, idxSlot, pathLenSlot, strSlot);
                EmitFsDynStore(reqSlot, "_path", strSlot);
                EmitJmp(hostPart);
                MarkLocalLabel(noPath);
                EmitLeaString(Rax, internStringBlob("/"));
                EmitMovMemFromReg(strSlot, Rax);
                EmitFsDynStore(reqSlot, "_path", strSlot);
                MarkLocalLabel(hostPart);
                // _host: hostLen==0 -> "localhost" else slice(hostStart, hostLen).
                EmitMovRegFromMem(Rax, hostLenSlot);
                EmitRegReg(0x85, Rax, Rax);
                EmitJccLocal(0x5, hostSlice);          // jne hostSlice
                EmitLeaString(Rax, internStringBlob("localhost"));
                EmitMovMemFromReg(strSlot, Rax);
                EmitJmp(hostStore);
                MarkLocalLabel(hostSlice);
                EmitHttpSliceString(targetSlot, hostStartSlot, hostLenSlot, strSlot);
                MarkLocalLabel(hostStore);
                EmitFsDynStore(reqSlot, "_host", strSlot);
                EmitLeaString(Rax, internStringBlob("GET"));
                EmitMovMemFromReg(strSlot, Rax);
                EmitFsDynStore(reqSlot, "_method", strSlot);
            }
            EmitJmp(targetDoneLabel);
            // (unreachable placeholder removed at splice time)
            MarkLocalLabel(optionsLabel);
            {
                EmitStreamLoadProp(targetSlot, "hostname", strSlot);
                EmitMovRegFromMem(Rax, strSlot);
                EmitRegReg(0x85, Rax, Rax);
                string hostOk = NewLocalLabel("http-req-hostok");
                EmitJccLocal(0x5, hostOk);
                EmitStreamLoadProp(targetSlot, "host", strSlot);
                EmitMovRegFromMem(Rax, strSlot);
                EmitRegReg(0x85, Rax, Rax);
                EmitJccLocal(0x5, hostOk);
                EmitLeaString(Rax, internStringBlob("localhost"));
                EmitMovMemFromReg(strSlot, Rax);
                MarkLocalLabel(hostOk);
                EmitFsDynStore(reqSlot, "_host", strSlot);
                EmitStreamLoadProp(targetSlot, "port", intSlot);
                EmitMovRegFromMem(Rax, intSlot);
                EmitRegReg(0x85, Rax, Rax);
                string portOk = NewLocalLabel("http-req-portok");
                EmitJccLocal(0x5, portOk);
                EmitMovRegImm64(Rax, 80);
                EmitMovMemFromReg(intSlot, Rax);
                MarkLocalLabel(portOk);
                EmitFsDynStore(reqSlot, "_port", intSlot);
                EmitStreamLoadProp(targetSlot, "path", strSlot);
                EmitMovRegFromMem(Rax, strSlot);
                EmitRegReg(0x85, Rax, Rax);
                string pathOk = NewLocalLabel("http-req-pathok");
                EmitJccLocal(0x5, pathOk);
                EmitLeaString(Rax, internStringBlob("/"));
                EmitMovMemFromReg(strSlot, Rax);
                MarkLocalLabel(pathOk);
                EmitFsDynStore(reqSlot, "_path", strSlot);
                EmitStreamLoadProp(targetSlot, "method", strSlot);
                EmitMovRegFromMem(Rax, strSlot);
                EmitRegReg(0x85, Rax, Rax);
                string methodOk = NewLocalLabel("http-req-methodok");
                EmitJccLocal(0x5, methodOk);           // jne methodOk (keep loaded)
                EmitLeaString(Rax, internStringBlob("GET"));
                EmitMovMemFromReg(strSlot, Rax);
                MarkLocalLabel(methodOk);
                EmitFsDynStore(reqSlot, "_method", strSlot);
                EmitStreamLoadProp(targetSlot, "headers", headersSlot);
                EmitMovRegFromMem(Rax, headersSlot);
                EmitRegReg(0x85, Rax, Rax);
                string headersOk = NewLocalLabel("http-req-headersok");
                EmitJccLocal(0x5, headersOk);
                EmitAllocRaw(0, 0, 32);
                EmitMovMemFromReg(headersSlot, Rax);
                MarkLocalLabel(headersOk);
                EmitFsDynStore(reqSlot, "_headersObj", headersSlot);
            }
            MarkLocalLabel(targetDoneLabel);
            EmitMovRegFromMem(Rax, reqSlot);
            EmitMovMemFromReg(resultSlot, Rax);
            if (isGet) EmitHttpClientSend(reqSlot, instruction);
        }

        /// <summary>Link a client node {req@16, next@24, numeric state
        /// fields @32..64} at blob+176. Fields are arena-zeroed.</summary>
        private void EmitHttpClientLinkNode(int reqSlot)
        {
            EmitAllocRaw(0, 0, 72);
            EmitMovMemFromReg(ArrTmp2Slot, Rax);
            EmitMovRegFromMem(Rcx, reqSlot);
            EmitMovMemDispFromReg(16, Rax, Rcx);
            EmitLeaString(Rdx, 0);
            EmitMovRegFromMemDisp(Rcx, Rdx, 176);    // old head
            EmitMovMemDispFromReg(24, Rax, Rcx);     // node.next = old head
            EmitLeaString(Rdx, 0);
            EmitMovRegFromMem(Rcx, ArrTmp2Slot);
            EmitMovMemDispFromReg(176, Rdx, Rcx);    // head = node
        }

        /// <summary>Park a client error {name,message,code} on the request
        /// and mark it error-pending (state 9); the epilogue delivers it
        /// to the 'error' callback (TR-055-D).</summary>
        private void EmitHttpClientSetError(int reqSlot, string code, string message)
        {
            EmitFsErrorObject(code, message);
            EmitFsDynStore(reqSlot, "_errObj", SlotOffset("$fsErr"));
            EmitMovRegImm64(Rax, 9);
            EmitMovMemFromReg(SlotOffset("$fsSize"), Rax);
            EmitFsDynStore(reqSlot, "_state", SlotOffset("$fsSize"));
        }

        /// <summary>Send the buffered client request: builds the head
        /// (request line, Host, user headers, Content-Length), resolves
        /// via getaddrinfo, connects, sends head+body, links the client
        /// node (blob+176) in state 2. Failures park an error (state 9)
        /// instead of trapping.</summary>
        private void EmitHttpClientSend(int reqSlot, IrInstruction instruction)
        {
            int sockSlot = SlotOffset("$fsHandle");
            int headBaseSlot = SlotOffset("$pathDst");
            int headLenSlot = SlotOffset("$arrAcc");
            int hostCApiSlot = SlotOffset("$arrRes");
            int portBufSlot = SlotOffset("$pathSegLen");
            int portCApiSlot = SlotOffset("$strRepl");
            int resCellSlot = SlotOffset("$fsErr");
            int resPtrSlot = SlotOffset("$concatR");
            int sockaddrSlot = SlotOffset("$strArg");
            string gaddrErr = NewLocalLabel("http-client-gaddrerr");
            string connErr = NewLocalLabel("http-client-connerr");
            string sockErr = NewLocalLabel("http-client-sockerr");
            string sendDone = NewLocalLabel("http-client-senddone");

            // Head buffer ($pathDst base, $pathBase cursor).
            EmitMovRegImm64(Rdx, 8192);
            EmitXor32(Rcx);
            Emit(0x41, 0xB8); EmitInt32(0x3000);
            Emit(0x41, 0xB9); EmitInt32(0x40);
            EmitCallVirtualAllocRaw();
            EmitMovMemFromReg(headBaseSlot, Rax);
            EmitMovMemFromReg(SlotOffset("$pathBase"), Rax);
            EmitStreamLoadProp(reqSlot, "_method", SlotOffset("$concatL"));
            EmitAppendRuntimeString(SlotOffset("$concatL"));
            EmitAppendAscii(" ");
            EmitStreamLoadProp(reqSlot, "_path", SlotOffset("$concatL"));
            EmitAppendRuntimeString(SlotOffset("$concatL"));
            EmitAppendAscii(" HTTP/1.1\r\nHost: ");
            EmitStreamLoadProp(reqSlot, "_host", SlotOffset("$concatL"));
            EmitAppendRuntimeString(SlotOffset("$concatL"));
            EmitStreamLoadProp(reqSlot, "_port", SlotOffset("$fsSize"));
            EmitMovRegFromMem(Rax, SlotOffset("$fsSize"));
            EmitCmpRegImm8ForHttp(Rax, 80);
            string skipPort = NewLocalLabel("http-client-skipport");
            EmitJccLocal(0x4, skipPort);               // je skipPort
            EmitAppendAscii(":");
            EmitConvertToString(IrOperand.Variable("$fsSize"), SlotOffset("$concatR"), instruction);
            EmitAppendRuntimeString(SlotOffset("$concatR"));
            MarkLocalLabel(skipPort);
            EmitAppendAscii("\r\n");
            // User headers from _headersObj (dyn walk, SendHeaders pattern).
            {
                int nodeSlot = SlotOffset("$strArg");
                string headersJoin = NewLocalLabel("http-client-headersjoin");
                string hLoop = NewLocalLabel("http-client-hloop");
                string hNext = NewLocalLabel("http-client-hnext");
                EmitStreamLoadProp(reqSlot, "_headersObj", SlotOffset("$arrRes"));
                EmitMovRegFromMem(Rax, SlotOffset("$arrRes"));
                EmitRegReg(0x85, Rax, Rax);
                EmitJccLocal(0x4, headersJoin);        // je headersJoin (none)
                EmitMovRegFromMemDisp(Rax, Rax, 16);
                EmitMovMemFromReg(nodeSlot, Rax);
                MarkLocalLabel(hLoop);
                EmitMovRegFromMem(Rax, nodeSlot);
                EmitRegReg(0x85, Rax, Rax);
                EmitJccLocal(0x4, headersJoin);        // je headersJoin (done)
                EmitMovRegFromMemDisp(Rax, Rax, 24);
                EmitRegReg(0x85, Rax, Rax);
                EmitJccLocal(0x4, hNext);              // je next (removed)
                EmitMovRegFromMem(Rax, nodeSlot);
                EmitMovRegFromMemDisp(Rax, Rax, 16);
                EmitMovMemFromReg(SlotOffset("$concatL"), Rax);
                EmitAppendRuntimeString(SlotOffset("$concatL"));
                EmitAppendAscii(": ");
                EmitMovRegFromMem(Rax, nodeSlot);
                EmitMovRegFromMemDisp(Rax, Rax, 24);
                EmitMovMemFromReg(SlotOffset("$concatL"), Rax);
                EmitMovRegFromMem(Rax, SlotOffset("$concatL"));
                string isStr = NewLocalLabel("http-client-hdrstr");
                EmitJumpIfNotStringShaped(isStr);
                EmitAppendRuntimeString(SlotOffset("$concatL"));
                EmitJmp(hNext);
                MarkLocalLabel(isStr);
                EmitConvertToString(IrOperand.Variable("$concatL"), SlotOffset("$concatR"), instruction);
                EmitAppendRuntimeString(SlotOffset("$concatR"));
                MarkLocalLabel(hNext);
                EmitAppendAscii("\r\n");
                EmitMovRegFromMem(Rax, nodeSlot);
                EmitMovRegFromMemDisp(Rax, Rax, 32);
                EmitMovMemFromReg(nodeSlot, Rax);
                EmitJmp(hLoop);
                MarkLocalLabel(headersJoin);
            }
            EmitAppendAscii("Content-Length: ");
            EmitStreamLoadProp(reqSlot, "_outLen", SlotOffset("$fsSize"));
            EmitHttpAppendDecimal(SlotOffset("$fsSize"));
            EmitAppendAscii("\r\nConnection: close\r\n\r\n");
            EmitMovRegFromMem(Rax, SlotOffset("$pathBase"));
            EmitMovRegFromMem(Rcx, headBaseSlot);
            EmitRegReg(0x29, Rax, Rcx);                // headLen = cursor - base
            EmitMovMemFromReg(headLenSlot, Rax);

            // Host C string via the UTF-8 scratch conversion.
            EmitStreamLoadProp(reqSlot, "_host", SlotOffset("$concatL"));
            EmitWideCharToScratch(SlotOffset("$concatL"));
            EmitMovRegFromMem(Rax, SlotOffset("$pathSeg"));
            EmitMovMemFromReg(hostCApiSlot, Rax);
            EmitMovRegFromMem(Rcx, SlotOffset("$pathSegLen"));
            EmitXor32(Rdx);
            Emit(0x88, 0x14, 0x08);                    // mov [rax+rcx], dl (NUL)
            // Port C string: decimal digits into a 64-byte scratch.
            EmitMovRegImm64(Rdx, 64);
            EmitXor32(Rcx);
            Emit(0x41, 0xB8); EmitInt32(0x3000);
            Emit(0x41, 0xB9); EmitInt32(0x40);
            EmitCallVirtualAllocRaw();
            EmitMovMemFromReg(portBufSlot, Rax);
            EmitMovRegFromMem(Rax, portBufSlot);
            Emit(0x48, 0x83, 0xC0, 0x20);              // rax = buf+32 (digit end)
            EmitMovMemFromReg(portCApiSlot, Rax);
            EmitMovRegFromMem(Rax, portBufSlot);
            Emit(0xC6, 0x40, 0x20, 0x00);              // mov byte [rax+32], 0
            EmitStreamLoadProp(reqSlot, "_port", SlotOffset("$fsSize"));
            {
                string itoaLoop = NewLocalLabel("http-send-portloop");
                string itoaDone = NewLocalLabel("http-send-portdone");
                string nonzero = NewLocalLabel("http-send-portnz");
                EmitMovRegFromMem(Rax, SlotOffset("$fsSize"));
                EmitRegReg(0x85, Rax, Rax);
                EmitJccLocal(0x5, nonzero);            // jne nonzero
                EmitMovRegFromMem(Rax, portCApiSlot);
                Emit(0x48, 0x83, 0xE8, 0x01);          // sub rax, 1
                EmitMovMemFromReg(portCApiSlot, Rax);
                Emit(0xC6, 0x00, (byte)'0');           // mov byte [rax], '0'
                EmitJmp(itoaDone);
                MarkLocalLabel(nonzero);
                MarkLocalLabel(itoaLoop);
                EmitMovRegFromMem(Rax, SlotOffset("$fsSize"));
                EmitRegReg(0x85, Rax, Rax);
                EmitJccLocal(0x4, itoaDone);           // je done
                EmitXor32(Rdx);
                EmitMovRegImm64(Rcx, 10);
                Emit(0x48, 0xF7, 0xF1);                // div rcx
                Emit(0x80, 0xC2, (byte)'0');           // add dl, '0'
                EmitMovMemFromReg(SlotOffset("$fsSize"), Rax);
                EmitMovRegFromMem(Rcx, portCApiSlot);
                Emit(0x48, 0x83, 0xE9, 0x01);          // sub rcx, 1
                EmitMovMemFromReg(portCApiSlot, Rcx);
                Emit(0x88, 0x11);                      // mov [rcx], dl
                EmitJmp(itoaLoop);
                MarkLocalLabel(itoaDone);
            }
            // resCell (8 bytes) for getaddrinfo out-param.
            EmitMovRegImm64(Rdx, 8);
            EmitXor32(Rcx);
            Emit(0x41, 0xB8); EmitInt32(0x3000);
            Emit(0x41, 0xB9); EmitInt32(0x40);
            EmitCallVirtualAllocRaw();
            EmitMovMemFromReg(resCellSlot, Rax);
            // WSAStartup(0x0202, data) — no-op thunk on Linux.
            EmitSubRsp(416);
            EmitMovRegImm64(Rcx, 0x0202);
            EmitLeaRegRspDisp(Rdx, 32);
            EmitBinderCall("WSAStartup");
            EmitAddRsp(416);
            // getaddrinfo(host, port, hints, &res); hints zeroed + family/socktype.
            EmitMovRegFromMem(Rcx, hostCApiSlot);
            EmitMovRegFromMem(Rdx, portCApiSlot);
            EmitMovRegFromMem(R9, resCellSlot);
            EmitSubRsp(96);
            EmitLeaRegRspDisp(R8, 40);
            EmitXor32(Rax);
            EmitMovMemFromReg(40, Rax);
            EmitMovMemFromReg(48, Rax);
            EmitMovMemFromReg(56, Rax);
            EmitMovMemFromReg(64, Rax);
            EmitMovMemFromReg(72, Rax);
            EmitMovMemFromReg(80, Rax);                // ai_next = 0 (getaddrinfo validates it)
            EmitMovRegImm64(Rax, 1);
            EmitMovMemFromReg(48, Rax);                // ai_socktype = 1 at hint+8
            Emit(0x66, 0xC7, 0x44, 0x24, 0x2C, 0x02, 0x00); // word [rsp+44] = AF_INET (hint+4; disp 44)
            EmitBinderCall("getaddrinfo");
            EmitAddRsp(96);
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0x5, gaddrErr);               // jne gaddrErr
            EmitMovRegFromMem(Rax, resCellSlot);
            EmitMovRegFromMemDisp(Rax, Rax, 0);        // addrinfo head = *resCell
            EmitMovMemFromReg(resPtrSlot, Rax);
            EmitMovRegFromMemDisp(Rax, Rax, linuxMode ? 24 : 32); // ai_addr (Linux/Windows layouts)
            EmitMovMemFromReg(sockaddrSlot, Rax);
            // socket(AF_INET, SOCK_STREAM, 0)
            EmitMovRegImm64(Rcx, 2);
            EmitMovRegImm64(Rdx, 1);
            EmitXor32(R8);
            Emit(0x48, 0x83, 0xEC, 0x20);
            EmitBinderCall("socket");
            Emit(0x48, 0x83, 0xC4, 0x20);
            EmitMovMemFromReg(sockSlot, Rax);
            Emit(0x48, 0x83, 0xF8, 0xFF);              // cmp rax, -1
            EmitJccLocal(0x4, sockErr);                // je sockErr
            // connect(sock, sockaddr, 16)
            EmitMovRegFromMem(Rcx, sockSlot);
            EmitMovRegFromMem(Rdx, sockaddrSlot);
            EmitMovRegImm64(R8, 16);
            Emit(0x48, 0x83, 0xEC, 0x20);
            EmitBinderCall("connect");
            Emit(0x48, 0x83, 0xC4, 0x20);
            Emit(0x83, 0xF8, 0xFF);                    // cmp eax, -1
            EmitJccLocal(0x4, connErr);                // je connErr
            // freeaddrinfo(res)
            EmitMovRegFromMem(Rcx, resPtrSlot);
            Emit(0x48, 0x83, 0xEC, 0x20);
            EmitBinderCall("freeaddrinfo");
            Emit(0x48, 0x83, 0xC4, 0x20);
            EmitFsDynStore(reqSlot, "_sock", sockSlot);
            EmitHttpSendAll(sockSlot, headBaseSlot, headLenSlot);
            EmitStreamLoadProp(reqSlot, "_outBuf", SlotOffset("$arrRes"));
            EmitStreamLoadProp(reqSlot, "_outLen", SlotOffset("$pathTotal"));
            EmitMovRegFromMem(Rax, SlotOffset("$pathTotal"));
            EmitCmpRegImm8ForHttp(Rax, 0);
            string skipBody = NewLocalLabel("http-client-skipbody");
            EmitJccLocal(0xE, skipBody);               // jle skipBody
            EmitHttpSendAll(sockSlot, SlotOffset("$arrRes"), SlotOffset("$pathTotal"));
            MarkLocalLabel(skipBody);
            EmitMovRegImm64(Rax, 2);
            EmitMovMemFromReg(SlotOffset("$fsSize"), Rax);
            EmitFsDynStore(reqSlot, "_state", SlotOffset("$fsSize"));
            EmitHttpClientLinkNode(reqSlot);
            EmitJmp(sendDone);
            MarkLocalLabel(gaddrErr);
            EmitHttpClientSetError(reqSlot, "ENOTFOUND", "getaddrinfo ENOTFOUND");
            EmitHttpClientLinkNode(reqSlot);
            EmitJmp(sendDone);
            MarkLocalLabel(sockErr);
            EmitHttpClientSetError(reqSlot, "ECONNREFUSED", "socket failed");
            EmitHttpClientLinkNode(reqSlot);
            EmitJmp(sendDone);
            MarkLocalLabel(connErr);
            EmitMovRegFromMem(Rcx, sockSlot);
            Emit(0x48, 0x83, 0xEC, 0x20);
            EmitBinderCall("closesocket");
            Emit(0x48, 0x83, 0xC4, 0x20);
            EmitHttpClientSetError(reqSlot, "ECONNREFUSED", "connect ECONNREFUSED");
            EmitHttpClientLinkNode(reqSlot);
            MarkLocalLabel(sendDone);
        }

        /// <summary>Append one write chunk to the request out-buffer
        /// (_outBuf/_outLen/_outCap), growing by doubling. Buffers append
        /// raw; other values are UTF-8 stringified. Unified parks:
        /// src bytes ptr $pathSeg, byte len $pathSegLen.</summary>
        private void EmitHttpClientAppend(int reqSlot, IrOperand chunkOperand, IrInstruction instruction)
        {
            string op = OperationName(instruction);
            int outBufSlot = SlotOffset("$arrRes");
            int outLenSlot = SlotOffset("$arrAcc");
            int capSlot = SlotOffset("$pathTotal");
            int newBufSlot = SlotOffset("$strArg");
            int neededSlot = SlotOffset("$fsErr");
            string notBuffer = NewLocalLabel("http-client-wnotbuf");
            string haveBytes = NewLocalLabel("http-client-havebytes");
            string capLoop = NewLocalLabel("http-client-caploop");
            string capOk = NewLocalLabel("http-client-capok");
            string noGrow = NewLocalLabel("http-client-nogrow");
            LoadIntOperand(chunkOperand, Rax, op);
            EmitMovMemFromReg(SlotOffset("$concatL"), Rax);
            EmitJumpIfNotHeapShaped(notBuffer);
            EmitRegReg(0x89, Rcx, Rax);
            Emit(0x48, 0x83, 0xE1, 0x07);              // and rcx, 7
            EmitJccLocal(0x5, notBuffer);
            EmitMovRegFromMemDisp(Rcx, Rax, 8);
            EmitMovRegImm64(Rdx, BufferMagic);
            EmitRegReg(0x39, Rcx, Rdx);
            EmitJccLocal(0x5, notBuffer);             // header8 != BufferMagic
            EmitMovRegFromMem(Rax, SlotOffset("$concatL"));
            EmitMovRegFromMemDisp(Rcx, Rax, 0);       // byte length
            EmitMovMemFromReg(SlotOffset("$pathSegLen"), Rcx);
            Emit(0x48, 0x83, 0xC0, 0x10);             // rax += 16 (payload)
            EmitMovMemFromReg(SlotOffset("$pathSeg"), Rax);
            EmitJmp(haveBytes);
            MarkLocalLabel(notBuffer);
            EmitConvertToString(IrOperand.Variable("$concatL"), SlotOffset("$concatR"), instruction);
            EmitWideCharToScratch(SlotOffset("$concatR")); // $pathSeg/$pathSegLen set
            MarkLocalLabel(haveBytes);
            EmitStreamLoadProp(reqSlot, "_outBuf", outBufSlot);
            EmitStreamLoadProp(reqSlot, "_outLen", outLenSlot);
            EmitStreamLoadProp(reqSlot, "_outCap", capSlot);
            EmitStreamLoadProp(reqSlot, "_outCap", SlotOffset("$strRepl")); // original cap
            EmitMovRegFromMem(Rax, outLenSlot);
            EmitMovRegFromMem(Rcx, SlotOffset("$pathSegLen"));
            EmitRegReg(0x01, Rax, Rcx);
            EmitMovMemFromReg(neededSlot, Rax);
            MarkLocalLabel(capLoop);
            EmitMovRegFromMem(Rax, capSlot);
            EmitMovRegFromMem(Rcx, neededSlot);
            EmitRegReg(0x39, Rax, Rcx);                // cmp cap, needed
            EmitJccLocal(0x3, capOk);                  // jae capOk
            EmitMovRegFromMem(Rax, capSlot);
            Emit(0x48, 0xC1, 0xE0, 0x01);              // shl rax, 1
            EmitMovMemFromReg(capSlot, Rax);
            EmitJmp(capLoop);
            MarkLocalLabel(capOk);
            EmitMovRegFromMem(Rax, capSlot);
            EmitMovRegFromMem(Rcx, SlotOffset("$strRepl"));
            EmitRegReg(0x39, Rax, Rcx);
            EmitJccLocal(0x4, noGrow);                 // je noGrow
            EmitRegReg(0x89, Rdx, Rax);                // rdx = new cap
            EmitXor32(Rcx);
            Emit(0x41, 0xB8); EmitInt32(0x3000);
            Emit(0x41, 0xB9); EmitInt32(0x40);
            EmitCallVirtualAllocRaw();
            EmitMovMemFromReg(newBufSlot, Rax);
            EmitMovRegFromMem(Rsi, outBufSlot);
            EmitMovRegFromMem(Rdi, newBufSlot);
            EmitMovRegFromMem(Rcx, outLenSlot);
            Emit(0xFC);                                // cld
            Emit(0xF3, 0xA4);                          // rep movsb
            EmitFsDynStore(reqSlot, "_outBuf", newBufSlot);
            EmitFsDynStore(reqSlot, "_outCap", capSlot);
            EmitMovRegFromMem(Rax, newBufSlot);
            EmitMovMemFromReg(outBufSlot, Rax);
            MarkLocalLabel(noGrow);
            EmitMovRegFromMem(Rsi, SlotOffset("$pathSeg"));
            EmitMovRegFromMem(Rdi, outBufSlot);
            EmitMovRegFromMem(Rax, outLenSlot);
            EmitRegReg(0x01, Rdi, Rax);                // dst = outBuf + outLen
            EmitMovRegFromMem(Rcx, SlotOffset("$pathSegLen"));
            Emit(0xFC);
            Emit(0xF3, 0xA4);
            EmitMovRegFromMem(Rax, outLenSlot);
            EmitMovRegFromMem(Rcx, SlotOffset("$pathSegLen"));
            EmitRegReg(0x01, Rax, Rcx);
            EmitMovMemFromReg(outLenSlot, Rax);
            EmitFsDynStore(reqSlot, "_outLen", outLenSlot);
        }

        /// <summary>ClientRequest.write(chunk): append; returns true.</summary>
        private void EmitHttpClientWrite(IrInstruction instruction, IrOperand objOperand)
        {
            string op = OperationName(instruction);
            LoadIntOperand(objOperand, Rax, op);
            EmitMovMemFromReg(ArrObjSlot, Rax);
            if (instruction.Arguments.Count > 0)
                EmitHttpClientAppend(ArrObjSlot, instruction.Arguments[0].Operand, instruction);
            if (instruction.Result is not null)
            {
                EmitMovRegImm64(Rax, 1);
                EmitMovMemFromReg(SlotOffset(instruction.Result), Rax);
            }
        }

        /// <summary>ClientRequest.end([chunk]): append optional chunk, send,
        /// return the request.</summary>
        private void EmitHttpClientEnd(IrInstruction instruction, IrOperand objOperand)
        {
            string op = OperationName(instruction);
            LoadIntOperand(objOperand, Rax, op);
            EmitMovMemFromReg(ArrObjSlot, Rax);
            if (instruction.Arguments.Count > 0)
                EmitHttpClientAppend(ArrObjSlot, instruction.Arguments[0].Operand, instruction);
            EmitHttpClientSend(ArrObjSlot, instruction);
            if (instruction.Result is not null)
            {
                EmitMovRegFromMem(Rax, ArrObjSlot);
                EmitMovMemFromReg(SlotOffset(instruction.Result), Rax);
            }
        }

        /// <summary>ClientRequest.on(event, cb): 'r' -> _respCb (response),
        /// 'e'+'r' -> _errCb (error); others ignored. Returns req.</summary>
        private void EmitHttpClientReqOn(IrInstruction instruction, IrOperand objOperand)
        {
            string op = OperationName(instruction);
            int reqSlot = ArrObjSlot;
            string respLabel = NewLocalLabel("http-creqon-resp");
            string errLabel = NewLocalLabel("http-creqon-err");
            string doneLabel = NewLocalLabel("http-creqon-done");
            LoadIntOperand(objOperand, Rax, op);
            EmitMovMemFromReg(reqSlot, Rax);
            LoadIntOperand(instruction.Arguments[1].Operand, Rax, op);
            EmitMovMemFromReg(SlotOffset("$fsSize"), Rax);
            LoadIntOperand(instruction.Arguments[0].Operand, Rax, op);
            EmitMovMemFromReg(SlotOffset("$concatL"), Rax);
            EmitMovRegFromMem(Rax, SlotOffset("$concatL"));
            EmitMovzxRegFromMemDisp(Rax, Rax, 16);   // first char
            EmitCmpRegImm8ForHttp(Rax, 'r');
            EmitJccLocal(0x4, respLabel);            // je resp
            EmitCmpRegImm8ForHttp(Rax, 'e');
            EmitJccLocal(0x5, doneLabel);            // jne done (unknown)
            EmitMovRegFromMem(Rax, SlotOffset("$concatL"));
            EmitMovzxRegFromMemDisp(Rax, Rax, 18);   // second char
            EmitCmpRegImm8ForHttp(Rax, 'r');
            EmitJccLocal(0x5, doneLabel);            // jne done
            EmitJmp(errLabel);
            MarkLocalLabel(respLabel);
            EmitFsDynStore(reqSlot, "_respCb", SlotOffset("$fsSize"));
            EmitJmp(doneLabel);
            MarkLocalLabel(errLabel);
            EmitFsDynStore(reqSlot, "_errCb", SlotOffset("$fsSize"));
            MarkLocalLabel(doneLabel);
            if (instruction.Result is not null)
            {
                EmitMovRegFromMem(Rax, reqSlot);
                EmitMovMemFromReg(SlotOffset(instruction.Result), Rax);
            }
        }

        /// <summary>ClientResponse.on(event, cb): 'd' -> _dataCb,
        /// 'e'+'n' -> _endCb, 'e'+'r' -> _errorCb. Returns res.</summary>
        private void EmitHttpClientResOn(IrInstruction instruction, IrOperand objOperand)
        {
            string op = OperationName(instruction);
            int resSlot = ArrObjSlot;
            string dataLabel = NewLocalLabel("http-creson-data");
            string endLabel = NewLocalLabel("http-creson-end");
            string errorLabel = NewLocalLabel("http-creson-error");
            string doneLabel = NewLocalLabel("http-creson-done");
            LoadIntOperand(objOperand, Rax, op);
            EmitMovMemFromReg(resSlot, Rax);
            LoadIntOperand(instruction.Arguments[1].Operand, Rax, op);
            EmitMovMemFromReg(SlotOffset("$fsSize"), Rax);
            LoadIntOperand(instruction.Arguments[0].Operand, Rax, op);
            EmitMovMemFromReg(SlotOffset("$concatL"), Rax);
            EmitMovRegFromMem(Rax, SlotOffset("$concatL"));
            EmitMovzxRegFromMemDisp(Rax, Rax, 16);   // first char
            EmitCmpRegImm8ForHttp(Rax, 'd');
            EmitJccLocal(0x4, dataLabel);            // je data
            EmitCmpRegImm8ForHttp(Rax, 'e');
            EmitJccLocal(0x5, doneLabel);            // jne done (unknown)
            EmitMovRegFromMem(Rax, SlotOffset("$concatL"));
            EmitMovzxRegFromMemDisp(Rax, Rax, 18);   // second char
            EmitCmpRegImm8ForHttp(Rax, 'n');
            EmitJccLocal(0x4, endLabel);             // je end
            EmitCmpRegImm8ForHttp(Rax, 'r');
            EmitJccLocal(0x5, doneLabel);            // jne done
            EmitJmp(errorLabel);
            MarkLocalLabel(dataLabel);
            EmitFsDynStore(resSlot, "_dataCb", SlotOffset("$fsSize"));
            EmitJmp(doneLabel);
            MarkLocalLabel(endLabel);
            EmitFsDynStore(resSlot, "_endCb", SlotOffset("$fsSize"));
            EmitJmp(doneLabel);
            MarkLocalLabel(errorLabel);
            EmitFsDynStore(resSlot, "_errorCb", SlotOffset("$fsSize"));
            MarkLocalLabel(doneLabel);
            if (instruction.Result is not null)
            {
                EmitMovRegFromMem(Rax, resSlot);
                EmitMovMemFromReg(SlotOffset(instruction.Result), Rax);
            }
        }

        /// <summary>Invoke res[prop] (data/end/error callback) with this=res
        /// when set; argSlot -1 passes zero.</summary>
        private void EmitHttpClientFire(int resSlot, string prop, int argSlot)
        {
            int cbSlot = SlotOffset("$fsHandle");
            string doneLabel = NewLocalLabel("http-client-fire-done");
            EmitStreamLoadProp(resSlot, prop, cbSlot);
            EmitMovRegFromMem(Rax, cbSlot);
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0x4, doneLabel);            // je done (unset)
            EmitInvokeHttpHandler(cbSlot, resSlot, argSlot, -1);
            MarkLocalLabel(doneLabel);
        }

        /// <summary>Fire a data event with a fresh Buffer copying
        /// src[0..len) (chunk slices and whole-body delivery).</summary>
        private void EmitHttpClientFireData(int resSlot, int srcSlot, int lenSlot)
        {
            int chunkSlot = SlotOffset("$concatR");
            EmitMovRegFromMem(Rdx, lenSlot);
            Emit(0x48, 0x83, 0xC2, 0x10);              // add rdx, 16
            EmitXor32(Rcx);
            Emit(0x41, 0xB8); EmitInt32(0x3000);
            Emit(0x41, 0xB9); EmitInt32(0x40);
            EmitCallVirtualAllocRaw();
            EmitMovMemFromReg(chunkSlot, Rax);
            EmitMovRegFromMem(Rcx, lenSlot);
            EmitMovMemDispFromReg(0, Rax, Rcx);       // header[0] = len
            EmitMovRegImm64(Rcx, BufferMagic);
            EmitMovMemDispFromReg(8, Rax, Rcx);       // header[8] = BufferMagic
            EmitMovRegFromMem(Rsi, srcSlot);
            EmitMovRegFromMem(Rdi, chunkSlot);
            Emit(0x48, 0x83, 0xC7, 0x10);              // rdi += 16
            EmitMovRegFromMem(Rcx, lenSlot);
            Emit(0xFC);                                // cld
            Emit(0xF3, 0xA4);                          // rep movsb
            EmitHttpClientFire(resSlot, "_dataCb", chunkSlot);
        }

        /// <summary>Unlink client node (ptr in nodeSlot) from blob+176.</summary>
        private void EmitHttpClientUnlinkNode(int nodeSlot)
        {
            int prevSlot = SlotOffset("$pathBase");
            int cursorSlot = SlotOffset("$pathDst");
            string loopLabel = NewLocalLabel("http-client-unlink-loop");
            string doneLabel = NewLocalLabel("http-client-unlink-done");
            EmitXor32(Rax);
            EmitMovMemFromReg(prevSlot, Rax);
            EmitLeaString(Rax, 0);
            EmitMovRegFromMemDisp(Rcx, Rax, 176);
            EmitMovMemFromReg(cursorSlot, Rcx);
            MarkLocalLabel(loopLabel);
            EmitMovRegFromMem(Rax, cursorSlot);
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0x4, doneLabel);            // je done
            EmitMovRegFromMem(Rax, cursorSlot);
            EmitMovRegFromMemDisp(Rcx, Rax, 16);     // node.req
            EmitMovRegFromMem(Rdx, nodeSlot);
            EmitRegReg(0x39, Rcx, Rdx);
            string unlinkLabel = NewLocalLabel("http-client-unlink-hit");
            string setPrevLabel = NewLocalLabel("http-client-unlink-setprev");
            EmitJccLocal(0x4, unlinkLabel);          // je unlink
            EmitMovRegFromMem(Rax, cursorSlot);
            EmitMovMemFromReg(prevSlot, Rax);
            EmitMovRegFromMem(Rax, cursorSlot);
            EmitMovRegFromMemDisp(Rax, Rax, 24);
            EmitMovMemFromReg(cursorSlot, Rax);
            EmitJmp(loopLabel);
            MarkLocalLabel(unlinkLabel);
            EmitMovRegFromMem(Rax, cursorSlot);
            EmitMovRegFromMemDisp(Rcx, Rax, 24);     // next
            EmitMovRegFromMem(Rax, prevSlot);
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0x5, setPrevLabel);         // jne setPrev
            EmitLeaString(Rax, 0);
            EmitMovMemDispFromReg(176, Rax, Rcx);    // head = next
            EmitJmp(doneLabel);
            MarkLocalLabel(setPrevLabel);
            EmitMovRegFromMem(Rax, prevSlot);
            EmitMovMemDispFromReg(24, Rax, Rcx);     // prev.next = next
            MarkLocalLabel(doneLabel);
        }

        /// <summary>Deliver parked client errors (state 9) at socket-step
        /// entry: invoke _errCb with the error object (this = req), mark
        /// done, unlink. Unhandled errors trap with ud2 (Node crashes on
        /// unhandled 'error').</summary>
        private void EmitHttpClientDeliverErrors()
        {
            int prevSlot = SlotOffset("$pathBase");
            int cursorSlot = SlotOffset("$pathDst");
            int reqSlot = SlotOffset("$strArg");
            int nextSlot = SlotOffset("$fsSize");
            string loopLabel = NewLocalLabel("http-client-errloop");
            string advanceLabel = NewLocalLabel("http-client-erradv");
            string doneLabel = NewLocalLabel("http-client-errdone");
            string trapLabel = NewLocalLabel("http-client-errtrap");
            string deliverLabel = NewLocalLabel("http-client-errdeliver");
            EmitXor32(Rax);
            EmitMovMemFromReg(prevSlot, Rax);
            EmitLeaString(Rax, 0);
            EmitMovRegFromMemDisp(Rcx, Rax, 176);
            EmitMovMemFromReg(cursorSlot, Rcx);
            MarkLocalLabel(loopLabel);
            EmitMovRegFromMem(Rax, cursorSlot);
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0x4, doneLabel);            // je done
            EmitMovRegFromMem(Rax, cursorSlot);
            EmitMovRegFromMemDisp(Rax, Rax, 16);     // req
            EmitMovMemFromReg(reqSlot, Rax);
            EmitMovRegFromMem(Rax, cursorSlot);
            EmitMovRegFromMemDisp(Rax, Rax, 24);     // next
            EmitMovMemFromReg(nextSlot, Rax);
            EmitStreamLoadProp(reqSlot, "_state", SlotOffset("$arrAcc"));
            EmitMovRegFromMem(Rax, SlotOffset("$arrAcc"));
            EmitCmpRegImm8ForHttp(Rax, 9);
            EmitJccLocal(0x5, advanceLabel);         // jne advance (not error)
            EmitStreamLoadProp(reqSlot, "_errCb", SlotOffset("$concatL"));
            EmitMovRegFromMem(Rax, SlotOffset("$concatL"));
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0x4, trapLabel);            // je trap (unhandled)
            EmitJmp(deliverLabel);
            MarkLocalLabel(trapLabel);
            Emit(0x0F, 0x0B);                        // ud2: unhandled 'error'
            MarkLocalLabel(deliverLabel);
            EmitStreamLoadProp(reqSlot, "_errObj", SlotOffset("$concatR"));
            EmitInvokeHttpHandler(SlotOffset("$concatL"), reqSlot, SlotOffset("$concatR"), -1);
            // _state = 4 (done), then unlink this node.
            EmitMovRegImm64(Rax, 4);
            EmitMovMemFromReg(SlotOffset("$arrAcc"), Rax);
            EmitFsDynStore(reqSlot, "_state", SlotOffset("$arrAcc"));
            EmitMovRegFromMem(Rax, prevSlot);
            EmitRegReg(0x85, Rax, Rax);
            string setPrevLabel = NewLocalLabel("http-client-errsetprev");
            EmitJccLocal(0x5, setPrevLabel);         // jne setPrev
            EmitLeaString(Rax, 0);
            EmitMovRegFromMem(Rcx, nextSlot);
            EmitMovMemDispFromReg(176, Rax, Rcx);    // head = next
            EmitMovMemFromReg(cursorSlot, Rcx);
            EmitJmp(loopLabel);
            MarkLocalLabel(setPrevLabel);
            EmitMovRegFromMem(Rax, prevSlot);
            EmitMovRegFromMem(Rcx, nextSlot);
            EmitMovMemDispFromReg(24, Rax, Rcx);     // prev.next = next
            EmitMovRegFromMem(Rax, nextSlot);
            EmitMovMemFromReg(cursorSlot, Rax);
            EmitJmp(loopLabel);
            MarkLocalLabel(advanceLabel);
            EmitMovRegFromMem(Rax, cursorSlot);
            EmitMovMemFromReg(prevSlot, Rax);
            EmitMovRegFromMem(Rax, nextSlot);
            EmitMovMemFromReg(cursorSlot, Rax);
            EmitJmp(loopLabel);
            MarkLocalLabel(doneLabel);
        }

        /// <summary>Load a numeric client-node field ({req@16, next@24,
        /// inTotal@32, inPos@40, bodyLen@48, chunkRemaining@56,
        /// chunkState@64}) — fixed-offset access avoiding dyn-map finds
        /// in the hot path (TR-055).</summary>
        private void EmitHttpClientLoadField(int nodeSlot, int off, int dstSlot)
        {
            EmitMovRegFromMem(Rax, nodeSlot);
            EmitMovRegFromMemDisp(Rax, Rax, off);
            EmitMovMemFromReg(dstSlot, Rax);
        }

        private void EmitHttpClientStoreField(int nodeSlot, int off, int srcSlot)
        {
            EmitMovRegFromMem(Rcx, srcSlot);
            EmitMovRegFromMem(Rax, nodeSlot);
            EmitMovMemDispFromReg(off, Rax, Rcx);
        }

        /// <summary>Append bytes src[0..len) to the request decoded-body
        /// buffer (_bodyBuf/_bodyLen/_bodyCap), growing by doubling.
        /// Re-parks src/len first (callers may pass slots this uses).</summary>
        private void EmitHttpClientAppendBody(int reqSlot, int srcSlot, int lenSlot)
        {
            int srcPark = SlotOffset("$concatL");
            int lenPark = SlotOffset("$fsSize");
            int bodyBufSlot = SlotOffset("$pathSeg");
            int bodyLenSlot = SlotOffset("$arrAcc");
            int capSlot = SlotOffset("$pathTotal");
            int neededSlot = SlotOffset("$fsErr");
            int newBufSlot = SlotOffset("$arrObj");
            int reqObj = SlotOffset("$arrIdx");
            EmitMovRegFromMem(Rax, reqSlot);
            EmitMovRegFromMemDisp(Rax, Rax, 16); // reqObj = [node+16]
            EmitMovMemFromReg(reqObj, Rax);
            string capLoop = NewLocalLabel("http-client-bcaploop");
            string capOk = NewLocalLabel("http-client-bcapok");
            string noGrow = NewLocalLabel("http-client-bnogrow");
            EmitMovRegFromMem(Rax, srcSlot);
            EmitMovMemFromReg(srcPark, Rax);
            EmitMovRegFromMem(Rax, lenSlot);
            EmitMovMemFromReg(lenPark, Rax);
            EmitStreamLoadProp(reqObj, "_bodyBuf", bodyBufSlot);
            EmitHttpClientLoadField(reqSlot, 48, bodyLenSlot);
            EmitStreamLoadProp(reqObj, "_bodyCap", capSlot);
            EmitStreamLoadProp(reqObj, "_bodyCap", SlotOffset("$concatR")); // original cap
            EmitMovRegFromMem(Rax, bodyLenSlot);
            EmitMovRegFromMem(Rcx, lenPark);
            EmitRegReg(0x01, Rax, Rcx);
            EmitMovMemFromReg(neededSlot, Rax);
            MarkLocalLabel(capLoop);
            EmitMovRegFromMem(Rax, capSlot);
            EmitMovRegFromMem(Rcx, neededSlot);
            EmitRegReg(0x39, Rax, Rcx);                // cmp cap, needed
            EmitJccLocal(0x3, capOk);                  // jae capOk
            EmitMovRegFromMem(Rax, capSlot);
            Emit(0x48, 0xC1, 0xE0, 0x01);              // shl rax, 1
            EmitMovMemFromReg(capSlot, Rax);
            EmitJmp(capLoop);
            MarkLocalLabel(capOk);
            EmitMovRegFromMem(Rax, capSlot);
            EmitMovRegFromMem(Rcx, SlotOffset("$concatR"));
            EmitRegReg(0x39, Rax, Rcx);
            EmitJccLocal(0x4, noGrow);                 // je noGrow
            EmitRegReg(0x89, Rdx, Rax);
            EmitXor32(Rcx);
            Emit(0x41, 0xB8); EmitInt32(0x3000);
            Emit(0x41, 0xB9); EmitInt32(0x40);
            EmitCallVirtualAllocRaw();
            EmitMovMemFromReg(newBufSlot, Rax);
            EmitMovRegFromMem(Rsi, bodyBufSlot);
            EmitMovRegFromMem(Rdi, newBufSlot);
            EmitMovRegFromMem(Rcx, bodyLenSlot);
            Emit(0xFC);
            Emit(0xF3, 0xA4);
            EmitFsDynStore(reqObj, "_bodyBuf", newBufSlot);
            EmitFsDynStore(reqObj, "_bodyCap", capSlot);
            EmitMovRegFromMem(Rax, newBufSlot);
            EmitMovMemFromReg(bodyBufSlot, Rax);
            MarkLocalLabel(noGrow);
            EmitMovRegFromMem(Rsi, srcPark);
            EmitMovRegFromMem(Rdi, bodyBufSlot);
            EmitMovRegFromMem(Rax, bodyLenSlot);
            EmitRegReg(0x01, Rdi, Rax);
            EmitMovRegFromMem(Rcx, lenPark);
            Emit(0xFC);
            Emit(0xF3, 0xA4);
            EmitMovRegFromMem(Rax, bodyLenSlot);
            EmitMovRegFromMem(Rcx, lenPark);
            EmitRegReg(0x01, Rax, Rcx);
            EmitMovMemFromReg(bodyLenSlot, Rax);
            EmitHttpClientStoreField(reqSlot, 48, bodyLenSlot);
        }

        /// <summary>Process ready client sockets after select: for each
        /// client node in state 2/3 whose sock is in the ready fd_set,
        /// recv+advance once. Node park $arrTmp2, next park $arrTmp,
        /// fd_set park $arrRes (advance avoids all three).</summary>
        private void EmitHttpClientProcessReady(int fdSetSlot, string loopLabel)
        {
            int fdSetPark = SlotOffset("$arrRes");
            int nodePark = ArrTmp2Slot;
            int nextPark = SlotOffset("$arrElem"); // ArrTmpSlot is clobbered by EmitInvokeHttpHandler during Advance
            int reqPark = SlotOffset("$strArg");
            int sockSlot = SlotOffset("$fsHandle");
            string loop = NewLocalLabel("http-client-readyloop");
            string doneAll = NewLocalLabel("http-client-readydone");
            string trySock = NewLocalLabel("http-client-readytrysock");
            string doAdvance = NewLocalLabel("http-client-readyadv");
            string advanceCursor = NewLocalLabel("http-client-readynext");
            string scanLoop = NewLocalLabel("http-client-fdscan");
            string notFound = NewLocalLabel("http-client-fdnotfound");
            EmitMovRegFromMem(Rax, fdSetSlot);
            EmitMovMemFromReg(fdSetPark, Rax);
            EmitLeaString(Rax, 0);
            EmitMovRegFromMemDisp(Rcx, Rax, 176);
            EmitMovMemFromReg(nodePark, Rcx);
            MarkLocalLabel(loop);
            EmitMovRegFromMem(Rax, nodePark);
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0x4, doneAll);              // je doneAll
            EmitMovRegFromMem(Rax, nodePark);
            EmitMovRegFromMemDisp(Rax, Rax, 24);     // next
            EmitMovMemFromReg(nextPark, Rax);
            EmitMovRegFromMem(Rax, nodePark);
            EmitMovRegFromMemDisp(Rax, Rax, 16);     // req
            EmitMovMemFromReg(reqPark, Rax);
            EmitStreamLoadProp(reqPark, "_state", SlotOffset("$fsSize"));
            EmitMovRegFromMem(Rax, SlotOffset("$fsSize"));
            Emit(0x48, 0x83, 0xE8, 0x02);            // sub rax, 2
            EmitCmpRegImm8ForHttp(Rax, 1);
            EmitJccLocal(0x6, trySock);              // jbe trySock (state 2 or 3)
            EmitJmp(advanceCursor);
            MarkLocalLabel(trySock);
            EmitStreamLoadProp(reqPark, "_sock", sockSlot);
            // Membership: scan fd_set[0..readyCount) for sock (count re-read
            // from the buffer select compacted).
            EmitMovRegFromMem(Rcx, fdSetPark);
            Emit(0x8B, 0x01);                        // mov eax, dword [rcx]
            EmitMovMemFromReg(SlotOffset("$arrAcc"), Rax);
            EmitRegReg(0x89, Rdx, Rcx);              // mov rdx, rcx
            Emit(0x48, 0x83, 0xC2, 0x08);            // add rdx, 8
            EmitMovRegFromMem(R8, sockSlot);
            MarkLocalLabel(scanLoop);
            EmitMovRegFromMem(Rax, SlotOffset("$arrAcc"));
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0x4, notFound);             // je notFound
            Emit(0x4C, 0x39, 0x02);                  // cmp qword [rdx], r8 (rm=010: [rdx] direct, no SIB)
            EmitJccLocal(0x4, doAdvance);            // je doAdvance
            Emit(0x48, 0x83, 0xC2, 0x08);            // add rdx, 8
            EmitMovRegFromMem(Rax, SlotOffset("$arrAcc"));
            Emit(0x48, 0x83, 0xE8, 0x01);            // sub rax, 1
            EmitMovMemFromReg(SlotOffset("$arrAcc"), Rax);
            EmitJmp(scanLoop);
            MarkLocalLabel(notFound);
            EmitJmp(advanceCursor);
            MarkLocalLabel(doAdvance);
            EmitHttpClientAdvance(nodePark);
            MarkLocalLabel(advanceCursor);
            EmitMovRegFromMem(Rax, nextPark);
            EmitMovMemFromReg(nodePark, Rax);
            EmitJmp(loop);
            MarkLocalLabel(doneAll);
            EmitJmp(loopLabel);
        }

        /// <summary>Client advance (TR-055): one recv-driven step of the
        /// per-request state machine (state 2 = awaiting head, 3 = body).
        /// Parses the status line + lowercased headers, fires the
        /// response callbacks, then decodes the body per mode
        /// (0 content-length, 1 chunked, 2 EOF-delimited) firing data/end.
        /// req is re-parked to $strRepl; $arrRes/$arrTmp/$arrTmp2 are
        /// reserved for the ready-loop caller and never touched here.</summary>
        private void EmitHttpClientAdvance(int reqSlotParam)
        {
            int req = SlotOffset("$strRepl");
            int res = SlotOffset("$strArg");
            int headersObj = SlotOffset("$arrAcc");
            int inBufP = ArrObjSlot;
            int cursor = SlotOffset("$pathDst");
            int tok = SlotOffset("$pathTotal");
            int acc = SlotOffset("$fsSize");
            int sockSlot = SlotOffset("$fsHandle");
            int reqObj = SlotOffset("$arrIdx");
            int availSlot = SlotOffset("$pathSegLen");
            int nameStr = SlotOffset("$fsErr");
            string advMain = NewLocalLabel("http-client-advmain");
            string st2 = NewLocalLabel("http-client-st2");
            string st3 = NewLocalLabel("http-client-st3");
            string scanLoop = NewLocalLabel("http-client-headscan");
            string scanAdv = NewLocalLabel("http-client-headadv");
            string scanFail = NewLocalLabel("http-client-headfail");
            string parseHead = NewLocalLabel("http-client-parsehead");
            string verSkip = NewLocalLabel("http-client-verskip");
            string verDone = NewLocalLabel("http-client-verdone");
            string statLoop = NewLocalLabel("http-client-statloop");
            string statDone = NewLocalLabel("http-client-statdone");
            string toCrLoop = NewLocalLabel("http-client-tocr");
            string toCrDone = NewLocalLabel("http-client-tocrdone");
            string hdrLoop = NewLocalLabel("http-client-hdrloop");
            string colonScan = NewLocalLabel("http-client-colonscan");
            string colonFound = NewLocalLabel("http-client-colonfound");
            string lcLoop = NewLocalLabel("http-client-lcloop");
            string lcNext = NewLocalLabel("http-client-lcnext");
            string lcDone = NewLocalLabel("http-client-lcdone");
            string skipSpace = NewLocalLabel("http-client-skipspace");
            string skipAdv = NewLocalLabel("http-client-skipadv");
            string skipDone = NewLocalLabel("http-client-skipdone");
            string valScan = NewLocalLabel("http-client-valscan");
            string valDone = NewLocalLabel("http-client-valdone");
            string headersDone = NewLocalLabel("http-client-headersdone");
            string clCheck = NewLocalLabel("http-client-clcheck");
            string teOuter = NewLocalLabel("http-client-teouter");
            string teInner = NewLocalLabel("http-client-teinner");
            string teNext = NewLocalLabel("http-client-tenext");
            string teFound = NewLocalLabel("http-client-tefound");
            string eofMode = NewLocalLabel("http-client-eofmode");
            string modeDone = NewLocalLabel("http-client-modedone");
            string noCb1 = NewLocalLabel("http-client-nocb1");
            string noCb2 = NewLocalLabel("http-client-nocb2");
            string clLoop = NewLocalLabel("http-client-cloop");
            string clDoneL = NewLocalLabel("http-client-cldone");
            string clBlock = NewLocalLabel("http-client-clblock");
            string takeOk = NewLocalLabel("http-client-takeok");
            string eofBlock = NewLocalLabel("http-client-eofblock");
            string chunkLoop = NewLocalLabel("http-client-chunkloop");
            string chunkSize = NewLocalLabel("http-client-chunksize");
            string sizeScan = NewLocalLabel("http-client-sizescan");
            string sizeNext = NewLocalLabel("http-client-sizenext");
            string hexLoop = NewLocalLabel("http-client-hexloop");
            string hexUpper = NewLocalLabel("http-client-hexupper");
            string dig09 = NewLocalLabel("http-client-dig09");
            string hexAdvance = NewLocalLabel("http-client-hexadv");
            string hexDone = NewLocalLabel("http-client-hexdone");
            string chunkData = NewLocalLabel("http-client-chunkdata");
            string chunkCrlf = NewLocalLabel("http-client-chunkcrlf");
            string chunkTrailer = NewLocalLabel("http-client-chunktrailer");
            string trailerScan = NewLocalLabel("http-client-trailerscan");
            string trailerNext = NewLocalLabel("http-client-trailernext");
            string completeDeliver = NewLocalLabel("http-client-complete");
            string completeChunked = NewLocalLabel("http-client-completechunked");
            string fireEndPart = NewLocalLabel("http-client-fireend");
            string closePart = NewLocalLabel("http-client-close");
            string closeSkip = NewLocalLabel("http-client-closeskip");
            string skipData = NewLocalLabel("http-client-skipdata");
            string recvStep = NewLocalLabel("http-client-recvstep");
            string doRecv = NewLocalLabel("http-client-dorecv");
            string recvNz = NewLocalLabel("http-client-recvnz");
            string advErrReset = NewLocalLabel("http-client-errreset");
            string advErrHeaders = NewLocalLabel("http-client-errheaders");
            string advDone = NewLocalLabel("http-client-advdone");
            string errCloseSkip = NewLocalLabel("http-client-errcloseskip");

            EmitMovRegFromMem(Rax, reqSlotParam);
            EmitMovMemFromReg(req, Rax);
            EmitMovRegFromMemDisp(Rax, Rax, 16);     // reqObj = [node+16]
            EmitMovMemFromReg(reqObj, Rax);

            MarkLocalLabel(advMain);
            EmitStreamLoadProp(reqObj, "_state", acc);
            EmitMovRegFromMem(Rax, acc);
            EmitCmpRegImm8ForHttp(Rax, 2);
            EmitJccLocal(0x4, st2);
            EmitCmpRegImm8ForHttp(Rax, 3);
            EmitJccLocal(0x4, st3);
            EmitJmp(advDone);

            // ---- state 2: awaiting complete head ----
            MarkLocalLabel(st2);
            EmitStreamLoadProp(reqObj, "_parsed", acc);
            EmitMovRegFromMem(Rax, acc);
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0x5, st3);                  // jne st3 (already parsed)
            EmitStreamLoadProp(reqObj, "_inBuf", inBufP);
            EmitHttpClientLoadField(req, 32, availSlot);
            EmitMovRegFromMem(Rax, availSlot);
            EmitCmpRegImm8ForHttp(Rax, 4);
            EmitJccLocal(0x2, recvStep);             // jb recvStep (too short)
            EmitMovRegFromMem(Rax, inBufP);
            EmitMovMemFromReg(cursor, Rax);
            EmitMovRegFromMem(Rax, availSlot);
            Emit(0x48, 0x83, 0xE8, 0x03);            // sub rax, 3
            EmitMovMemFromReg(tok, Rax);             // remain = total-3 (tok slot temp)
            MarkLocalLabel(scanLoop);
            EmitMovRegFromMem(Rax, tok);
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0x4, scanFail);
            EmitMovRegFromMem(Rcx, cursor);
            EmitLoadByteDisp(Rax, Rcx, 0);
            EmitCmpRegImm8ForHttp(Rax, 0x0D);
            EmitJccLocal(0x5, scanAdv);
            EmitLoadByteDisp(Rax, Rcx, 1);
            EmitCmpRegImm8ForHttp(Rax, 0x0A);
            EmitJccLocal(0x5, scanAdv);
            EmitLoadByteDisp(Rax, Rcx, 2);
            EmitCmpRegImm8ForHttp(Rax, 0x0D);
            EmitJccLocal(0x5, scanAdv);
            EmitLoadByteDisp(Rax, Rcx, 3);
            EmitCmpRegImm8ForHttp(Rax, 0x0A);
            EmitJccLocal(0x5, scanAdv);
            // found: headerEnd = (cursor - inBuf) + 4
            EmitMovRegFromMem(Rax, cursor);
            EmitMovRegFromMem(Rcx, inBufP);
            EmitRegReg(0x29, Rax, Rcx);
            Emit(0x48, 0x83, 0xC0, 0x04);
            EmitMovMemFromReg(acc, Rax);
            EmitFsDynStore(reqObj, "_headerEnd", acc);
            EmitJmp(parseHead);
            MarkLocalLabel(scanAdv);
            EmitMovRegFromMem(Rax, cursor);
            Emit(0x48, 0x83, 0xC0, 0x01);
            EmitMovMemFromReg(cursor, Rax);
            EmitMovRegFromMem(Rax, tok);
            Emit(0x48, 0x83, 0xE8, 0x01);
            EmitMovMemFromReg(tok, Rax);
            EmitJmp(scanLoop);
            MarkLocalLabel(scanFail);
            EmitStreamLoadProp(reqObj, "_eof", acc);
            EmitMovRegFromMem(Rax, acc);
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0x5, advErrReset);
            EmitHttpClientLoadField(req, 32, acc);
            EmitMovRegFromMem(Rax, acc);
            Emit(0x48, 0x81, 0xF8); EmitInt32(16384);
            EmitJccLocal(0x3, advErrHeaders);        // jae full
            EmitJmp(recvStep);

            // ---- parse response head ----
            MarkLocalLabel(parseHead);
            int namePtr = inBufP;                    // $arrObj reused as lowercase cursor
            EmitAllocRaw(0, HttpClientResMagic, 32);
            EmitMovMemFromReg(res, Rax);
            EmitAllocRaw(0, 0, 32);
            EmitMovMemFromReg(headersObj, Rax);
            EmitFsDynStore(reqObj, "_res", res);
            EmitFsDynStore(res, "headers", headersObj);
            EmitStreamLoadProp(reqObj, "_inBuf", inBufP);
            EmitMovRegFromMem(Rax, inBufP);
            EmitMovMemFromReg(cursor, Rax);
            MarkLocalLabel(verSkip);
            EmitMovRegFromMem(Rcx, cursor);
            EmitLoadByteDisp(Rax, Rcx, 0);
            EmitCmpRegImm8ForHttp(Rax, ' ');
            EmitJccLocal(0x4, verDone);
            EmitMovRegFromMem(Rax, cursor);
            Emit(0x48, 0x83, 0xC0, 0x01);
            EmitMovMemFromReg(cursor, Rax);
            EmitJmp(verSkip);
            MarkLocalLabel(verDone);
            EmitMovRegFromMem(Rax, cursor);
            Emit(0x48, 0x83, 0xC0, 0x01);
            EmitMovMemFromReg(cursor, Rax);          // past space: status digits
            EmitXor32(Rax);
            EmitMovMemFromReg(acc, Rax);
            MarkLocalLabel(statLoop);
            EmitMovRegFromMem(Rcx, cursor);
            EmitLoadByteDisp(Rdx, Rcx, 0);
            EmitCmpRegImm8ForHttp(Rdx, '0');
            EmitJccLocal(0x2, statDone);             // jb statDone
            EmitCmpRegImm8ForHttp(Rdx, '9');
            EmitJccLocal(0x7, statDone);             // ja statDone
            Emit(0x48, 0x83, 0xEA, 0x30);            // sub rdx, '0'
            EmitMovRegFromMem(Rax, acc);
            Emit(0x48, 0x69, 0xC0, 0x0A, 0, 0, 0);
            EmitRegReg(0x01, Rax, Rdx);
            EmitMovMemFromReg(acc, Rax);
            EmitMovRegFromMem(Rax, cursor);
            Emit(0x48, 0x83, 0xC0, 0x01);
            EmitMovMemFromReg(cursor, Rax);
            EmitJmp(statLoop);
            MarkLocalLabel(statDone);
            EmitFsDynStore(res, "statusCode", acc);
            EmitFsDynStore(reqObj, "_statusCode", acc);
            MarkLocalLabel(toCrLoop);
            EmitMovRegFromMem(Rcx, cursor);
            EmitLoadByteDisp(Rax, Rcx, 0);
            EmitCmpRegImm8ForHttp(Rax, 0x0D);
            EmitJccLocal(0x4, toCrDone);
            EmitMovRegFromMem(Rax, cursor);
            Emit(0x48, 0x83, 0xC0, 0x01);
            EmitMovMemFromReg(cursor, Rax);
            EmitJmp(toCrLoop);
            MarkLocalLabel(toCrDone);
            EmitMovRegFromMem(Rax, cursor);
            Emit(0x48, 0x83, 0xC0, 0x02);
            EmitMovMemFromReg(cursor, Rax);          // past CRLF
            MarkLocalLabel(hdrLoop);
            EmitMovRegFromMem(Rcx, cursor);
            EmitLoadByteDisp(Rax, Rcx, 0);
            EmitCmpRegImm8ForHttp(Rax, 0x0D);
            EmitJccLocal(0x4, headersDone);
            EmitMovRegFromMem(Rax, cursor);
            EmitMovMemFromReg(tok, Rax);
            MarkLocalLabel(colonScan);
            EmitMovRegFromMem(Rcx, cursor);
            EmitLoadByteDisp(Rax, Rcx, 0);
            EmitCmpRegImm8ForHttp(Rax, ':');
            EmitJccLocal(0x4, colonFound);
            EmitMovRegFromMem(Rax, cursor);
            Emit(0x48, 0x83, 0xC0, 0x01);
            EmitMovMemFromReg(cursor, Rax);
            EmitJmp(colonScan);
            MarkLocalLabel(colonFound);
            EmitMovRegFromMem(Rax, cursor);
            EmitMovMemFromReg(acc, Rax);             // colon ptr park
            EmitMovRegFromMem(Rax, tok);
            EmitMovMemFromReg(namePtr, Rax);
            MarkLocalLabel(lcLoop);
            EmitMovRegFromMem(Rax, namePtr);
            EmitMovRegFromMem(Rcx, acc);
            EmitRegReg(0x39, Rax, Rcx);              // cmp ptr, colon
            EmitJccLocal(0x4, lcDone);
            EmitMovRegFromMem(Rcx, namePtr);
            EmitLoadByteDisp(Rax, Rcx, 0);
            EmitCmpRegImm8ForHttp(Rax, 'A');
            EmitJccLocal(0x2, lcNext);               // jb lcNext
            EmitCmpRegImm8ForHttp(Rax, 'Z');
            EmitJccLocal(0x7, lcNext);               // ja lcNext
            Emit(0x80, 0xC0, 0x20);                  // add al, 32
            Emit(0x88, 0x01);                        // mov [rcx], al
            MarkLocalLabel(lcNext);
            EmitMovRegFromMem(Rax, namePtr);
            Emit(0x48, 0x83, 0xC0, 0x01);
            EmitMovMemFromReg(namePtr, Rax);
            EmitJmp(lcLoop);
            MarkLocalLabel(lcDone);
            EmitMovRegFromMem(Rax, acc);
            Emit(0xC6, 0x00, 0x00);                  // [colon] = 0
            EmitMovRegFromMem(Rax, tok);
            EmitMovMemFromReg(SlotOffset("$pathSeg"), Rax);
            EmitConvertUtf8SlotToWide();
            EmitConvertWideToRuntimeString();
            EmitMovRegFromMem(Rax, SlotOffset("$argvStr"));
            EmitMovMemFromReg(nameStr, Rax);
            EmitMovRegFromMem(Rax, acc);
            Emit(0x48, 0x83, 0xC0, 0x01);
            EmitMovMemFromReg(cursor, Rax);          // colon+1
            MarkLocalLabel(skipSpace);
            EmitMovRegFromMem(Rcx, cursor);
            EmitLoadByteDisp(Rax, Rcx, 0);
            EmitCmpRegImm8ForHttp(Rax, ' ');
            EmitJccLocal(0x4, skipAdv);
            EmitCmpRegImm8ForHttp(Rax, 0x09);
            EmitJccLocal(0x5, skipDone);
            MarkLocalLabel(skipAdv);
            EmitMovRegFromMem(Rax, cursor);
            Emit(0x48, 0x83, 0xC0, 0x01);
            EmitMovMemFromReg(cursor, Rax);
            EmitJmp(skipSpace);
            MarkLocalLabel(skipDone);
            EmitMovRegFromMem(Rax, cursor);
            EmitMovMemFromReg(tok, Rax);             // valStart
            MarkLocalLabel(valScan);
            EmitMovRegFromMem(Rcx, cursor);
            EmitLoadByteDisp(Rax, Rcx, 0);
            EmitCmpRegImm8ForHttp(Rax, 0x0D);
            EmitJccLocal(0x4, valDone);
            EmitMovRegFromMem(Rax, cursor);
            Emit(0x48, 0x83, 0xC0, 0x01);
            EmitMovMemFromReg(cursor, Rax);
            EmitJmp(valScan);
            MarkLocalLabel(valDone);
            EmitMovRegFromMem(Rax, cursor);
            Emit(0xC6, 0x00, 0x00);                  // [valEnd] = 0
            EmitMovRegFromMem(Rax, tok);
            EmitMovMemFromReg(SlotOffset("$pathSeg"), Rax);
            EmitConvertUtf8SlotToWide();
            EmitConvertWideToRuntimeString();
            EmitMovRegFromMem(Rax, headersObj);
            EmitMovMemFromReg(DynObjSlot, Rax);
            EmitMovRegFromMem(Rax, nameStr);
            EmitMovMemFromReg(DynKeySlot, Rax);
            EmitMovRegFromMem(Rax, SlotOffset("$argvStr"));
            EmitMovMemFromReg(DynValueSlot, Rax);
            EmitDynStore(mayBeString: false);
            EmitMovRegFromMem(Rax, cursor);
            Emit(0x48, 0x83, 0xC0, 0x02);
            EmitMovMemFromReg(cursor, Rax);
            EmitJmp(hdrLoop);
            MarkLocalLabel(headersDone);
            EmitStreamLoadProp(reqObj, "_inBuf", inBufP);   // reload (namePtr reused the slot)
            EmitMovRegFromMem(Rax, cursor);
            EmitMovRegFromMem(Rcx, inBufP);
            EmitRegReg(0x29, Rax, Rcx);              // offset = cursor - inBuf
            Emit(0x48, 0x83, 0xC0, 0x02);            // +2 (past final CRLF)
            EmitMovMemFromReg(acc, Rax);
            EmitFsDynStore(reqObj, "_headerEnd", acc);
            EmitHttpClientStoreField(req, 40, acc);
            // mode detect: transfer-encoding contains "chunked"?
            EmitStreamLoadProp(headersObj, "transfer-encoding", SlotOffset("$concatL"));
            EmitMovRegFromMem(Rax, SlotOffset("$concatL"));
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0x4, clCheck);
            {
                int iSlot = inBufP;
                int jSlot = acc;
                int lenSlot = availSlot;
                EmitMovRegFromMem(Rax, SlotOffset("$concatL"));
                EmitMovRegFromMemDisp(Rax, Rax, 0);
                EmitMovMemFromReg(lenSlot, Rax);
                EmitXor32(Rax);
                EmitMovMemFromReg(iSlot, Rax);
                MarkLocalLabel(teOuter);
                EmitMovRegFromMem(Rax, iSlot);
                EmitMovRegFromMem(Rcx, lenSlot);
                Emit(0x48, 0x83, 0xE9, 0x07);        // sub rcx, 7
                EmitRegReg(0x39, Rax, Rcx);          // cmp i, len-7
                EmitJccLocal(0x7, clCheck);          // ja clCheck (no match)
                EmitXor32(Rax);
                EmitMovMemFromReg(jSlot, Rax);
                MarkLocalLabel(teInner);
                EmitMovRegFromMem(Rax, jSlot);
                EmitCmpRegImm8ForHttp(Rax, 7);
                EmitJccLocal(0x3, teFound);          // jae teFound
                EmitMovRegFromMem(Rcx, iSlot);
                EmitMovRegFromMem(Rax, jSlot);
                EmitRegReg(0x01, Rcx, Rax);          // rcx = i + j
                EmitMovRegFromMem(Rax, SlotOffset("$concatL"));
                EmitLoadCharWord(Rdx, Rax, Rcx);     // my char
                EmitMovRegFromMem(Rcx, jSlot);
                EmitLeaString(Rax, internStringBlob("chunked"));
                EmitLoadCharWord(R8, Rax, Rcx);      // target char
                EmitRegReg(0x39, Rdx, R8);           // cmp my, target
                EmitJccLocal(0x5, teNext);           // jne nextI
                EmitMovRegFromMem(Rax, jSlot);
                Emit(0x48, 0x83, 0xC0, 0x01);
                EmitMovMemFromReg(jSlot, Rax);
                EmitJmp(teInner);
                MarkLocalLabel(teNext);
                EmitMovRegFromMem(Rax, iSlot);
                Emit(0x48, 0x83, 0xC0, 0x01);
                EmitMovMemFromReg(iSlot, Rax);
                EmitJmp(teOuter);
                MarkLocalLabel(teFound);
                EmitMovRegImm64(Rax, 1);
                EmitMovMemFromReg(acc, Rax);
                EmitFsDynStore(reqObj, "_mode", acc);
                EmitJmp(modeDone);
            }
            MarkLocalLabel(clCheck);
            EmitStreamLoadProp(headersObj, "content-length", acc);
            EmitMovRegFromMem(Rax, acc);
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0x4, eofMode);
            {
                int strPtr = SlotOffset("$pathSeg");
                EmitMovMemFromReg(strPtr, Rax);
                EmitXor32(Rax);                      // acc value in rax
                MarkLocalLabel(clLoop);
                EmitMovRegFromMem(Rcx, strPtr);
                EmitMovzxRegFromMemDisp(Rcx, Rcx, 16);
                EmitCmpRegImm8ForHttp(Rcx, '0');
                EmitJccLocal(0x2, clDoneL);          // jb clDone
                EmitCmpRegImm8ForHttp(Rcx, '9');
                EmitJccLocal(0x7, clDoneL);          // ja clDone
                Emit(0x48, 0x83, 0xE9, 0x30);        // sub rcx, '0'
                Emit(0x48, 0x69, 0xC0, 0x0A, 0, 0, 0);
                EmitRegReg(0x01, Rax, Rcx);
                EmitMovRegFromMem(Rcx, strPtr);
                Emit(0x48, 0x83, 0xC1, 0x02);
                EmitMovMemFromReg(strPtr, Rcx);
                EmitJmp(clLoop);
                MarkLocalLabel(clDoneL);
                EmitMovMemFromReg(acc, Rax);
                EmitFsDynStore(reqObj, "_cl", acc);
                EmitXor32(Rax);
                EmitMovMemFromReg(acc, Rax);
                EmitFsDynStore(reqObj, "_mode", acc);
                EmitJmp(modeDone);
            }
            MarkLocalLabel(eofMode);
            EmitMovRegImm64(Rax, 2);
            EmitMovMemFromReg(acc, Rax);
            EmitFsDynStore(reqObj, "_mode", acc);
            EmitXor32(Rax);
            EmitMovMemFromReg(acc, Rax);
            EmitFsDynStore(reqObj, "_cl", acc);
            MarkLocalLabel(modeDone);
            EmitMovRegImm64(Rax, 1);
            EmitMovMemFromReg(acc, Rax);
            EmitFsDynStore(reqObj, "_parsed", acc);
            EmitMovRegImm64(Rax, 3);
            EmitMovMemFromReg(acc, Rax);
            EmitFsDynStore(reqObj, "_state", acc);
            EmitStreamLoadProp(reqObj, "_cb", sockSlot);
            EmitMovRegFromMem(Rax, sockSlot);
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0x4, noCb1);
            EmitInvokeHttpHandler(sockSlot, reqObj, res, -1);
            MarkLocalLabel(noCb1);
            EmitStreamLoadProp(reqObj, "_respCb", sockSlot);
            EmitMovRegFromMem(Rax, sockSlot);
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0x4, noCb2);
            EmitInvokeHttpHandler(sockSlot, reqObj, res, -1);
            MarkLocalLabel(noCb2);
            EmitJmp(advMain);

            // ---- state 3: body ----
            MarkLocalLabel(st3);
            EmitStreamLoadProp(reqObj, "_mode", acc);
            EmitMovRegFromMem(Rax, acc);
            EmitCmpRegImm8ForHttp(Rax, 1);
            EmitJccLocal(0x4, chunkLoop);
            EmitCmpRegImm8ForHttp(Rax, 2);
            EmitJccLocal(0x4, eofBlock);
            EmitJmp(clBlock);

            MarkLocalLabel(clBlock);
            EmitStreamLoadProp(reqObj, "_eof", acc);
            EmitMovRegFromMem(Rax, acc);
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0x5, completeDeliver);
            {
                int remainSlot = SlotOffset("$fsErr");
                EmitStreamLoadProp(reqObj, "_inBuf", inBufP);
                EmitHttpClientLoadField(req, 32, availSlot);
                EmitHttpClientLoadField(req, 40, tok);
                EmitMovRegFromMem(Rax, availSlot);
                EmitMovRegFromMem(Rcx, tok);
                EmitRegReg(0x29, Rax, Rcx);          // avail = total - pos (loads clobber rax: reload after)
                EmitMovMemFromReg(availSlot, Rax);
                EmitStreamLoadProp(reqObj, "_cl", remainSlot);
                EmitHttpClientLoadField(req, 48, tok);
                EmitMovRegFromMem(Rax, remainSlot);
                EmitMovRegFromMem(Rcx, tok);
                EmitRegReg(0x29, Rax, Rcx);          // remain = cl - bodyLen
                EmitMovMemFromReg(remainSlot, Rax);
                EmitMovRegFromMem(Rax, availSlot);
                EmitMovRegFromMem(Rcx, remainSlot);
                EmitRegReg(0x39, Rax, Rcx);          // cmp avail, remain
                EmitJccLocal(0x2, takeOk);           // jb takeOk (take = avail)
                EmitRegReg(0x89, Rax, Rcx);          // take = remain
                MarkLocalLabel(takeOk);
                EmitMovMemFromReg(availSlot, Rax);   // take -> availSlot (dead after this)
                EmitHttpClientLoadField(req, 40, tok);
                EmitMovRegFromMem(Rax, inBufP);      // reload rax after load (clobbers rax)
                EmitMovRegFromMem(Rcx, tok);
                EmitRegReg(0x01, Rax, Rcx);
                EmitMovMemFromReg(tok, Rax);         // absSrc in tok slot
                EmitHttpClientAppendBody(req, tok, availSlot);
                EmitHttpClientLoadField(req, 40, tok);
                EmitMovRegFromMem(Rax, tok);
                EmitMovRegFromMem(Rcx, availSlot);
                EmitRegReg(0x01, Rax, Rcx);
                EmitMovMemFromReg(availSlot, Rax);
                EmitHttpClientStoreField(req, 40, availSlot);
                EmitHttpClientLoadField(req, 48, availSlot);
                EmitStreamLoadProp(reqObj, "_cl", tok);
                EmitMovRegFromMem(Rax, availSlot);   // reload rax after load
                EmitMovRegFromMem(Rcx, tok);
                EmitRegReg(0x39, Rax, Rcx);          // cmp bodyLen, cl
                EmitJccLocal(0x3, completeDeliver);  // jae complete
                EmitJmp(recvStep);
            }

            MarkLocalLabel(eofBlock);
            {
                EmitStreamLoadProp(reqObj, "_inBuf", inBufP);
                EmitHttpClientLoadField(req, 32, availSlot);
                EmitHttpClientLoadField(req, 40, tok);
                EmitMovRegFromMem(Rax, availSlot);
                EmitMovRegFromMem(Rcx, tok);
                EmitRegReg(0x29, Rax, Rcx);          // avail (reload rax after loads)
                EmitMovMemFromReg(availSlot, Rax);
                EmitHttpClientLoadField(req, 40, tok);
                EmitMovRegFromMem(Rax, inBufP);      // reload rax after load
                EmitMovRegFromMem(Rcx, tok);
                EmitRegReg(0x01, Rax, Rcx);
                EmitMovMemFromReg(tok, Rax);
                EmitHttpClientAppendBody(req, tok, availSlot);
                EmitHttpClientLoadField(req, 32, acc);
                EmitHttpClientStoreField(req, 40, acc);
                EmitStreamLoadProp(reqObj, "_eof", acc);
                EmitMovRegFromMem(Rax, acc);
                EmitRegReg(0x85, Rax, Rax);
                EmitJccLocal(0x5, completeDeliver);
                EmitJmp(recvStep);
            }

            MarkLocalLabel(chunkLoop);
            EmitHttpClientLoadField(req, 64, acc);
            EmitMovRegFromMem(Rax, acc);
            EmitCmpRegImm8ForHttp(Rax, 1);
            EmitJccLocal(0x4, chunkData);
            EmitCmpRegImm8ForHttp(Rax, 2);
            EmitJccLocal(0x4, chunkTrailer);
            EmitCmpRegImm8ForHttp(Rax, 3);
            EmitJccLocal(0x4, chunkCrlf);
            EmitJmp(chunkSize);

            MarkLocalLabel(chunkSize);
            {
                int scanEnd = SlotOffset("$fsErr");
                int hexAcc = SlotOffset("$concatR");
                EmitStreamLoadProp(reqObj, "_inBuf", inBufP);
                EmitHttpClientLoadField(req, 40, availSlot);
                EmitHttpClientLoadField(req, 32, acc);
                EmitMovRegFromMem(Rax, inBufP);      // reload rax after loads (they clobber rax)
                EmitMovRegFromMem(Rcx, availSlot);
                EmitRegReg(0x01, Rax, Rcx);
                EmitMovMemFromReg(cursor, Rax);      // scanPtr
                EmitMovRegFromMem(Rax, inBufP);
                EmitMovRegFromMem(Rcx, acc);
                EmitRegReg(0x01, Rax, Rcx);
                EmitMovMemFromReg(scanEnd, Rax);
                MarkLocalLabel(sizeScan);
                EmitMovRegFromMem(Rax, cursor);
                Emit(0x48, 0x83, 0xC0, 0x01);        // ptr+1
                EmitMovRegFromMem(Rcx, scanEnd);
                EmitRegReg(0x39, Rax, Rcx);          // cmp ptr+1, end
                EmitJccLocal(0x3, recvStep);         // jae recvStep (need pair)
                EmitMovRegFromMem(Rcx, cursor);
                EmitLoadByteDisp(Rax, Rcx, 0);
                EmitCmpRegImm8ForHttp(Rax, 0x0D);
                EmitJccLocal(0x5, sizeNext);
                EmitLoadByteDisp(Rax, Rcx, 1);
                EmitCmpRegImm8ForHttp(Rax, 0x0A);
                string hexInit = NewLocalLabel("http-client-hexinit");
                EmitJccLocal(0x4, hexInit);
                MarkLocalLabel(sizeNext);
                EmitMovRegFromMem(Rax, cursor);
                Emit(0x48, 0x83, 0xC0, 0x01);
                EmitMovMemFromReg(cursor, Rax);
                EmitJmp(sizeScan);
                // CRLF found: hex-parse from line start (inPosAbs in scanEnd slot).
                MarkLocalLabel(hexInit);
                EmitMovRegFromMem(Rax, inBufP);
                EmitMovRegFromMem(Rcx, availSlot);
                EmitRegReg(0x01, Rax, Rcx);
                EmitMovMemFromReg(scanEnd, Rax);     // hexPtr
                EmitXor32(Rax);
                EmitMovMemFromReg(hexAcc, Rax);
                MarkLocalLabel(hexLoop);
                EmitMovRegFromMem(Rcx, scanEnd);
                EmitLoadByteDisp(Rdx, Rcx, 0);
                EmitCmpRegImm8ForHttp(Rdx, '0');
                EmitJccLocal(0x2, hexDone);          // jb hexDone
                EmitCmpRegImm8ForHttp(Rdx, '9');
                EmitJccLocal(0x6, dig09);            // jbe dig09
                EmitCmpRegImm8ForHttp(Rdx, 'a');
                EmitJccLocal(0x2, hexUpper);         // jb hexUpper
                EmitCmpRegImm8ForHttp(Rdx, 'f');
                EmitJccLocal(0x7, hexDone);          // ja hexDone
                Emit(0x48, 0x83, 0xEA, 0x57);        // sub rdx, 'a'-10
                EmitJmp(hexAdvance);
                MarkLocalLabel(hexUpper);
                EmitCmpRegImm8ForHttp(Rdx, 'A');
                EmitJccLocal(0x2, hexDone);          // jb hexDone
                EmitCmpRegImm8ForHttp(Rdx, 'F');
                EmitJccLocal(0x7, hexDone);          // ja hexDone
                Emit(0x48, 0x83, 0xEA, 0x37);        // sub rdx, 'A'-10
                EmitJmp(hexAdvance);
                MarkLocalLabel(dig09);
                Emit(0x48, 0x83, 0xEA, 0x30);        // sub rdx, '0'
                MarkLocalLabel(hexAdvance);
                EmitMovRegFromMem(Rax, hexAcc);
                Emit(0x48, 0xC1, 0xE0, 0x04);        // shl rax, 4
                EmitRegReg(0x01, Rax, Rdx);
                EmitMovMemFromReg(hexAcc, Rax);
                EmitMovRegFromMem(Rax, scanEnd);
                Emit(0x48, 0x83, 0xC0, 0x01);
                EmitMovMemFromReg(scanEnd, Rax);
                EmitJmp(hexLoop);
                MarkLocalLabel(hexDone);
                // inPos = (hexPtr - inBuf) + 2 (hexPtr stopped at CR)
                EmitMovRegFromMem(Rax, scanEnd);
                EmitMovRegFromMem(Rcx, inBufP);
                EmitRegReg(0x29, Rax, Rcx);
                Emit(0x48, 0x83, 0xC0, 0x02);
                EmitMovMemFromReg(acc, Rax);
                EmitHttpClientStoreField(req, 40, acc);
                EmitMovRegFromMem(Rax, hexAcc);
                EmitRegReg(0x85, Rax, Rax);
                string setRemain = NewLocalLabel("http-client-setremain");
                EmitJccLocal(0x5, setRemain);        // jne setRemain
                EmitMovRegImm64(Rax, 2);
                EmitMovMemFromReg(acc, Rax);
                EmitHttpClientStoreField(req, 64, acc);
                EmitJmp(chunkLoop);
                MarkLocalLabel(setRemain);
                EmitMovRegFromMem(Rax, hexAcc);
                EmitMovMemFromReg(acc, Rax);
                EmitHttpClientStoreField(req, 56, acc);
                EmitMovRegImm64(Rax, 1);
                EmitMovMemFromReg(acc, Rax);
                EmitHttpClientStoreField(req, 64, acc);
                EmitJmp(chunkLoop);
            }

            MarkLocalLabel(chunkData);
            {
                int remainSlot = SlotOffset("$pathDst"); // AppendBody-safe park (not $fsErr)
                EmitStreamLoadProp(reqObj, "_inBuf", inBufP);
                EmitHttpClientLoadField(req, 32, availSlot);
                EmitHttpClientLoadField(req, 40, tok);
                EmitMovRegFromMem(Rax, availSlot);
                EmitMovRegFromMem(Rcx, tok);
                EmitRegReg(0x29, Rax, Rcx);          // avail (reload rax after loads)
                EmitMovMemFromReg(availSlot, Rax);
                EmitRegReg(0x85, Rax, Rax);
                EmitJccLocal(0x4, recvStep);         // je recvStep (no data yet)
                EmitHttpClientLoadField(req, 56, remainSlot);
                EmitMovRegFromMem(Rax, availSlot);
                EmitMovRegFromMem(Rcx, remainSlot);
                EmitRegReg(0x39, Rax, Rcx);          // cmp avail, remain
                string takeOk2 = NewLocalLabel("http-client-takeok2");
                EmitJccLocal(0x2, takeOk2);          // jb takeOk2 (take = avail)
                EmitRegReg(0x89, Rax, Rcx);          // take = remain
                MarkLocalLabel(takeOk2);
                EmitMovMemFromReg(acc, Rax);         // take
                EmitHttpClientLoadField(req, 40, tok);
                EmitMovRegFromMem(Rax, inBufP);      // reload rax after load
                EmitMovRegFromMem(Rcx, tok);
                EmitRegReg(0x01, Rax, Rcx);
                EmitMovMemFromReg(tok, Rax);         // absSrc
                EmitHttpClientFireData(res, tok, acc);
                EmitHttpClientAppendBody(req, tok, acc);
                EmitHttpClientLoadField(req, 40, availSlot);
                EmitMovRegFromMem(Rax, availSlot);
                EmitMovRegFromMem(Rcx, acc);
                EmitRegReg(0x01, Rax, Rcx);
                EmitMovMemFromReg(availSlot, Rax);
                EmitHttpClientStoreField(req, 40, availSlot);
                EmitMovRegFromMem(Rax, remainSlot);
                EmitMovRegFromMem(Rcx, acc);
                EmitRegReg(0x29, Rax, Rcx);          // remain -= take
                EmitMovMemFromReg(remainSlot, Rax);
                EmitHttpClientStoreField(req, 56, remainSlot);
                EmitRegReg(0x85, Rax, Rax);
                EmitJccLocal(0x4, chunkCrlf);        // je chunkCrlf (chunk done)
                EmitJmp(recvStep);
            }

            MarkLocalLabel(chunkCrlf);
            {
                EmitHttpClientLoadField(req, 32, availSlot);
                EmitHttpClientLoadField(req, 40, tok);
                EmitMovRegFromMem(Rax, availSlot);
                EmitMovRegFromMem(Rcx, tok);
                EmitRegReg(0x29, Rax, Rcx);          // avail (reload rax after loads)
                EmitMovMemFromReg(availSlot, Rax);
                EmitCmpRegImm8ForHttp(Rax, 2);
                EmitJccLocal(0x2, recvStep);         // jb recvStep (need 2)
                EmitMovRegFromMem(Rax, availSlot);
                Emit(0x48, 0x83, 0xC0, 0x02);
                EmitMovMemFromReg(availSlot, Rax);
                EmitHttpClientStoreField(req, 40, availSlot);
                EmitXor32(Rax);
                EmitMovMemFromReg(acc, Rax);
                EmitHttpClientStoreField(req, 64, acc);
                EmitJmp(chunkLoop);
            }

            MarkLocalLabel(chunkTrailer);
            {
                int scanEnd = SlotOffset("$fsErr");
                EmitStreamLoadProp(reqObj, "_inBuf", inBufP);
                EmitHttpClientLoadField(req, 40, availSlot);
                EmitHttpClientLoadField(req, 32, acc);
                EmitMovRegFromMem(Rax, inBufP);      // reload rax after loads
                EmitMovRegFromMem(Rcx, availSlot);
                EmitRegReg(0x01, Rax, Rcx);
                EmitMovMemFromReg(cursor, Rax);      // scanPtr = inPosAbs
                EmitMovRegFromMem(Rax, inBufP);
                EmitMovRegFromMem(Rcx, acc);
                EmitRegReg(0x01, Rax, Rcx);
                EmitMovMemFromReg(scanEnd, Rax);
                // empty line at cursor? -> complete
                EmitMovRegFromMem(Rax, cursor);
                Emit(0x48, 0x83, 0xC0, 0x01);
                EmitMovRegFromMem(Rcx, scanEnd);
                EmitRegReg(0x39, Rax, Rcx);          // cmp ptr+1, end
                EmitJccLocal(0x3, recvStep);         // jae recvStep
                EmitMovRegFromMem(Rcx, cursor);
                EmitLoadByteDisp(Rax, Rcx, 0);
                EmitCmpRegImm8ForHttp(Rax, 0x0D);
                EmitJccLocal(0x5, trailerScan);
                EmitLoadByteDisp(Rax, Rcx, 1);
                EmitCmpRegImm8ForHttp(Rax, 0x0A);
                EmitJccLocal(0x4, completeChunked);
                MarkLocalLabel(trailerScan);
                EmitMovRegFromMem(Rax, cursor);
                Emit(0x48, 0x83, 0xC0, 0x01);
                EmitMovRegFromMem(Rcx, scanEnd);
                EmitRegReg(0x39, Rax, Rcx);
                EmitJccLocal(0x3, recvStep);         // jae recvStep
                EmitMovRegFromMem(Rcx, cursor);
                EmitLoadByteDisp(Rax, Rcx, 0);
                EmitCmpRegImm8ForHttp(Rax, 0x0D);
                EmitJccLocal(0x5, trailerNext);
                EmitLoadByteDisp(Rax, Rcx, 1);
                EmitCmpRegImm8ForHttp(Rax, 0x0A);
                EmitJccLocal(0x5, trailerNext);
                // CRLF found: inPos = (cursor-inBuf)+2; recheck empty line.
                EmitMovRegFromMem(Rax, cursor);
                EmitMovRegFromMem(Rcx, inBufP);
                EmitRegReg(0x29, Rax, Rcx);
                Emit(0x48, 0x83, 0xC0, 0x02);
                EmitMovMemFromReg(acc, Rax);
                EmitHttpClientStoreField(req, 40, acc);
                EmitJmp(chunkTrailer);
                MarkLocalLabel(trailerNext);
                EmitMovRegFromMem(Rax, cursor);
                Emit(0x48, 0x83, 0xC0, 0x01);
                EmitMovMemFromReg(cursor, Rax);
                EmitJmp(trailerScan);
            }

            MarkLocalLabel(completeDeliver);
            EmitHttpClientLoadField(req, 48, availSlot);
            EmitMovRegFromMem(Rax, availSlot);
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0x4, skipData);             // je skipData (empty body)
            EmitStreamLoadProp(reqObj, "_bodyBuf", SlotOffset("$pathSeg"));
            EmitHttpClientFireData(res, SlotOffset("$pathSeg"), availSlot);
            MarkLocalLabel(skipData);
            EmitJmp(fireEndPart);
            MarkLocalLabel(completeChunked);
            MarkLocalLabel(fireEndPart);
            EmitHttpClientFire(res, "_endCb", -1);
            MarkLocalLabel(closePart);
            EmitStreamLoadProp(reqObj, "_sock", sockSlot);
            EmitMovRegFromMem(Rax, sockSlot);
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0x4, closeSkip);
            EmitMovRegFromMem(Rcx, sockSlot);
            Emit(0x48, 0x83, 0xEC, 0x20);
            EmitBinderCall("closesocket");
            Emit(0x48, 0x83, 0xC4, 0x20);
            MarkLocalLabel(closeSkip);
            EmitXor32(Rax);
            EmitMovMemFromReg(acc, Rax);
            EmitFsDynStore(reqObj, "_sock", acc);
            EmitMovRegImm64(Rax, 4);
            EmitMovMemFromReg(acc, Rax);
            EmitFsDynStore(reqObj, "_state", acc);
            EmitHttpClientUnlinkNode(reqObj);
            EmitJmp(advDone);

            MarkLocalLabel(recvStep);
            EmitHttpClientLoadField(req, 32, availSlot);
            EmitMovRegFromMem(Rax, availSlot);
            Emit(0x48, 0x81, 0xF8); EmitInt32(16384);
            EmitJccLocal(0x2, doRecv);               // jb doRecv (space left)
            EmitHttpClientLoadField(req, 40, acc);
            EmitMovRegFromMem(Rax, acc);
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0x4, advErrHeaders);        // je full+unconsumed
            // compact: move [inPos, inTotal) to buffer start.
            EmitStreamLoadProp(reqObj, "_inBuf", inBufP);
            EmitMovRegFromMem(Rsi, inBufP);
            EmitMovRegFromMem(Rax, acc);
            EmitRegReg(0x01, Rsi, Rax);              // src = buf + pos
            EmitMovRegFromMem(Rdi, inBufP);
            EmitMovRegFromMem(Rcx, availSlot);
            EmitRegReg(0x29, Rcx, Rax);              // rcx = total - pos (rax=pos)
            Emit(0xFC);
            Emit(0xF3, 0xA4);
            EmitMovRegFromMem(Rax, availSlot);
            EmitMovRegFromMem(Rcx, acc);
            EmitRegReg(0x29, Rax, Rcx);              // new total
            EmitMovMemFromReg(availSlot, Rax);
            EmitHttpClientStoreField(req, 32, availSlot);
            EmitXor32(Rax);
            EmitMovMemFromReg(acc, Rax);
            EmitHttpClientStoreField(req, 40, acc);
            MarkLocalLabel(doRecv);
            EmitStreamLoadProp(reqObj, "_sock", sockSlot);
            EmitStreamLoadProp(reqObj, "_inBuf", inBufP);
            EmitHttpClientLoadField(req, 32, availSlot);
            EmitMovRegFromMem(Rcx, sockSlot);
            EmitMovRegFromMem(Rdx, inBufP);
            EmitMovRegFromMem(Rax, availSlot);
            EmitRegReg(0x01, Rdx, Rax);              // rdx = buf + total
            EmitMovRegImm64(R8, 16384);
            EmitMovRegFromMem(Rax, availSlot);
            EmitRegReg(0x29, R8, Rax);               // r8 = 16384 - total
            EmitXor32(R9);
            Emit(0x48, 0x83, 0xEC, 0x20);
            EmitBinderCall("recv");
            Emit(0x48, 0x83, 0xC4, 0x20);
            EmitMovMemFromReg(acc, Rax);             // n park
            EmitMovRegFromMem(Rax, acc);
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0x5, recvNz);               // jne recvNz
            // rax == 0: EOF
            EmitMovRegImm64(Rax, 1);
            EmitMovMemFromReg(acc, Rax);
            EmitFsDynStore(reqObj, "_eof", acc);
            EmitJmp(advMain);
            MarkLocalLabel(recvNz);
            EmitMovRegFromMem(Rax, acc);
            EmitCmpRegImm8ForHttp(Rax, 0);
            EmitJccLocal(0xC, advErrReset);          // jl err
            Emit(0x89, 0xC0);                        // mov eax, eax (zero-extend recv count)
            EmitMovMemFromReg(acc, Rax);
            EmitHttpClientLoadField(req, 32, availSlot);
            EmitMovRegFromMem(Rax, availSlot);
            EmitMovRegFromMem(Rcx, acc);
            EmitRegReg(0x01, Rax, Rcx);
            EmitMovMemFromReg(availSlot, Rax);
            EmitHttpClientStoreField(req, 32, availSlot);
            EmitJmp(advMain);

            MarkLocalLabel(advErrReset);
            EmitHttpClientSetError(reqObj, "ECONNRESET", "socket hang up");
            EmitStreamLoadProp(reqObj, "_sock", sockSlot);
            EmitMovRegFromMem(Rax, sockSlot);
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0x4, errCloseSkip);
            EmitMovRegFromMem(Rcx, sockSlot);
            Emit(0x48, 0x83, 0xEC, 0x20);
            EmitBinderCall("closesocket");
            Emit(0x48, 0x83, 0xC4, 0x20);
            MarkLocalLabel(errCloseSkip);
            EmitXor32(Rax);
            EmitMovMemFromReg(acc, Rax);
            EmitFsDynStore(reqObj, "_sock", acc);
            EmitJmp(advDone);
            MarkLocalLabel(advErrHeaders);
            EmitHttpClientSetError(reqObj, "ERR_HTTP_HEADERS", "response headers too large");
            EmitStreamLoadProp(reqObj, "_sock", sockSlot);
            EmitMovRegFromMem(Rax, sockSlot);
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0x4, errCloseSkip);
            EmitMovRegFromMem(Rcx, sockSlot);
            Emit(0x48, 0x83, 0xEC, 0x20);
            EmitBinderCall("closesocket");
            Emit(0x48, 0x83, 0xC4, 0x20);
            EmitJmp(errCloseSkip);
            MarkLocalLabel(advDone);
        }

        private void EmitDrainEventLoop()
        {
            string loopLabel = NewLocalLabel("ev-loop");
            string ntLabel = NewLocalLabel("ev-nt");
            string ntLoopLabel = NewLocalLabel("ev-ntloop");
            string ntTailOkLabel = NewLocalLabel("ev-nt-tailok");
            string ntAfterTailLabel = NewLocalLabel("ev-nt-aftertail");
            string mtLabel = NewLocalLabel("ev-mt");
            string fireLabel = NewLocalLabel("ev-fire");
            string fireInvokeLabel = NewLocalLabel("ev-fireinvoke");
            string sleepLabel = NewLocalLabel("ev-sleep");
            string doneLabel = NewLocalLabel("ev-done");
            string timerWorkLabel = NewLocalLabel("ev-timerwork");
            string sockStepLabel = NewLocalLabel("ev-sockstep");
            int nowSlot = SlotOffset("$fsSize");
            MarkLocalLabel(loopLabel);
            EmitLeaString(Rax, 0);
            EmitMovRegFromMemDisp(Rcx, Rax, 96);   // nextTick head?
            EmitRegReg(0x85, Rcx, Rcx);
            EmitJccNotEqual(ntLabel);
            EmitLeaString(Rax, 0);
            EmitMovRegFromMemDisp(Rcx, Rax, 16);   // microtask head?
            EmitRegReg(0x85, Rcx, Rcx);
            EmitJccNotEqual(mtLabel);
            EmitLeaString(Rax, 0);
            EmitMovRegFromMemDisp(Rcx, Rax, 112);  // timer head?
            EmitRegReg(0x85, Rcx, Rcx);
            EmitJccNotEqual(timerWorkLabel);
            // No timers: sockets keep the loop alive while listening or
            // while connections await completion (TR-054).
            EmitLeaString(Rax, 0);
            EmitMovRegFromMemDisp(Rcx, Rax, 160);  // listen head?
            EmitRegReg(0x85, Rcx, Rcx);
            EmitJccNotEqual(sockStepLabel);
            EmitLeaString(Rax, 0);
            EmitMovRegFromMemDisp(Rcx, Rax, 168);  // connection head?
            EmitRegReg(0x85, Rcx, Rcx);
            EmitJccNotEqual(sockStepLabel);
            EmitLeaString(Rax, 0);
            EmitMovRegFromMemDisp(Rcx, Rax, 176);  // client head? (TR-055)
            EmitRegReg(0x85, Rcx, Rcx);
            EmitJccNotEqual(sockStepLabel);
            EmitJmp(doneLabel);
            MarkLocalLabel(timerWorkLabel);
            Emit(0x48, 0x83, 0xEC, 0x20);
            EmitBinderCall("GetTickCount64");
            Emit(0x48, 0x83, 0xC4, 0x20);
            EmitMovMemFromReg(nowSlot, Rax);
            EmitLeaString(Rax, 0);
            EmitMovRegFromMemDisp(Rcx, Rax, 112);
            EmitMovRegFromMemDisp(Rax, Rcx, 8);    // head.expiry
            EmitMovRegFromMem(Rdx, nowSlot);
            EmitRegReg(0x39, Rax, Rdx);            // cmp expiry, now
            EmitJccLocal(0x7, sleepLabel);         // ja sleep (not due yet)
            MarkLocalLabel(fireLabel);
            EmitLeaString(Rax, 0);
            EmitMovRegFromMemDisp(Rcx, Rax, 112);
            EmitMovMemFromReg(MtTaskSlot, Rcx);    // pop head timer
            EmitMovRegFromMemDisp(Rdx, Rcx, 32);
            EmitMovMemDispFromReg(112, Rax, Rdx);
            // interval? reschedule at now + period before invoking
            EmitMovRegFromMem(Rax, MtTaskSlot);
            EmitMovRegFromMemDisp(Rcx, Rax, 24);
            EmitRegReg(0x85, Rcx, Rcx);
            EmitJccEqualLocal(fireInvokeLabel);    // je invoke (one-shot)
            EmitMovRegFromMem(Rdx, nowSlot);
            EmitRegReg(0x01, Rcx, Rdx);            // rcx = period + now
            EmitMovMemDispFromReg(8, Rax, Rcx);    // task.expiry = rcx (rax = task)
            EmitTimerInsertSorted(MtTaskSlot);
            MarkLocalLabel(fireInvokeLabel);
            EmitInvokeTimerCallback();
            EmitJmp(loopLabel);
            MarkLocalLabel(sleepLabel);
            // Listening sockets (TR-054): select with the timer wait as its
            // timeout instead of sleeping through accepts.
            EmitLeaString(Rax, 0);
            EmitMovRegFromMemDisp(Rcx, Rax, 160);  // listen head?
            EmitRegReg(0x85, Rcx, Rcx);
            EmitJccNotEqual(sockStepLabel);
            EmitLeaString(Rax, 0);
            EmitMovRegFromMemDisp(Rcx, Rax, 176);  // client head? (TR-055)
            EmitRegReg(0x85, Rcx, Rcx);
            EmitJccNotEqual(sockStepLabel);
            EmitLeaString(Rax, 0);
            EmitMovRegFromMemDisp(Rcx, Rax, 112);
            EmitMovRegFromMemDisp(Rax, Rcx, 8);    // head.expiry
            EmitMovRegFromMem(Rdx, nowSlot);
            EmitRegReg(0x29, Rax, Rdx);            // sub rax, rdx (wait)
            EmitRegReg(0x89, Rcx, Rax);            // mov rcx, rax (Sleep(ms))
            Emit(0x48, 0x83, 0xEC, 0x20);
            EmitBinderCall("Sleep");
            Emit(0x48, 0x83, 0xC4, 0x20);
            EmitJmp(loopLabel);
            MarkLocalLabel(ntLabel);
            MarkLocalLabel(ntLoopLabel);
            EmitLeaString(Rax, 0);
            EmitMovRegFromMemDisp(Rcx, Rax, 96);
            EmitRegReg(0x85, Rcx, Rcx);
            EmitJccEqualLocal(loopLabel);
            EmitMovMemFromReg(MtTaskSlot, Rcx);
            EmitMovRegFromMemDisp(Rdx, Rcx, 24);   // next
            EmitLeaString(Rax, 0);
            EmitMovMemDispFromReg(96, Rax, Rdx);   // head = next
            EmitRegReg(0x85, Rdx, Rdx);
            EmitJccNotEqual(ntTailOkLabel);
            EmitMovMemDispFromReg(104, Rax, Rdx);  // tail = 0
            EmitJmp(ntAfterTailLabel);
            MarkLocalLabel(ntTailOkLabel);
            MarkLocalLabel(ntAfterTailLabel);
            EmitInvokeTimerCallback();
            EmitJmp(ntLoopLabel);
            MarkLocalLabel(mtLabel);
            EmitDrainMicrotasks();
            EmitJmp(loopLabel);
            // Socket step (TR-054): reached only via jumps from the loop
            // head / sleep branch. doneLabel (the exit) must come AFTER the
            // step code, or its no-work jump falls back into the step.
            MarkLocalLabel(sockStepLabel);
            EmitHttpEpilogueStep(loopLabel, doneLabel);
            MarkLocalLabel(doneLabel);
        }

        private void EmitCall(IrInstruction instruction)
        {
            if (instruction.Left is { Kind: IrOperandKind.FunctionReference, Name: "$nodeConsoleLog" })
            {
                EmitConsoleLog(instruction);
                return;
            }
            if (instruction.Left is { Kind: IrOperandKind.FunctionReference, Name: "$nodeConsoleError" })
            {
                EmitConsoleLog(instruction, stderr: true);
                return;
            }
            if (instruction.Left is { Kind: IrOperandKind.FunctionReference, Name: "$nodeStdoutWrite" })
            {
                EmitConsoleLog(instruction, newline: false, returnTrue: true);
                return;
            }
            if (instruction.Left is { Kind: IrOperandKind.FunctionReference, Name: "$nodeStderrWrite" })
            {
                EmitConsoleLog(instruction, stderr: true, newline: false, returnTrue: true);
                return;
            }
            if (instruction.Left is { Kind: IrOperandKind.FunctionReference, Name: { } fsTarget }
                && fsTarget.StartsWith("$nodeFs", StringComparison.Ordinal))
            {
                EmitFsCall(instruction, fsTarget);
                return;
            }
            if (instruction.Left is { Kind: IrOperandKind.FunctionReference, Name: { } pathTarget }
                && pathTarget.StartsWith("$nodePath", StringComparison.Ordinal))
            {
                EmitPathCall(instruction, pathTarget);
                return;
            }
            if (instruction.Left is { Kind: IrOperandKind.FunctionReference, Name: { } processTarget }
                && ((processTarget.StartsWith("$nodeProcess", StringComparison.Ordinal)
                        && processTarget != "$nodeProcessNextTick")
                    || processTarget.StartsWith("$nodeEnv", StringComparison.Ordinal)))
            {
                EmitProcessCall(instruction, processTarget);
                return;
            }
            if (instruction.Left is { Kind: IrOperandKind.FunctionReference, Name: "$nodeToStringString" })
            {
                if (instruction.Result is null || instruction.Arguments.Count != 1) throw Unsupported(instruction);
                EmitConvertToString(instruction.Arguments[0].Operand, SlotOffset(instruction.Result), instruction);
                return;
            }
            if (instruction.Left is { Kind: IrOperandKind.FunctionReference, Name: "$envGlobal" })
            {
                EmitEnvGlobal(instruction);
                return;
            }
            if (instruction.Left is { Kind: IrOperandKind.FunctionReference, Name: "$protoOf" })
            {
                if (instruction.Result is null || instruction.Name is null) throw Unsupported(instruction);
                EmitLoadProtoObject(instruction.Name);
                EmitMovMemFromReg(SlotOffset(instruction.Result), Rax);
                return;
            }
            if (instruction.Left is { Kind: IrOperandKind.FunctionReference, Name: "$protoSet" })
            {
                // obj.proto = baseProto (TR-040 extends): slot at (header0+3)*8.
                if (instruction.Arguments.Count != 2) throw Unsupported(instruction);
                LoadIntOperand(instruction.Arguments[0].Operand, Rax, "$protoSet");
                EmitMovRegFromMemDisp(Rcx, Rax, 0);
                Emit(0x48, 0x83, 0xC1, 0x03);            // add rcx, 3
                LoadIntOperand(instruction.Arguments[1].Operand, Rdx, "$protoSet");
                EmitMovMemIndexFromReg(Rax, Rcx, Rdx, 0);
                if (instruction.Result is not null)
                {
                    EmitXor32(Rax);
                    EmitMovMemFromReg(SlotOffset(instruction.Result), Rax);
                }
                return;
            }
            if (instruction.Left is { Kind: IrOperandKind.FunctionReference, Name: { } timerTarget }
                && timerTarget is "$nodeSetTimeout" or "$nodeSetInterval" or "$nodeClearTimeout" or "$nodeProcessNextTick")
            {
                EmitTimerCall(instruction, timerTarget);
                return;
            }
            if (instruction.Left is { Kind: IrOperandKind.FunctionReference, Name: { } bufferTarget }
                && bufferTarget.StartsWith("$nodeBuffer", StringComparison.Ordinal))
            {
                EmitBufferCall(instruction, bufferTarget);
                return;
            }
            if (instruction.Left is { Kind: IrOperandKind.FunctionReference, Name: "$nodeObjectKeys" })
            {
                EmitObjectKeys(instruction);
                return;
            }
            if (instruction.Left is { Kind: IrOperandKind.FunctionReference, Name: "$nodePlatform" })
            {
                // process.platform / os.platform() (TR-049-E): target string.
                if (instruction.Result is null) throw Unsupported(instruction);
                EmitLeaString(Rax, internStringBlob(linuxMode ? "linux" : "win32"));
                EmitMovMemFromReg(SlotOffset(instruction.Result), Rax);
                return;
            }
            if (instruction.Left is { Kind: IrOperandKind.FunctionReference, Name: "$nodeHttpCreateServer" })
            {
                EmitHttpCreateServer(instruction);
                return;
            }
            if (instruction.Left is { Kind: IrOperandKind.FunctionReference, Name: "$nodeHttpGet" or "$nodeHttpRequest" })
            {
                EmitHttpRequestCreate(instruction);
                return;
            }
            if (instruction.Left is { Kind: IrOperandKind.FunctionReference, Name: "$nodeStreamPipeStdout" })
            {
                EmitStreamPipeStd(instruction, stderr: false);
                return;
            }
            if (instruction.Left is { Kind: IrOperandKind.FunctionReference, Name: "$nodeStreamPipeStderr" })
            {
                EmitStreamPipeStd(instruction, stderr: true);
                return;
            }
            if (instruction.Left is { Kind: IrOperandKind.FunctionReference, Name: { } promiseTarget }
                && promiseTarget.StartsWith("$promise", StringComparison.Ordinal))
            {
                EmitPromiseCall(instruction, promiseTarget);
                return;
            }
            if (instruction.MethodName is not null && !instruction.IsNew)
            {
                EmitMethodCall(instruction);
                return;
            }

            IrOperand? thisOperand = instruction.IsNew && instruction.Arguments.Count > 0
                ? instruction.Arguments[0].Operand
                : null;
            EmitCallWithCallee(instruction, thisOperand);
        }

        private void EmitCallWithCallee(IrInstruction instruction, IrOperand? thisOperand)
        {
            string? directTarget = instruction.Left is { Kind: IrOperandKind.FunctionReference, Name: { } n } ? n : null;
            if (directTarget is null && instruction.Left is not { Kind: IrOperandKind.Register or IrOperandKind.Variable })
                throw Unsupported(instruction);

            if (instruction.Arguments.Any(a => a.IsSpread))
            {
                // Spread calls (residual cleanup): resolve the callee first
                // (placement clobbers rax/rcx/rdx/rsi/rdi but preserves r10 and
                // the slot-parked code pointer), then expand + place arguments.
                if (instruction.IsNew) throw Unsupported("spread arguments in a new expression", instruction);
                if (directTarget is null)
                {
                    LoadIntOperand(instruction.Left!.Value, Rax, OperationName(instruction));
                    if (instruction.CalleeIsClosure)
                    {
                        EmitMovRegFromMemDisp(R10, Rax, 24);   // env
                        EmitMovRegFromMemDisp(Rax, Rax, 16);   // code
                    }
                    else if (_slotOffsets.TryGetValue("$envSelf", out int legacyEnvOff))
                    {
                        EmitMovRegFromMem(R10, legacyEnvOff);
                    }
                    EmitMovMemFromReg(ArrTmpSlot, Rax);        // park code pointer
                }
                else if (_slotOffsets.TryGetValue("$envSelf", out int envOff))
                {
                    EmitMovRegFromMem(R10, envOff);
                }
                if (directTarget is null)
                {
                    // Identity dispatch by signature group (P1.3): placement
                    // flags follow the matched callee's parameter classes.
                    string spreadCallDone = NewLocalLabel("spread-call-done");
                    void EmitSpreadCallTail(int overallOffset, IReadOnlyList<NumType>? fullClasses, bool returnsFloat)
                    {
                        EmitSpreadPlacement(instruction, overallOffset, overallOffset, fullClasses);
                        if (overallOffset == 1) EmitXor32(Rcx); // this = undefined
                        EmitMovRegFromMem(Rax, ArrTmpSlot);
                        EmitSubRsp(544);
                        Emit(0xFF, 0xD0); // call rax
                        EmitAddRsp(544);
                        if (instruction.Result is not null)
                        {
                            int resultOffset = SlotOffset(instruction.Result);
                            if (returnsFloat) EmitMovsdMemFromXmm(resultOffset, 0);
                            else EmitMovMemFromReg(resultOffset, Rax);
                        }
                    }
                    var spreadGroups = IndirectCallGroups(methodContext: false);
                    var spreadGroupLabels = spreadGroups.Select(_ => NewLocalLabel("spread-call-sig")).ToList();
                    for (int gi = 0; gi < spreadGroups.Count; gi++)
                        EmitJumpIfCallableInGroup(spreadGroups[gi].Names, spreadGroupLabels[gi]);
                    EmitSpreadCallTail(0, null, returnsFloat: false);
                    EmitJmp(spreadCallDone);
                    for (int gi = 0; gi < spreadGroups.Count; gi++)
                    {
                        MarkLocalLabel(spreadGroupLabels[gi]);
                        var group = spreadGroups[gi];
                        EmitSpreadCallTail(group.ExpectsThis ? 1 : 0,
                            SpreadFullClasses(group.ExpectsThis, group.Classes), group.ReturnsFloat);
                        EmitJmp(spreadCallDone);
                    }
                    MarkLocalLabel(spreadCallDone);
                    return;
                }
                IReadOnlyList<NumType>? spreadParamClasses = signatureByFunction.TryGetValue(directTarget, out var directSpreadSig)
                    ? directSpreadSig.Classes
                    : null;
                bool directSpreadThis = directSpreadSig.ExpectsThisParam && !instruction.IsNew;
                EmitSpreadPlacement(instruction, overallOffset: directSpreadThis ? 1 : 0, intClassStart: directSpreadThis ? 1 : 0, spreadParamClasses);
                if (directSpreadThis) EmitXor32(Rcx); // this = undefined
                if (directTarget is null) EmitMovRegFromMem(Rax, ArrTmpSlot); // before sub (slot offsets are pre-sub)
                EmitSubRsp(544); // fixed spread frame: stack args were placed at this depth
                if (directTarget is not null && functionsByName.ContainsKey(directTarget))
                {
                    Emit(0xE8);
                    _callFixups.Add((_code.Count, directTarget));
                    EmitInt32(0);
                }
                else if (directTarget is not null && linuxMode)
                {
                    Emit(0xE8);
                    _callFixups.Add((_code.Count, "$thunk$" + directTarget));
                    EmitInt32(0);
                }
                else if (directTarget is not null && externBindings.TryGetValue(directTarget, out IntPtr externAddress))
                {
                    if (importExternCalls)
                    {
                        Emit(0xFF, 0x15);
                        ExternCallSites.Add(new ExternCallSite(directTarget, _code.Count));
                        EmitInt32(0);
                    }
                    else
                    {
                        EmitMovRegImm64(Rax, (long)externAddress);
                        Emit(0xFF, 0xD0);
                    }
                }
                else if (directTarget is not null)
                {
                    throw Unsupported(instruction);
                }
                else
                {
                    Emit(0xFF, 0xD0);                        // call rax (loaded pre-sub above)
                }
                EmitAddRsp(544);
                if (instruction.Result is not null)
                {
                    int resultOffset = SlotOffset(instruction.Result);
                    bool calleeReturnsFloat = directTarget is not null
                        && ((signatureByFunction.TryGetValue(directTarget, out var calleeSig) && calleeSig.ReturnsFloat)
                            || (functionsByName.TryGetValue(directTarget, out var calleeFunction)
                                && TypeOfRuntime(calleeFunction.ReturnType) == NumType.Float));
                    if (calleeReturnsFloat) EmitMovsdMemFromXmm(resultOffset, 0);
                    else EmitMovMemFromReg(resultOffset, Rax);
                }
                return;
            }

            if (directTarget is null && !instruction.IsNew)
            {
                // Resolve-first identity dispatch (P1.2): resolve the callee
                // before loading arguments, then branch to a tail planned
                // with the matched signature group's parameter classes.
                // Unknown callees fall back to the dual-load offset-0 tail.
                LoadIntOperand(instruction.Left!.Value, Rax, OperationName(instruction));
                if (instruction.CalleeIsClosure)
                {
                    EmitMovRegFromMemDisp(R10, Rax, 24);   // env
                    EmitMovRegFromMemDisp(Rax, Rax, 16);   // code
                }
                else if (_slotOffsets.TryGetValue("$envSelf", out int legacyEnvOff2))
                {
                    EmitMovRegFromMem(R10, legacyEnvOff2);
                }
                EmitMovMemFromReg(ArrTmpSlot, Rax);
                string indirectDoneLabel = NewLocalLabel("call-indirect-done");
                void EmitPlainIndirectTail(int overallOffset, IReadOnlyList<NumType>? classes, bool dual, bool returnsFloat)
                {
                    if (overallOffset == 1) EmitXor32(Rcx); // this = undefined
                    var tailPlans = classes is null
                        ? PlanArguments(instruction, overallOffset, overallOffset)
                        : PlanArgumentsWithClasses(instruction, overallOffset, overallOffset, classes);
                    if (dual) LoadRegisterArgumentsDual(instruction, tailPlans, overallOffset);
                    else LoadRegisterArguments(instruction, tailPlans);
                    int tailSubAmount = CallFrameSubAmount(tailPlans);
                    EmitStackArguments(instruction, tailPlans, tailSubAmount);
                    EmitMovRegFromMem(Rax, ArrTmpSlot);
                    EmitSubRsp(tailSubAmount);
                    Emit(0xFF, 0xD0); // call rax
                    EmitAddRsp(tailSubAmount);
                    if (instruction.Result is not null)
                    {
                        int resultOffset = SlotOffset(instruction.Result);
                        if (returnsFloat) EmitMovsdMemFromXmm(resultOffset, 0);
                        else EmitMovMemFromReg(resultOffset, Rax);
                    }
                }
                var groups = IndirectCallGroups(methodContext: false);
                var groupLabels = groups.Select(_ => NewLocalLabel("call-sig")).ToList();
                for (int gi = 0; gi < groups.Count; gi++)
                    EmitJumpIfCallableInGroup(groups[gi].Names, groupLabels[gi]);
                EmitPlainIndirectTail(0, null, dual: true, returnsFloat: false);
                EmitJmp(indirectDoneLabel);
                for (int gi = 0; gi < groups.Count; gi++)
                {
                    MarkLocalLabel(groupLabels[gi]);
                    var group = groups[gi];
                    EmitPlainIndirectTail(group.ExpectsThis ? 1 : 0, group.Classes, dual: false, group.ReturnsFloat);
                    EmitJmp(indirectDoneLabel);
                }
                MarkLocalLabel(indirectDoneLabel);
                return;
            }

            // Direct calls to $this-first functions (methods reached by name,
            // plain functions with implicit $this operands from P1.4) pass an
            // undefined receiver at overall offset 1 unless this is a `new`
            // (whose Arguments[0] already carries the allocated this).
            bool directExpectsThis = directTarget is not null && !instruction.IsNew
                && signatureByFunction.TryGetValue(directTarget, out var directSig2)
                && directSig2.ExpectsThisParam;
            var plans = directTarget is not null && signatureByFunction.TryGetValue(directTarget, out var directSig3)
                ? PlanArgumentsWithClasses(instruction,
                    overallOffset: directExpectsThis ? 1 : 0,
                    intClassStart: directExpectsThis ? 1 : 0,
                    directExpectsThis ? directSig3.Classes.Skip(1).ToArray() : directSig3.Classes)
                : PlanArguments(instruction, overallOffset: 0, intClassStart: 0);
            if (directExpectsThis) EmitXor32(Rcx); // this = undefined
            if (directTarget is null)
                LoadRegisterArgumentsDual(instruction, plans, overallOffset: 0);
            else
                LoadRegisterArguments(instruction, plans);
            int subAmount = CallFrameSubAmount(plans);
            EmitStackArguments(instruction, plans, subAmount);

            // Indirect callees are closure objects {code(+16), env(+24)} (TR-036):
            // load env into r10 and code into rax BEFORE the final sub (slot
            // offsets are relative to the pre-shadow rsp). Direct callees get the
            // caller's current environment in r10.
            if (directTarget is null)
            {
                LoadIntOperand(instruction.Left!.Value, Rax, OperationName(instruction));
                if (instruction.CalleeIsClosure)
                {
                    if (instruction.IsNew)
                    {
                        // Constructor objects {code(+16), proto(+24), env(+32),
                        // tag(+40)=1} (returned/stored classes): link
                        // this.proto and call with the defining env.
                        string notCtorLabel = NewLocalLabel("new-not-ctor");
                        string readyLabel = NewLocalLabel("new-ready");
                        EmitMovRegFromMemDisp(R11, Rax, 0);
                        EmitMovRegImm64(R10, 4);
                        EmitRegReg(0x39, R11, R10);
                        EmitJccLocal(0x5, notCtorLabel); // jne notCtor (header0 != 4)
                        EmitMovRegFromMemDisp(R11, Rax, 8);
                        EmitRegReg(0x39, R11, R10);
                        EmitJccLocal(0x5, notCtorLabel); // jne notCtor (header8 != 4)
                        EmitMovRegFromMemDisp(R11, Rax, 40);
                        EmitMovRegImm64(R10, 1);
                        EmitRegReg(0x39, R11, R10);
                        EmitJccLocal(0x5, notCtorLabel); // jne notCtor (tag != 1)
                        EmitMovRegFromMemDisp(Rsi, Rax, 24);  // proto
                        EmitMovRegFromMemDisp(R10, Rax, 32);  // env
                        EmitMovRegFromMemDisp(R11, Rcx, 0);   // this header0 (rcx = this)
                        Emit(0x49, 0x83, 0xC3, 0x03);          // add r11, 3
                        EmitMovMemIndexFromReg(Rcx, R11, Rsi, 0); // this.proto slot = proto
                        EmitMovRegFromMemDisp(Rax, Rax, 16);  // code
                        EmitJmp(readyLabel);
                        MarkLocalLabel(notCtorLabel);
                        EmitMovRegFromMemDisp(R10, Rax, 24);   // env
                        EmitMovRegFromMemDisp(Rax, Rax, 16);   // code
                        MarkLocalLabel(readyLabel);
                    }
                    else
                    {
                        EmitMovRegFromMemDisp(R10, Rax, 24);   // env
                        EmitMovRegFromMemDisp(Rax, Rax, 16);   // code
                    }
                }
                else if (_slotOffsets.TryGetValue("$envSelf", out int legacyEnvOff))
                {
                    EmitMovRegFromMem(R10, legacyEnvOff);
                }
            }
            else if (_slotOffsets.TryGetValue("$envSelf", out int envOff))
            {
                EmitMovRegFromMem(R10, envOff);
            }

            EmitSubRsp(subAmount); // shadow space + stack arguments (TR-020)
            if (directTarget is not null && functionsByName.ContainsKey(directTarget))
            {
                Emit(0xE8);                   // call rel32
                _callFixups.Add((_code.Count, directTarget));
                EmitInt32(0);
            }
            else if (directTarget is not null && linuxMode)
            {
                Emit(0xE8);                   // call rel32 (Linux syscall thunk, TR-049)
                _callFixups.Add((_code.Count, "$thunk$" + directTarget));
                EmitInt32(0);
            }
            else if (directTarget is not null && externBindings.TryGetValue(directTarget, out IntPtr externAddress))
            {
                if (importExternCalls)
                {
                    Emit(0xFF, 0x15);             // call qword ptr [rip + disp32] (PE import, TR-016)
                    ExternCallSites.Add(new ExternCallSite(directTarget, _code.Count));
                    EmitInt32(0);
                }
                else
                {
                    EmitMovRegImm64(Rax, (long)externAddress);
                    Emit(0xFF, 0xD0);             // call rax (bound SDK extern, TR-015)
                }
            }
            else if (directTarget is not null)
            {
                throw Unsupported(instruction); // unreachable: Compile resolves externs up front
            }
            else
            {
                Emit(0xFF, 0xD0);                 // call rax (indirect function value, TR-018)
            }
            EmitAddRsp(subAmount);

            if (instruction.Result is not null)
            {
                int resultOffset = SlotOffset(instruction.Result);
                if (instruction.IsNew && thisOperand is not null)
                {
                    LoadIntOperand(thisOperand.Value, Rax, OperationName(instruction));
                    EmitMovMemFromReg(resultOffset, Rax);
                }
                else
                {
                    bool calleeReturnsFloat = directTarget is not null
                        && ((signatureByFunction.TryGetValue(directTarget, out var calleeSig) && calleeSig.ReturnsFloat)
                            || (functionsByName.TryGetValue(directTarget, out var calleeFunction)
                                && TypeOfRuntime(calleeFunction.ReturnType) == NumType.Float));
                    if (calleeReturnsFloat) EmitMovsdMemFromXmm(resultOffset, 0);
                    else EmitMovMemFromReg(resultOffset, Rax);
                }
            }
        }

        // ---------- string methods (TR-038) ----------

        private int StrArgSlot => SlotOffset("$strArg");
        private int StrNumSlot => SlotOffset("$strNum");
        private int StrNum2Slot => SlotOffset("$strNum2");
        private int StrSearchLenSlot => SlotOffset("$strSearchLen");
        private int StrReplSlot => SlotOffset("$strRepl");

        // ---------- array library (TR-039) ----------
        /// <summary>Elements covered by an array's reserve-commit arena; beyond
        /// this, growth falls back to reallocating (pointer changes).</summary>
        private const int ArrayReserveElems = 65536;

        private int ArrObjSlot => SlotOffset("$arrObj");
        private int ArrIdxSlot => SlotOffset("$arrIdx");
        private int ArrAccSlot => SlotOffset("$arrAcc");
        private int ArrResSlot => SlotOffset("$arrRes");
        private int ArrElemSlot => SlotOffset("$arrElem");
        private int ArrTmpSlot => SlotOffset("$arrTmp");
        private int ArrTmp2Slot => SlotOffset("$arrTmp2");
        private int ArrNewSlot => SlotOffset("$arrNew");
        private int ArrLenSlot => SlotOffset("$arrLen");
        private int ArrGrowCapSlot => SlotOffset("$arrGrowCap");
        private int ArrGrowLenSlot => SlotOffset("$arrGrowLen");

        private void EmitLoadNumberAsInt64(IrOperand operand, string operation)
        {
            if (IsFloatOperand(operand))
            {
                LoadFloatOperand(operand, 0, operation);
                Emit(0xF2, 0x48, 0x0F, 0x2C, ModRm(3, 0, Rax)); // cvttsd2si rax, xmm0
            }
            else
            {
                LoadIntOperand(operand, Rax, operation);
            }
        }

        private void EmitStoreCharWord(int srcReg, int baseReg, int indexReg)
        {
            Emit(0x66, Rex(w: false, r: srcReg >= 8, x: indexReg >= 8, b: baseReg >= 8), 0x89, ModRm(2, srcReg, 4),
                (byte)((1 << 6) | ((indexReg & 7) << 3) | (baseReg & 7)));
            EmitInt32(16);
        }

        private void EmitStringSetup(IrOperand obj, string operation)
        {
            LoadIntOperand(obj, Rax, operation);
            EmitMovMemFromReg(SlotOffset("$pathSeg"), Rax);
            EmitMovRegFromMemDisp(Rcx, Rax, 0);
            EmitMovMemFromReg(SlotOffset("$pathSegLen"), Rcx);
        }

        private void EmitAdvancePathDst()
        {
            EmitMovRegFromMem(Rax, SlotOffset("$pathDst"));
            EmitMovRegFromMem(Rcx, SlotOffset("$pathEff"));
            EmitRegReg(0x01, Rcx, Rcx);
            EmitRegReg(0x01, Rax, Rcx);
            EmitMovMemFromReg(SlotOffset("$pathDst"), Rax);
        }

        private void EmitArgNumberToSlot(IrInstruction instruction, int argIndex, int destSlot)
        {
            if (instruction.Arguments.Count > argIndex)
                EmitLoadNumberAsInt64(instruction.Arguments[argIndex].Operand, OperationName(instruction));
            else
                EmitXor32(Rax);
            EmitMovMemFromReg(destSlot, Rax);
        }

        /// <summary>Normalize a slice bound from rawSlot into destSlot (slice wraps
        /// negatives from the end; substring clamps negatives to 0).</summary>
        private void EmitNormalizeBound(int rawSlot, int destSlot, bool substringMode)
        {
            string posLabel = NewLocalLabel("str-bound-pos");
            string storeLabel = NewLocalLabel("str-bound-store");
            EmitMovRegFromMem(Rax, rawSlot);
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0xD, posLabel);             // jge pos
            if (substringMode)
            {
                EmitXor32(Rax);
                EmitJmp(storeLabel);
            }
            EmitMovRegFromMem(Rcx, SlotOffset("$pathSegLen"));
            EmitRegReg(0x01, Rax, Rcx);              // rax = len + raw
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0xD, storeLabel);           // jge store
            EmitXor32(Rax);
            EmitJmp(storeLabel);
            MarkLocalLabel(posLabel);
            EmitMovRegFromMem(Rcx, SlotOffset("$pathSegLen"));
            EmitRegReg(0x39, Rax, Rcx);              // cmp rax, rcx
            EmitJccLocal(0x6, storeLabel);           // jbe store (<= len)
            EmitMovRegFromMem(Rax, SlotOffset("$pathSegLen"));
            MarkLocalLabel(storeLabel);
            EmitMovMemFromReg(destSlot, Rax);
        }

        /// <summary>Search $strArg in $pathSeg starting at $strNum; result position
        /// (or -1) lands in $strNum2. Inner index uses $strJ so callers' chunk
        /// state ($pathStart) survives the search.</summary>
        private void EmitStringIndexOfSearch()
        {
            string loopPos = NewLocalLabel("str-search-pos");
            string innerLoop = NewLocalLabel("str-search-inner");
            string nextPos = NewLocalLabel("str-search-next");
            string found = NewLocalLabel("str-search-found");
            string notFound = NewLocalLabel("str-search-notfound");
            string done = NewLocalLabel("str-search-done");
            string fromOk = NewLocalLabel("str-search-from-ok");
            int segSlot = SlotOffset("$pathSeg");
            int lenSlot = SlotOffset("$pathSegLen");
            int jSlot = SlotOffset("$strJ");

            EmitMovRegFromMem(Rax, StrArgSlot);
            EmitMovRegFromMemDisp(Rcx, Rax, 0);
            EmitMovMemFromReg(StrSearchLenSlot, Rcx);
            // clamp from to >= 0
            EmitMovRegFromMem(Rax, StrNumSlot);
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0xD, fromOk);                 // jge fromOk
            EmitXor32(Rax);
            EmitMovMemFromReg(StrNumSlot, Rax);
            MarkLocalLabel(fromOk);

            MarkLocalLabel(loopPos);
            EmitMovRegFromMem(Rax, StrNumSlot);        // pos
            EmitMovMemFromReg(SlotOffset("$pathIdx"), Rax);
            EmitMovRegFromMem(Rcx, lenSlot);
            EmitMovRegFromMem(Rdx, StrSearchLenSlot);
            EmitRegReg(0x29, Rcx, Rdx);                // maxPos = len - searchLen
            EmitRegReg(0x39, Rax, Rcx);                // cmp pos, maxPos
            EmitJccLocal(0x7, notFound);               // ja notFound
            EmitXor32(Rax);
            EmitMovMemFromReg(jSlot, Rax);             // j = 0
            MarkLocalLabel(innerLoop);
            EmitMovRegFromMem(Rax, jSlot);
            EmitMovRegFromMem(Rcx, StrSearchLenSlot);
            EmitRegReg(0x39, Rax, Rcx);
            EmitJccLocal(0x3, found);                  // jae found (j == searchLen)
            EmitMovRegFromMem(Rax, segSlot);
            EmitMovRegFromMem(Rcx, SlotOffset("$pathIdx"));
            EmitMovRegFromMem(Rdx, jSlot);
            EmitRegReg(0x01, Rcx, Rdx);                // rcx = pos + j
            EmitLoadCharWord(Rdx, Rax, Rcx);           // dx = seg[pos+j]
            EmitMovRegFromMem(Rax, StrArgSlot);
            EmitMovRegFromMem(Rcx, jSlot);
            EmitLoadCharWord(R8, Rax, Rcx);            // r8w = search[j]
            Emit(0x66, Rex(w: false, b: true), 0x39, ModRm(3, Rdx, R8)); // cmp dx, r8w
            EmitJccLocal(0x5, nextPos);                // jne nextPos
            EmitIncSlot("$strJ");
            EmitJmp(innerLoop);
            MarkLocalLabel(nextPos);
            EmitIncSlot("$pathIdx");
            EmitMovRegFromMem(Rax, SlotOffset("$pathIdx"));
            EmitMovMemFromReg(StrNumSlot, Rax);
            EmitJmp(loopPos);
            MarkLocalLabel(found);
            EmitMovRegFromMem(Rax, SlotOffset("$pathIdx"));
            EmitMovMemFromReg(StrNum2Slot, Rax);
            EmitJmp(done);
            MarkLocalLabel(notFound);
            EmitMovRegImm64(Rax, -1);
            EmitMovMemFromReg(StrNum2Slot, Rax);
            MarkLocalLabel(done);
        }

        /// <summary>Emit trim-char tests on remapped dx: jumps to yesLabel when dx
        /// is a trim character, falls through otherwise.</summary>
        private void EmitJumpIfTrimChar(string yesLabel)
        {
            foreach (int code in new[] { 0x20, 0x09, 0x0A, 0x0B, 0x0C, 0x0D })
            {
                Emit(0x66, 0x83, 0xFA, (byte)code);      // cmp dx, imm8
                EmitJccLocal(0x4, yesLabel);             // je yes
            }
            Emit(0x66, 0x81, 0xFA, 0xA0, 0x00);          // cmp dx, 0x00A0
            EmitJccLocal(0x4, yesLabel);
            Emit(0x66, 0x81, 0xFA, 0xFF, 0xFE);          // cmp dx, 0xFEFF
            EmitJccLocal(0x4, yesLabel);
        }

        /// <summary>Splat-call argument expansion (residual cleanup): expand all
        /// arguments (spread sources read as arrays/strings at runtime) into the
        /// $spread scratch, then place them MS x64-style â€” overall positions 0..3
        /// by int/float class into registers, the rest to stack slots. Values are
        /// int64-class qwords; per-slot float flags (from statically float-typed
        /// non-spread args) route those values to xmm registers. Caller owns the
        /// shadow-space sub/call. At most 64 expanded arguments are placed.</summary>
        private void EmitSpreadPlacement(IrInstruction instruction, int overallOffset, int intClassStart, IReadOnlyList<NumType>? paramClasses = null)
        {
            string op = OperationName(instruction);
            const int spreadMax = 64;
            int bufOff = SlotOffset("$spread0");
            int flagOff = SlotOffset("$spreadF0");
            int countSlot = SlotOffset("$spreadCount");
            int idxSlot = SlotOffset("$spreadIdx");
            int posSlot = SlotOffset("$spreadPos");
            int intClsSlot = SlotOffset("$spreadIntCls");
            int floatClsSlot = SlotOffset("$spreadFloatCls");

            EmitXor32(Rax);
            EmitMovMemFromReg(countSlot, Rax);
            EmitMovMemFromReg(idxSlot, Rax);

            int constPos = 0;
            bool seenSpread = false;
            foreach (IrArgument argument in instruction.Arguments)
            {
                if (!argument.IsSpread)
                {
                    IrOperand value = argument.Operand;
                    // Known float parameter at a compile-time position
                    // converts int operands (P1.3); after a spread the
                    // position is runtime-only and inference stands.
                    bool wantFloat = paramClasses is not null && !seenSpread
                        && overallOffset + constPos < paramClasses.Count
                        && paramClasses[overallOffset + constPos] == NumType.Float;
                    EmitMovRegFromMem(Rcx, idxSlot);
                    EmitLeaRegRspDisp(Rax, bufOff);
                    if (wantFloat || IsFloatOperand(value))
                    {
                        LoadFloatConverted(value, 0, op);
                        EmitMovsdMemIndexFromXmm(Rax, Rcx, 0, 0);
                        EmitMovRegImm64(Rdx, 1);
                    }
                    else
                    {
                        LoadIntOperand(value, Rdx, op);
                        EmitMovMemIndexFromReg(Rax, Rcx, Rdx, 0);
                        EmitXor32(Rdx);
                    }
                    EmitMovRegFromMem(Rcx, idxSlot);
                    EmitLeaRegRspDisp(Rax, flagOff);
                    EmitMovMemIndexFromReg(Rax, Rcx, Rdx, 0);
                    EmitIncSlot("$spreadIdx");
                    EmitIncSlot("$spreadCount");
                    constPos++;
                }
                else
                {
                    seenSpread = true;
                    IrOperand source = argument.Operand;
                    string loopLabel = NewLocalLabel("spread-call-loop");
                    string doneLabel = NewLocalLabel("spread-call-done");
                    string skipLenLabel = NewLocalLabel("spread-call-skiplen");
                    LoadIntOperand(source, Rax, op);
                    EmitMovMemFromReg(SlotOffset("$pathSeg"), Rax);
                    EmitXor32(Rax);
                    EmitMovMemFromReg(SlotOffset("$pathSegLen"), Rax);
                    EmitMovRegFromMem(Rax, SlotOffset("$pathSeg"));
                    EmitRegReg(0x85, Rax, Rax);
                    EmitJccLocal(0x4, skipLenLabel);     // je skip (null source)
                    EmitMovRegImm64(Rcx, 0x10000);
                    EmitRegReg(0x39, Rax, Rcx);
                    EmitJccLocal(0x2, skipLenLabel);     // jb skip (small int source)
                    EmitMovRegFromMemDisp(Rax, Rax, 0);
                    EmitMovMemFromReg(SlotOffset("$pathSegLen"), Rax);
                    MarkLocalLabel(skipLenLabel);
                    EmitXor32(Rax);
                    EmitMovMemFromReg(SlotOffset("$strJ"), Rax);
                    MarkLocalLabel(loopLabel);
                    EmitMovRegFromMem(Rax, SlotOffset("$strJ"));
                    EmitMovRegFromMem(Rcx, SlotOffset("$pathSegLen"));
                    EmitRegReg(0x39, Rax, Rcx);
                    EmitJccLocal(0x3, doneLabel);        // jae done (j >= len)
                    EmitMovRegFromMem(Rax, idxSlot);
                    EmitMovRegImm64(Rcx, spreadMax);
                    EmitRegReg(0x39, Rax, Rcx);
                    EmitJccLocal(0x3, doneLabel);        // jae done (scratch full)
                    EmitMovRegFromMem(Rax, SlotOffset("$pathSeg"));
                    EmitMovRegFromMem(Rcx, SlotOffset("$strJ"));
                    if (IsStringOperand(source))
                    {
                        EmitMovzxRegFromIndex(Rax, Rax, Rcx, 16);
                        EmitMovMemFromReg(ArrResSlot, Rax);
                        EmitAllocRaw(1, 2, 32);
                        EmitMovRegFromMem(Rcx, ArrResSlot);
                        EmitXor32(Rdx);
                        EmitStoreCharWord(Rcx, Rax, Rdx);
                        EmitRegReg(0x89, Rdx, Rax);      // mov rdx, rax (char string value)
                    }
                    else
                    {
                        EmitMovRegFromIndex(Rax, Rax, Rcx, 16);
                        EmitRegReg(0x89, Rdx, Rax);      // mov rdx, rax (value)
                    }
                    // Float flag first (runtime index vs float positions),
                    // then convert the element to double bits before storing
                    // so placement never reinterprets int bits (P1.3).
                    EmitXor32(11);
                    if (paramClasses is not null)
                    {
                        for (int p = overallOffset; p < paramClasses.Count; p++)
                        {
                            if (paramClasses[p] != NumType.Float) continue;
                            string floatNextLabel = NewLocalLabel("spread-elem-float-next");
                            EmitMovRegFromMem(Rax, idxSlot);
                            Emit(0x48, 0x83, 0xF8, (byte)(p - overallOffset)); // cmp rax, pos
                            EmitJccLocal(0x5, floatNextLabel); // jne next
                            EmitMovRegImm64(11, 1);
                            MarkLocalLabel(floatNextLabel);
                        }
                    }
                    // Convert only when elements are known ints: genuine
                    // double elements already carry double bits (P1.3).
                    // Heterogeneous literals convert per-index (P3.15).
                    AllocLayout? sourceLayoutForConv = OperandLayout(source);
                    bool convertElements = !IsStringOperand(source) && sourceLayoutForConv is not null
                        && ((sourceLayoutForConv.ElementType == NumType.Int && !sourceLayoutForConv.ElementTypeMixed)
                            || sourceLayoutForConv.ElementTypesByIndex.Count > 0);
                    if (convertElements)
                    {
                        string noConvLabel = NewLocalLabel("spread-elem-noconv");
                        EmitRegReg(0x85, 11, 11);
                        EmitJccLocal(0x4, noConvLabel); // je noconv (int element)
                        if (sourceLayoutForConv!.ElementTypesByIndex is { Count: > 0 } byIdx)
                        {
                            foreach ((int floatIdx, NumType elemT) in byIdx)
                            {
                                if (elemT != NumType.Float) continue;
                                EmitMovRegFromMem(Rax, idxSlot);
                                Emit(0x48, 0x83, 0xF8, (byte)floatIdx); // cmp rax, idx
                                EmitJccLocal(0x4, noConvLabel); // je noconv (known float element)
                            }
                        }
                        Emit(0xF2, 0x48, 0x0F, 0x2A, ModRm(3, 0, Rdx)); // cvtsi2sd xmm0, rdx
                        Emit(0x66, 0x48, 0x0F, 0x7E, ModRm(3, 0, Rdx)); // movq rdx, xmm0
                        MarkLocalLabel(noConvLabel);
                    }
                    EmitMovRegFromMem(Rcx, idxSlot);
                    EmitLeaRegRspDisp(Rax, bufOff);
                    EmitMovMemIndexFromReg(Rax, Rcx, Rdx, 0);
                    EmitMovRegFromMem(Rcx, idxSlot);
                    EmitLeaRegRspDisp(Rax, flagOff);
                    EmitMovMemIndexFromReg(Rax, Rcx, 11, 0);
                    EmitIncSlot("$spreadIdx");
                    EmitIncSlot("$spreadCount");
                    EmitIncSlot("$strJ");
                    EmitJmp(loopLabel);
                    MarkLocalLabel(doneLabel);
                }
            }

            // Placement walk: rsi = value cursor, rdi = flag cursor.
            EmitMovRegImm64(Rax, overallOffset);
            EmitMovMemFromReg(posSlot, Rax);
            EmitMovRegImm64(Rax, intClassStart);
            EmitMovMemFromReg(intClsSlot, Rax);
            EmitXor32(Rax);
            EmitMovMemFromReg(floatClsSlot, Rax);
            EmitMovMemFromReg(idxSlot, Rax);
            EmitLeaRegRspDisp(Rsi, bufOff);
            EmitLeaRegRspDisp(Rdi, flagOff);
            string placeLoopLabel = NewLocalLabel("spread-place-loop");
            string placeDoneLabel = NewLocalLabel("spread-place-done");
            string stackPathLabel = NewLocalLabel("spread-place-stack");
            string advanceLabel = NewLocalLabel("spread-place-advance");
            MarkLocalLabel(placeLoopLabel);
            EmitMovRegFromMem(Rax, idxSlot);
            EmitMovRegFromMem(11, countSlot);            // r11 temp (rcx holds arg0)
            EmitRegReg(0x39, Rax, 11);
            EmitJccLocal(0x3, placeDoneLabel);           // jae done (idx >= count)
            EmitMovRegFromMem(Rax, posSlot);
            Emit(0x48, 0x83, 0xF8, 0x04);                // cmp rax, 4
            EmitJccLocal(0x3, stackPathLabel);           // jae stack (overall >= 4)
            EmitMovRegFromMemDisp(Rax, Rdi, 0);          // float flag
            EmitRegReg(0x85, Rax, Rax);
            string floatPathLabel = NewLocalLabel("spread-place-float");
            EmitJccLocal(0x5, floatPathLabel);           // jne float
            // int dispatch on intCls
            EmitMovRegFromMem(Rax, intClsSlot);
            int[] intRegs = [Rcx, Rdx, R8, R9];
            for (int c = 0; c < 4; c++)
            {
                string setLabel = NewLocalLabel($"spread-place-int{c}");
                string nextLabel = NewLocalLabel($"spread-place-int{c}-next");
                Emit(0x48, 0x83, 0xF8, (byte)c);         // cmp rax, c
                EmitJccLocal(0x4, setLabel);             // je set
                EmitJmp(nextLabel);
                MarkLocalLabel(setLabel);
                EmitMovRegFromMemDisp(intRegs[c], Rsi, 0);
                EmitIncSlot("$spreadIntCls");
                EmitJmp(advanceLabel);
                MarkLocalLabel(nextLabel);
            }
            EmitJmp(stackPathLabel);                     // intCls exhausted â†’ stack
            MarkLocalLabel(floatPathLabel);
            EmitMovRegFromMem(Rax, floatClsSlot);
            for (int c = 0; c < 4; c++)
            {
                string setLabel = NewLocalLabel($"spread-place-flt{c}");
                string nextLabel = NewLocalLabel($"spread-place-flt{c}-next");
                Emit(0x48, 0x83, 0xF8, (byte)c);         // cmp rax, c
                EmitJccLocal(0x4, setLabel);             // je set
                EmitJmp(nextLabel);
                MarkLocalLabel(setLabel);
                Emit(0xF2, 0x0F, 0x10, ModRm(0, c, Rsi)); // movsd xmmC, [rsi]
                EmitIncSlot("$spreadFloatCls");
                EmitJmp(advanceLabel);
                MarkLocalLabel(nextLabel);
            }
            EmitJmp(stackPathLabel);                     // floatCls exhausted â†’ stack
            MarkLocalLabel(stackPathLabel);
            EmitMovRegFromMemDisp(Rax, Rsi, 0);          // value bits
            EmitMovRegFromMem(11, posSlot);              // r11 = pos (before sub: slots are rsp-relative)
            Emit(0x49, 0x83, 0xEB, 0x04);                // sub r11, 4
            EmitSubRsp(544);
            Emit(0x4A, 0x89, 0x84, 0xDC);                // mov [rsp+r11*8], rax (SIB scale8, idx=r11)
            EmitInt32(32);
            EmitAddRsp(544);
            MarkLocalLabel(advanceLabel);
            Emit(0x48, 0x83, 0xC6, 0x08);                // add rsi, 8
            Emit(0x48, 0x83, 0xC7, 0x08);                // add rdi, 8
            EmitIncSlot("$spreadIdx");
            EmitIncSlot("$spreadPos");
            EmitJmp(placeLoopLabel);
            MarkLocalLabel(placeDoneLabel);
        }

        /// <summary>Array library, dynamic length and callbacks (TR-039).</summary>
        private void EmitArrayMethodCall(IrInstruction instruction, IrOperand objOperand)
        {
            string method = instruction.MethodName!;
            string op = OperationName(instruction);
            int resultOffset = instruction.Result is not null ? SlotOffset(instruction.Result) : -1;
            LoadIntOperand(objOperand, Rax, op);
            EmitMovMemFromReg(ArrObjSlot, Rax);
            EmitMovRegFromMemDisp(Rcx, Rax, 0);
            EmitMovMemFromReg(ArrLenSlot, Rcx);
            switch (method)
            {
                case "push": EmitArrayPush(instruction, objOperand, resultOffset); break;
                case "pop": EmitArrayPop(instruction, resultOffset); break;
                case "shift": EmitArrayShift(instruction, resultOffset); break;
                case "unshift": EmitArrayUnshift(instruction, objOperand, resultOffset); break;
                case "includes": EmitArraySearch(instruction, resultOffset, indexOfMode: false); break;
                case "indexOf": EmitArraySearch(instruction, resultOffset, indexOfMode: true); break;
                case "join": EmitArrayJoin(instruction, resultOffset); break;
                case "slice": EmitArraySlice(instruction, resultOffset); break;
                case "concat": EmitArrayConcat(instruction, objOperand, resultOffset); break;
                case "fill": EmitArrayFill(instruction, resultOffset); break;
                case "reverse": EmitArrayReverse(instruction, resultOffset); break;
                case "map":
                case "filter":
                case "forEach":
                case "find":
                case "some":
                case "every":
                    EmitArrayCallbackMethod(instruction, resultOffset);
                    break;
                case "reduce": EmitArrayReduce(instruction, resultOffset); break;
                default: throw Unsupported($"Array method '{method}'", instruction);
            }
        }

        /// <summary>Grow the array in $arrObj so capacity >= $arrTmp2 (required
        /// length), doubling capacity and copying live elements; write the new
        /// pointer back to the receiver operand slot when it is addressable.</summary>
        private void EmitGrowArrayIfNeeded(IrOperand arrOperand)
        {
            string doneLabel = NewLocalLabel("arr-grow-done");
            string growLabel = NewLocalLabel("arr-grow-loop");
            string haveCapLabel = NewLocalLabel("arr-grow-havecap");
            string set16Label = NewLocalLabel("arr-grow-16");
            string absCapLabel = NewLocalLabel("arr-grow-abscap");
            string reallocLabel = NewLocalLabel("arr-grow-realloc");
            // Absolute capacity (header[8] is negated on reserve-backed arrays).
            EmitMovRegFromMem(Rax, ArrObjSlot);
            EmitMovRegFromMemDisp(Rax, Rax, 8);          // raw capacity
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0x9, absCapLabel);              // jns absCap (exact alloc)
            Emit(0x48, 0xF7, 0xD8);                      // neg rax
            MarkLocalLabel(absCapLabel);
            EmitMovMemFromReg(ArrGrowCapSlot, Rax);      // absCap parked
            EmitMovRegFromMem(Rcx, ArrTmp2Slot);         // required
            EmitRegReg(0x39, Rax, Rcx);                  // cmp absCap, required
            EmitJccLocal(0x3, doneLabel);                // jae done (fits)
            // Reserved arrays grow in place by committing more pages.
            EmitMovRegFromMem(Rax, ArrObjSlot);
            EmitMovRegFromMemDisp(Rax, Rax, 8);          // raw capacity again
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0xD, reallocLabel);             // jge realloc (exact alloc)
            EmitMovRegFromMem(Rax, ArrTmp2Slot);         // required
            EmitMovRegImm64(Rcx, ArrayReserveElems);
            EmitRegReg(0x39, Rax, Rcx);                  // cmp required, reserve
            EmitJccLocal(0x7, reallocLabel);             // ja realloc (beyond reserve)
            EmitMovRegFromMem(Rdx, ArrTmp2Slot);
            Emit(0x48, 0xC1, 0xE2, 0x03);                // shl rdx, 3
            Emit(0x48, 0x83, 0xC2, 0x10);                // add rdx, 16
            Emit(0x48, 0x81, 0xC2); EmitInt32(4095);     // add rdx, 4095
            Emit(0x48, 0x81, 0xE2); EmitInt32(-4096);    // and rdx, -4096
            EmitMovRegFromMem(Rcx, ArrObjSlot);
            Emit(0x41, 0xB8); EmitInt32(0x1000);         // MEM_COMMIT
            Emit(0x41, 0xB9); EmitInt32(0x04);           // PAGE_READWRITE
            EmitCallVirtualAllocRaw();
            EmitMovRegFromMem(Rax, ArrObjSlot);
            EmitMovRegFromMem(Rcx, ArrTmp2Slot);
            Emit(0x48, 0xF7, 0xD9);                      // neg rcx
            EmitMovMemDispFromReg(8, Rax, Rcx);          // header[8] = -required
            EmitJmp(doneLabel);
            MarkLocalLabel(reallocLabel);
            EmitMovRegFromMem(Rax, ArrGrowCapSlot);      // rax = absCap
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0x5, growLabel);                // jne growLoop (cap > 0)
            EmitJmp(set16Label);
            MarkLocalLabel(growLabel);
            EmitMovRegFromMem(Rcx, ArrTmp2Slot);
            EmitRegReg(0x39, Rax, Rcx);                  // cmp newCap, required
            EmitJccLocal(0x3, haveCapLabel);             // jae haveCap
            Emit(0x48, 0x01, 0xC0);                      // add rax, rax
            EmitJmp(growLabel);
            MarkLocalLabel(set16Label);
            EmitMovRegImm64(Rax, 16);
            EmitJmp(growLabel);
            MarkLocalLabel(haveCapLabel);
            EmitMovMemFromReg(ArrGrowCapSlot, Rax);      // newCap
            EmitMovRegFromMem(Rdx, ArrGrowCapSlot);
            Emit(0x48, 0xC1, 0xE2, 0x03);                // shl rdx, 3
            Emit(0x48, 0x83, 0xC2, 0x10);                // add rdx, 16
            EmitXor32(Rcx);
            Emit(0x41, 0xB8); EmitInt32(0x3000);
            Emit(0x41, 0xB9); EmitInt32(0x40);
            EmitCallVirtualAllocRaw();
            EmitMovMemFromReg(ArrNewSlot, Rax);
            EmitMovRegFromMem(Rax, ArrObjSlot);
            EmitMovRegFromMemDisp(Rcx, Rax, 0);          // len
            EmitMovMemFromReg(ArrGrowLenSlot, Rcx);
            Emit(0x48, 0xC1, 0xE1, 0x03);                // shl rcx, 3 (bytes)
            EmitMovRegFromMem(Rsi, ArrObjSlot);
            Emit(0x48, 0x83, 0xC6, 0x10);                // add rsi, 16
            EmitMovRegFromMem(Rdi, ArrNewSlot);
            Emit(0x48, 0x83, 0xC7, 0x10);                // add rdi, 16
            Emit(0xF3, 0xA4);                            // rep movsb
            EmitMovRegFromMem(Rax, ArrNewSlot);
            EmitMovRegFromMem(Rcx, ArrGrowLenSlot);
            EmitMovMemDispFromReg(0, Rax, Rcx);          // [new] = len
            EmitMovRegFromMem(Rcx, ArrGrowCapSlot);
            EmitMovMemDispFromReg(8, Rax, Rcx);          // [new+8] = newCap
            EmitMovMemFromReg(ArrObjSlot, Rax);
            if (arrOperand is { Kind: IrOperandKind.Register or IrOperandKind.Variable } && arrOperand.Name is { } arrName)
            {
                EmitMovMemFromReg(SlotOf(arrOperand), Rax);
                // Receiver loaded from a variable: later loads read the variable
                // slot (or env cell), so publish the grown pointer there too.
                if (arrOperand.Kind == IrOperandKind.Register
                    && _regVarSources.TryGetValue(arrName, out string? sourceSlot))
                    EmitMovMemFromReg(SlotOffset(sourceSlot), Rax);
                if (arrOperand.Kind == IrOperandKind.Register
                    && _regCellSources.TryGetValue(arrName, out string? cellField)
                    && EnvFieldIndex(cellField) >= 0
                    && _slotOffsets.TryGetValue("$envSelf", out int cellEnvOff))
                {
                    EmitMovRegFromMem(Rcx, cellEnvOff);
                    EmitMovRegFromMemDisp(Rcx, Rcx, 16 + EnvFieldIndex(cellField) * 8); // cell
                    EmitMovMemDispFromReg(16, Rcx, Rax);     // cell.value = new block
                }
            }
            MarkLocalLabel(doneLabel);
        }

        /// <summary>Allocate a zero-length array with capacity max(16, slot value); rax = pointer.</summary>
        private void EmitAllocArrayWithCapacity(int capValueSlot)
        {
            string capOkLabel = NewLocalLabel("arr-cap-ok");
            EmitMovRegFromMem(Rcx, capValueSlot);
            EmitMovRegImm64(Rdx, 16);
            EmitRegReg(0x39, Rcx, Rdx);                  // cmp cap, 16
            EmitJccLocal(0x3, capOkLabel);               // jae ok
            EmitMovRegImm64(Rcx, 16);
            MarkLocalLabel(capOkLabel);
            EmitMovMemFromReg(ArrGrowCapSlot, Rcx);
            // Reserve-backed when the clamped capacity fits the arena (see EmitAllocate).
            string exactLabel = NewLocalLabel("arr-cap-exact");
            string reserveDoneLabel = NewLocalLabel("arr-cap-reservedone");
            EmitMovRegImm64(Rax, ArrayReserveElems);
            EmitRegReg(0x39, Rcx, Rax);                  // cmp cap, reserveElems
            EmitJccLocal(0x7, exactLabel);               // ja exact (cap > reserve)
            EmitXor32(Rcx);
            EmitMovRegImm64(Rdx, 16 + ArrayReserveElems * 8);
            Emit(0x41, 0xB8); EmitInt32(0x2000);         // MEM_RESERVE
            Emit(0x41, 0xB9); EmitInt32(0x01);           // PAGE_NOACCESS
            EmitCallVirtualAllocRaw();
            EmitMovMemFromReg(ArrNewSlot, Rax);          // park base (ArrObjSlot holds the receiver)
            EmitMovRegFromMem(Rdx, ArrGrowCapSlot);
            Emit(0x48, 0xC1, 0xE2, 0x03);                // shl rdx, 3
            Emit(0x48, 0x83, 0xC2, 0x10);                // add rdx, 16
            Emit(0x48, 0x81, 0xC2); EmitInt32(4095);
            Emit(0x48, 0x81, 0xE2); EmitInt32(-4096);
            EmitMovRegFromMem(Rcx, ArrNewSlot);
            Emit(0x41, 0xB8); EmitInt32(0x1000);         // MEM_COMMIT
            Emit(0x41, 0xB9); EmitInt32(0x04);           // PAGE_READWRITE
            EmitCallVirtualAllocRaw();
            EmitMovRegFromMem(Rax, ArrNewSlot);
            EmitXor32(Rcx);
            EmitMovMemDispFromReg(0, Rax, Rcx);          // length = 0
            EmitMovRegFromMem(Rcx, ArrGrowCapSlot);
            Emit(0x48, 0xF7, 0xD9);                      // neg rcx
            EmitMovMemDispFromReg(8, Rax, Rcx);          // capacity (negated = reserved)
            EmitJmp(reserveDoneLabel);
            MarkLocalLabel(exactLabel);
            EmitMovRegFromMem(Rcx, ArrGrowCapSlot);
            Emit(0x48, 0xC1, 0xE1, 0x03);                // shl rcx, 3
            Emit(0x48, 0x83, 0xC1, 0x10);                // add rcx, 16
            EmitRegReg(0x89, Rdx, Rcx);                  // mov rdx, rcx (size)
            EmitXor32(Rcx);
            Emit(0x41, 0xB8); EmitInt32(0x3000);
            Emit(0x41, 0xB9); EmitInt32(0x40);
            EmitCallVirtualAllocRaw();
            EmitXor32(Rcx);
            EmitMovMemDispFromReg(0, Rax, Rcx);          // length = 0
            EmitMovRegFromMem(Rcx, ArrGrowCapSlot);
            EmitMovMemDispFromReg(8, Rax, Rcx);          // capacity
            MarkLocalLabel(reserveDoneLabel);
        }

        private void EmitArrayPush(IrInstruction instruction, IrOperand objOperand, int resultOffset)
        {
            string op = OperationName(instruction);
            // Value bits are parked in $arrRes across the grow; PushOne appends.
            void PushOne()
            {
                EmitMovRegFromMem(Rax, ArrObjSlot);
                EmitMovRegFromMemDisp(Rax, Rax, 0);
                Emit(0x48, 0xFF, 0xC0);                  // inc rax (required = len+1)
                EmitMovMemFromReg(ArrTmp2Slot, Rax);
                EmitGrowArrayIfNeeded(objOperand);
                EmitMovRegFromMem(Rax, ArrObjSlot);
                EmitMovRegFromMemDisp(Rcx, Rax, 0);      // rcx = len (index)
                EmitMovRegFromMem(Rdx, ArrResSlot);
                EmitMovMemIndexFromReg(Rax, Rcx, Rdx, 16);
                Emit(0x48, 0xFF, 0xC1);                  // inc rcx (new length)
                EmitMovMemDispFromReg(0, Rax, Rcx);
            }
            foreach (IrArgument argument in instruction.Arguments)
            {
                if (!argument.IsSpread)
                {
                    IrOperand value = argument.Operand;
                    if (IsFloatOperand(value))
                    {
                        LoadFloatOperand(value, 1, op);
                        EmitMovsdMemFromXmm(ArrResSlot, 1);
                    }
                    else
                    {
                        LoadIntOperand(value, Rax, op);
                        EmitMovMemFromReg(ArrResSlot, Rax);
                    }
                    PushOne();
                }
                else
                {
                    // Spread source: push each element / character in order.
                    IrOperand source = argument.Operand;
                    string loopLabel = NewLocalLabel("arr-push-spread-loop");
                    string doneLabel = NewLocalLabel("arr-push-spread-done");
                    string skipLenLabel = NewLocalLabel("arr-push-spread-skiplen");
                    LoadIntOperand(source, Rax, op);
                    EmitMovMemFromReg(SlotOffset("$pathSeg"), Rax);
                    EmitXor32(Rax);
                    EmitMovMemFromReg(SlotOffset("$pathSegLen"), Rax);
                    EmitMovRegFromMem(Rax, SlotOffset("$pathSeg"));
                    EmitJumpIfNotHeapShaped(skipLenLabel);
                    EmitMovRegFromMemDisp(Rax, Rax, 0);
                    EmitMovMemFromReg(SlotOffset("$pathSegLen"), Rax);
                    MarkLocalLabel(skipLenLabel);
                    EmitXor32(Rax);
                    EmitMovMemFromReg(SlotOffset("$strJ"), Rax);
                    MarkLocalLabel(loopLabel);
                    EmitMovRegFromMem(Rax, SlotOffset("$strJ"));
                    EmitMovRegFromMem(Rcx, SlotOffset("$pathSegLen"));
                    EmitRegReg(0x39, Rax, Rcx);
                    EmitJccLocal(0x3, doneLabel);        // jae done
                    EmitMovRegFromMem(Rax, SlotOffset("$pathSeg"));
                    EmitMovRegFromMem(Rcx, SlotOffset("$strJ"));
                    if (IsStringOperand(source))
                    {
                        EmitMovzxRegFromIndex(Rax, Rax, Rcx, 16);
                        EmitMovMemFromReg(SlotOffset("$strNum"), Rax); // char code
                        EmitAllocRaw(1, 2, 32);
                        EmitMovRegFromMem(Rcx, SlotOffset("$strNum"));
                        EmitXor32(Rdx);
                        EmitStoreCharWord(Rcx, Rax, Rdx);
                    }
                    else
                    {
                        EmitMovRegFromIndex(Rax, Rax, Rcx, 16);
                    }
                    EmitMovMemFromReg(ArrResSlot, Rax);
                    PushOne();
                    EmitIncSlot("$strJ");
                    EmitJmp(loopLabel);
                    MarkLocalLabel(doneLabel);
                }
            }
            if (resultOffset >= 0)
            {
                EmitMovRegFromMem(Rax, ArrObjSlot);
                EmitMovRegFromMemDisp(Rax, Rax, 0);
                EmitMovMemFromReg(resultOffset, Rax);
            }
        }

        private void EmitArrayPop(IrInstruction instruction, int resultOffset)
        {
            string zeroLabel = NewLocalLabel("arr-pop-zero");
            string doneLabel = NewLocalLabel("arr-pop-done");
            EmitMovRegFromMem(Rax, ArrObjSlot);
            EmitMovRegFromMemDisp(Rcx, Rax, 0);
            EmitRegReg(0x85, Rcx, Rcx);
            EmitJccLocal(0x4, zeroLabel);                // je zero (empty)
            Emit(0x48, 0xFF, 0xC9);                      // dec rcx
            EmitMovMemDispFromReg(0, Rax, Rcx);
            EmitMovRegFromIndex(Rdx, Rax, Rcx, 16);
            if (resultOffset >= 0) EmitMovMemFromReg(resultOffset, Rdx);
            EmitJmp(doneLabel);
            MarkLocalLabel(zeroLabel);
            if (resultOffset >= 0)
            {
                EmitXor32(Rax);
                EmitMovMemFromReg(resultOffset, Rax);
            }
            MarkLocalLabel(doneLabel);
        }

        private void EmitArrayShift(IrInstruction instruction, int resultOffset)
        {
            string zeroLabel = NewLocalLabel("arr-shift-zero");
            string doneLabel = NewLocalLabel("arr-shift-done");
            EmitMovRegFromMem(Rcx, ArrLenSlot);
            EmitRegReg(0x85, Rcx, Rcx);
            EmitJccLocal(0x4, zeroLabel);                // je zero (empty)
            EmitMovRegFromMem(Rax, ArrObjSlot);
            EmitMovRegFromMemDisp(Rdx, Rax, 16);         // first element
            if (resultOffset >= 0) EmitMovMemFromReg(resultOffset, Rdx);
            EmitMovRegFromMem(Rcx, ArrLenSlot);
            Emit(0x48, 0xFF, 0xC9);                      // dec rcx
            Emit(0x48, 0xC1, 0xE1, 0x03);                // shl rcx, 3 (bytes)
            EmitMovRegFromMem(Rsi, ArrObjSlot);
            Emit(0x48, 0x83, 0xC6, 0x18);                // add rsi, 24 (src = elem 1)
            EmitMovRegFromMem(Rdi, ArrObjSlot);
            Emit(0x48, 0x83, 0xC7, 0x10);                // add rdi, 16 (dst = elem 0)
            Emit(0xF3, 0xA4);                            // rep movsb (forward, dst < src)
            EmitMovRegFromMem(Rax, ArrObjSlot);
            EmitMovRegFromMem(Rcx, ArrLenSlot);
            Emit(0x48, 0xFF, 0xC9);                      // dec rcx
            EmitMovMemDispFromReg(0, Rax, Rcx);
            EmitJmp(doneLabel);
            MarkLocalLabel(zeroLabel);
            if (resultOffset >= 0)
            {
                EmitXor32(Rax);
                EmitMovMemFromReg(resultOffset, Rax);
            }
            MarkLocalLabel(doneLabel);
        }

        private void EmitArrayUnshift(IrInstruction instruction, IrOperand objOperand, int resultOffset)
        {
            string op = OperationName(instruction);
            string skipMoveLabel = NewLocalLabel("arr-unshift-skipmove");
            string doneLabel = NewLocalLabel("arr-unshift-done");
            // Total inserted count (runtime when spreads are present) in $arrTmp.
            EmitMovRegImm64(Rax, instruction.Arguments.Count(a => !a.IsSpread));
            EmitMovMemFromReg(ArrTmpSlot, Rax);
            foreach (IrArgument argument in instruction.Arguments.Where(a => a.IsSpread))
            {
                string skipLenLabel = NewLocalLabel("arr-unshift-skiplen");
                LoadIntOperand(argument.Operand, Rax, op);
                EmitJumpIfNotHeapShaped(skipLenLabel);
                EmitMovRegFromMemDisp(Rax, Rax, 0);      // src length
                EmitMovRegFromMem(Rdx, ArrTmpSlot);
                EmitRegReg(0x01, Rdx, Rax);              // total += srcLen (rdx = total+len)
                EmitMovMemFromReg(ArrTmpSlot, Rdx);
                MarkLocalLabel(skipLenLabel);
            }
            EmitMovRegFromMem(Rax, ArrLenSlot);
            EmitMovRegFromMem(Rdx, ArrTmpSlot);
            EmitRegReg(0x01, Rax, Rdx);                  // len + total
            EmitMovMemFromReg(ArrTmp2Slot, Rax);         // required
            EmitGrowArrayIfNeeded(objOperand);
            EmitMovRegFromMem(Rcx, ArrTmpSlot);
            EmitRegReg(0x85, Rcx, Rcx);
            EmitJccLocal(0x4, skipMoveLabel);            // je skip (nothing inserted)
            EmitMovRegFromMem(Rcx, ArrLenSlot);
            EmitRegReg(0x85, Rcx, Rcx);
            EmitJccLocal(0x4, skipMoveLabel);            // je skip (empty: nothing to move)
            Emit(0xFD);                                  // std (backward copy)
            EmitMovRegFromMem(Rsi, ArrObjSlot);
            EmitMovRegFromMem(Rcx, ArrLenSlot);
            Emit(0x48, 0xFF, 0xC9);                      // dec rcx
            Emit(0x48, 0xC1, 0xE1, 0x03);                // shl rcx, 3
            EmitRegReg(0x01, Rsi, Rcx);
            Emit(0x48, 0x83, 0xC6, 0x10);                // add rsi, 16
            EmitMovRegFromMem(Rdi, ArrObjSlot);
            EmitMovRegFromMem(Rcx, ArrLenSlot);
            EmitMovRegFromMem(Rdx, ArrTmpSlot);
            EmitRegReg(0x01, Rcx, Rdx);                  // len + total
            Emit(0x48, 0xFF, 0xC9);                      // dec rcx
            Emit(0x48, 0xC1, 0xE1, 0x03);                // shl rcx, 3
            EmitRegReg(0x01, Rdi, Rcx);
            Emit(0x48, 0x83, 0xC7, 0x10);                // add rdi, 16
            EmitMovRegFromMem(Rcx, ArrLenSlot);
            Emit(0x48, 0xC1, 0xE1, 0x03);                // shl rcx, 3 (bytes)
            Emit(0xF3, 0xA4);                            // rep movsb
            Emit(0xFC);                                  // cld (restore ABI direction flag)
            MarkLocalLabel(skipMoveLabel);
            // Store inserted values at cursor $arrIdx, in argument order.
            EmitXor32(Rax);
            EmitMovMemFromReg(ArrIdxSlot, Rax);
            void StoreAtCursor()
            {
                EmitMovRegFromMem(Rax, ArrObjSlot);
                EmitMovRegFromMem(Rcx, ArrIdxSlot);
                EmitMovRegFromMem(Rdx, ArrResSlot);
                EmitMovMemIndexFromReg(Rax, Rcx, Rdx, 16);
                EmitIncSlot("$arrIdx");
            }
            foreach (IrArgument argument in instruction.Arguments)
            {
                if (!argument.IsSpread)
                {
                    IrOperand value = argument.Operand;
                    if (IsFloatOperand(value))
                    {
                        LoadFloatOperand(value, 1, op);
                        EmitMovsdMemFromXmm(ArrResSlot, 1);
                    }
                    else
                    {
                        LoadIntOperand(value, Rax, op);
                        EmitMovMemFromReg(ArrResSlot, Rax);
                    }
                    StoreAtCursor();
                }
                else
                {
                    IrOperand source = argument.Operand;
                    string loopLabel = NewLocalLabel("arr-unshift-spread-loop");
                    string loopDoneLabel = NewLocalLabel("arr-unshift-spread-done");
                    string skipLenLabel = NewLocalLabel("arr-unshift-spread-skiplen");
                    LoadIntOperand(source, Rax, op);
                    EmitMovMemFromReg(SlotOffset("$pathSeg"), Rax);
                    EmitXor32(Rax);
                    EmitMovMemFromReg(SlotOffset("$pathSegLen"), Rax);
                    EmitMovRegFromMem(Rax, SlotOffset("$pathSeg"));
                    EmitJumpIfNotHeapShaped(skipLenLabel);
                    EmitMovRegFromMemDisp(Rax, Rax, 0);
                    EmitMovMemFromReg(SlotOffset("$pathSegLen"), Rax);
                    MarkLocalLabel(skipLenLabel);
                    EmitXor32(Rax);
                    EmitMovMemFromReg(SlotOffset("$strJ"), Rax);
                    MarkLocalLabel(loopLabel);
                    EmitMovRegFromMem(Rax, SlotOffset("$strJ"));
                    EmitMovRegFromMem(Rcx, SlotOffset("$pathSegLen"));
                    EmitRegReg(0x39, Rax, Rcx);
                    EmitJccLocal(0x3, loopDoneLabel);    // jae done
                    EmitMovRegFromMem(Rax, SlotOffset("$pathSeg"));
                    EmitMovRegFromMem(Rcx, SlotOffset("$strJ"));
                    if (IsStringOperand(source))
                    {
                        EmitMovzxRegFromIndex(Rax, Rax, Rcx, 16);
                        EmitMovMemFromReg(SlotOffset("$strNum"), Rax);
                        EmitAllocRaw(1, 2, 32);
                        EmitMovRegFromMem(Rcx, SlotOffset("$strNum"));
                        EmitXor32(Rdx);
                        EmitStoreCharWord(Rcx, Rax, Rdx);
                    }
                    else
                    {
                        EmitMovRegFromIndex(Rax, Rax, Rcx, 16);
                    }
                    EmitMovMemFromReg(ArrResSlot, Rax);
                    StoreAtCursor();
                    EmitIncSlot("$strJ");
                    EmitJmp(loopLabel);
                    MarkLocalLabel(loopDoneLabel);
                }
            }
            EmitMovRegFromMem(Rax, ArrObjSlot);
            EmitMovRegFromMem(Rcx, ArrLenSlot);
            EmitMovRegFromMem(Rdx, ArrTmpSlot);
            EmitRegReg(0x01, Rcx, Rdx);                  // new length = len + total
            EmitMovMemDispFromReg(0, Rax, Rcx);
            if (resultOffset >= 0) EmitMovMemFromReg(resultOffset, Rcx);
            EmitJmp(doneLabel);
            MarkLocalLabel(doneLabel);
        }

        /// <summary>Normalize a slice/fill bound from rawSlot into destSlot:
        /// negative wraps from the end, clamped to [0, length].</summary>
        private void EmitArrayNormBound(int rawSlot, int destSlot)
        {
            string nonNegLabel = NewLocalLabel("arr-bound-nonneg");
            string storeLabel = NewLocalLabel("arr-bound-store");
            EmitMovRegFromMem(Rax, rawSlot);
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0xD, nonNegLabel);              // jge nonNeg
            EmitMovRegFromMem(Rcx, ArrLenSlot);
            EmitRegReg(0x01, Rax, Rcx);                  // len + raw
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0xD, storeLabel);               // jge store
            EmitXor32(Rax);
            EmitJmp(storeLabel);
            MarkLocalLabel(nonNegLabel);
            EmitMovRegFromMem(Rcx, ArrLenSlot);
            EmitRegReg(0x39, Rax, Rcx);                  // cmp raw, len
            EmitJccLocal(0x6, storeLabel);               // jbe store
            EmitRegReg(0x89, Rax, Rcx);                  // mov rax, rcx (len)
            MarkLocalLabel(storeLabel);
            EmitMovMemFromReg(destSlot, Rax);
        }

        private void EmitArraySlice(IrInstruction instruction, int resultOffset)
        {
            string op = OperationName(instruction);
            if (instruction.Arguments.Count == 0)
            {
                EmitXor32(Rax);
                EmitMovMemFromReg(ArrTmpSlot, Rax);      // start raw = 0
            }
            else EmitLoadNumberAsInt64(instruction.Arguments[0].Operand, op);
            if (instruction.Arguments.Count > 0) EmitMovMemFromReg(ArrTmpSlot, Rax);
            if (instruction.Arguments.Count > 1)
            {
                EmitLoadNumberAsInt64(instruction.Arguments[1].Operand, op);
                EmitMovMemFromReg(ArrTmp2Slot, Rax);
            }
            else
            {
                EmitMovRegFromMem(Rax, ArrLenSlot);
                EmitMovMemFromReg(ArrTmp2Slot, Rax);     // end raw = length
            }
            EmitArrayNormBound(ArrTmpSlot, ArrIdxSlot);  // start
            EmitArrayNormBound(ArrTmp2Slot, ArrAccSlot); // end
            // count = max(0, end-start) â†’ $arrTmp
            EmitMovRegFromMem(Rax, ArrAccSlot);
            EmitMovRegFromMem(Rcx, ArrIdxSlot);
            EmitRegReg(0x29, Rax, Rcx);                  // end - start
            string countOkLabel = NewLocalLabel("arr-slice-countok");
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0xD, countOkLabel);             // jge countOk
            EmitXor32(Rax);
            MarkLocalLabel(countOkLabel);
            EmitMovMemFromReg(ArrTmpSlot, Rax);          // count
            EmitAllocArrayWithCapacity(ArrTmpSlot);
            EmitMovMemFromReg(ArrNewSlot, Rax);
            if (resultOffset >= 0) EmitMovMemFromReg(resultOffset, Rax);
            EmitMovRegFromMem(Rcx, ArrTmpSlot);
            EmitMovMemDispFromReg(0, Rax, Rcx);          // length = count
            EmitXor32(Rax);
            EmitMovMemFromReg(SlotOffset("$strJ"), Rax); // dst index
            string loopLabel = NewLocalLabel("arr-slice-loop");
            string doneLabel = NewLocalLabel("arr-slice-done");
            MarkLocalLabel(loopLabel);
            EmitMovRegFromMem(Rax, ArrIdxSlot);
            EmitMovRegFromMem(Rcx, ArrAccSlot);
            EmitRegReg(0x39, Rax, Rcx);
            EmitJccLocal(0x3, doneLabel);                // jae done
            EmitMovRegFromMem(Rax, ArrObjSlot);
            EmitMovRegFromMem(Rcx, ArrIdxSlot);
            EmitMovRegFromIndex(Rax, Rax, Rcx, 16);
            EmitMovMemFromReg(ArrElemSlot, Rax);
            EmitMovRegFromMem(Rax, ArrNewSlot);
            EmitMovRegFromMem(Rcx, SlotOffset("$strJ"));
            EmitMovRegFromMem(Rdx, ArrElemSlot);
            EmitMovMemIndexFromReg(Rax, Rcx, Rdx, 16);
            EmitIncSlot("$arrIdx");
            EmitIncSlot("$strJ");
            EmitJmp(loopLabel);
            MarkLocalLabel(doneLabel);
        }

        private void EmitArrayFill(IrInstruction instruction, int resultOffset)
        {
            string op = OperationName(instruction);
            if (instruction.Arguments.Count < 1) throw Unsupported(instruction);
            IrOperand value = instruction.Arguments[0].Operand;
            if (IsFloatOperand(value))
            {
                LoadFloatOperand(value, 1, op);
                EmitMovsdMemFromXmm(ArrResSlot, 1);
            }
            else
            {
                LoadIntOperand(value, Rax, op);
                EmitMovMemFromReg(ArrResSlot, Rax);
            }
            if (instruction.Arguments.Count > 1)
            {
                EmitLoadNumberAsInt64(instruction.Arguments[1].Operand, op);
                EmitMovMemFromReg(ArrTmpSlot, Rax);
            }
            else
            {
                EmitXor32(Rax);
                EmitMovMemFromReg(ArrTmpSlot, Rax);
            }
            if (instruction.Arguments.Count > 2)
            {
                EmitLoadNumberAsInt64(instruction.Arguments[2].Operand, op);
                EmitMovMemFromReg(ArrTmp2Slot, Rax);
            }
            else
            {
                EmitMovRegFromMem(Rax, ArrLenSlot);
                EmitMovMemFromReg(ArrTmp2Slot, Rax);
            }
            EmitArrayNormBound(ArrTmpSlot, ArrIdxSlot);
            EmitArrayNormBound(ArrTmp2Slot, ArrAccSlot);
            string loopLabel = NewLocalLabel("arr-fill-loop");
            string doneLabel = NewLocalLabel("arr-fill-done");
            MarkLocalLabel(loopLabel);
            EmitMovRegFromMem(Rax, ArrIdxSlot);
            EmitMovRegFromMem(Rcx, ArrAccSlot);
            EmitRegReg(0x39, Rax, Rcx);
            EmitJccLocal(0x3, doneLabel);                // jae done
            EmitMovRegFromMem(Rax, ArrObjSlot);
            EmitMovRegFromMem(Rcx, ArrIdxSlot);
            EmitMovRegFromMem(Rdx, ArrResSlot);
            EmitMovMemIndexFromReg(Rax, Rcx, Rdx, 16);
            EmitIncSlot("$arrIdx");
            EmitJmp(loopLabel);
            MarkLocalLabel(doneLabel);
            if (resultOffset >= 0)
            {
                EmitMovRegFromMem(Rax, ArrObjSlot);
                EmitMovMemFromReg(resultOffset, Rax);    // fill returns the array
            }
        }

        private void EmitArrayReverse(IrInstruction instruction, int resultOffset)
        {
            string loopLabel = NewLocalLabel("arr-reverse-loop");
            string doneLabel = NewLocalLabel("arr-reverse-done");
            EmitMovRegFromMem(Rax, ArrLenSlot);
            EmitMovRegImm64(Rcx, 2);
            EmitRegReg(0x39, Rax, Rcx);
            EmitJccLocal(0x2, doneLabel);                // jb done (len < 2)
            EmitXor32(Rax);
            EmitMovMemFromReg(ArrIdxSlot, Rax);          // i = 0
            EmitMovRegFromMem(Rax, ArrLenSlot);
            Emit(0x48, 0xFF, 0xC8);                      // dec rax
            EmitMovMemFromReg(ArrAccSlot, Rax);          // j = len-1
            MarkLocalLabel(loopLabel);
            EmitMovRegFromMem(Rax, ArrIdxSlot);
            EmitMovRegFromMem(Rcx, ArrAccSlot);
            EmitRegReg(0x39, Rax, Rcx);
            EmitJccLocal(0x3, doneLabel);                // jae done (i >= j)
            EmitMovRegFromMem(Rax, ArrObjSlot);
            EmitMovRegFromMem(Rcx, ArrIdxSlot);
            EmitMovRegFromIndex(Rax, Rax, Rcx, 16);
            EmitMovMemFromReg(ArrElemSlot, Rax);         // a
            EmitMovRegFromMem(Rax, ArrObjSlot);
            EmitMovRegFromMem(Rcx, ArrAccSlot);
            EmitMovRegFromIndex(Rax, Rax, Rcx, 16);
            EmitMovMemFromReg(ArrResSlot, Rax);          // b
            EmitMovRegFromMem(Rax, ArrObjSlot);
            EmitMovRegFromMem(Rcx, ArrIdxSlot);
            EmitMovRegFromMem(Rdx, ArrResSlot);
            EmitMovMemIndexFromReg(Rax, Rcx, Rdx, 16);   // arr[i] = b
            EmitMovRegFromMem(Rax, ArrObjSlot);
            EmitMovRegFromMem(Rcx, ArrAccSlot);
            EmitMovRegFromMem(Rdx, ArrElemSlot);
            EmitMovMemIndexFromReg(Rax, Rcx, Rdx, 16);   // arr[j] = a
            EmitIncSlot("$arrIdx");
            EmitDecSlot("$arrAcc");
            EmitJmp(loopLabel);
            MarkLocalLabel(doneLabel);
            if (resultOffset >= 0)
            {
                EmitMovRegFromMem(Rax, ArrObjSlot);
                EmitMovMemFromReg(resultOffset, Rax);    // reverse returns the array
            }
        }

        private void EmitArrayConcat(IrInstruction instruction, IrOperand objOperand, int resultOffset)
        {
            string op = OperationName(instruction);
            // Total length in $arrTmp2 (runtime for unknown-layout arguments).
            // Static array/string arguments are counted with runtime guards too.
            EmitMovRegFromMem(Rax, ArrLenSlot);
            EmitMovMemFromReg(ArrTmp2Slot, Rax);
            foreach (IrArgument argument in instruction.Arguments)
            {
                IrOperand arg = argument.Operand;
                string nextLabel = NewLocalLabel("arr-concat-count-next");
                if (IsStringOperand(arg))
                {
                    EmitMovRegFromMem(Rax, ArrTmp2Slot);
                    Emit(0x48, 0xFF, 0xC0);
                    EmitMovMemFromReg(ArrTmp2Slot, Rax);
                }
                else if (OperandLayout(arg) is { IsArray: true })
                {
                    string skipLabel = NewLocalLabel("arr-concat-count-skip");
                    LoadIntOperand(arg, Rax, op);
                    EmitJumpIfNotHeapShaped(skipLabel);
                    EmitMovRegFromMemDisp(Rax, Rax, 0);
                    EmitMovRegFromMem(Rdx, ArrTmp2Slot);
                    EmitRegReg(0x01, Rdx, Rax);
                    EmitMovMemFromReg(ArrTmp2Slot, Rdx);
                    MarkLocalLabel(skipLabel);
                }
                else
                {
                    // Unknown layout: string-shaped counts 1, heap-shaped its length.
                    string notStringLabel = NewLocalLabel("arr-concat-notstring");
                    string plusOneLabel = NewLocalLabel("arr-concat-plusone");
                    LoadIntOperand(arg, Rax, op);
                    EmitJumpIfNotStringShaped(notStringLabel);
                    EmitMovRegFromMem(Rax, ArrTmp2Slot);
                    Emit(0x48, 0xFF, 0xC0);
                    EmitMovMemFromReg(ArrTmp2Slot, Rax);
                    EmitJmp(nextLabel);
                    MarkLocalLabel(notStringLabel);
                    LoadIntOperand(arg, Rax, op);
                    EmitJumpIfNotHeapShaped(plusOneLabel);
                    EmitMovRegFromMemDisp(Rax, Rax, 0);
                    EmitMovRegFromMem(Rdx, ArrTmp2Slot);
                    EmitRegReg(0x01, Rdx, Rax);
                    EmitMovMemFromReg(ArrTmp2Slot, Rdx);
                    EmitJmp(nextLabel);
                    MarkLocalLabel(plusOneLabel);
                    EmitMovRegFromMem(Rax, ArrTmp2Slot);
                    Emit(0x48, 0xFF, 0xC0);
                    EmitMovMemFromReg(ArrTmp2Slot, Rax);
                    MarkLocalLabel(nextLabel);
                }
            }
            EmitAllocArrayWithCapacity(ArrTmp2Slot);
            EmitMovMemFromReg(ArrNewSlot, Rax);
            if (resultOffset >= 0) EmitMovMemFromReg(resultOffset, Rax);
            EmitMovRegFromMem(Rcx, ArrTmp2Slot);
            EmitMovMemDispFromReg(0, Rax, Rcx);          // length = total
            EmitXor32(Rax);
            EmitMovMemFromReg(ArrIdxSlot, Rax);          // write cursor
            void StoreAtCursor()
            {
                EmitMovRegFromMem(Rax, ArrNewSlot);
                EmitMovRegFromMem(Rcx, ArrIdxSlot);
                EmitMovRegFromMem(Rdx, ArrElemSlot);
                EmitMovMemIndexFromReg(Rax, Rcx, Rdx, 16);
                EmitIncSlot("$arrIdx");
            }
            void CopyElementsFrom(int srcSlot, int lenSlot)
            {
                string loopLabel = NewLocalLabel("arr-concat-copy-loop");
                string doneLabel = NewLocalLabel("arr-concat-copy-done");
                EmitXor32(Rax);
                EmitMovMemFromReg(SlotOffset("$strJ"), Rax);
                MarkLocalLabel(loopLabel);
                EmitMovRegFromMem(Rax, SlotOffset("$strJ"));
                EmitMovRegFromMem(Rcx, lenSlot);
                EmitRegReg(0x39, Rax, Rcx);
                EmitJccLocal(0x3, doneLabel);
                EmitMovRegFromMem(Rax, srcSlot);
                EmitMovRegFromMem(Rcx, SlotOffset("$strJ"));
                EmitMovRegFromIndex(Rax, Rax, Rcx, 16);
                EmitMovMemFromReg(ArrElemSlot, Rax);
                StoreAtCursor();
                EmitIncSlot("$strJ");
                EmitJmp(loopLabel);
                MarkLocalLabel(doneLabel);
            }
            // Receiver elements first.
            {
                string loopLabel = NewLocalLabel("arr-concat-self-loop");
                string doneLabel = NewLocalLabel("arr-concat-self-done");
                EmitXor32(Rax);
                EmitMovMemFromReg(SlotOffset("$strJ"), Rax);
                MarkLocalLabel(loopLabel);
                EmitMovRegFromMem(Rax, SlotOffset("$strJ"));
                EmitMovRegFromMem(Rcx, ArrLenSlot);
                EmitRegReg(0x39, Rax, Rcx);
                EmitJccLocal(0x3, doneLabel);
                EmitMovRegFromMem(Rax, ArrObjSlot);
                EmitMovRegFromMem(Rcx, SlotOffset("$strJ"));
                EmitMovRegFromIndex(Rax, Rax, Rcx, 16);
                EmitMovMemFromReg(ArrElemSlot, Rax);
                StoreAtCursor();
                EmitIncSlot("$strJ");
                EmitJmp(loopLabel);
                MarkLocalLabel(doneLabel);
            }
            foreach (IrArgument argument in instruction.Arguments)
            {
                IrOperand arg = argument.Operand;
                if (IsStringOperand(arg))
                {
                    LoadIntOperand(arg, Rax, op);
                    EmitMovMemFromReg(ArrElemSlot, Rax);
                    StoreAtCursor();
                }
                else if (OperandLayout(arg) is { IsArray: true })
                {
                    string skipLabel = NewLocalLabel("arr-concat-skip");
                    string lenOkLabel = NewLocalLabel("arr-concat-lenok");
                    LoadIntOperand(arg, Rax, op);
                    EmitMovMemFromReg(SlotOffset("$pathSeg"), Rax);
                    EmitXor32(Rax);
                    EmitMovMemFromReg(SlotOffset("$pathSegLen"), Rax);
                    EmitMovRegFromMem(Rax, SlotOffset("$pathSeg"));
                    EmitJumpIfNotHeapShaped(skipLabel);
                    EmitMovRegFromMemDisp(Rax, Rax, 0);
                    EmitMovMemFromReg(SlotOffset("$pathSegLen"), Rax);
                    MarkLocalLabel(skipLabel);
                    CopyElementsFrom(SlotOffset("$pathSeg"), SlotOffset("$pathSegLen"));
                }
                else
                {
                    string notStringLabel = NewLocalLabel("arr-concat-copy-notstring");
                    string argDoneLabel = NewLocalLabel("arr-concat-copy-done2");
                    LoadIntOperand(arg, Rax, op);
                    EmitMovMemFromReg(SlotOffset("$pathSeg"), Rax);
                    EmitJumpIfNotStringShaped(notStringLabel);
                    EmitMovRegFromMem(Rax, SlotOffset("$pathSeg"));
                    EmitMovMemFromReg(ArrElemSlot, Rax);
                    StoreAtCursor();
                    EmitJmp(argDoneLabel);
                    MarkLocalLabel(notStringLabel);
                    string plusOneLabel = NewLocalLabel("arr-concat-copy-plusone");
                    EmitXor32(Rax);
                    EmitMovMemFromReg(SlotOffset("$pathSegLen"), Rax);
                    EmitMovRegFromMem(Rax, SlotOffset("$pathSeg"));
                    EmitJumpIfNotHeapShaped(plusOneLabel);
                    EmitMovRegFromMemDisp(Rax, Rax, 0);
                    EmitMovMemFromReg(SlotOffset("$pathSegLen"), Rax);
                    CopyElementsFrom(SlotOffset("$pathSeg"), SlotOffset("$pathSegLen"));
                    EmitJmp(argDoneLabel);
                    MarkLocalLabel(plusOneLabel);
                    EmitMovRegFromMem(Rax, SlotOffset("$pathSeg"));
                    EmitMovMemFromReg(ArrElemSlot, Rax); // scalar appended as-is
                    StoreAtCursor();
                    MarkLocalLabel(argDoneLabel);
                }
            }
        }

        private void EmitArrayJoin(IrInstruction instruction, int resultOffset)
        {
            string op = OperationName(instruction);
            int sepSlot = SlotOffset("$strRepl");     // not $pathSeg: number conversion clobbers it
            int sepLenSlot = SlotOffset("$strSearchLen");
            if (instruction.Arguments.Count >= 1)
            {
                IrOperand sep = instruction.Arguments[0].Operand;
                if (IsStringOperand(sep))
                {
                    LoadIntOperand(sep, Rax, op);
                    EmitMovMemFromReg(sepSlot, Rax);
                }
                else EmitConvertToString(sep, sepSlot, instruction);
            }
            else
            {
                EmitLeaString(Rax, internStringBlob(","));
                EmitMovMemFromReg(sepSlot, Rax);
            }
            EmitMovRegFromMem(Rax, sepSlot);
            EmitMovRegFromMemDisp(Rax, Rax, 0);
            EmitMovMemFromReg(sepLenSlot, Rax);

            void ConvertElemToArrRes()
            {
                string notStringLabel = NewLocalLabel("arr-join-notstring");
                string doneLabel = NewLocalLabel("arr-join-converted");
                EmitMovRegFromMem(Rax, ArrTmpSlot);
                EmitJumpIfNotStringShaped(notStringLabel);
                EmitMovRegFromMem(Rax, ArrTmpSlot);
                EmitMovMemFromReg(ArrResSlot, Rax);      // already a string
                EmitJmp(doneLabel);
                MarkLocalLabel(notStringLabel);
                EmitConvertToString(IrOperand.Variable("$arrTmp"), ArrResSlot, instruction);
                MarkLocalLabel(doneLabel);
            }
            void CopyConvertedToResult()
            {
                // dst = result + 16 + written*2 (written chars in $arrAcc)
                EmitMovRegFromMem(Rsi, ArrResSlot);
                Emit(0x48, 0x83, 0xC6, 0x10);            // add rsi, 16
                EmitMovRegFromMem(Rdi, ArrNewSlot);
                EmitMovRegFromMem(Rcx, ArrAccSlot);
                EmitRegReg(0x01, Rcx, Rcx);              // written*2
                EmitRegReg(0x01, Rdi, Rcx);
                Emit(0x48, 0x83, 0xC7, 0x10);            // add rdi, 16
                EmitMovRegFromMem(Rax, ArrResSlot);
                EmitMovRegFromMemDisp(Rcx, Rax, 0);
                EmitRegReg(0x01, Rcx, Rcx);              // bytes
                Emit(0xF3, 0xA4);                        // rep movsb
                EmitMovRegFromMem(Rax, ArrAccSlot);
                EmitMovRegFromMem(Rcx, ArrResSlot);
                EmitMovRegFromMemDisp(Rcx, Rcx, 0);
                EmitRegReg(0x01, Rax, Rcx);
                EmitMovMemFromReg(ArrAccSlot, Rax);      // written += elemLen
            }

            // Pass 1: total length in $arrAcc.
            EmitXor32(Rax);
            EmitMovMemFromReg(ArrAccSlot, Rax);
            EmitMovMemFromReg(ArrIdxSlot, Rax);
            string loop1Label = NewLocalLabel("arr-join-pass1-loop");
            string done1Label = NewLocalLabel("arr-join-pass1-done");
            MarkLocalLabel(loop1Label);
            EmitMovRegFromMem(Rax, ArrIdxSlot);
            EmitMovRegFromMem(Rcx, ArrLenSlot);
            EmitRegReg(0x39, Rax, Rcx);
            EmitJccLocal(0x3, done1Label);
            EmitMovRegFromMem(Rax, ArrObjSlot);
            EmitMovRegFromMem(Rcx, ArrIdxSlot);
            EmitMovRegFromIndex(Rax, Rax, Rcx, 16);
            EmitMovMemFromReg(ArrTmpSlot, Rax);
            ConvertElemToArrRes();
            EmitMovRegFromMem(Rax, ArrResSlot);
            EmitMovRegFromMemDisp(Rax, Rax, 0);
            EmitMovRegFromMem(Rcx, ArrAccSlot);
            EmitRegReg(0x01, Rcx, Rax);
            EmitMovMemFromReg(ArrAccSlot, Rcx);
            EmitIncSlot("$arrIdx");
            EmitJmp(loop1Label);
            MarkLocalLabel(done1Label);
            // total += sepLen * (len-1) when len > 0
            EmitMovRegFromMem(Rax, ArrLenSlot);
            EmitRegReg(0x85, Rax, Rax);
            string noSepLabel = NewLocalLabel("arr-join-nosep");
            EmitJccLocal(0x4, noSepLabel);               // je nosep (empty)
            Emit(0x48, 0xFF, 0xC8);                      // dec rax (len-1)
            EmitMovRegFromMem(Rcx, sepLenSlot);
            EmitImul(Rax, Rcx);                          // (len-1) * sepLen
            EmitMovRegFromMem(Rcx, ArrAccSlot);
            EmitRegReg(0x01, Rcx, Rax);
            EmitMovMemFromReg(ArrAccSlot, Rcx);
            MarkLocalLabel(noSepLabel);

            EmitMovRegFromMem(Rax, ArrAccSlot);
            EmitMovMemFromReg(ArrTmp2Slot, Rax);         // total chars
            EmitAllocArrayWithCapacity(ArrTmp2Slot);
            // Reuse the fresh block as a runtime string: header0=chars, header8=chars*2.
            EmitMovMemFromReg(ArrNewSlot, Rax);
            if (resultOffset >= 0) EmitMovMemFromReg(resultOffset, Rax);
            EmitMovRegFromMem(Rcx, ArrTmp2Slot);
            EmitMovMemDispFromReg(0, Rax, Rcx);
            EmitRegReg(0x01, Rcx, Rcx);
            EmitMovMemDispFromReg(8, Rax, Rcx);

            // Pass 2: copy with separators.
            EmitXor32(Rax);
            EmitMovMemFromReg(ArrAccSlot, Rax);          // written = 0
            EmitMovMemFromReg(ArrIdxSlot, Rax);
            string loop2Label = NewLocalLabel("arr-join-pass2-loop");
            string done2Label = NewLocalLabel("arr-join-pass2-done");
            string skipSepLabel = NewLocalLabel("arr-join-skipsep");
            MarkLocalLabel(loop2Label);
            EmitMovRegFromMem(Rax, ArrIdxSlot);
            EmitMovRegFromMem(Rcx, ArrLenSlot);
            EmitRegReg(0x39, Rax, Rcx);
            EmitJccLocal(0x3, done2Label);
            EmitMovRegFromMem(Rax, ArrIdxSlot);
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0x4, skipSepLabel);             // je skip (first element)
            EmitMovRegFromMem(Rsi, sepSlot);
            Emit(0x48, 0x83, 0xC6, 0x10);
            EmitMovRegFromMem(Rdi, ArrNewSlot);
            EmitMovRegFromMem(Rcx, ArrAccSlot);
            EmitRegReg(0x01, Rcx, Rcx);
            EmitRegReg(0x01, Rdi, Rcx);
            Emit(0x48, 0x83, 0xC7, 0x10);
            EmitMovRegFromMem(Rcx, sepLenSlot);
            EmitRegReg(0x01, Rcx, Rcx);
            Emit(0xF3, 0xA4);                            // rep movsb (separator)
            EmitMovRegFromMem(Rax, ArrAccSlot);
            EmitMovRegFromMem(Rcx, sepLenSlot);
            EmitRegReg(0x01, Rax, Rcx);
            EmitMovMemFromReg(ArrAccSlot, Rax);
            MarkLocalLabel(skipSepLabel);
            EmitMovRegFromMem(Rax, ArrObjSlot);
            EmitMovRegFromMem(Rcx, ArrIdxSlot);
            EmitMovRegFromIndex(Rax, Rax, Rcx, 16);
            EmitMovMemFromReg(ArrTmpSlot, Rax);
            ConvertElemToArrRes();
            CopyConvertedToResult();
            EmitIncSlot("$arrIdx");
            EmitJmp(loop2Label);
            MarkLocalLabel(done2Label);
        }

        private void EmitArraySearch(IrInstruction instruction, int resultOffset, bool indexOfMode)
        {
            string op = OperationName(instruction);
            if (instruction.Arguments.Count < 1) throw Unsupported(instruction);
            IrOperand needle = instruction.Arguments[0].Operand;
            bool needleIsString = IsStringOperand(needle);
            string loopLabel = NewLocalLabel("arr-search-loop");
            string nextLabel = NewLocalLabel("arr-search-next");
            string foundLabel = NewLocalLabel("arr-search-found");
            string notFoundLabel = NewLocalLabel("arr-search-notfound");
            string doneLabel = NewLocalLabel("arr-search-done");
            string idxNonNegLabel = NewLocalLabel("arr-search-from-nonneg");
            string idxStoreLabel = NewLocalLabel("arr-search-from-store");

            LoadIntOperand(needle, Rax, op);
            EmitMovMemFromReg(ArrTmpSlot, Rax);          // needle value
            EmitXor32(Rax);
            EmitMovMemFromReg(ArrIdxSlot, Rax);          // start = 0
            if (instruction.Arguments.Count > 1)
            {
                EmitLoadNumberAsInt64(instruction.Arguments[1].Operand, op);
                EmitRegReg(0x85, Rax, Rax);
                EmitJccLocal(0xD, idxNonNegLabel);       // jge nonNeg
                EmitMovRegFromMem(Rcx, ArrLenSlot);
                EmitRegReg(0x01, Rax, Rcx);              // len + raw
                EmitRegReg(0x85, Rax, Rax);
                EmitJccLocal(0xD, idxStoreLabel);        // jge store
                EmitXor32(Rax);
                EmitJmp(idxStoreLabel);
                MarkLocalLabel(idxNonNegLabel);
                EmitMovRegFromMem(Rcx, ArrLenSlot);
                EmitRegReg(0x39, Rax, Rcx);              // cmp raw, len
                EmitJccLocal(0x6, idxStoreLabel);        // jbe store
                EmitRegReg(0x89, Rax, Rcx);              // mov rax, rcx (len)
                MarkLocalLabel(idxStoreLabel);
                EmitMovMemFromReg(ArrIdxSlot, Rax);
            }

            MarkLocalLabel(loopLabel);
            EmitMovRegFromMem(Rax, ArrIdxSlot);
            EmitMovRegFromMem(Rcx, ArrLenSlot);
            EmitRegReg(0x39, Rax, Rcx);
            EmitJccLocal(0x3, notFoundLabel);            // jae notFound
            EmitMovRegFromMem(Rax, ArrObjSlot);
            EmitMovRegFromMem(Rcx, ArrIdxSlot);
            EmitMovRegFromIndex(Rax, Rax, Rcx, 16);
            EmitMovMemFromReg(ArrElemSlot, Rax);
            if (needleIsString)
            {
                // Pointer equality first, then shape-guarded content equality.
                EmitMovRegFromMem(Rcx, ArrTmpSlot);
                EmitRegReg(0x39, Rax, Rcx);
                EmitJccLocal(0x4, foundLabel);           // je found (same object)
                EmitRegReg(0x89, Rcx, Rax);
                Emit(0x48, 0x83, 0xE1, 0x07);            // and rcx, 7
                EmitRegReg(0x85, Rcx, Rcx);
                EmitJccLocal(0x5, nextLabel);            // jne next (unaligned)
                EmitMovRegImm64(Rcx, 0x10000);
                EmitRegReg(0x39, Rax, Rcx);
                EmitJccLocal(0x2, nextLabel);            // jb next (too small for a string)
                EmitMovRegFromMem(Rsi, ArrTmpSlot);
                EmitMovRegFromMemDisp(Rsi, Rsi, 0);      // needle char length
                EmitMovRegFromMemDisp(Rcx, Rax, 0);      // elem char length
                EmitRegReg(0x39, Rcx, Rsi);
                EmitJccLocal(0x5, nextLabel);            // jne next (lengths differ)
                EmitMovRegFromMemDisp(Rdx, Rax, 8);      // elem byte length
                EmitRegReg(0x01, Rcx, Rcx);              // bytes = chars*2
                EmitRegReg(0x39, Rdx, Rcx);
                EmitJccLocal(0x5, nextLabel);            // jne next (not string-shaped)
                EmitMovRegFromMem(Rsi, ArrElemSlot);
                Emit(0x48, 0x83, 0xC6, 0x10);            // add rsi, 16
                EmitMovRegFromMem(Rdi, ArrTmpSlot);
                Emit(0x48, 0x83, 0xC7, 0x10);            // add rdi, 16
                Emit(0xF3, 0xA6);                        // repe cmpsb
                EmitJccLocal(0x4, foundLabel);           // je found
                EmitJmp(nextLabel);
            }
            else
            {
                EmitMovRegFromMem(Rcx, ArrTmpSlot);
                EmitRegReg(0x39, Rax, Rcx);
                EmitJccLocal(0x4, foundLabel);           // je found
            }
            MarkLocalLabel(nextLabel);
            EmitIncSlot("$arrIdx");
            EmitJmp(loopLabel);
            MarkLocalLabel(foundLabel);
            if (resultOffset >= 0)
            {
                if (indexOfMode) EmitMovRegFromMem(Rax, ArrIdxSlot);
                else EmitMovRegImm64(Rax, 1);
                EmitMovMemFromReg(resultOffset, Rax);
            }
            EmitJmp(doneLabel);
            MarkLocalLabel(notFoundLabel);
            if (resultOffset >= 0)
            {
                if (indexOfMode) EmitMovRegImm64(Rax, -1);
                else EmitXor32(Rax);
                EmitMovMemFromReg(resultOffset, Rax);
            }
            MarkLocalLabel(doneLabel);
        }

        /// <summary>Invoke an array callback with (elem, idx, arr) or, for reduce,
        /// (acc, elem, idx, arr); the result lands in $arrRes (rax bits, or xmm0
        /// bits for float-returning direct callees).</summary>
        private void EmitInvokeArrayCallback(IrOperand cb, bool reduceMode, string op)
        {
            IrFunction? directFn = null;
            string? directName = null;
            if (cb is { Kind: IrOperandKind.FunctionReference, Name: { } n }
                && functionsByName.TryGetValue(n, out var fn))
            {
                directName = n;
                directFn = fn;
            }
            int envOff = _slotOffsets.GetValueOrDefault("$envSelf", -1);

            if (directName is null)
            {
                // Resolve indirect callee first (uses rcx/rdx scratch): closures
                // {code@16, env@24} unwrap; raw code pointers keep caller env.
                string legacyLabel = NewLocalLabel("arr-cb-legacy");
                string storeLabel = NewLocalLabel("arr-cb-store");
                string trapLabel = NewLocalLabel("arr-cb-trap");
                LoadIntOperand(cb, Rax, op);
                EmitRegReg(0x85, Rax, Rax);
                EmitJccLocal(0x4, trapLabel);            // je trap (null callback)
                EmitMovRegFromMemDisp(Rcx, Rax, 0);
                EmitMovRegImm64(Rdx, 2);
                EmitRegReg(0x39, Rcx, Rdx);
                EmitJccLocal(0x5, legacyLabel);          // jne legacy
                EmitMovRegFromMemDisp(Rcx, Rax, 8);
                EmitRegReg(0x39, Rcx, Rdx);
                EmitJccLocal(0x5, legacyLabel);          // jne legacy
                EmitMovRegFromMemDisp(R10, Rax, 24);     // closure env
                EmitMovRegFromMemDisp(Rax, Rax, 16);     // closure code
                EmitJmp(storeLabel);
                MarkLocalLabel(legacyLabel);
                if (envOff >= 0) EmitMovRegFromMem(R10, envOff);
                EmitJmp(storeLabel);
                MarkLocalLabel(trapLabel);
                Emit(0x0F, 0x0B);                        // ud2: null callback
                MarkLocalLabel(storeLabel);
                EmitMovMemFromReg(ArrTmpSlot, Rax);      // park code pointer
            }

            int[] valueSlots = reduceMode
                ? [ArrAccSlot, ArrElemSlot, ArrIdxSlot, ArrObjSlot]
                : [ArrElemSlot, ArrIdxSlot, ArrObjSlot];
            bool[] bitsValue = reduceMode
                ? [true, true, false, false]
                : [true, false, false];
            int[] intRegs = [Rcx, Rdx, R8, R9];
            int intClass = 0, floatClass = 0;
            for (int i = 0; i < valueSlots.Length; i++)
            {
                bool paramFloat = directFn is not null && i < directFn.Parameters.Count
                    && TypeOfRuntime(directFn.Parameters[i].Type) == NumType.Float;
                if (paramFloat && bitsValue[i])
                {
                    EmitMovsdXmmFromMem(floatClass, valueSlots[i]);
                    floatClass++;
                }
                else if (paramFloat)
                {
                    EmitMovRegFromMem(Rax, valueSlots[i]);
                    Emit(0xF2, Rex(w: true), 0x0F, 0x2A, ModRm(3, floatClass, Rax)); // cvtsi2sd xmmN, rax
                    floatClass++;
                }
                else
                {
                    EmitMovRegFromMem(intRegs[intClass], valueSlots[i]);
                    intClass++;
                }
            }

            if (directName is not null)
            {
                if (envOff >= 0) EmitMovRegFromMem(R10, envOff);
                EmitSubRsp(32);
                Emit(0xE8);
                _callFixups.Add((_code.Count, directName));
                EmitInt32(0);
                EmitAddRsp(32);
                if (TypeOfRuntime(directFn!.ReturnType) == NumType.Float)
                    EmitMovsdMemFromXmm(ArrResSlot, 0);
                else
                    EmitMovMemFromReg(ArrResSlot, Rax);
            }
            else
            {
                EmitMovRegFromMem(Rax, ArrTmpSlot);
                EmitSubRsp(32);
                Emit(0xFF, 0xD0);                        // call rax
                EmitAddRsp(32);
                EmitMovMemFromReg(ArrResSlot, Rax);
            }
        }

        private void EmitArrayCallbackMethod(IrInstruction instruction, int resultOffset)
        {
            string method = instruction.MethodName!;
            string op = OperationName(instruction);
            if (instruction.Arguments.Count < 1)
                throw Unsupported($"Array method '{method}' requires a callback", instruction);
            IrOperand cb = instruction.Arguments[0].Operand;
            bool needResultArray = method is "map" or "filter";
            string loopLabel = NewLocalLabel($"arr-{method}-loop");
            string nextLabel = NewLocalLabel($"arr-{method}-next");
            string doneLabel = NewLocalLabel($"arr-{method}-done");

            EmitXor32(Rax);
            EmitMovMemFromReg(ArrIdxSlot, Rax);
            if (needResultArray)
            {
                EmitMovRegFromMem(Rax, ArrLenSlot);
                EmitMovMemFromReg(ArrTmp2Slot, Rax);
                EmitAllocArrayWithCapacity(ArrTmp2Slot);
                EmitMovMemFromReg(ArrNewSlot, Rax);
                if (resultOffset >= 0) EmitMovMemFromReg(resultOffset, Rax);
                if (method == "map")
                {
                    EmitMovRegFromMem(Rcx, ArrLenSlot);
                    EmitMovMemDispFromReg(0, Rax, Rcx);  // map result length = source length
                }
            }
            if (method == "filter")
            {
                EmitXor32(Rax);
                EmitMovMemFromReg(ArrAccSlot, Rax);      // result length counter
            }
            if (resultOffset >= 0 && method == "find")
            {
                EmitXor32(Rax);
                EmitMovMemFromReg(resultOffset, Rax);    // default undefined (0)
            }
            if (resultOffset >= 0 && method == "some")
            {
                EmitXor32(Rax);
                EmitMovMemFromReg(resultOffset, Rax);    // default false
            }
            if (resultOffset >= 0 && method == "every")
            {
                EmitMovRegImm64(Rax, 1);
                EmitMovMemFromReg(resultOffset, Rax);    // default true
            }

            MarkLocalLabel(loopLabel);
            EmitMovRegFromMem(Rax, ArrIdxSlot);
            EmitMovRegFromMem(Rcx, ArrLenSlot);
            EmitRegReg(0x39, Rax, Rcx);
            EmitJccLocal(0x3, doneLabel);                // jae done
            EmitMovRegFromMem(Rax, ArrObjSlot);
            EmitMovRegFromMem(Rcx, ArrIdxSlot);
            EmitMovRegFromIndex(Rax, Rax, Rcx, 16);
            EmitMovMemFromReg(ArrElemSlot, Rax);
            EmitInvokeArrayCallback(cb, reduceMode: false, op);
            switch (method)
            {
                case "map":
                    EmitMovRegFromMem(Rax, ArrNewSlot);
                    EmitMovRegFromMem(Rcx, ArrIdxSlot);
                    EmitMovRegFromMem(Rdx, ArrResSlot);
                    EmitMovMemIndexFromReg(Rax, Rcx, Rdx, 16);
                    break;
                case "filter":
                {
                    string skipLabel = NewLocalLabel("arr-filter-skip");
                    EmitMovRegFromMem(Rax, ArrResSlot);
                    EmitRegReg(0x85, Rax, Rax);
                    EmitJccLocal(0x4, skipLabel);        // je skip (falsy)
                    EmitMovRegFromMem(Rax, ArrNewSlot);
                    EmitMovRegFromMem(Rcx, ArrAccSlot);
                    EmitMovRegFromMem(Rdx, ArrElemSlot);
                    EmitMovMemIndexFromReg(Rax, Rcx, Rdx, 16);
                    EmitIncSlot("$arrAcc");
                    MarkLocalLabel(skipLabel);
                    break;
                }
                case "find":
                    EmitMovRegFromMem(Rax, ArrResSlot);
                    EmitRegReg(0x85, Rax, Rax);
                    EmitJccLocal(0x4, nextLabel);        // je next (falsy)
                    if (resultOffset >= 0)
                    {
                        EmitMovRegFromMem(Rax, ArrElemSlot);
                        EmitMovMemFromReg(resultOffset, Rax);
                    }
                    EmitJmp(doneLabel);
                    break;
                case "some":
                    EmitMovRegFromMem(Rax, ArrResSlot);
                    EmitRegReg(0x85, Rax, Rax);
                    EmitJccLocal(0x4, nextLabel);        // je next (falsy)
                    if (resultOffset >= 0)
                    {
                        EmitMovRegImm64(Rax, 1);
                        EmitMovMemFromReg(resultOffset, Rax);
                    }
                    EmitJmp(doneLabel);
                    break;
                case "every":
                    EmitMovRegFromMem(Rax, ArrResSlot);
                    EmitRegReg(0x85, Rax, Rax);
                    EmitJccLocal(0x5, nextLabel);        // jne next (truthy)
                    if (resultOffset >= 0)
                    {
                        EmitXor32(Rax);
                        EmitMovMemFromReg(resultOffset, Rax);
                    }
                    EmitJmp(doneLabel);
                    break;
                case "forEach":
                    break;
            }
            MarkLocalLabel(nextLabel);
            EmitIncSlot("$arrIdx");
            EmitJmp(loopLabel);
            MarkLocalLabel(doneLabel);
            if (method == "filter")
            {
                EmitMovRegFromMem(Rax, ArrNewSlot);
                EmitMovRegFromMem(Rcx, ArrAccSlot);
                EmitMovMemDispFromReg(0, Rax, Rcx);      // filtered length
            }
            if (method == "forEach" && resultOffset >= 0)
            {
                EmitXor32(Rax);
                EmitMovMemFromReg(resultOffset, Rax);    // undefined (0)
            }
        }

        private void EmitArrayReduce(IrInstruction instruction, int resultOffset)
        {
            string op = OperationName(instruction);
            if (instruction.Arguments.Count < 1)
                throw Unsupported("Array method 'reduce' requires a callback", instruction);
            IrOperand cb = instruction.Arguments[0].Operand;
            bool hasInit = instruction.Arguments.Count > 1;
            string loopLabel = NewLocalLabel("arr-reduce-loop");
            string setupDoneLabel = NewLocalLabel("arr-reduce-setup-done");
            string emptyAccLabel = NewLocalLabel("arr-reduce-emptyacc");
            string doneLabel = NewLocalLabel("arr-reduce-done");

            if (hasInit)
            {
                IrOperand init = instruction.Arguments[1].Operand;
                if (IsFloatOperand(init))
                {
                    LoadFloatOperand(init, 0, op);
                    EmitMovsdMemFromXmm(ArrAccSlot, 0);
                }
                else
                {
                    LoadIntOperand(init, Rax, op);
                    EmitMovMemFromReg(ArrAccSlot, Rax);
                }
                EmitXor32(Rax);
                EmitMovMemFromReg(ArrIdxSlot, Rax);
            }
            else
            {
                // No initial value: first element seeds the accumulator.
                EmitMovRegFromMem(Rcx, ArrLenSlot);
                EmitRegReg(0x85, Rcx, Rcx);
                EmitJccLocal(0x4, emptyAccLabel);        // je empty (len 0)
                EmitMovRegFromMem(Rax, ArrObjSlot);
                EmitMovRegFromMemDisp(Rax, Rax, 16);     // first element
                EmitMovMemFromReg(ArrAccSlot, Rax);
                EmitMovRegImm64(Rax, 1);
                EmitMovMemFromReg(ArrIdxSlot, Rax);
                EmitJmp(setupDoneLabel);
                MarkLocalLabel(emptyAccLabel);
                EmitXor32(Rax);
                EmitMovMemFromReg(ArrAccSlot, Rax);
                EmitMovMemFromReg(ArrIdxSlot, Rax);
                MarkLocalLabel(setupDoneLabel);
            }

            MarkLocalLabel(loopLabel);
            EmitMovRegFromMem(Rax, ArrIdxSlot);
            EmitMovRegFromMem(Rcx, ArrLenSlot);
            EmitRegReg(0x39, Rax, Rcx);
            EmitJccLocal(0x3, doneLabel);                // jae done
            EmitMovRegFromMem(Rax, ArrObjSlot);
            EmitMovRegFromMem(Rcx, ArrIdxSlot);
            EmitMovRegFromIndex(Rax, Rax, Rcx, 16);
            EmitMovMemFromReg(ArrElemSlot, Rax);
            EmitInvokeArrayCallback(cb, reduceMode: true, op);
            EmitMovRegFromMem(Rax, ArrResSlot);
            EmitMovMemFromReg(ArrAccSlot, Rax);
            EmitIncSlot("$arrIdx");
            EmitJmp(loopLabel);
            MarkLocalLabel(doneLabel);
            if (resultOffset >= 0)
            {
                EmitMovRegFromMem(Rax, ArrAccSlot);
                EmitMovMemFromReg(resultOffset, Rax);
            }
        }

        /// <summary>For-of element load (TR-039): arrays yield the element at the
        /// index (0 when out of range); strings yield a fresh 1-char string
        /// (the interned empty string when out of range).</summary>
        private void EmitForOfElement(IrInstruction instruction, IrOperand iterable, int resultOffset)
        {
            if (instruction.Arguments.Count != 1) throw Unsupported(instruction);
            IrOperand index = instruction.Arguments[0].Operand;
            string op = OperationName(instruction);
            string inRangeLabel = NewLocalLabel("elem-inrange");
            string doneLabel = NewLocalLabel("elem-done");
            LoadIntOperand(iterable, Rax, op);
            EmitMovMemFromReg(ArrObjSlot, Rax);
            EmitMovRegFromMemDisp(Rcx, Rax, 0);          // length
            EmitMovMemFromReg(ArrLenSlot, Rcx);
            LoadIntOperand(index, Rax, op);
            EmitMovMemFromReg(ArrIdxSlot, Rax);
            EmitRegReg(0x39, Rax, Rcx);                  // cmp idx, len
            EmitJccLocal(0x2, inRangeLabel);             // jb inRange
            if (IsStringOperand(iterable)) EmitLeaString(Rax, internStringBlob(""));
            else EmitXor32(Rax);
            EmitMovMemFromReg(resultOffset, Rax);
            EmitJmp(doneLabel);
            MarkLocalLabel(inRangeLabel);
            EmitMovRegFromMem(Rax, ArrObjSlot);
            EmitMovRegFromMem(Rcx, ArrIdxSlot);
            if (IsStringOperand(iterable))
            {
                EmitMovzxRegFromIndex(Rax, Rax, Rcx, 16);
                EmitMovMemFromReg(ArrResSlot, Rax);      // char code
                EmitAllocRaw(1, 2, 32);                  // 1-char string
                EmitMovRegFromMem(Rcx, ArrResSlot);
                EmitXor32(Rdx);
                EmitStoreCharWord(Rcx, Rax, Rdx);
            }
            else
            {
                EmitMovRegFromIndex(Rax, Rax, Rcx, 16);
            }
            EmitMovMemFromReg(resultOffset, Rax);
            MarkLocalLabel(doneLabel);
        }

        /// <summary>Spread into an object literal target (residual cleanup): copies
        /// the source's fixed fields then its own dynamic entries; entries whose
        /// key matches a target field land in the fixed slot, the rest go to the
        /// target's dynamic map. Later literal properties (emitted after this
        /// instruction) override spread values, matching JS order.</summary>
        private void EmitAssignObjectSpread(IrInstruction instruction, IrOperand target, IrOperand source, AllocLayout targetLayout)
        {
            string op = OperationName(instruction);
            AllocLayout? sourceLayout = OperandLayout(source);
            LoadIntOperand(target, Rax, op);
            EmitMovMemFromReg(ArrNewSlot, Rax);          // target
            LoadIntOperand(source, Rax, op);
            EmitMovMemFromReg(ArrObjSlot, Rax);          // source
            if (sourceLayout is { IsArray: false })
            {
                foreach (string field in sourceLayout.Fields)
                {
                    int srcDisp = 16 + FieldIndex(sourceLayout, field) * 8;
                    if (targetLayout.Fields.Contains(field))
                    {
                        EmitMovRegFromMem(Rax, ArrObjSlot);
                        EmitMovRegFromMemDisp(Rcx, Rax, srcDisp);
                        EmitMovMemFromReg(DynValueSlot, Rcx);
                        EmitMovRegFromMem(Rax, ArrNewSlot);
                        EmitMovMemDispFromReg(16 + FieldIndex(targetLayout, field) * 8, Rax, Rcx);
                        // Mirror the fixed-field write (TR-040 read preference).
                        EmitLeaString(Rax, internStringBlob(field));
                        EmitMovMemFromReg(DynKeySlot, Rax);
                        EmitMovRegFromMem(Rax, ArrNewSlot);
                        EmitMovMemFromReg(DynObjSlot, Rax);
                        EmitDynStore(mayBeString: false);
                    }
                    else
                    {
                        EmitLeaString(Rax, internStringBlob(field));
                        EmitMovMemFromReg(DynKeySlot, Rax);
                        EmitMovRegFromMem(Rax, ArrObjSlot);
                        EmitMovRegFromMemDisp(Rax, Rax, srcDisp);
                        EmitMovMemFromReg(DynValueSlot, Rax);
                        EmitMovRegFromMem(Rax, ArrNewSlot);
                        EmitMovMemFromReg(DynObjSlot, Rax);
                        EmitDynStore(mayBeString: false);
                    }
                }
            }
            string loopLabel = NewLocalLabel("obj-spread-loop");
            string nextNodeLabel = NewLocalLabel("obj-spread-next");
            string doneLabel = NewLocalLabel("obj-spread-done");
            string collectLabel = NewLocalLabel("obj-spread-collect");
            string collectedLabel = NewLocalLabel("obj-spread-collected");
            EmitMovRegFromMem(Rax, ArrObjSlot);
            EmitJumpIfNotHeapShaped(doneLabel);
            EmitRuntimeDynDisp(false);                   // rcx = dyn head qword index (rax preserved)
            EmitMovRegFromIndex(Rdx, Rax, Rcx, 0);
            EmitMovMemFromReg(SlotOffset("$strArg"), Rdx); // source cursor
            // Pass 1: collect source entries into a temp chain in insertion
            // order (prepends while walking the reverse-insertion source
            // chain), so pass 2's prepend-stores leave the target chain in
            // the standard reverse-insertion shape Object.keys expects.
            EmitXor32(Rax);
            EmitMovMemFromReg(ArrTmp2Slot, Rax);          // temp head = null
            MarkLocalLabel(collectLabel);
            EmitMovRegFromMem(Rax, SlotOffset("$strArg"));
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0x4, collectedLabel);            // je collected (chain exhausted)
            EmitMovRegFromMemDisp(Rax, Rax, 16);
            EmitMovMemFromReg(DynKeySlot, Rax);           // park key
            EmitMovRegFromMem(Rax, SlotOffset("$strArg"));
            EmitMovRegFromMemDisp(Rax, Rax, 24);
            EmitMovMemFromReg(DynValueSlot, Rax);         // park value
            EmitAllocRaw(3, 3, 40);                       // temp node {key,value,next}
            EmitMovRegFromMem(Rcx, DynKeySlot);
            EmitMovMemDispFromReg(16, Rax, Rcx);
            EmitMovRegFromMem(Rcx, DynValueSlot);
            EmitMovMemDispFromReg(24, Rax, Rcx);
            EmitMovRegFromMem(Rcx, ArrTmp2Slot);
            EmitMovMemDispFromReg(32, Rax, Rcx);
            EmitMovMemFromReg(ArrTmp2Slot, Rax);
            EmitMovRegFromMem(Rax, SlotOffset("$strArg"));
            EmitMovRegFromMemDisp(Rax, Rax, 32);          // next source node
            EmitMovMemFromReg(SlotOffset("$strArg"), Rax);
            EmitJmp(collectLabel);
            MarkLocalLabel(collectedLabel);
            EmitMovRegFromMem(Rax, ArrTmp2Slot);
            EmitMovMemFromReg(SlotOffset("$strArg"), Rax); // pass-2 cursor = temp head
            MarkLocalLabel(loopLabel);
            EmitMovRegFromMem(Rax, SlotOffset("$strArg"));
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0x4, doneLabel);                // je done (map exhausted)
            EmitMovRegFromMemDisp(Rax, Rax, 16);
            EmitMovMemFromReg(DynKeySlot, Rax);          // key
            EmitMovRegFromMem(Rax, SlotOffset("$strArg"));
            EmitMovRegFromMemDisp(Rax, Rax, 24);
            EmitMovMemFromReg(DynValueSlot, Rax);        // value
            foreach (string field in targetLayout.Fields)
            {
                string foundLabel = NewLocalLabel("obj-spread-field-found");
                string nextFieldLabel = NewLocalLabel("obj-spread-field-next");
                EmitKeyEqualsLiteral(field, foundLabel, nextFieldLabel);
                MarkLocalLabel(foundLabel);
                EmitMovRegFromMem(Rax, ArrNewSlot);
                EmitMovRegFromMem(Rcx, DynValueSlot);
                EmitMovMemDispFromReg(16 + FieldIndex(targetLayout, field) * 8, Rax, Rcx);
                // Mirror the fixed-field write (TR-040 read preference).
                EmitMovRegFromMem(Rax, ArrNewSlot);
                EmitMovMemFromReg(DynObjSlot, Rax);
                EmitDynStore(mayBeString: false);
                EmitJmp(nextNodeLabel);
                MarkLocalLabel(nextFieldLabel);
            }
            EmitMovRegFromMem(Rax, ArrNewSlot);
            EmitMovMemFromReg(DynObjSlot, Rax);
            EmitDynStore(mayBeString: false);
            MarkLocalLabel(nextNodeLabel);
            EmitMovRegFromMem(Rax, SlotOffset("$strArg"));
            EmitMovRegFromMemDisp(Rax, Rax, 32);         // next node
            EmitMovMemFromReg(SlotOffset("$strArg"), Rax);
            EmitJmp(loopLabel);
            MarkLocalLabel(doneLabel);
        }

        /// <summary>Spread into an array literal target (TR-039): copies source
        /// elements (array) or 1-char strings (string) at the counter slot named
        /// by "slot:{name}", growing the target and advancing counter + length.</summary>
        private void EmitAssignSpread(IrInstruction instruction)
        {
            if (instruction.Left is null || instruction.Right is null) throw Unsupported(instruction);
            IrOperand target = instruction.Left.Value;
            IrOperand source = instruction.Right.Value;
            if (OperandLayout(target) is { IsArray: false } targetObjectLayout)
            {
                EmitAssignObjectSpread(instruction, target, source, targetObjectLayout);
                return;
            }
            if (OperandLayout(target) is not { IsArray: true })
                throw Unsupported("AssignSpread on a target without a known layout", instruction);
            if (instruction.Name is not { } spreadName || !spreadName.StartsWith("slot:", StringComparison.Ordinal))
                throw Unsupported("AssignSpread without a counter slot", instruction);
            int counterSlot = SlotOffset(spreadName[5..]);
            string op = OperationName(instruction);
            string loopLabel = NewLocalLabel("spread-loop");
            string doneLabel = NewLocalLabel("spread-done");

            LoadIntOperand(target, Rax, op);
            EmitMovMemFromReg(ArrObjSlot, Rax);
            LoadIntOperand(source, Rax, op);
            EmitMovMemFromReg(ArrTmpSlot, Rax);          // src ptr
            EmitMovRegFromMemDisp(Rcx, Rax, 0);
            EmitMovMemFromReg(ArrLenSlot, Rcx);          // src length
            EmitMovRegFromMem(Rax, counterSlot);
            EmitMovRegFromMem(Rcx, ArrLenSlot);
            EmitRegReg(0x01, Rax, Rcx);                  // counter + srcLen
            EmitMovMemFromReg(ArrTmp2Slot, Rax);         // required
            EmitGrowArrayIfNeeded(target);

            if (IsStringOperand(source))
            {
                EmitXor32(Rax);
                EmitMovMemFromReg(ArrIdxSlot, Rax);
                MarkLocalLabel(loopLabel);
                EmitMovRegFromMem(Rax, ArrIdxSlot);
                EmitMovRegFromMem(Rcx, ArrLenSlot);
                EmitRegReg(0x39, Rax, Rcx);
                EmitJccLocal(0x3, doneLabel);            // jae done
                EmitMovRegFromMem(Rax, ArrTmpSlot);
                EmitMovRegFromMem(Rcx, ArrIdxSlot);
                EmitMovzxRegFromIndex(Rax, Rax, Rcx, 16);
                EmitMovMemFromReg(ArrResSlot, Rax);      // char code
                EmitAllocRaw(1, 2, 32);
                EmitMovRegFromMem(Rcx, ArrResSlot);
                EmitXor32(Rdx);
                EmitStoreCharWord(Rcx, Rax, Rdx);
                EmitMovMemFromReg(ArrElemSlot, Rax);     // 1-char string
                EmitMovRegFromMem(Rax, ArrObjSlot);
                EmitMovRegFromMem(Rcx, counterSlot);
                EmitMovRegFromMem(Rdx, ArrIdxSlot);
                EmitRegReg(0x01, Rcx, Rdx);              // counter + idx
                EmitMovRegFromMem(Rdx, ArrElemSlot);
                EmitMovMemIndexFromReg(Rax, Rcx, Rdx, 16);
                EmitIncSlot("$arrIdx");
                EmitJmp(loopLabel);
                MarkLocalLabel(doneLabel);
            }
            else
            {
                EmitMovRegFromMem(Rcx, ArrLenSlot);
                Emit(0x48, 0xC1, 0xE1, 0x03);            // shl rcx, 3 (bytes)
                EmitMovRegFromMem(Rsi, ArrTmpSlot);
                Emit(0x48, 0x83, 0xC6, 0x10);            // add rsi, 16
                EmitMovRegFromMem(Rax, ArrObjSlot);
                EmitMovRegFromMem(Rdi, counterSlot);
                Emit(0x48, 0xC1, 0xE7, 0x03);            // shl rdi, 3
                EmitRegReg(0x01, Rdi, Rax);
                Emit(0x48, 0x83, 0xC7, 0x10);            // add rdi, 16
                Emit(0xF3, 0xA4);                        // rep movsb
            }

            // counter += srcLen; header[0] = counter
            EmitMovRegFromMem(Rax, counterSlot);
            EmitMovRegFromMem(Rdx, ArrLenSlot);
            EmitRegReg(0x01, Rax, Rdx);
            EmitMovMemFromReg(counterSlot, Rax);
            EmitMovRegFromMem(Rax, ArrObjSlot);
            EmitMovRegFromMem(Rcx, counterSlot);
            EmitMovMemDispFromReg(0, Rax, Rcx);          // header[0] = counter
        }

        private void EmitStringMethodCall(IrInstruction instruction, string method)
        {
            IrOperand obj = instruction.Left!.Value;
            switch (method)
            {
                case "slice": EmitStrSlice(instruction, obj, substringMode: false); break;
                case "substring": EmitStrSlice(instruction, obj, substringMode: true); break;
                case "charAt": EmitStrCharAt(instruction, obj, atMode: false); break;
                case "at": EmitStrCharAt(instruction, obj, atMode: true); break;
                case "charCodeAt": EmitStrCharCodeAt(instruction, obj); break;
                case "indexOf": EmitStrSearch(instruction, obj, kind: "indexOf"); break;
                case "includes": EmitStrSearch(instruction, obj, kind: "includes"); break;
                case "startsWith": EmitStrSearch(instruction, obj, kind: "startsWith"); break;
                case "endsWith": EmitStrSearch(instruction, obj, kind: "endsWith"); break;
                case "split": EmitStrSplit(instruction, obj); break;
                case "trim": EmitStrTrim(instruction, obj, trimStart: true, trimEnd: true); break;
                case "trimStart": EmitStrTrim(instruction, obj, trimStart: true, trimEnd: false); break;
                case "trimEnd": EmitStrTrim(instruction, obj, trimStart: false, trimEnd: true); break;
                case "toUpperCase": EmitStrCase(instruction, obj, upper: true); break;
                case "toLowerCase": EmitStrCase(instruction, obj, upper: false); break;
                case "replace": EmitStrReplace(instruction, obj, all: false); break;
                case "replaceAll": EmitStrReplace(instruction, obj, all: true); break;
                case "repeat": EmitStrRepeat(instruction, obj); break;
                case "padStart": EmitStrPad(instruction, obj, padStart: true); break;
                case "padEnd": EmitStrPad(instruction, obj, padStart: false); break;
                case "concat": EmitStrConcat(instruction, obj); break;
                default: throw Unsupported($"string method '{method}'", instruction);
            }
        }

        private void EmitStrSlice(IrInstruction instruction, IrOperand obj, bool substringMode)
        {
            EmitStringSetup(obj, OperationName(instruction));
            EmitArgNumberToSlot(instruction, 0, StrNumSlot);
            EmitNormalizeBound(StrNumSlot, SlotOffset("$pathStart"), substringMode);
            if (instruction.Arguments.Count > 1)
                EmitArgNumberToSlot(instruction, 1, StrNum2Slot);
            else
            {
                EmitMovRegFromMem(Rax, SlotOffset("$pathSegLen"));
                EmitMovMemFromReg(StrNum2Slot, Rax);
            }
            EmitNormalizeBound(StrNum2Slot, SlotOffset("$pathEnd"), substringMode);
            if (substringMode)
            {
                string noSwap = NewLocalLabel("str-substring-noswap");
                EmitMovRegFromMem(Rax, SlotOffset("$pathStart"));
                EmitMovRegFromMem(Rcx, SlotOffset("$pathEnd"));
                EmitRegReg(0x39, Rax, Rcx);              // cmp start, end
                EmitJccLocal(0x6, noSwap);               // jbe noswap
                EmitMovMemFromReg(StrArgSlot, Rax);      // tmp = start
                EmitMovRegFromMem(Rax, SlotOffset("$pathEnd"));
                EmitMovMemFromReg(SlotOffset("$pathStart"), Rax);
                EmitMovRegFromMem(Rax, StrArgSlot);
                EmitMovMemFromReg(SlotOffset("$pathEnd"), Rax);
                MarkLocalLabel(noSwap);
            }
            EmitMovRegFromMem(Rax, SlotOffset("$pathEnd"));
            EmitMovRegFromMem(Rcx, SlotOffset("$pathStart"));
            EmitRegReg(0x29, Rax, Rcx);                  // eff = end - start
            string effOk = NewLocalLabel("str-slice-eff-ok");
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0xD, effOk);                    // jge effOk
            EmitXor32(Rax);
            MarkLocalLabel(effOk);
            EmitMovMemFromReg(SlotOffset("$pathEff"), Rax);
            EmitMovMemFromReg(SlotOffset("$pathTotal"), Rax);
            EmitAllocPathResult(instruction);
            EmitCopyPathSlice();
        }

        private void EmitStrCharAt(IrInstruction instruction, IrOperand obj, bool atMode)
        {
            EmitStringSetup(obj, OperationName(instruction));
            EmitArgNumberToSlot(instruction, 0, StrNumSlot);
            string doneLabel = NewLocalLabel("str-charat-done");
            string inRangeLabel = NewLocalLabel("str-charat-inrange");
            string oobLabel = NewLocalLabel("str-charat-oob");
            if (atMode)
            {
                string nonNeg = NewLocalLabel("str-at-nonneg");
                EmitMovRegFromMem(Rax, StrNumSlot);
                EmitRegReg(0x85, Rax, Rax);
                EmitJccLocal(0xD, nonNeg);               // jge nonNeg
                EmitMovRegFromMem(Rcx, SlotOffset("$pathSegLen"));
                EmitRegReg(0x01, Rax, Rcx);              // idx += len
                EmitMovMemFromReg(StrNumSlot, Rax);
                MarkLocalLabel(nonNeg);
            }
            EmitMovRegFromMem(Rax, StrNumSlot);
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0xC, oobLabel);                 // jl oob
            EmitMovRegFromMem(Rcx, SlotOffset("$pathSegLen"));
            EmitRegReg(0x39, Rax, Rcx);
            EmitJccLocal(0x3, oobLabel);                 // jae oob
            EmitJmp(inRangeLabel);
            MarkLocalLabel(oobLabel);
            if (atMode)
            {
                EmitXor32(Rax);
                EmitMovMemFromReg(SlotOffset(instruction.Result!), Rax); // undefined
            }
            else
            {
                EmitXor32(Rax);
                EmitMovMemFromReg(SlotOffset("$pathTotal"), Rax);
                EmitAllocPathResult(instruction);
            }
            EmitJmp(doneLabel);
            MarkLocalLabel(inRangeLabel);
            EmitMovRegImm64(Rax, 1);
            EmitMovMemFromReg(SlotOffset("$pathTotal"), Rax);
            EmitAllocPathResult(instruction);
            EmitMovRegFromMem(Rax, SlotOffset("$pathSeg"));
            EmitMovRegFromMem(Rcx, StrNumSlot);
            EmitLoadCharWord(Rdx, Rax, Rcx);
            EmitMovRegFromMem(Rax, SlotOffset("$pathBase"));
            Emit(0x66, Rex(w: false), 0x89, ModRm(2, Rdx, Rax));
            EmitInt32(16);                               // mov [rax+16], dx
            MarkLocalLabel(doneLabel);
        }

        private void EmitStrCharCodeAt(IrInstruction instruction, IrOperand obj)
        {
            EmitStringSetup(obj, OperationName(instruction));
            EmitArgNumberToSlot(instruction, 0, StrNumSlot);
            string oobLabel = NewLocalLabel("str-cc-oob");
            string doneLabel = NewLocalLabel("str-cc-done");
            EmitMovRegFromMem(Rax, StrNumSlot);
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0xC, oobLabel);                 // jl oob
            EmitMovRegFromMem(Rcx, SlotOffset("$pathSegLen"));
            EmitRegReg(0x39, Rax, Rcx);
            EmitJccLocal(0x3, oobLabel);                 // jae oob
            EmitMovRegFromMem(Rax, SlotOffset("$pathSeg"));
            EmitMovRegFromMem(Rcx, StrNumSlot);
            EmitLoadCharWord(Rax, Rax, Rcx);             // zero-extended code unit
            EmitMovMemFromReg(SlotOffset(instruction.Result!), Rax);
            EmitJmp(doneLabel);
            MarkLocalLabel(oobLabel);
            EmitMovRegImm64(Rax, unchecked((long)0x7FF8000000000000)); // NaN
            EmitMovMemFromReg(SlotOffset(instruction.Result!), Rax);
            MarkLocalLabel(doneLabel);
        }

        private void EmitStrSearch(IrInstruction instruction, IrOperand obj, string kind)
        {
            EmitStringSetup(obj, OperationName(instruction));
            int resultSlot = SlotOffset(instruction.Result!);
            if (instruction.Arguments.Count == 0)
                throw Unsupported($"string method '{kind}' requires a search argument", instruction);
            LoadIntOperand(instruction.Arguments[0].Operand, Rax, OperationName(instruction));
            EmitMovMemFromReg(StrArgSlot, Rax);
            string yesLabel = NewLocalLabel("str-search-yes");
            string doneLabel = NewLocalLabel("str-search-kind-done");
            if (kind == "endsWith")
            {
                // from = (arg1 ?? len) - searchLen, clamped at 0, saved in $strBits.
                EmitArgNumberToSlot(instruction, 1, StrNumSlot);
                if (instruction.Arguments.Count < 2)
                {
                    EmitMovRegFromMem(Rax, SlotOffset("$pathSegLen"));
                    EmitMovMemFromReg(StrNumSlot, Rax);
                }
                EmitMovRegFromMem(Rax, StrArgSlot);
                EmitMovRegFromMemDisp(Rcx, Rax, 0);
                EmitMovRegFromMem(Rax, StrNumSlot);
                EmitRegReg(0x29, Rax, Rcx);              // from = endPos - searchLen
                EmitMovMemFromReg(StrNumSlot, Rax);
                EmitRegReg(0x85, Rax, Rax);
                string clampOk = NewLocalLabel("str-endswith-from-ok");
                EmitJccLocal(0xD, clampOk);              // jge clampOk
                EmitXor32(Rax);
                EmitMovMemFromReg(StrNumSlot, Rax);
                MarkLocalLabel(clampOk);
            }
            else
            {
                EmitArgNumberToSlot(instruction, 1, StrNumSlot);
            }
            // Save the from position (search mutates $strNum).
            EmitMovRegFromMem(Rax, StrNumSlot);
            EmitMovMemFromReg(SlotOffset("$strBits"), Rax);
            EmitStringIndexOfSearch();
            EmitMovRegFromMem(Rax, StrNum2Slot);
            if (kind == "indexOf")
            {
                EmitMovMemFromReg(resultSlot, Rax);
                return;
            }
            if (kind == "includes")
            {
                EmitRegReg(0x85, Rax, Rax);
                EmitJccLocal(0xD, yesLabel);             // jge yes
                EmitXor32(Rax);
                EmitMovMemFromReg(resultSlot, Rax);
                EmitJmp(doneLabel);
                MarkLocalLabel(yesLabel);
                EmitMovRegImm64(Rax, 1);
                EmitMovMemFromReg(resultSlot, Rax);
                MarkLocalLabel(doneLabel);
                return;
            }
            // startsWith / endsWith: found position must equal the saved from.
            EmitMovRegFromMem(Rcx, SlotOffset("$strBits"));
            EmitRegReg(0x39, Rax, Rcx);                  // cmp found, from
            EmitJccLocal(0x4, yesLabel);                 // je yes
            EmitXor32(Rax);
            EmitMovMemFromReg(resultSlot, Rax);
            EmitJmp(doneLabel);
            MarkLocalLabel(yesLabel);
            EmitMovRegImm64(Rax, 1);
            EmitMovMemFromReg(resultSlot, Rax);
            MarkLocalLabel(doneLabel);
        }

        private void EmitStrSplit(IrInstruction instruction, IrOperand obj)
        {
            EmitStringSetup(obj, OperationName(instruction));
            if (instruction.Arguments.Count == 0)
                throw Unsupported("string method 'split' requires a separator argument", instruction);
            LoadIntOperand(instruction.Arguments[0].Operand, Rax, OperationName(instruction));
            EmitMovMemFromReg(StrArgSlot, Rax);
            EmitMovRegFromMem(Rax, StrArgSlot);
            EmitMovRegFromMemDisp(Rcx, Rax, 0);
            EmitMovMemFromReg(StrSearchLenSlot, Rcx);
            // Limit into $strBits (absent -> INT_MAX, explicit 0 -> 0 elements).
            if (instruction.Arguments.Count > 1)
            {
                EmitLoadNumberAsInt64(instruction.Arguments[1].Operand, OperationName(instruction));
                EmitMovMemFromReg(SlotOffset("$strBits"), Rax);
            }
            else
            {
                EmitMovRegImm64(Rax, int.MaxValue);
                EmitMovMemFromReg(SlotOffset("$strBits"), Rax);
            }
            EmitStrSplitCount(instruction);
            EmitStrSplitFill(instruction);
        }

        private void EmitStrSplitCount(IrInstruction instruction)
        {
            string doneLabel = NewLocalLabel("str-split-count-done");
            string loopLabel = NewLocalLabel("str-split-count-loop");
            string emptySepLabel = NewLocalLabel("str-split-count-empty");
            // limit == 0 -> empty array
            EmitMovRegFromMem(Rax, SlotOffset("$strBits"));
            EmitRegReg(0x85, Rax, Rax);
            string nonzeroLabel = NewLocalLabel("str-split-count-nonzero-real");
            EmitJccLocal(0x5, nonzeroLabel);
            EmitXor32(Rax);
            EmitMovMemFromReg(SlotOffset("$pathTotal"), Rax);
            EmitJmp(doneLabel);
            MarkLocalLabel(nonzeroLabel);
            EmitMovRegFromMem(Rcx, StrSearchLenSlot);
            EmitRegReg(0x85, Rcx, Rcx);
            EmitJccLocal(0x4, emptySepLabel);            // je emptySep
            EmitMovRegImm64(Rax, 1);
            EmitMovMemFromReg(SlotOffset("$pathTotal"), Rax);
            EmitXor32(Rax);
            EmitMovMemFromReg(SlotOffset("$pathIdx"), Rax); // scan pos
            MarkLocalLabel(loopLabel);
            EmitMovRegFromMem(Rax, SlotOffset("$pathTotal"));
            EmitMovRegFromMem(Rcx, SlotOffset("$strBits"));
            EmitRegReg(0x39, Rax, Rcx);
            EmitJccLocal(0x3, doneLabel);                // jae done (limit reached)
            EmitMovRegFromMem(Rax, SlotOffset("$pathIdx"));
            EmitMovMemFromReg(StrNumSlot, Rax);
            EmitStringIndexOfSearch();
            EmitMovRegFromMem(Rax, StrNum2Slot);
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0xC, doneLabel);                // jl done (not found)
            EmitIncSlot("$pathTotal");
            EmitMovRegFromMem(Rax, StrNum2Slot);
            EmitMovRegFromMem(Rcx, StrSearchLenSlot);
            EmitRegReg(0x01, Rax, Rcx);
            EmitMovMemFromReg(SlotOffset("$pathIdx"), Rax);
            EmitJmp(loopLabel);
            MarkLocalLabel(emptySepLabel);
            // count = min(len, limit)
            EmitMovRegFromMem(Rax, SlotOffset("$pathSegLen"));
            EmitMovMemFromReg(SlotOffset("$pathTotal"), Rax);
            EmitMovRegFromMem(Rcx, SlotOffset("$strBits"));
            EmitRegReg(0x39, Rax, Rcx);
            EmitJccLocal(0x6, doneLabel);                // jbe done
            EmitMovRegFromMem(Rax, SlotOffset("$strBits"));
            EmitMovMemFromReg(SlotOffset("$pathTotal"), Rax);
            MarkLocalLabel(doneLabel);
        }

        private void EmitStrSplitFill(IrInstruction instruction)
        {
            string doneLabel = NewLocalLabel("str-split-fill-done");
            string loopLabel = NewLocalLabel("str-split-fill-loop");
            string emptySepLabel = NewLocalLabel("str-split-fill-empty");
            string tailLabel = NewLocalLabel("str-split-fill-tail");
            int resultsSlot = SlotOffset("$allResults");
            EmitMovRegFromMem(Rdx, SlotOffset("$pathTotal"));
            EmitRegReg(0x01, Rdx, Rdx);
            EmitRegReg(0x01, Rdx, Rdx);
            EmitRegReg(0x01, Rdx, Rdx);
            Emit(0x48, 0x83, 0xC2, 0x10);
            EmitXor32(Rcx);
            Emit(0x41, 0xB8); EmitInt32(0x3000);
            Emit(0x41, 0xB9); EmitInt32(0x40);
            EmitCallVirtualAllocRaw();
            EmitMovMemFromReg(resultsSlot, Rax);
            if (instruction.Result is not null)
                EmitMovMemFromReg(SlotOffset(instruction.Result), Rax);
            EmitMovRegFromMem(Rcx, SlotOffset("$pathTotal"));
            EmitMovMemDispFromReg(0, Rax, Rcx);
            EmitMovMemDispFromReg(8, Rax, Rcx);
            EmitXor32(Rax);
            EmitMovMemFromReg(SlotOffset("$allIndex"), Rax); // elemIdx = 0
            EmitMovMemFromReg(SlotOffset("$pathStart"), Rax); // segStart = 0
            EmitMovRegFromMem(Rcx, StrSearchLenSlot);
            EmitRegReg(0x85, Rcx, Rcx);
            EmitJccLocal(0x4, emptySepLabel);            // je emptySep
            MarkLocalLabel(loopLabel);
            EmitMovRegFromMem(Rax, SlotOffset("$allIndex"));
            EmitMovRegFromMem(Rcx, SlotOffset("$pathTotal"));
            EmitRegReg(0x39, Rax, Rcx);
            EmitJccLocal(0x3, doneLabel);                // jae done
            EmitMovRegFromMem(Rax, SlotOffset("$pathStart"));
            EmitMovMemFromReg(StrNumSlot, Rax);
            EmitStringIndexOfSearch();
            EmitMovRegFromMem(Rax, StrNum2Slot);
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0xC, tailLabel);                // jl tail
            EmitMovRegFromMem(Rax, StrNum2Slot);
            EmitMovRegFromMem(Rcx, SlotOffset("$pathStart"));
            EmitRegReg(0x29, Rax, Rcx);
            EmitMovMemFromReg(SlotOffset("$pathEff"), Rax);
            EmitStrAllocElementAndStore();
            EmitMovRegFromMem(Rax, StrNum2Slot);
            EmitMovRegFromMem(Rcx, StrSearchLenSlot);
            EmitRegReg(0x01, Rax, Rcx);
            EmitMovMemFromReg(SlotOffset("$pathStart"), Rax);
            EmitIncSlot("$allIndex");
            EmitJmp(loopLabel);
            MarkLocalLabel(tailLabel);
            EmitMovRegFromMem(Rax, SlotOffset("$allIndex"));
            EmitMovRegFromMem(Rcx, SlotOffset("$pathTotal"));
            EmitRegReg(0x39, Rax, Rcx);
            EmitJccLocal(0x3, doneLabel);                // jae done
            EmitMovRegFromMem(Rax, SlotOffset("$pathSegLen"));
            EmitMovRegFromMem(Rcx, SlotOffset("$pathStart"));
            EmitRegReg(0x29, Rax, Rcx);
            EmitMovMemFromReg(SlotOffset("$pathEff"), Rax);
            EmitStrAllocElementAndStore();
            EmitJmp(doneLabel);
            MarkLocalLabel(emptySepLabel);
            string charLoop = NewLocalLabel("str-split-char-loop");
            MarkLocalLabel(charLoop);
            EmitMovRegFromMem(Rax, SlotOffset("$allIndex"));
            EmitMovRegFromMem(Rcx, SlotOffset("$pathTotal"));
            EmitRegReg(0x39, Rax, Rcx);
            EmitJccLocal(0x3, doneLabel);                // jae done
            EmitMovRegImm64(Rax, 1);
            EmitMovMemFromReg(SlotOffset("$pathEff"), Rax);
            EmitMovRegFromMem(Rax, SlotOffset("$allIndex"));
            EmitMovMemFromReg(SlotOffset("$pathStart"), Rax);
            EmitStrAllocElementAndStore();
            EmitIncSlot("$allIndex");
            EmitJmp(charLoop);
            MarkLocalLabel(doneLabel);
        }

        /// <summary>Allocate a string element from $pathSeg[$pathStart..+$pathEff)
        /// and store it into results[$allIndex].</summary>
        private void EmitStrAllocElementAndStore()
        {
            EmitMovRegFromMem(Rdx, SlotOffset("$pathEff"));
            EmitRegReg(0x01, Rdx, Rdx);
            Emit(0x48, 0x83, 0xC2, 0x12);
            EmitXor32(Rcx);
            Emit(0x41, 0xB8); EmitInt32(0x3000);
            Emit(0x41, 0xB9); EmitInt32(0x40);
            EmitCallVirtualAllocRaw();
            EmitMovMemFromReg(SlotOffset("$allElem"), Rax);
            EmitMovRegFromMem(Rcx, SlotOffset("$pathEff"));
            EmitMovMemDispFromReg(0, Rax, Rcx);
            EmitRegReg(0x01, Rcx, Rcx);
            EmitMovMemDispFromReg(8, Rax, Rcx);
            EmitMovRegFromMem(Rax, SlotOffset("$allElem"));
            Emit(0x48, 0x83, 0xC0, 0x10);
            EmitMovMemFromReg(SlotOffset("$pathDst"), Rax);
            EmitCopyPathSlice();
            EmitMovRegFromMem(Rax, SlotOffset("$allResults"));
            EmitMovRegFromMem(Rcx, SlotOffset("$allIndex"));
            EmitMovRegFromMem(Rdx, SlotOffset("$allElem"));
            EmitMovMemIndexFromReg(Rax, Rcx, Rdx, 16);
        }

        private void EmitStrTrim(IrInstruction instruction, IrOperand obj, bool trimStart, bool trimEnd)
        {
            EmitStringSetup(obj, OperationName(instruction));
            int startSlot = SlotOffset("$pathStart");
            int endSlot = SlotOffset("$pathEnd");
            EmitXor32(Rax);
            EmitMovMemFromReg(startSlot, Rax);
            EmitMovRegFromMem(Rax, SlotOffset("$pathSegLen"));
            EmitMovMemFromReg(endSlot, Rax);
            if (trimStart)
            {
                string loop = NewLocalLabel("str-trim-start-loop");
                string advance = NewLocalLabel("str-trim-start-advance");
                string done = NewLocalLabel("str-trim-start-done");
                MarkLocalLabel(loop);
                EmitMovRegFromMem(Rax, startSlot);
                EmitMovRegFromMem(Rcx, SlotOffset("$pathSegLen"));
                EmitRegReg(0x39, Rax, Rcx);
                EmitJccLocal(0x3, done);                 // jae done
                EmitMovRegFromMem(Rax, SlotOffset("$pathSeg"));
                EmitMovRegFromMem(Rcx, startSlot);
                EmitLoadCharWord(Rdx, Rax, Rcx);
                EmitJumpIfTrimChar(advance);
                EmitJmp(done);
                MarkLocalLabel(advance);
                EmitIncSlot("$pathStart");
                EmitJmp(loop);
                MarkLocalLabel(done);
            }
            if (trimEnd)
            {
                string loop = NewLocalLabel("str-trim-end-loop");
                string advance = NewLocalLabel("str-trim-end-advance");
                string done = NewLocalLabel("str-trim-end-done");
                MarkLocalLabel(loop);
                EmitMovRegFromMem(Rax, endSlot);
                EmitMovRegFromMem(Rcx, startSlot);
                EmitRegReg(0x39, Rax, Rcx);
                EmitJccLocal(0x6, done);                 // jbe done (end <= start)
                EmitMovRegFromMem(Rax, SlotOffset("$pathSeg"));
                EmitMovRegFromMem(Rcx, endSlot);
                Emit(0x48, 0xFF, 0xC9);                  // dec rcx (end-1)
                EmitLoadCharWord(Rdx, Rax, Rcx);
                EmitJumpIfTrimChar(advance);
                EmitJmp(done);
                MarkLocalLabel(advance);
                EmitDecSlot("$pathEnd");
                EmitJmp(loop);
                MarkLocalLabel(done);
            }
            EmitMovRegFromMem(Rax, endSlot);
            EmitMovRegFromMem(Rcx, startSlot);
            EmitRegReg(0x29, Rax, Rcx);
            EmitMovMemFromReg(SlotOffset("$pathEff"), Rax);
            EmitMovMemFromReg(SlotOffset("$pathTotal"), Rax);
            EmitAllocPathResult(instruction);
            EmitCopyPathSlice();
        }

        private void EmitStrCase(IrInstruction instruction, IrOperand obj, bool upper)
        {
            EmitStringSetup(obj, OperationName(instruction));
            EmitMovRegFromMem(Rax, SlotOffset("$pathSegLen"));
            EmitMovMemFromReg(SlotOffset("$pathTotal"), Rax);
            EmitAllocPathResult(instruction);
            string loop = NewLocalLabel("str-case-loop");
            string done = NewLocalLabel("str-case-done");
            EmitXor32(Rax);
            EmitMovMemFromReg(SlotOffset("$pathIdx"), Rax);
            MarkLocalLabel(loop);
            EmitMovRegFromMem(Rax, SlotOffset("$pathIdx"));
            EmitMovRegFromMem(Rcx, SlotOffset("$pathSegLen"));
            EmitRegReg(0x39, Rax, Rcx);
            EmitJccLocal(0x3, done);                     // jae done
            EmitMovRegFromMem(Rax, SlotOffset("$pathSeg"));
            EmitMovRegFromMem(Rcx, SlotOffset("$pathIdx"));
            EmitLoadCharWord(Rdx, Rax, Rcx);
            string noConv = NewLocalLabel("str-case-noconv");
            if (upper)
            {
                Emit(0x66, 0x83, 0xFA, (byte)'a');       // cmp dx, 'a'
                EmitJccLocal(0x2, noConv);               // jb noconv
                Emit(0x66, 0x83, 0xFA, (byte)'z');       // cmp dx, 'z'
                EmitJccLocal(0x7, noConv);               // ja noconv
                Emit(0x66, 0x83, 0xEA, 32);              // sub dx, 32
            }
            else
            {
                Emit(0x66, 0x83, 0xFA, (byte)'A');       // cmp dx, 'A'
                EmitJccLocal(0x2, noConv);               // jb noconv
                Emit(0x66, 0x83, 0xFA, (byte)'Z');       // cmp dx, 'Z'
                EmitJccLocal(0x7, noConv);               // ja noconv
                Emit(0x66, 0x83, 0xC2, 32);              // add dx, 32
            }
            MarkLocalLabel(noConv);
            EmitMovRegFromMem(Rax, SlotOffset("$pathBase"));
            EmitMovRegFromMem(Rcx, SlotOffset("$pathIdx"));
            EmitStoreCharWord(Rdx, Rax, Rcx);
            EmitIncSlot("$pathIdx");
            EmitJmp(loop);
            MarkLocalLabel(done);
        }

        private void EmitStrReplace(IrInstruction instruction, IrOperand obj, bool all)
        {
            EmitStringSetup(obj, OperationName(instruction));
            if (instruction.Arguments.Count < 2)
                throw Unsupported($"string method '{(all ? "replaceAll" : "replace")}' requires search and replacement arguments", instruction);
            LoadIntOperand(instruction.Arguments[0].Operand, Rax, OperationName(instruction));
            EmitMovMemFromReg(StrArgSlot, Rax);
            LoadIntOperand(instruction.Arguments[1].Operand, Rax, OperationName(instruction));
            EmitMovMemFromReg(StrReplSlot, Rax);
            EmitMovRegFromMem(Rax, StrArgSlot);
            EmitMovRegFromMemDisp(Rcx, Rax, 0);
            EmitMovMemFromReg(StrSearchLenSlot, Rcx);
            EmitMovRegFromMem(Rax, StrReplSlot);
            EmitMovRegFromMemDisp(Rcx, Rax, 0);
            EmitMovMemFromReg(SlotOffset("$strBits"), Rcx); // replLen
            if (!all)
            {
                EmitXor32(Rax);
                EmitMovMemFromReg(StrNumSlot, Rax);
                EmitStringIndexOfSearch();
                string foundLabel = NewLocalLabel("str-replace-found");
                string posReady = NewLocalLabel("str-replace-pos-ready");
                EmitMovRegFromMem(Rax, StrNum2Slot);
                EmitRegReg(0x85, Rax, Rax);
                EmitJccLocal(0xD, foundLabel);           // jge found
                EmitMovRegFromMem(Rax, SlotOffset("$pathSegLen"));
                EmitMovMemFromReg(StrNum2Slot, Rax);     // pos = len (append nothing)
                EmitXor32(Rax);
                EmitMovMemFromReg(StrSearchLenSlot, Rax); // searchLen := 0 for total math
                EmitJmp(posReady);
                MarkLocalLabel(foundLabel);
                MarkLocalLabel(posReady);
                EmitMovRegFromMem(Rax, SlotOffset("$pathSegLen"));
                EmitMovRegFromMem(Rcx, StrSearchLenSlot);
                EmitRegReg(0x29, Rax, Rcx);
                EmitMovRegFromMem(Rcx, SlotOffset("$strBits"));
                EmitRegReg(0x01, Rax, Rcx);
                EmitMovMemFromReg(SlotOffset("$pathTotal"), Rax);
                EmitAllocPathResult(instruction);
                EmitXor32(Rax);
                EmitMovMemFromReg(SlotOffset("$pathStart"), Rax);
                EmitMovRegFromMem(Rax, StrNum2Slot);
                EmitMovMemFromReg(SlotOffset("$pathEff"), Rax);
                EmitCopyPathSlice();
                EmitAdvancePathDst();
                EmitMovRegFromMem(Rax, StrReplSlot);
                EmitMovMemFromReg(SlotOffset("$pathSeg"), Rax);
                EmitXor32(Rax);
                EmitMovMemFromReg(SlotOffset("$pathStart"), Rax);
                EmitMovRegFromMem(Rax, SlotOffset("$strBits"));
                EmitMovMemFromReg(SlotOffset("$pathEff"), Rax);
                EmitCopyPathSlice();
                EmitAdvancePathDst();
                LoadIntOperand(obj, Rax, OperationName(instruction));
                EmitMovMemFromReg(SlotOffset("$pathSeg"), Rax);
                EmitMovRegFromMem(Rax, StrNum2Slot);
                EmitMovRegFromMem(Rcx, StrSearchLenSlot);
                EmitRegReg(0x01, Rax, Rcx);
                EmitMovMemFromReg(SlotOffset("$pathStart"), Rax);
                EmitMovRegFromMem(Rax, SlotOffset("$pathSegLen"));
                EmitMovRegFromMem(Rcx, SlotOffset("$pathStart"));
                EmitRegReg(0x29, Rax, Rcx);
                EmitMovMemFromReg(SlotOffset("$pathEff"), Rax);
                EmitCopyPathSlice();
                return;
            }
            // replaceAll: empty-search insertion is handled by the generic loop
            // (search matches at the scan position every time, advancing by one
            // char per copy in the fill tail via searchLen==0 step below).
            string countDone = NewLocalLabel("str-replaceall-count-done");
            string countLoop = NewLocalLabel("str-replaceall-count-loop");
            EmitXor32(Rax);
            EmitMovMemFromReg(SlotOffset("$allIndex"), Rax); // count = 0
            EmitMovMemFromReg(StrNumSlot, Rax);              // scan pos = 0
            MarkLocalLabel(countLoop);
            EmitStringIndexOfSearch();
            EmitMovRegFromMem(Rax, StrNum2Slot);
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0xC, countDone);                // jl countDone
            EmitIncSlot("$allIndex");
            EmitMovRegFromMem(Rax, StrNum2Slot);
            EmitMovRegFromMem(Rcx, StrSearchLenSlot);
            EmitRegReg(0x01, Rax, Rcx);
            EmitMovMemFromReg(StrNumSlot, Rax);
            EmitMovRegFromMem(Rcx, SlotOffset("$pathSegLen"));
            EmitRegReg(0x39, Rax, Rcx);
            EmitJccLocal(0x6, countLoop);                // jbe countLoop (scan still in range)
            EmitJmp(countDone);
            MarkLocalLabel(countDone);
            // total = len + count * (replLen - searchLen)
            EmitMovRegFromMem(Rax, SlotOffset("$strBits"));
            EmitMovRegFromMem(Rcx, StrSearchLenSlot);
            EmitRegReg(0x29, Rax, Rcx);
            EmitMovRegFromMem(Rdx, SlotOffset("$allIndex"));
            Emit(0x48, 0x0F, 0xAF, ModRm(3, Rax, Rdx));  // imul rax, rdx
            EmitMovRegFromMem(Rcx, SlotOffset("$pathSegLen"));
            EmitRegReg(0x01, Rax, Rcx);
            EmitMovMemFromReg(SlotOffset("$pathTotal"), Rax);
            EmitAllocPathResult(instruction);
            string fillLoop = NewLocalLabel("str-replaceall-fill-loop");
            string tailLabel = NewLocalLabel("str-replaceall-tail");
            EmitXor32(Rax);
            EmitMovMemFromReg(StrNumSlot, Rax);          // scan pos = 0
            EmitMovMemFromReg(SlotOffset("$pathStart"), Rax); // chunk start = 0
            MarkLocalLabel(fillLoop);
            EmitStringIndexOfSearch();
            EmitMovRegFromMem(Rax, StrNum2Slot);
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0xC, tailLabel);                // jl tail
            EmitMovRegFromMem(Rax, StrNum2Slot);
            EmitMovRegFromMem(Rcx, SlotOffset("$pathStart"));
            EmitRegReg(0x29, Rax, Rcx);
            EmitMovMemFromReg(SlotOffset("$pathEff"), Rax);
            EmitCopyPathSlice();
            EmitAdvancePathDst();
            EmitMovRegFromMem(Rax, StrReplSlot);
            EmitMovMemFromReg(SlotOffset("$pathSeg"), Rax);
            EmitXor32(Rax);
            EmitMovMemFromReg(SlotOffset("$pathStart"), Rax);
            EmitMovRegFromMem(Rax, SlotOffset("$strBits"));
            EmitMovMemFromReg(SlotOffset("$pathEff"), Rax);
            EmitCopyPathSlice();
            EmitAdvancePathDst();
            LoadIntOperand(obj, Rax, OperationName(instruction));
            EmitMovMemFromReg(SlotOffset("$pathSeg"), Rax);
            EmitMovRegFromMem(Rax, StrNum2Slot);
            EmitMovRegFromMem(Rcx, StrSearchLenSlot);
            EmitRegReg(0x01, Rax, Rcx);
            EmitMovMemFromReg(StrNumSlot, Rax);
            EmitMovMemFromReg(SlotOffset("$pathStart"), Rax);
            // Empty search: advance one extra character to guarantee progress.
            EmitMovRegFromMem(Rcx, StrSearchLenSlot);
            EmitRegReg(0x85, Rcx, Rcx);
            string stepOk = NewLocalLabel("str-replaceall-step-real");
            EmitJccLocal(0x5, stepOk);
            EmitIncSlot("$pathStart");
            EmitMovRegFromMem(Rax, SlotOffset("$pathStart"));
            EmitMovMemFromReg(StrNumSlot, Rax);
            MarkLocalLabel(stepOk);
            EmitJmp(fillLoop);
            MarkLocalLabel(tailLabel);
            EmitMovRegFromMem(Rax, SlotOffset("$pathSegLen"));
            EmitMovRegFromMem(Rcx, SlotOffset("$pathStart"));
            EmitRegReg(0x29, Rax, Rcx);
            EmitMovMemFromReg(SlotOffset("$pathEff"), Rax);
            EmitCopyPathSlice();
        }

        private void EmitStrRepeat(IrInstruction instruction, IrOperand obj)
        {
            EmitStringSetup(obj, OperationName(instruction));
            EmitArgNumberToSlot(instruction, 0, StrNumSlot);
            string trapLabel = NewLocalLabel("str-repeat-trap");
            string loopLabel = NewLocalLabel("str-repeat-loop");
            string doneLabel = NewLocalLabel("str-repeat-done");
            EmitMovRegFromMem(Rax, StrNumSlot);
            EmitRegReg(0x85, Rax, Rax);
            EmitJccLocal(0xC, trapLabel);                // jl trap (negative count)
            EmitMovRegFromMem(Rax, SlotOffset("$pathSegLen"));
            EmitMovRegFromMem(Rdx, StrNumSlot);
            Emit(0x48, 0x0F, 0xAF, ModRm(3, Rax, Rdx));  // imul rax, rdx
            EmitMovMemFromReg(SlotOffset("$pathTotal"), Rax);
            EmitAllocPathResult(instruction);
            EmitXor32(Rax);
            EmitMovMemFromReg(SlotOffset("$pathIdx"), Rax);
            MarkLocalLabel(loopLabel);
            EmitMovRegFromMem(Rax, SlotOffset("$pathIdx"));
            EmitMovRegFromMem(Rcx, StrNumSlot);
            EmitRegReg(0x39, Rax, Rcx);
            EmitJccLocal(0x3, doneLabel);                // jae done
            EmitXor32(Rax);
            EmitMovMemFromReg(SlotOffset("$pathStart"), Rax);
            EmitMovRegFromMem(Rax, SlotOffset("$pathSegLen"));
            EmitMovMemFromReg(SlotOffset("$pathEff"), Rax);
            EmitCopyPathSlice();
            EmitAdvancePathDst();
            EmitIncSlot("$pathIdx");
            EmitJmp(loopLabel);
            MarkLocalLabel(trapLabel);
            Emit(0x0F, 0x0B);                            // ud2 (RangeError analogue)
            MarkLocalLabel(doneLabel);
        }

        private void EmitStrPad(IrInstruction instruction, IrOperand obj, bool padStart)
        {
            EmitStringSetup(obj, OperationName(instruction));
            EmitArgNumberToSlot(instruction, 0, StrNumSlot); // maxLen
            if (instruction.Arguments.Count > 1)
            {
                LoadIntOperand(instruction.Arguments[1].Operand, Rax, OperationName(instruction));
                EmitMovMemFromReg(StrArgSlot, Rax);
            }
            else
            {
                EmitLeaString(Rax, internStringBlob(" "));
                EmitMovMemFromReg(StrArgSlot, Rax);
            }
            string originalLabel = NewLocalLabel("str-pad-original");
            string needPadLabel = NewLocalLabel("str-pad-needpad");
            string doneLabel = NewLocalLabel("str-pad-done");
            string padLoop = NewLocalLabel("str-pad-loop");
            string padDone = NewLocalLabel("str-pad-paddone");
            EmitMovRegFromMem(Rax, SlotOffset("$pathSegLen"));
            EmitMovRegFromMem(Rcx, StrNumSlot);
            EmitRegReg(0x39, Rax, Rcx);
            EmitJccLocal(0x3, originalLabel);            // jae original (len >= maxLen)
            EmitMovRegFromMem(Rax, StrArgSlot);
            EmitMovRegFromMemDisp(Rcx, Rax, 0);
            EmitRegReg(0x85, Rcx, Rcx);
            EmitJccLocal(0x4, originalLabel);            // je original (empty pad)
            EmitJmp(needPadLabel);
            MarkLocalLabel(originalLabel);
            EmitMovRegFromMem(Rax, SlotOffset("$pathSeg"));
            EmitMovMemFromReg(SlotOffset(instruction.Result!), Rax);
            EmitJmp(doneLabel);
            MarkLocalLabel(needPadLabel);
            EmitMovRegFromMem(Rax, StrNumSlot);          // total = maxLen
            EmitMovMemFromReg(SlotOffset("$pathTotal"), Rax);
            EmitAllocPathResult(instruction);
            EmitMovRegFromMem(Rax, StrNumSlot);
            EmitMovRegFromMem(Rcx, SlotOffset("$pathSegLen"));
            EmitRegReg(0x29, Rax, Rcx);
            EmitMovMemFromReg(StrNum2Slot, Rax);         // needed
            EmitXor32(Rax);
            EmitMovMemFromReg(SlotOffset("$pathIdx"), Rax); // pad i = 0
            if (padStart)
            {
                MarkLocalLabel(padLoop);
                EmitMovRegFromMem(Rax, SlotOffset("$pathIdx"));
                EmitMovRegFromMem(Rcx, StrNum2Slot);
                EmitRegReg(0x39, Rax, Rcx);
                EmitJccLocal(0x3, padDone);              // jae padDone
                EmitMovRegFromMem(Rax, StrArgSlot);
                EmitMovRegFromMemDisp(Rcx, Rax, 0);      // rcx = padLen
                EmitMovRegFromMem(Rax, SlotOffset("$pathIdx"));
                Emit(0x48, 0x99);                        // cqo
                Emit(0x48, 0xF7, 0xF9);                  // idiv rcx -> rdx remainder
                EmitMovRegFromMem(Rax, StrArgSlot);
                EmitLoadCharWord(Rcx, Rax, Rdx);         // char = pad[rem]
                EmitMovRegFromMem(Rax, SlotOffset("$pathBase"));
                EmitMovRegFromMem(R8, SlotOffset("$pathIdx"));
                EmitStoreCharWord(Rcx, Rax, R8);
                EmitIncSlot("$pathIdx");
                EmitJmp(padLoop);
                MarkLocalLabel(padDone);
                // dst = base+16+needed*2, then copy source
                EmitMovRegFromMem(Rax, SlotOffset("$pathBase"));
                EmitMovRegFromMem(Rcx, StrNum2Slot);
                EmitRegReg(0x01, Rcx, Rcx);
                EmitRegReg(0x01, Rax, Rcx);
                Emit(0x48, 0x83, 0xC0, 0x10);            // add rax, 16
                EmitMovMemFromReg(SlotOffset("$pathDst"), Rax);
                EmitXor32(Rax);
                EmitMovMemFromReg(SlotOffset("$pathStart"), Rax);
                EmitMovRegFromMem(Rax, SlotOffset("$pathSegLen"));
                EmitMovMemFromReg(SlotOffset("$pathEff"), Rax);
                EmitCopyPathSlice();
            }
            else
            {
                EmitXor32(Rax);
                EmitMovMemFromReg(SlotOffset("$pathStart"), Rax);
                EmitMovRegFromMem(Rax, SlotOffset("$pathSegLen"));
                EmitMovMemFromReg(SlotOffset("$pathEff"), Rax);
                EmitCopyPathSlice();
                EmitAdvancePathDst();
                MarkLocalLabel(padLoop);
                EmitMovRegFromMem(Rax, SlotOffset("$pathIdx"));
                EmitMovRegFromMem(Rcx, StrNum2Slot);
                EmitRegReg(0x39, Rax, Rcx);
                EmitJccLocal(0x3, padDone);              // jae padDone
                EmitMovRegFromMem(Rax, StrArgSlot);
                EmitMovRegFromMemDisp(Rcx, Rax, 0);
                EmitMovRegFromMem(Rax, SlotOffset("$pathIdx"));
                Emit(0x48, 0x99);                        // cqo
                Emit(0x48, 0xF7, 0xF9);                  // idiv rcx
                EmitMovRegFromMem(Rax, StrArgSlot);
                EmitLoadCharWord(Rcx, Rax, Rdx);
                EmitMovRegFromMem(Rax, SlotOffset("$pathDst"));
                Emit(0x66, Rex(w: false), 0x89, ModRm(2, Rcx, Rax));
                EmitInt32(0);                            // mov [rax], cx
                Emit(0x48, 0x83, 0xC0, 0x02);            // add rax, 2
                EmitMovMemFromReg(SlotOffset("$pathDst"), Rax);
                EmitIncSlot("$pathIdx");
                EmitJmp(padLoop);
                MarkLocalLabel(padDone);
            }
            MarkLocalLabel(doneLabel);
        }

        private void EmitStrConcat(IrInstruction instruction, IrOperand obj)
        {
            EmitStringSetup(obj, OperationName(instruction));
            EmitMovRegFromMem(Rax, SlotOffset("$pathSegLen"));
            EmitMovMemFromReg(SlotOffset("$pathTotal"), Rax);
            for (int i = 0; i < instruction.Arguments.Count; i++)
            {
                EmitConvertToString(instruction.Arguments[i].Operand, StrArgSlot, instruction);
                EmitMovRegFromMem(Rax, SlotOffset("$pathTotal"));
                EmitMovRegFromMem(Rcx, StrArgSlot);
                EmitMovRegFromMemDisp(Rcx, Rcx, 0);
                EmitRegReg(0x01, Rax, Rcx);
                EmitMovMemFromReg(SlotOffset("$pathTotal"), Rax);
            }
            EmitAllocPathResult(instruction);
            EmitXor32(Rax);
            EmitMovMemFromReg(SlotOffset("$pathStart"), Rax);
            EmitMovRegFromMem(Rax, SlotOffset("$pathSegLen"));
            EmitMovMemFromReg(SlotOffset("$pathEff"), Rax);
            EmitCopyPathSlice();
            EmitAdvancePathDst();
            for (int i = 0; i < instruction.Arguments.Count; i++)
            {
                EmitConvertToString(instruction.Arguments[i].Operand, StrArgSlot, instruction);
                EmitMovRegFromMem(Rax, StrArgSlot);
                EmitMovMemFromReg(SlotOffset("$pathSeg"), Rax);
                EmitXor32(Rax);
                EmitMovMemFromReg(SlotOffset("$pathStart"), Rax);
                EmitMovRegFromMem(Rax, StrArgSlot);
                EmitMovRegFromMemDisp(Rax, Rax, 0);
                EmitMovMemFromReg(SlotOffset("$pathEff"), Rax);
                EmitCopyPathSlice();
                EmitAdvancePathDst();
            }
        }


        /// <summary>Jump to <paramref name="label"/> when the code pointer
        /// parked in $arrTmp is one of <paramref name="names"/> (identity
        /// dispatch for indirect calls, residual cleanup P1.2).</summary>
        private void EmitJumpIfCallableExpectsThis(string expectsThisLabel)
        {
            var names = signatureByFunction
                .Where(kv => kv.Value.ExpectsThisAny)
                .Select(kv => kv.Key)
                .ToList();
            EmitJumpIfCallableInGroup(names, expectsThisLabel);
        }

        private void EmitJumpIfCallableInGroup(IReadOnlyList<string> names, string label)
        {
            foreach (string name in names)
            {
                EmitLeaFunction(Rax, name);
                Emit(0x48, 0x3B, 0x84, 0x24); // cmp rax, [rsp + disp32] ($arrTmp; mod=10)
                EmitInt32(ArrTmpSlot);
                EmitJccLocal(0x4, label); // je group
            }
        }

        /// <summary>Module functions grouped by call signature for identity
        /// dispatch: expects-this, explicit parameter classes (excluding a
        /// $this parameter), and float-return. Method contexts also treat
        /// plain functions whose bodies use `this` as expects-this (their
        /// prologue parks rcx, TR-037); plain-call contexts only count a
        /// real $this parameter.</summary>
        /// <summary>Full parameter-class array for spread placement, indexed
        /// by overall position (a leading Int slot for the implicit this).</summary>
        private static NumType[] SpreadFullClasses(bool expectsThis, IReadOnlyList<NumType> explicitClasses) =>
            expectsThis ? new[] { NumType.Int }.Concat(explicitClasses).ToArray() : explicitClasses.ToArray();

        private List<(bool ExpectsThis, NumType[] Classes, bool ReturnsFloat, List<string> Names)> IndirectCallGroups(bool methodContext)
        {
            var groups = new Dictionary<string, (bool, NumType[], bool, List<string>)>(StringComparer.Ordinal);
            foreach ((string name, var sig) in signatureByFunction)
            {
                bool expectsThis = methodContext ? sig.ExpectsThisAny : sig.ExpectsThisParam;
                NumType[] classes = sig.ExpectsThisParam ? sig.Classes.Skip(1).ToArray() : sig.Classes;
                string key = $"{expectsThis}|{string.Join(",", classes)}|{sig.ReturnsFloat}";
                if (!groups.TryGetValue(key, out var group))
                    groups[key] = group = (expectsThis, classes, sig.ReturnsFloat, []);
                group.Item4.Add(name);
            }
            return groups.Values.ToList();
        }

        private void EmitMethodCall(IrInstruction instruction)
        {
            if (instruction.Left is null || instruction.MethodName is null) throw Unsupported(instruction);
            IrOperand objOperand = instruction.Left.Value;
            AllocLayout? layout = OperandLayout(objOperand);

            // String intrinsics and numeric toString (TR-038).
            if (layout is { IsString: true })
            {
                EmitStringMethodCall(instruction, instruction.MethodName);
                return;
            }
            string callDoneLabel = NewLocalLabel("method-call-done");
            // Buffer receivers answer toString(enc) at runtime regardless of
            // the static operand type (P3.11: unannotated chunk params).
            if (instruction.MethodName == "toString")
            {
                string notBufferLabel = NewLocalLabel("tostring-notbuffer");
                LoadIntOperand(objOperand, Rax, OperationName(instruction));
                EmitJumpIfNotHeapShaped(notBufferLabel);
                EmitMovRegFromMemDisp(Rcx, Rax, 8);
                EmitMovRegImm64(Rdx, BufferMagic);
                EmitRegReg(0x39, Rcx, Rdx);
                EmitJccLocal(0x5, notBufferLabel); // jne notBuffer
                EmitBufferToString(instruction, objOperand);
                EmitJmp(callDoneLabel);
                MarkLocalLabel(notBufferLabel);
                bool numericToString = OperandType(objOperand) is NumType.Int or NumType.Float or NumType.Bool;
                if (numericToString)
                {
                    if (instruction.Result is null) throw Unsupported(instruction);
                    EmitConvertToString(objOperand, SlotOffset(instruction.Result), instruction);
                }
                MarkLocalLabel(callDoneLabel);
                if (numericToString) return;
            }

            // Array library (TR-039): intrinsic loops over header[0] length.
            if (layout is { IsArray: true })
            {
                EmitArrayMethodCall(instruction, objOperand);
                return;
            }

            string? directName = null;
            if (layout?.ClassName is { } className)
            {
                string candidate = $"{className}.{instruction.MethodName}";
                if (functionsByName.ContainsKey(candidate)) directName = candidate;
            }
            if (instruction.Name == "super")
            {
                // super.m(): lookup starts at the base prototype, never direct.
                directName = null;
            }
            else if (directName is null && objOperand is { Kind: IrOperandKind.FunctionReference, Name: { } ctorRef }
                && functionsByName.ContainsKey($"{ctorRef}.{instruction.MethodName}"))
            {
                // Static method call on the class name (TR-040).
                directName = $"{ctorRef}.{instruction.MethodName}";
            }

            if (instruction.Arguments.Any(a => a.IsSpread))
            {
                // Spread method calls (residual cleanup): resolve the callable
                // first (the find clobbers argument registers), then expand.
                // Own done label: the C# return below skips the tail mark.
                string spreadDoneLabel = NewLocalLabel("spread-method-done");
                string op = OperationName(instruction);
                LoadIntOperand(objOperand, Rcx, op);
                EmitMovMemFromReg(SlotOffset("$concatL"), Rcx); // park `this`
                if (directName is null)
                {
                    if (layout is not null && layout.Fields.Contains(instruction.MethodName))
                    {
                        int disp = 16 + FieldIndex(layout, instruction.MethodName) * 8;
                        LoadIntOperand(objOperand, Rax, op);
                        EmitMovRegFromMemDisp(Rax, Rax, disp);
                        // Unwrap closure-valued fields like the dyn path.
                        string spreadFieldLegacyLabel = NewLocalLabel("spread-field-method-legacy");
                        string spreadFieldReadyLabel = NewLocalLabel("spread-field-method-ready");
                        EmitMovRegFromMemDisp(Rcx, Rax, 0);
                        EmitMovRegImm64(Rdx, 2);
                        EmitRegReg(0x39, Rcx, Rdx);
                        EmitJccLocal(0x5, spreadFieldLegacyLabel);
                        EmitMovRegFromMemDisp(Rcx, Rax, 8);
                        EmitRegReg(0x39, Rcx, Rdx);
                        EmitJccLocal(0x5, spreadFieldLegacyLabel);
                        EmitMovRegFromMemDisp(R10, Rax, 24);        // closure env
                        EmitMovRegFromMemDisp(Rax, Rax, 16);        // closure code
                        EmitJmp(spreadFieldReadyLabel);
                        MarkLocalLabel(spreadFieldLegacyLabel);
                        if (_slotOffsets.TryGetValue("$envSelf", out int spreadFieldEnvOff))
                            EmitMovRegFromMem(R10, spreadFieldEnvOff);
                        MarkLocalLabel(spreadFieldReadyLabel);
                        EmitMovMemFromReg(ArrTmpSlot, Rax);
                    }
                    else
                    {
                        string legacyLabel = NewLocalLabel("spread-method-legacy");
                        string readyLabel = NewLocalLabel("spread-method-ready");
                        string missLabel = NewLocalLabel("spread-method-miss");
                        if (instruction.Name == "super" && _slotOffsets.TryGetValue("$super", out int superSlotOff))
                            EmitMovRegFromMem(Rax, superSlotOff);
                        else
                            LoadIntOperand(objOperand, Rax, op);
                        EmitMovMemFromReg(DynObjSlot, Rax);
                        EmitLeaString(Rax, internStringBlob(instruction.MethodName));
                        EmitMovMemFromReg(DynKeySlot, Rax);
                        EmitDynFindChain(mayBeString: layout is null);
                        EmitMovRegFromMem(Rax, DynNodeSlot);
                        EmitRegReg(0x85, Rax, Rax);
                        EmitJccLocal(0x4, missLabel);
                        EmitMovRegFromMemDisp(Rax, Rax, 24);
                        EmitMovRegFromMemDisp(Rcx, Rax, 0);
                        EmitMovRegImm64(Rdx, 2);
                        EmitRegReg(0x39, Rcx, Rdx);
                        EmitJccLocal(0x5, legacyLabel);
                        EmitMovRegFromMemDisp(Rcx, Rax, 8);
                        EmitRegReg(0x39, Rcx, Rdx);
                        EmitJccLocal(0x5, legacyLabel);
                        EmitMovRegFromMemDisp(R10, Rax, 24);
                        EmitMovRegFromMemDisp(Rax, Rax, 16);
                        EmitJmp(readyLabel);
                        MarkLocalLabel(legacyLabel);
                        if (_slotOffsets.TryGetValue("$envSelf", out int legacyEnvOff))
                            EmitMovRegFromMem(R10, legacyEnvOff);
                        EmitJmp(readyLabel);
                        MarkLocalLabel(missLabel);
                        {
                            string notStringLabel2 = NewLocalLabel("spread-method-notstring");
                            string fbTrapLabel = NewLocalLabel("spread-method-trap");
                            LoadIntOperand(objOperand, Rax, op);
                            EmitJumpIfNotStringShaped(notStringLabel2);
                            if (instruction.MethodName is "slice" or "substring" or "charAt" or "at" or "charCodeAt"
                                or "indexOf" or "includes" or "startsWith" or "endsWith" or "split"
                                or "trim" or "trimStart" or "trimEnd" or "toUpperCase" or "toLowerCase"
                                or "replace" or "replaceAll" or "repeat" or "padStart" or "padEnd" or "concat")
                            {
                                EmitStringMethodCall(instruction, instruction.MethodName);
                                EmitJmp(spreadDoneLabel);
                            }
                            EmitJmp(fbTrapLabel);
                            MarkLocalLabel(notStringLabel2);
                            LoadIntOperand(objOperand, Rax, op);
                            EmitJumpIfNotHeapShaped(fbTrapLabel);
                            if (instruction.MethodName is "push" or "pop" or "shift" or "unshift"
                                or "includes" or "indexOf" or "map" or "filter" or "forEach"
                                or "find" or "some" or "every" or "reduce"
                                or "join" or "slice" or "concat" or "fill" or "reverse")
                            {
                                EmitArrayMethodCall(instruction, objOperand);
                                EmitJmp(spreadDoneLabel);
                            }
                            MarkLocalLabel(fbTrapLabel);
                        }
                        Emit(0x0F, 0x0B);
                        MarkLocalLabel(readyLabel);
                        EmitMovMemFromReg(ArrTmpSlot, Rax);
                    }
                }
                else if (_slotOffsets.TryGetValue("$envSelf", out int methodEnvOff2))
                {
                    EmitMovRegFromMem(R10, methodEnvOff2);
                }
                IReadOnlyList<NumType>? spreadParamClasses = directName is not null
                    && signatureByFunction.TryGetValue(directName, out var directSpreadSig)
                    ? directSpreadSig.Classes
                    : null;
                if (directName is null)
                {
                    // Identity dispatch by signature group (P1.3): placement
                    // flags follow the matched callee's parameter classes;
                    // unknown callees keep the expects-this fallback tails.
                    // Plain functions/arrows called as methods take spread
                    // arguments from overall offset 0 (no `this` shift).
                    string spreadFallbackThis = NewLocalLabel("spread-method-fb-this");
                    string spreadFallbackCall = NewLocalLabel("spread-method-fb-call");
                    void EmitSpreadMethodTail(int overallOffset, IReadOnlyList<NumType>? fullClasses, bool returnsFloat)
                    {
                        EmitSpreadPlacement(instruction, overallOffset, overallOffset, fullClasses);
                        if (overallOffset == 1) EmitMovRegFromMem(Rcx, SlotOffset("$concatL")); // restore `this`
                        EmitMovRegFromMem(Rax, ArrTmpSlot);
                        EmitSubRsp(544);
                        Emit(0xFF, 0xD0); // call rax
                        EmitAddRsp(544);
                        if (instruction.Result is not null)
                        {
                            int resultOffset = SlotOffset(instruction.Result);
                            if (returnsFloat) EmitMovsdMemFromXmm(resultOffset, 0);
                            else EmitMovMemFromReg(resultOffset, Rax);
                        }
                    }
                    var spreadGroups = IndirectCallGroups(methodContext: true);
                    var spreadGroupLabels = spreadGroups.Select(_ => NewLocalLabel("spread-method-sig")).ToList();
                    for (int gi = 0; gi < spreadGroups.Count; gi++)
                        EmitJumpIfCallableInGroup(spreadGroups[gi].Names, spreadGroupLabels[gi]);
                    EmitJumpIfCallableExpectsThis(spreadFallbackThis);
                    EmitSpreadMethodTail(0, null, returnsFloat: false);
                    EmitJmp(spreadFallbackCall);
                    MarkLocalLabel(spreadFallbackThis);
                    EmitSpreadMethodTail(1, null, returnsFloat: false);
                    MarkLocalLabel(spreadFallbackCall);
                    EmitJmp(spreadDoneLabel);
                    for (int gi = 0; gi < spreadGroups.Count; gi++)
                    {
                        MarkLocalLabel(spreadGroupLabels[gi]);
                        var group = spreadGroups[gi];
                        EmitSpreadMethodTail(group.ExpectsThis ? 1 : 0,
                            SpreadFullClasses(group.ExpectsThis, group.Classes), group.ReturnsFloat);
                        EmitJmp(spreadDoneLabel);
                    }
                }
                else
                {
                    EmitSpreadPlacement(instruction, overallOffset: 1, intClassStart: 1, spreadParamClasses);
                    EmitMovRegFromMem(Rcx, SlotOffset("$concatL")); // restore `this`
                }
                if (directName is null) EmitMovRegFromMem(Rax, ArrTmpSlot); // before sub (slot offsets are pre-sub)
                EmitSubRsp(544); // fixed spread frame: stack args were placed at this depth
                if (directName is not null)
                {
                    Emit(0xE8);
                    _callFixups.Add((_code.Count, directName));
                    EmitInt32(0);
                }
                else
                {
                    Emit(0xFF, 0xD0); // call rax (loaded pre-sub above)
                }
                EmitAddRsp(544);
                if (instruction.Result is not null)
                {
                    int resultOffset = SlotOffset(instruction.Result);
                    bool calleeReturnsFloat = directName is not null
                        && TypeOfRuntime(functionsByName[directName].ReturnType) == NumType.Float;
                    if (calleeReturnsFloat) EmitMovsdMemFromXmm(resultOffset, 0);
                    else EmitMovMemFromReg(resultOffset, Rax);
                }
                MarkLocalLabel(spreadDoneLabel);
                return;
            }

            // Resolve the callable BEFORE loading arguments: the dynamic find
            // clobbers rcx/rdx scratch (residual cleanup â€” dyn method calls with
            // arguments previously lost them). The code pointer is parked in
            // $arrTmp; closure env (r10) survives the argument loads below.
            if (directName is null)
            {
                // Load the function-valued field into rax BEFORE adjusting rsp
                // (slot offsets are relative to the pre-shadow rsp).
                if (layout is not null && layout.Fields.Contains(instruction.MethodName))
                {
                    int disp = 16 + FieldIndex(layout, instruction.MethodName) * 8;
                    LoadIntOperand(objOperand, Rax, OperationName(instruction));
                    EmitMovRegFromMemDisp(Rax, Rax, disp);
                    // Function-valued fields may hold closures (capturing
                    // arrows/functions): unwrap {code, env} like the dyn path.
                    string fieldLegacyLabel = NewLocalLabel("field-method-legacy");
                    string fieldReadyLabel = NewLocalLabel("field-method-ready");
                    EmitMovRegFromMemDisp(Rcx, Rax, 0);
                    EmitMovRegImm64(Rdx, 2);
                    EmitRegReg(0x39, Rcx, Rdx);
                    EmitJccLocal(0x5, fieldLegacyLabel);        // jne legacy (raw code pointer)
                    EmitMovRegFromMemDisp(Rcx, Rax, 8);
                    EmitRegReg(0x39, Rcx, Rdx);
                    EmitJccLocal(0x5, fieldLegacyLabel);        // jne legacy
                    EmitMovRegFromMemDisp(R10, Rax, 24);        // closure env
                    EmitMovRegFromMemDisp(Rax, Rax, 16);        // closure code
                    EmitJmp(fieldReadyLabel);
                    MarkLocalLabel(fieldLegacyLabel);
                    if (_slotOffsets.TryGetValue("$envSelf", out int fieldEnvOff))
                        EmitMovRegFromMem(R10, fieldEnvOff); // caller env for raw function values
                    MarkLocalLabel(fieldReadyLabel);
                    EmitMovMemFromReg(ArrTmpSlot, Rax); // park code pointer across argument loads
                }
                else
                {
                    if (layout is { IsString: true })
                        throw Unsupported($"Call '{instruction.MethodName}' on a string value", instruction);
                    // Dynamic/prototype method lookup (TR-037): find the callable
                    // in the dyn map chain; closures unwrap to {code, env}.
                    string legacyLabel = NewLocalLabel("dyn-method-legacy");
                    string readyLabel = NewLocalLabel("dyn-method-ready");
                    string trapLabel = NewLocalLabel("dyn-method-trap");
                    // The find sequence clobbers rcx; park `this` across it (TR-037).
                    LoadIntOperand(objOperand, Rcx, OperationName(instruction));
                    EmitMovMemFromReg(SlotOffset("$concatL"), Rcx);
                    if (instruction.Name == "super" && _slotOffsets.TryGetValue("$super", out int superSlotOff2))
                        EmitMovRegFromMem(Rax, superSlotOff2); // lookup starts at base prototype (TR-040)
                    else
                        LoadIntOperand(objOperand, Rax, OperationName(instruction));
                    EmitMovMemFromReg(DynObjSlot, Rax);
                    EmitLeaString(Rax, internStringBlob(instruction.MethodName));
                    EmitMovMemFromReg(DynKeySlot, Rax);
                    EmitDynFindChain(mayBeString: layout is null);
                    EmitMovRegFromMem(Rax, DynNodeSlot);
                    EmitRegReg(0x85, Rax, Rax);
                    EmitJccLocal(0x4, trapLabel);          // je trap (undefined method)
                    EmitMovRegFromMemDisp(Rax, Rax, 24);   // value
                    EmitMovRegFromMemDisp(Rcx, Rax, 0);
                    EmitMovRegImm64(Rdx, 2);
                    EmitRegReg(0x39, Rcx, Rdx);            // cmp rcx, rdx (closure header count)
                    EmitJccLocal(0x5, legacyLabel);        // jne legacy
                    EmitMovRegFromMemDisp(Rcx, Rax, 8);
                    EmitRegReg(0x39, Rcx, Rdx);            // cmp rcx, rdx (capacity 2)
                    EmitJccLocal(0x5, legacyLabel);        // jne legacy
                    EmitMovRegFromMemDisp(R10, Rax, 24);   // closure env
                    EmitMovRegFromMemDisp(Rax, Rax, 16);   // closure code
                    EmitJmp(readyLabel);
                    MarkLocalLabel(legacyLabel);
                    if (_slotOffsets.TryGetValue("$envSelf", out int legacyEnvOff2))
                        EmitMovRegFromMem(R10, legacyEnvOff2); // caller env for raw function values
                    EmitJmp(readyLabel);
                    MarkLocalLabel(trapLabel);
                    {
                        // Unannotated receivers (layout unknown at compile time)
                        // miss the dynamic map; string-shaped values dispatch to
                        // the string intrinsics, other heap-shaped values to the
                        // array library (residual cleanup).
                        string notStringLabel = NewLocalLabel("method-fb-notstring");
                        string fbTrapLabel = NewLocalLabel("method-fb-trap");
                        LoadIntOperand(objOperand, Rax, OperationName(instruction));
                        EmitJumpIfNotStringShaped(notStringLabel);
                        if (instruction.MethodName is "slice" or "substring" or "charAt" or "at" or "charCodeAt"
                            or "indexOf" or "includes" or "startsWith" or "endsWith" or "split"
                            or "trim" or "trimStart" or "trimEnd" or "toUpperCase" or "toLowerCase"
                            or "replace" or "replaceAll" or "repeat" or "padStart" or "padEnd" or "concat")
                        {
                            EmitStringMethodCall(instruction, instruction.MethodName);
                            EmitJmp(callDoneLabel);
                        }
                        EmitJmp(fbTrapLabel);
                        MarkLocalLabel(notStringLabel);
                        LoadIntOperand(objOperand, Rax, OperationName(instruction));
                        EmitJumpIfNotHeapShaped(fbTrapLabel);
                        if (instruction.MethodName is "push" or "pop" or "shift" or "unshift"
                            or "includes" or "indexOf" or "map" or "filter" or "forEach"
                            or "find" or "some" or "every" or "reduce"
                            or "join" or "slice" or "concat" or "fill" or "reverse")
                        {
                            EmitArrayMethodCall(instruction, objOperand);
                            EmitJmp(callDoneLabel);
                        }
                        // Buffer receivers (TR-043): values whose header[8]
                        // holds the buffer magic answer toString(enc).
                        {
                            string bufMissLabel = NewLocalLabel("method-buf-miss");
                            LoadIntOperand(objOperand, Rax, OperationName(instruction));
                            EmitJumpIfNotHeapShaped(bufMissLabel);
                            EmitRegReg(0x89, Rcx, Rax);
                            Emit(0x48, 0x83, 0xE1, 0x07); // and rcx, 7
                            EmitJccLocal(0x5, bufMissLabel);
                            EmitMovRegFromMemDisp(Rcx, Rax, 8);
                            EmitMovRegImm64(Rdx, BufferMagic);
                            EmitRegReg(0x39, Rcx, Rdx);
                            EmitJccLocal(0x5, bufMissLabel); // header8 != buffer magic
                            if (instruction.MethodName == "toString")
                            {
                                EmitBufferToString(instruction, objOperand);
                                EmitJmp(callDoneLabel);
                            }
                            MarkLocalLabel(bufMissLabel);
                        }
                        // Stream receivers (TR-046): header[8] == stream magic
                        // answer .on(event, callback).
                        {
                            string streamMissLabel = NewLocalLabel("method-stream-miss");
                            LoadIntOperand(objOperand, Rax, OperationName(instruction));
                            EmitJumpIfNotHeapShaped(streamMissLabel);
                            EmitRegReg(0x89, Rcx, Rax);
                            Emit(0x48, 0x83, 0xE1, 0x07); // and rcx, 7
                            EmitJccLocal(0x5, streamMissLabel);
                            EmitMovRegFromMemDisp(Rcx, Rax, 8);
                            EmitMovRegImm64(Rdx, StreamMagic);
                            EmitRegReg(0x39, Rcx, Rdx);
                            EmitJccLocal(0x5, streamMissLabel); // header8 != stream magic
                            if (instruction.MethodName == "on")
                            {
                                EmitStreamOn(instruction, objOperand);
                                EmitJmp(callDoneLabel);
                            }
                            if (instruction.MethodName == "pipe")
                            {
                                EmitStreamPipeGeneric(instruction, objOperand);
                                EmitJmp(callDoneLabel);
                            }
                            MarkLocalLabel(streamMissLabel);
                        }
                        // Write-stream receivers (P3.16): header[8] ==
                        // WriteStreamMagic answers write/end.
                        {
                            string writeMissLabel = NewLocalLabel("method-writestream-miss");
                            LoadIntOperand(objOperand, Rax, OperationName(instruction));
                            EmitJumpIfNotHeapShaped(writeMissLabel);
                            EmitRegReg(0x89, Rcx, Rax);
                            Emit(0x48, 0x83, 0xE1, 0x07); // and rcx, 7
                            EmitJccLocal(0x5, writeMissLabel);
                            EmitMovRegFromMemDisp(Rcx, Rax, 8);
                            EmitMovRegImm64(Rdx, WriteStreamMagic);
                            EmitRegReg(0x39, Rcx, Rdx);
                            EmitJccLocal(0x5, writeMissLabel); // header8 != write-stream magic
                            if (instruction.MethodName == "write")
                            {
                                EmitWriteStreamWrite(instruction, objOperand);
                                EmitJmp(callDoneLabel);
                            }
                            if (instruction.MethodName == "end")
                            {
                                EmitWriteStreamEnd(instruction, objOperand);
                                EmitJmp(callDoneLabel);
                            }
                            MarkLocalLabel(writeMissLabel);
                        }
                        // HttpServer receivers (TR-054): header[8] == server
                        // magic answers listen/close/address.
                        {
                            string missLabel = NewLocalLabel("method-httpserver-miss");
                            LoadIntOperand(objOperand, Rax, OperationName(instruction));
                            EmitJumpIfNotHeapShaped(missLabel);
                            EmitRegReg(0x89, Rcx, Rax);
                            Emit(0x48, 0x83, 0xE1, 0x07); // and rcx, 7
                            EmitJccLocal(0x5, missLabel);
                            EmitMovRegFromMemDisp(Rcx, Rax, 8);
                            EmitMovRegImm64(Rdx, HttpServerMagic);
                            EmitRegReg(0x39, Rcx, Rdx);
                            EmitJccLocal(0x5, missLabel); // header8 != http-server magic
                            if (instruction.MethodName == "listen")
                            {
                                EmitHttpListen(instruction, objOperand);
                                EmitJmp(callDoneLabel);
                            }
                            if (instruction.MethodName == "close")
                            {
                                EmitHttpClose(instruction, objOperand);
                                EmitJmp(callDoneLabel);
                            }
                            if (instruction.MethodName == "address")
                            {
                                EmitHttpAddress(instruction, objOperand);
                                EmitJmp(callDoneLabel);
                            }
                            MarkLocalLabel(missLabel);
                        }
                        // HttpRes receivers (TR-054): header[8] == res magic.
                        {
                            string missLabel = NewLocalLabel("method-httpres-miss");
                            LoadIntOperand(objOperand, Rax, OperationName(instruction));
                            EmitJumpIfNotHeapShaped(missLabel);
                            EmitRegReg(0x89, Rcx, Rax);
                            Emit(0x48, 0x83, 0xE1, 0x07); // and rcx, 7
                            EmitJccLocal(0x5, missLabel);
                            EmitMovRegFromMemDisp(Rcx, Rax, 8);
                            EmitMovRegImm64(Rdx, HttpResMagic);
                            EmitRegReg(0x39, Rcx, Rdx);
                            EmitJccLocal(0x5, missLabel); // header8 != http-res magic
                            if (instruction.MethodName == "writeHead")
                            {
                                EmitHttpWriteHead(instruction, objOperand);
                                EmitJmp(callDoneLabel);
                            }
                            if (instruction.MethodName == "write")
                            {
                                EmitHttpResWrite(instruction, objOperand);
                                EmitJmp(callDoneLabel);
                            }
                            if (instruction.MethodName == "end")
                            {
                                EmitHttpResEnd(instruction, objOperand);
                                EmitJmp(callDoneLabel);
                            }
                            if (instruction.MethodName == "setHeader")
                            {
                                EmitHttpSetHeader(instruction, objOperand);
                                EmitJmp(callDoneLabel);
                            }
                            if (instruction.MethodName == "getHeader")
                            {
                                EmitHttpGetHeader(instruction, objOperand, hasOnly: false);
                                EmitJmp(callDoneLabel);
                            }
                            if (instruction.MethodName == "hasHeader")
                            {
                                EmitHttpGetHeader(instruction, objOperand, hasOnly: true);
                                EmitJmp(callDoneLabel);
                            }
                            if (instruction.MethodName == "removeHeader")
                            {
                                EmitHttpRemoveHeader(instruction, objOperand);
                                EmitJmp(callDoneLabel);
                            }
                            MarkLocalLabel(missLabel);
                        }
                        // HttpReq receivers (TR-054): header[8] == req magic answers on().
                        {
                            string missLabel = NewLocalLabel("method-httpreq-miss");
                            LoadIntOperand(objOperand, Rax, OperationName(instruction));
                            EmitJumpIfNotHeapShaped(missLabel);
                            EmitRegReg(0x89, Rcx, Rax);
                            Emit(0x48, 0x83, 0xE1, 0x07); // and rcx, 7
                            EmitJccLocal(0x5, missLabel);
                            EmitMovRegFromMemDisp(Rcx, Rax, 8);
                            EmitMovRegImm64(Rdx, HttpReqMagic);
                            EmitRegReg(0x39, Rcx, Rdx);
                            EmitJccLocal(0x5, missLabel); // header8 != http-req magic
                            if (instruction.MethodName == "on")
                            {
                                EmitHttpReqOn(instruction, objOperand);
                                EmitJmp(callDoneLabel);
                            }
                            MarkLocalLabel(missLabel);
                        }
                        // HttpClientReq receivers (TR-055): header[8] == client-req magic.
                        {
                            string missLabel = NewLocalLabel("method-httpclientreq-miss");
                            LoadIntOperand(objOperand, Rax, OperationName(instruction));
                            EmitJumpIfNotHeapShaped(missLabel);
                            EmitRegReg(0x89, Rcx, Rax);
                            Emit(0x48, 0x83, 0xE1, 0x07); // and rcx, 7
                            EmitJccLocal(0x5, missLabel);
                            EmitMovRegFromMemDisp(Rcx, Rax, 8);
                            EmitMovRegImm64(Rdx, HttpClientReqMagic);
                            EmitRegReg(0x39, Rcx, Rdx);
                            EmitJccLocal(0x5, missLabel); // header8 != http-client-req magic
                            if (instruction.MethodName == "write")
                            {
                                EmitHttpClientWrite(instruction, objOperand);
                                EmitJmp(callDoneLabel);
                            }
                            if (instruction.MethodName == "end")
                            {
                                EmitHttpClientEnd(instruction, objOperand);
                                EmitJmp(callDoneLabel);
                            }
                            if (instruction.MethodName == "on")
                            {
                                EmitHttpClientReqOn(instruction, objOperand);
                                EmitJmp(callDoneLabel);
                            }
                            MarkLocalLabel(missLabel);
                        }
                        // HttpClientRes receivers (TR-055): header[8] == client-res magic.
                        {
                            string missLabel = NewLocalLabel("method-httpclientres-miss");
                            LoadIntOperand(objOperand, Rax, OperationName(instruction));
                            EmitJumpIfNotHeapShaped(missLabel);
                            EmitRegReg(0x89, Rcx, Rax);
                            Emit(0x48, 0x83, 0xE1, 0x07); // and rcx, 7
                            EmitJccLocal(0x5, missLabel);
                            EmitMovRegFromMemDisp(Rcx, Rax, 8);
                            EmitMovRegImm64(Rdx, HttpClientResMagic);
                            EmitRegReg(0x39, Rcx, Rdx);
                            EmitJccLocal(0x5, missLabel); // header8 != http-client-res magic
                            if (instruction.MethodName == "on")
                            {
                                EmitHttpClientResOn(instruction, objOperand);
                                EmitJmp(callDoneLabel);
                            }
                            MarkLocalLabel(missLabel);
                        }
                        MarkLocalLabel(fbTrapLabel);
                    }
                    Emit(0x0F, 0x0B);                      // ud2: calling an undefined method
                    MarkLocalLabel(readyLabel);
                    EmitMovMemFromReg(ArrTmpSlot, Rax);    // park code pointer across argument loads
                }
            }

            // Emit one argument-load + call tail. $this-first callees receive
            // `this` as overall argument 0 (offset 1); plain functions and
            // arrows called as methods receive explicit arguments from
            // offset 0 (residual cleanup). Direct callees are known
            // $this-first methods/statics (offset 1); indirect callees are
            // discriminated by code-pointer identity against the module's
            // $this-first functions.
            void EmitMethodCallTail(int overallOffset, IReadOnlyList<NumType>? classes, bool dual, bool returnsFloat)
            {
                if (overallOffset == 1)
                    LoadIntOperand(objOperand, Rcx, OperationName(instruction)); // this = overall argument 0
                var plans = classes is null
                    ? PlanArguments(instruction, overallOffset, overallOffset)
                    : PlanArgumentsWithClasses(instruction, overallOffset, overallOffset, classes);
                if (dual)
                    LoadRegisterArgumentsDual(instruction, plans, overallOffset);
                else
                    LoadRegisterArguments(instruction, plans);
                int subAmount = CallFrameSubAmount(plans);
                EmitStackArguments(instruction, plans, subAmount);

                // Method activations receive the caller's environment in r10 (TR-036);
                // closure env was already loaded by the dynamic find above (the
                // layout-field unwrap sets r10 itself now, so no reload here).
                if (directName is not null && _slotOffsets.TryGetValue("$envSelf", out int methodEnvOff))
                    EmitMovRegFromMem(R10, methodEnvOff);
                if (directName is null) EmitMovRegFromMem(Rax, ArrTmpSlot);

                EmitSubRsp(subAmount); // shadow space + stack arguments (TR-020)
                if (directName is not null)
                {
                    Emit(0xE8);
                    _callFixups.Add((_code.Count, directName));
                    EmitInt32(0);
                }
                else
                {
                    Emit(0xFF, 0xD0); // call rax (function-valued field, TR-018)
                }
                EmitAddRsp(subAmount);

                if (instruction.Result is not null)
                {
                    int resultOffset = SlotOffset(instruction.Result);
                    if (returnsFloat) EmitMovsdMemFromXmm(resultOffset, 0);
                    else EmitMovMemFromReg(resultOffset, Rax);
                }
            }

            if (directName is not null)
            {
                var directSig = signatureByFunction[directName];
                NumType[] directClasses = directSig.ExpectsThisParam ? directSig.Classes.Skip(1).ToArray() : directSig.Classes;
                EmitMethodCallTail(1, directClasses, dual: false, directSig.ReturnsFloat);
            }
            else
            {
                // Identity dispatch by signature group (P1.2); unknown
                // callees fall back to the previous offset-1 dual-load tail.
                var groups = IndirectCallGroups(methodContext: true);
                var groupLabels = groups.Select(_ => NewLocalLabel("method-sig")).ToList();
                for (int gi = 0; gi < groups.Count; gi++)
                    EmitJumpIfCallableInGroup(groups[gi].Names, groupLabels[gi]);
                EmitMethodCallTail(1, null, dual: true, returnsFloat: false);
                EmitJmp(callDoneLabel);
                for (int gi = 0; gi < groups.Count; gi++)
                {
                    MarkLocalLabel(groupLabels[gi]);
                    var group = groups[gi];
                    EmitMethodCallTail(group.ExpectsThis ? 1 : 0, group.Classes, dual: false, group.ReturnsFloat);
                    EmitJmp(callDoneLabel);
                }
            }
            MarkLocalLabel(callDoneLabel);
        }
    }
}
