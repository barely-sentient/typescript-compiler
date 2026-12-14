// <summary>
// WindowsX64CodeGenerator.cs — x64 machine-code generation, entry shell.
//
// This file holds the outer generator (module compilation, extern
// binding scans, handler-blob layout) and the FunctionCompiler class
// shell (frame/slot allocation, the type-inference pre-pass). Every
// per-subsystem emitter lives in a sibling partial file
// (WindowsX64CodeGenerator.FunctionCompiler.&lt;Area&gt;.cs) — start with
// Objects for the runtime layout invariants, then Binary/Calls for
// expression and invocation lowering. The layering is ADR-0001:
// codegen owns bytes on the wire; stdlib TypeScript owns messages.
// </summary>

using System.Buffers.Binary;
using TypeScriptRuntime.IntermediateRepresentation;
using TypeScriptRuntime.Tokenisation;
using TypeScriptRuntime.TypeSystem;

namespace TypeScriptRuntime.CodeGeneration;

/// <summary>Machine-code compilation failure naming the unsupported IR operation (TR-012-B).</summary>
/// <param name="message">What could not be lowered, naming the operation.</param>
/// <param name="instruction">The offending IR instruction, when available.</param>
public sealed class MachineCodeException(string message, IrInstruction? instruction = null) : Exception(message)
{
    /// <summary>The offending IR instruction, when available.</summary>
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
    /// <summary>Raw machine-code bytes for the whole module.</summary>
    public byte[] Bytes { get; } = bytes;
    /// <summary>Per-function byte offsets within <see cref="Bytes"/>.</summary>
    public IReadOnlyDictionary<string, int> FunctionOffsets { get; } = functionOffsets;

    /// <summary>True when the handler/microtask state blob terminates the image (TR-021/TR-033/TR-026).</summary>
    public bool HasHandlerBlob { get; } = hasHandlerBlob;

    /// <summary>Image offsets of disp32 fields in `lea` instructions targeting the handler slot.</summary>
    public IReadOnlyList<int> HandlerLeaDispOffsets { get; } = handlerLeaDispOffsets ?? [];
    /// <summary>Resolved SDK extern addresses by name (empty in import/Linux modes).</summary>
    public IReadOnlyDictionary<string, IntPtr> ExternBindings { get; } =
        externBindings ?? new Dictionary<string, IntPtr>(StringComparer.Ordinal);

    /// <summary>Catalogue info for each bound extern (DLL/export), for PE import emission (TR-016).</summary>
    public IReadOnlyDictionary<string, SdkExternInfo> ExternImports { get; } =
        externImports ?? new Dictionary<string, SdkExternInfo>(StringComparer.Ordinal);

    /// <summary>Import-mode call sites (empty in absolute-pointer mode).</summary>
    public IReadOnlyList<ExternCallSite> ExternCallSites { get; } = externCallSites ?? [];

    /// <summary>Byte offset of a compiled function in <see cref="Bytes"/>.</summary>
    /// <param name="name">IR function name (module-prefixed after linking).</param>
    /// <exception cref="KeyNotFoundException">No such function in the image.</exception>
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
public sealed partial class WindowsX64CodeGenerator
{
    /// <summary>Size of the trailing state blob: handler head, thrown value, microtask
    /// queue head/tail, call depth, draining flag, cached argv array, global
    /// environment pointer (TR-026/TR-036), arena base/offset/capacity/temp,
    /// nextTick queue head/tail, timer list head and next timer id (TR-045),
    /// promise registry head and initial-stack pointer (TR-048/TR-049),
    /// http listen/connection list heads (TR-054).</summary>
    public const int HandlerBlobSize = 208;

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

    /// <summary>Compiles a whole IR module to a machine-code image.</summary>
    /// <param name="module">The lowered (and possibly linked) module to compile.</param>
    /// <returns>Image bytes, function offsets, and resolved extern bindings.</returns>
    /// <exception cref="MachineCodeException">An IR operation outside the supported subset.</exception>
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
            .Any(i => i.Left is { Kind: IrOperandKind.FunctionReference, Name: "$nodeSetTimeout" or "$nodeSetInterval" or "$nodeClearTimeout" or "$nodeProcessNextTick" or "$nodeProcessOn" or "$nodeProcessKill" or "$nodeProcessOff" or "$nodeChildSpawn" or "$nodeChildSetCallback" or "$nodeChildGetPid" or "$nodeChildTerminate" or "$nodeChildWriteStdin" or "$nodeChildCloseStdin" or "$nodeChildGetExitCode" or "$nodeDgramCreateSocket" or "$nodeDgramBind" or "$nodeDgramSend" or "$nodeDgramClose" or "$nodeDgramSetCallback" or "$nodeDgramGetBoundPort" or "$nodeDgramGetAddress" or "$nodeDnsResolveAll" or "$nodeDnsReverseLookup" or "$nodeOsPlatform" or "$nodeOsArch" or "$nodeOsUptimeMs" or "$nodeOsCpuCount" or "$nodeOsCpuModel" or "$nodeOsTotalMem" or "$nodeOsFreeMem" or "$nodeOsReleasePacked" or "$nodeOsHostname" });
        // HTTP servers/clients (TR-054/TR-055) and net (layered SDK) keep the
        // epilogue alive on sockets. TLS (TR-056/057) additionally gates the
        // WinHTTP/Schannel pump emission: its binder calls must not leak
        // thunks/imports into programs (or Linux builds) that never use tls.
        bool moduleUsesTls = module.Functions
            .SelectMany(f => f.AllInstructions)
            .Any(i => i.Left is { Kind: IrOperandKind.FunctionReference, Name: "$nodeTlsConnect" or "$nodeTlsCreateServer" });
        bool moduleUsesHttpServer = moduleUsesTls || module.Functions
            .SelectMany(f => f.AllInstructions)
            .Any(i => i.Left is { Kind: IrOperandKind.FunctionReference, Name: "$nodeNetCreateServer" or "$nodeNetConnect" });
        // TR-070: drain bodies are emitted once as shared synthetic
        // functions instead of inline per-function epilogue copies
        // (linked images were ~8MB at ~26-61KB of drain per function).
        bool emitMicrotaskDrain = moduleUsesPromises || moduleUsesTimers || moduleUsesHttpServer;
        bool emitEventLoop = moduleUsesTimers || moduleUsesHttpServer;
        var functions = module.Functions.ToList();
        // Both synthetics may be referenced together (await sites always call
        // $drainMicrotasks; epilogues call $drainEventLoop when timers/http
        // are present), so they are not mutually exclusive (TR-067 fix).
        if (emitEventLoop)
            functions.Add(new IrFunction("$drainEventLoop", [], null, [new IrBasicBlock("entry", [])]));
        if (emitMicrotaskDrain)
            functions.Add(new IrFunction("$drainMicrotasks", [], null, [new IrBasicBlock("entry", [])]));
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
        var compilers = functions.Select(function => new FunctionCompiler(
            function, returnTypes, externBindings, _importExternCalls, _linuxMode, _binder, classLayouts,
            thisLayoutsByFunction, InternString, emitMicrotaskDrain, emitEventLoop, moduleUsesTls, envFields, envValueTypes, protoSlotByClass,
            envFieldLayouts, stringReturningFunctions, signatureByFunction)).ToList();
        foreach (var analysing in compilers) analysing.AnalyseLayouts();
        for (int fi = 0; fi < compilers.Count; fi++)
        {
            IrFunction fn = functions[fi];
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
            var function = functions[fi];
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
                    foreach (IrInstruction instruction in functions[fi].AllInstructions)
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
            offsets[functions[fi].Name] = total;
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
            if (target.StartsWith("$nodeBuffer", StringComparison.Ordinal)) { Bind("WideCharToMultiByte"); Bind("MultiByteToWideChar"); Bind("VirtualAlloc"); continue; } // Buffer conversions (TR-043)
            if (target == "$nodeObjectKeys") { Bind("VirtualAlloc"); continue; } // Object.keys enumeration (residual cleanup)
            if (target is "$nodeNetCreateServer" or "$nodeNetConnect") { Bind("VirtualAlloc"); Bind("WideCharToMultiByte"); Bind("WSAStartup"); Bind("socket"); Bind("bind"); Bind("listen"); Bind("accept"); Bind("connect"); Bind("getaddrinfo"); Bind("freeaddrinfo"); Bind("send"); Bind("recv"); Bind("select"); Bind("closesocket"); Bind("setsockopt"); Bind("getsockname"); Bind("inet_addr"); Bind("inet_ntop"); continue; } // net primitives (layered SDK)
            if (target is "$nodeTlsConnect" or "$nodeTlsCreateServer") { Bind("VirtualAlloc"); Bind("WideCharToMultiByte"); Bind("MultiByteToWideChar"); Bind("WinHttpOpen"); Bind("WinHttpConnect"); Bind("WinHttpOpenRequest"); Bind("WinHttpSendRequest"); Bind("WinHttpReceiveResponse"); Bind("WinHttpReadData"); Bind("WinHttpQueryHeaders"); Bind("WinHttpQueryDataAvailable"); Bind("WinHttpCloseHandle"); Bind("WinHttpSetOption"); Bind("AcquireCredentialsHandleW"); Bind("FreeCredentialsHandle"); Bind("AcceptSecurityContext"); Bind("DeleteSecurityContext"); Bind("EncryptMessage"); Bind("DecryptMessage"); Bind("QueryContextAttributesW"); Bind("PFXImportCertStore"); Bind("CertEnumCertificatesInStore"); Bind("CertDuplicateCertificateContext"); Bind("CertFreeCertificateContext"); Bind("CertCloseStore"); Bind("CryptStringToBinaryW"); Bind("CryptStringToBinaryA"); Bind("ioctlsocket"); Bind("CreateFileW"); Bind("GetFileSizeEx"); Bind("ReadFile"); Bind("CloseHandle"); continue; } // tls transport (layered SDK)
            if (target is "$nodeStreamPipeStdout" or "$nodeStreamPipeStderr") { Bind("GetStdHandle"); Bind("WriteFile"); Bind("CreateFileW"); Bind("GetFileSizeEx"); Bind("ReadFile"); Bind("CloseHandle"); Bind("VirtualAlloc"); Bind("MultiByteToWideChar"); continue; } // stream pipe to stdio (P3.11)
            if (target == "$nodeCryptoPrimRandomBytes") { Bind("VirtualAlloc"); Bind("BCryptGenRandom"); Bind("BCryptOpenAlgorithmProvider"); continue; } // crypto primitive (TR-061)
            if (target is "$nodeChildSpawn" or "$nodeChildSetCallback" or "$nodeChildGetPid" or "$nodeChildTerminate" or "$nodeChildWriteStdin" or "$nodeChildCloseStdin" or "$nodeChildGetExitCode") { Bind("VirtualAlloc"); Bind("CreateProcessW"); Bind("CreatePipe"); Bind("SetHandleInformation"); Bind("GetStdHandle"); Bind("CloseHandle"); Bind("GetLastError"); Bind("TerminateProcess"); Bind("WriteFile"); Bind("WaitForSingleObject"); Bind("GetExitCodeProcess"); Bind("PeekNamedPipe"); Bind("ReadFile"); Bind("Sleep"); continue; } // child_process prims (TR-062)
            if (target is "$nodeDgramCreateSocket" or "$nodeDgramBind" or "$nodeDgramSend" or "$nodeDgramClose" or "$nodeDgramSetCallback" or "$nodeDgramGetBoundPort" or "$nodeDgramGetAddress") { Bind("VirtualAlloc"); Bind("WSAStartup"); Bind("socket"); Bind("bind"); Bind("sendto"); Bind("recvfrom"); Bind("ioctlsocket"); Bind("getsockname"); Bind("inet_addr"); Bind("inet_ntop"); Bind("closesocket"); Bind("WSAGetLastError"); Bind("Sleep"); continue; } // dgram prims (TR-064)
            if (target is "$nodeDnsResolveAll" or "$nodeDnsReverseLookup") { Bind("VirtualAlloc"); Bind("GetLastError"); Bind("WSAStartup"); Bind("getaddrinfo"); Bind("freeaddrinfo"); Bind("inet_ntop"); Bind("getnameinfo"); Bind("WideCharToMultiByte"); continue; } // dns prims (TR-065)
            if (target is "$nodeOsPlatform" or "$nodeOsArch" or "$nodeOsUptimeMs" or "$nodeOsCpuCount" or "$nodeOsCpuModel" or "$nodeOsTotalMem" or "$nodeOsFreeMem" or "$nodeOsReleasePacked" or "$nodeOsHostname") { Bind("VirtualAlloc"); Bind("GetTickCount64"); Bind("GetSystemInfo"); Bind("GlobalMemoryStatusEx"); Bind("GetComputerNameW"); Bind("RtlGetVersion"); Bind("RegOpenKeyExW"); Bind("RegQueryValueExW"); Bind("RegCloseKey"); continue; } // os prims (TR-066)
            if (target is "$nodeSetTimeout" or "$nodeSetInterval" or "$nodeClearTimeout" or "$nodeProcessNextTick") { Bind("GetTickCount64"); Bind("Sleep"); Bind("VirtualAlloc"); Bind("ExitProcess"); Bind("GetStdHandle"); Bind("WideCharToMultiByte"); Bind("WriteFile"); continue; } // timers (TR-045)
            if (target == "$nodeToStringString")
            {
                Bind("MultiByteToWideChar"); Bind("VirtualAlloc"); Bind("strtod"); Bind("snprintf");
                continue;
            }
            if (target.StartsWith("$nodeProcess", StringComparison.Ordinal) || target.StartsWith("$nodeEnv", StringComparison.Ordinal))
            {
                Bind("GetCommandLineW"); Bind("CommandLineToArgvW"); Bind("GetEnvironmentVariableW"); Bind("GetCurrentDirectoryW");
                Bind("ExitProcess"); Bind("VirtualAlloc");
                // Signal prims (TR-063): console handler install + kill.
                Bind("SetConsoleCtrlHandler"); Bind("GetCurrentProcessId"); Bind("OpenProcess"); Bind("TerminateProcess"); Bind("CloseHandle");
                continue;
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

    private sealed partial class FunctionCompiler(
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
        bool moduleUsesTls,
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
        // Untyped-parameter provenance (see AllocateSlots): registers/slots
        // derived from these must dispatch typeof/string conversion on
        // runtime shape despite their seeded Int type.
        private readonly HashSet<string> _untypedParamSlots = new(StringComparer.Ordinal);
        private readonly HashSet<string> _taintedRegs = new(StringComparer.Ordinal);
        private readonly HashSet<string> _taintedSlots = new(StringComparer.Ordinal);

        private bool IsTainted(IrOperand? operand) => operand switch
        {
            { Kind: IrOperandKind.Register, Name: { } rn } => _taintedRegs.Contains(rn),
            { Kind: IrOperandKind.Variable, Name: { } vn } => _taintedSlots.Contains(vn) || _untypedParamSlots.Contains(vn),
            _ => false,
        };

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
            // TR-070: shared drain bodies (synthetic functions with no IR).
            if (function.Name is "$drainEventLoop" or "$drainMicrotasks")
            {
                if (function.Name == "$drainEventLoop") EmitDrainEventLoop();
                else EmitDrainMicrotasks();
                Emit(0xC9, 0xC3); // leave; ret (depth/draining owned by caller epilogue)
                PatchBlockFixups();
                calls = _callFixups;
                return _code.ToArray();
            }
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
        Add("$sigId");
        Add("$sigCb");
        Add("$sigReg");
        Add("$sigNode");
        Add("$sigPrev");
        Add("$sigHandle");
        Add("$sigMsg");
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
            {
                // Unannotated slots seed Int64 (BinaryResultType's "Int wins"
                // rule depends on it), but the value may be anything at
                // runtime: remember untyped params as tainted so typeof and
                // string conversion dispatch on runtime shape instead of
                // trusting the seed (layered-SDK http needed both).
                _slotTypes[parameter.Slot] = parameter.Type is null ? NumType.Int : TypeOfRuntime(parameter.Type);
                if (parameter.Type is null) _untypedParamSlots.Add(parameter.Slot);
            }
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
                            if (_untypedParamSlots.Contains(instruction.Name) || _taintedSlots.Contains(instruction.Name))
                                _taintedRegs.Add(instruction.Result);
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
                            if (IsTainted(instruction.Left)) _taintedSlots.Add(instruction.Name);
                            NumType valueType = OperandType(instruction.Left);
                            if (valueType != NumType.Unknown && _slotTypes.GetValueOrDefault(instruction.Name) == NumType.Unknown)
                                _slotTypes[instruction.Name] = valueType;
                            if (OperandLayout(instruction.Left) is { } storedLayout)
                                _slotLayouts[instruction.Name] = storedLayout;
                            else
                                // Last store wins: a layout-less value overwrites
                                // any layout a previous (e.g. sibling-branch)
                                // store left on this slot.
                                _slotLayouts.Remove(instruction.Name);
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
                            // Taint propagates from the RECEIVER (Left), not the
                            // member name: a member loaded from an untyped/tainted
                            // object is itself tainted (e.g. err.code: number).
                            if (IsTainted(instruction.Left))
                                _taintedRegs.Add(instruction.Result);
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
                            // process.cwd() yields a runtime string (TR-067).
                            if (instruction.Left is { Kind: IrOperandKind.FunctionReference, Name: "$nodeProcessCwd" })
                                _regLayouts[instruction.Result] = new AllocLayout
                                {
                                    IsArray = false, Fields = [], Capacity = int.MaxValue, IsString = true,
                                };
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
                            // toString() yields a string for every receiver kind
                            // (numbers, buffers, objects): seed the result shape
                            // by method name alone, as with string intrinsics.
                            if (instruction.MethodName == "toString")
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
                    // Untyped-parameter taint propagation: any result derived
                    // from a tainted register stays tainted (typeof/conversion
                    // dispatch on runtime shape for it).
                    if (instruction.Result is not null
                        && (IsTainted(instruction.Left) || IsTainted(instruction.Right)
                            || instruction.Arguments.Any(a => IsTainted(a.Operand))))
                        _taintedRegs.Add(instruction.Result);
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
            // Shared drain functions (TR-070) are entered from an epilogue
            // that already decremented depth and set draining: no inc here.
            if (emitMicrotaskDrain && function.Name is not ("$drainEventLoop" or "$drainMicrotasks"))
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
            if (emitEventLoop) EmitCallSharedDrain("$drainEventLoop");
            else EmitCallSharedDrain("$drainMicrotasks");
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

    }
}
