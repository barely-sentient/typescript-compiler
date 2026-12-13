// <summary>
// Program.cs — the tsexe command-line driver (top-level statements).
//
// Parses `tsexe <entry.ts> [-o <output>] [--target windows|linux]`,
// compiles through CompilerDriver, and writes a standalone PE or ELF
// executable. Exit codes: 0 ok, 1 compile error, 2 usage. Deliberately
// thin: all compilation intelligence lives in the CodeGeneration
// project; this file is only argument handling and file I/O.
// </summary>

using TypeScriptRuntime.CodeGeneration;

// TypeScript Engine (tsexe): compiles a TypeScript entry file (with relative
// imports) to a standalone executable for the selected target (windows PE by
// default, linux ELF with --target linux); the output defaults to the entry
// path with a .exe extension (windows) or no extension (linux).
// Exit codes: 0 ok, 1 compile error, 2 usage.
string? entry = null;
string? output = null;
string target = "windows";
for (int i = 0; i < args.Length; i++)
{
    if (args[i] is "--help" or "-h")
    {
        Console.WriteLine("tsexe — compile TypeScript to a standalone executable");
        Console.WriteLine("usage: tsexe <entry.ts> [-o <output>] [--target windows|linux]");
        Console.WriteLine("  -o <output>            output path (default: entry file with .exe extension, or no extension for linux)");
        Console.WriteLine("  --target <name>        compilation target: windows (default) or linux");
        return 0;
    }
    if (args[i] == "-o" && i + 1 < args.Length)
    {
        output = args[++i];
    }
    else if (args[i] == "--target" && i + 1 < args.Length)
    {
        target = args[++i];
    }
    else if (args[i].StartsWith("--target=", StringComparison.Ordinal))
    {
        target = args[i]["--target=".Length..];
    }
    else if (entry is null)
    {
        entry = args[i];
    }
    else
    {
        Console.Error.WriteLine($"unexpected argument '{args[i]}'");
        return 2;
    }
}
if (entry is null)
{
    Console.Error.WriteLine("usage: tsexe <entry.ts> [-o <output>] [--target windows|linux]");
    return 2;
}
if (target is not ("windows" or "linux"))
{
    Console.Error.WriteLine($"unknown target '{target}' (expected windows or linux)");
    return 2;
}
try
{
    byte[] pe = new CompilerDriver().EmitExecutableFromEntry(entry, target);
    string outPath = output ?? (target == "linux" ? Path.ChangeExtension(entry, null) : Path.ChangeExtension(entry, ".exe"));
    File.WriteAllBytes(outPath, pe);
    Console.WriteLine(outPath);
    return 0;
}
catch (Exception ex)
{
    Console.Error.WriteLine(ex.Message);
    return 1;
}
