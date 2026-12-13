using TypeScriptRuntime.CodeGeneration;

// TypeScript Engine (tsexe): compiles a TypeScript entry file (with relative
// imports) to a standalone Windows executable; the output defaults to the
// entry path with a .exe extension. Exit codes: 0 ok, 1 compile error, 2 usage.
string? entry = null;
string? output = null;
for (int i = 0; i < args.Length; i++)
{
    if (args[i] is "--help" or "-h")
    {
        Console.WriteLine("tsexe — compile TypeScript to a standalone Windows executable");
        Console.WriteLine("usage: tsexe <entry.ts> [-o <output.exe>]");
        Console.WriteLine("  -o <output.exe>   output path (default: entry file with .exe extension)");
        return 0;
    }
    if (args[i] == "-o" && i + 1 < args.Length)
    {
        output = args[++i];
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
    Console.Error.WriteLine("usage: tsexe <entry.ts> [-o <output.exe>]");
    return 2;
}
try
{
    byte[] pe = new CompilerDriver().EmitExecutableFromEntry(entry);
    string outPath = output ?? Path.ChangeExtension(entry, ".exe");
    File.WriteAllBytes(outPath, pe);
    Console.WriteLine(outPath);
    return 0;
}
catch (Exception ex)
{
    Console.Error.WriteLine(ex.Message);
    return 1;
}
