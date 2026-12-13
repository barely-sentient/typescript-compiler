using TypeScriptRuntime.CodeGeneration;

// CLI compiler driver (TR-047): tsrt <entry.ts> [-o <output.exe>]
// Compiles the entry file (with relative imports) to a standalone windows
// executable; the output defaults to the entry path with a .exe extension.
string? entry = null;
string? output = null;
for (int i = 0; i < args.Length; i++)
{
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
    Console.Error.WriteLine("usage: tsrt <entry.ts> [-o <output.exe>]");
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
