// <summary>
// CodeQualityTests.cs — source-level fitness functions for TR-059-C.
//
// These tests enforce the documentation/organization standard from
// ADR-0002 at the source level, complementing the build-level gate
// (GenerateDocumentationFile + CS1591-as-error on every library
// project): every library source file opens with an explanatory
// <summary> header, and the x64 generator stays split into partial
// files instead of regrowing into one file.
// </summary>

using Specman.Testing;

namespace TypeScriptRuntime.CodeGeneration.Tests;

/// <summary>
/// Source-scan fitness tests: file headers on every library source and
/// the generator partial split (TR-059-C).
/// </summary>
public class CodeQualityTests
{
    /// <summary>Library projects in scope for the header standard (tests excluded by design).</summary>
    private static readonly string[] LibraryProjects =
    [
        "TypeScriptRuntime.Tokenisation",
        "TypeScriptRuntime.Parsing",
        "TypeScriptRuntime.TypeSystem",
        "TypeScriptRuntime.SemanticAnalysis",
        "TypeScriptRuntime.IntermediateRepresentation",
        "TypeScriptRuntime.CodeGeneration",
        "TypeScriptRuntime.Cli",
    ];

    [Fact]
    [SpecificationTest("TR-059-C")]
    public void EveryLibrarySourceFileCarriesAnExplanatoryHeader()
    {
        string root = FindRepoRoot();
        var offenders = new List<string>();
        foreach (string project in LibraryProjects)
        {
            foreach (string file in Directory.EnumerateFiles(Path.Combine(root, project), "*.cs", SearchOption.AllDirectories))
            {
                string normalized = file.Replace('\\', '/');
                if (normalized.Contains("/obj/") || normalized.Contains("/bin/")) continue;
                string head = string.Join("\n", File.ReadLines(file).Take(12));
                if (!head.Contains("<summary>", StringComparison.Ordinal))
                    offenders.Add(Path.GetRelativePath(root, file));
            }
        }
        Assert.True(offenders.Count == 0,
            "Source files missing a <summary> header:\n" + string.Join("\n", offenders));
    }

    [Fact]
    [SpecificationTest("TR-059-C")]
    public void GeneratorStaysSplitIntoDocumentedPartialFiles()
    {
        string root = FindRepoRoot();
        string compilerDir = Path.Combine(root, "TypeScriptRuntime.CodeGeneration", "Compiler");
        string[] partials = Directory.GetFiles(compilerDir, "WindowsX64CodeGenerator.FunctionCompiler.*.cs");
        // The 16k-line monolith was split by subsystem; guard against regrowth.
        Assert.True(partials.Length >= 10, $"expected >= 10 FunctionCompiler partial files, found {partials.Length}");
        string mainFile = Path.Combine(compilerDir, "WindowsX64CodeGenerator.cs");
        int mainLines = File.ReadLines(mainFile).Count();
        Assert.True(mainLines < 2500, $"generator shell regrew to {mainLines} lines (split regressed)");
        foreach (string partial in partials)
        {
            string head = string.Join("\n", File.ReadLines(partial).Take(4));
            Assert.Contains("<summary>", head);
            Assert.Contains("partial class FunctionCompiler", File.ReadAllText(partial));
        }
    }

    /// <summary>Walks up from the test output directory to the repo root (marked by stdlib/http.ts).</summary>
    private static string FindRepoRoot()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null)
        {
            if (File.Exists(Path.Combine(dir.FullName, "stdlib", "http.ts")))
                return dir.FullName;
            dir = dir.Parent;
        }
        throw new InvalidOperationException("Could not locate repo root (stdlib/http.ts not found above test output).");
    }
}
