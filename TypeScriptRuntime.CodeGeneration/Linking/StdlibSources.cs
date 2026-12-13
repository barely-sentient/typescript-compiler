// <summary>
// StdlibSources.cs — lookup of bundled stdlib TypeScript sources.
//
// The stdlib lives as real .ts files under the repo-root stdlib/ directory
// and is embedded into this assembly as manifest resources (see the
// EmbeddedResource items in TypeScriptRuntime.CodeGeneration.csproj and
// docs/adr/0002-stdlib-embedded-resources-and-node-modules.md). This class
// is the single doorway from a bare import specifier ("http", "node:http")
// to those bytes: ModuleLinker asks here first, before node_modules
// walk-up and before the lowerer's built-in names.
//
// Why resources instead of string literals: the previous representation
// (a C# raw string) made the TypeScript invisible to tooling and painful
// to escape/edit. As files, stdlib sources get syntax highlighting,
// line-based diffs, and the same explanatory-comment standard as the
// rest of the codebase — while the embedded-resource step keeps tsexe a
// single self-contained binary.
// </summary>


using System.Reflection;

namespace TypeScriptRuntime.CodeGeneration;

/// <summary>
/// Reads bundled stdlib module sources from this assembly's manifest
/// resources. A specifier such as <c>http</c> (already stripped of any
/// <c>node:</c> prefix by the caller) maps to the resource
/// <c>stdlib/http.ts</c>; see ADR-0002 for the mapping convention and
/// how new modules register.
/// </summary>
internal static class StdlibSources
{
    /// <summary>
    /// Attempts to load the stdlib source for <paramref name="specifier"/>
    /// (a bare module name with any <c>node:</c> prefix already removed).
    /// Returns <see langword="false"/> when no such resource is embedded,
    /// leaving the caller to fall through to <c>node_modules</c> resolution
    /// and then to built-in names.
    /// </summary>
    /// <param name="specifier">Bare module name, e.g. <c>"http"</c>.</param>
    /// <param name="source">The TypeScript source text when found.</param>
    public static bool TryGetSource(string specifier, out string source)
    {
        string resourceName = ResourceNameFor(specifier);
        using Stream? stream = typeof(StdlibSources).Assembly.GetManifestResourceStream(resourceName);
        if (stream is null)
        {
            source = "";
            return false;
        }
        using var reader = new StreamReader(stream);
        source = reader.ReadToEnd();
        return true;
    }

    /// <summary>
    /// Names of all embedded stdlib resources (diagnostics and the
    /// TR-059-A fitness test assert against this surface).
    /// </summary>
    public static IReadOnlyList<string> ResourceNames =>
        typeof(StdlibSources).Assembly.GetManifestResourceNames()
            .Where(n => n.StartsWith("stdlib/", StringComparison.Ordinal))
            .ToArray();

    /// <summary>The manifest resource name for a stdlib specifier.</summary>
    private static string ResourceNameFor(string specifier) => $"stdlib/{specifier}.ts";
}
