using System.Text.Json;

namespace Harnesty.Daemon;

// THE WORDS OF THE LOCAL COMMANDS, in the language of the person's shell. The
// build embeds each file of `content/backend/daemon/`, so no prose stands in
// this code (ADR-0057, the content tree). A language we do not publish reads
// the base language, as an address with no language does.

/// <summary>The words of one language.</summary>
internal sealed class LocalWords
{
    /// <summary>The base language.</summary>
    internal const string Base = "en";

    private const string Resource = "Harnesty.Daemon.words.";

    private static readonly string[] Variables = ["LC_ALL", "LC_MESSAGES", "LANG"];

    private readonly Dictionary<string, string> _words;

    private LocalWords(Dictionary<string, string> words) => _words = words;

    /// <summary>The words of this process's environment. POSIX names the order
    /// of the three variables (Base Definitions, §8.2).</summary>
    internal static LocalWords FromEnvironment() => Load(Language(Environment.GetEnvironmentVariable));

    /// <summary>The published language <paramref name="variable"/> names, or
    /// <see cref="Base"/>.</summary>
    internal static string Language(Func<string, string?> variable)
    {
        var named = Variables.Select(variable).FirstOrDefault(value => !string.IsNullOrEmpty(value));
        var language = named?.Split('_', '.', '@', '-')[0].ToLowerInvariant();
        return language is not null && typeof(LocalWords).Assembly.GetManifestResourceInfo(Resource + language + ".json") is not null
            ? language
            : Base;
    }

    /// <summary>The words of <paramref name="language"/>.</summary>
    internal static LocalWords Load(string language)
    {
        using var file = typeof(LocalWords).Assembly.GetManifestResourceStream(Resource + language + ".json")
            ?? throw new InvalidOperationException($"This build embeds no words of {language}.");
        return new LocalWords(JsonSerializer.Deserialize(file, DaemonJson.Default.Words)
            ?? throw new InvalidOperationException($"The words of {language} are empty."));
    }

    /// <summary>Whether <paramref name="key"/> has words.</summary>
    internal bool Holds(string key) => _words.ContainsKey(key);

    /// <summary>The text at <paramref name="key"/> with each value in its
    /// place. A code with no text of its own reads as the code.</summary>
    internal string Of(string key, params ReadOnlySpan<(string Name, string? Value)> values)
    {
        var text = _words.GetValueOrDefault(key, key);
        foreach (var (name, value) in values)
        {
            text = text.Replace("{" + name + "}", value ?? "-", StringComparison.Ordinal);
        }
        return text;
    }
}
