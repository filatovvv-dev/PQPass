#:property PublishAot=false

// PreToolUse guard for Claude Code (ToR 9.4). Exit code 0 = no decision, 2 = block.
// This is a guard rail against mistakes, not a sandbox.
using System.Text.Json;

try
{
    using JsonDocument document = JsonDocument.Parse(Console.In.ReadToEnd());
    JsonElement root = document.RootElement;
    string tool = root.GetProperty("tool_name").GetString() ?? "";
    JsonElement input = root.GetProperty("tool_input");

    string? reason = tool switch
    {
        "Write" or "Edit" => CheckPath(Required(input, "file_path")),
        "NotebookEdit" => CheckPath(Required(input, "notebook_path")),
        "Bash" or "PowerShell" or "Monitor" => CheckCommand(Required(input, "command")),
        _ => null,
    };

    return reason is null ? 0 : Block(reason);
}
catch (Exception ex)
{
    // Fail closed: input that cannot be checked is rejected.
    return Block($"guard could not check the call ({ex.GetType().Name})");
}

static int Block(string reason)
{
    Console.Error.WriteLine($"Blocked by .claude/hooks/guard.cs: {reason}");
    return 2;
}

static string Required(JsonElement input, string name) =>
    input.GetProperty(name).GetString() ?? throw new InvalidDataException(name);

static string? CheckPath(string path)
{
    string? projectDir = Environment.GetEnvironmentVariable("CLAUDE_PROJECT_DIR");
    if (string.IsNullOrEmpty(projectDir))
    {
        return "CLAUDE_PROJECT_DIR is not set";
    }

    string root = Resolve(Path.GetFullPath(projectDir));
    string target = Resolve(Path.GetFullPath(path, root));
    string relative = Path.GetRelativePath(root, target);
    string first = relative.Split(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar)[0];

    if (Path.IsPathRooted(relative) || first == "..")
    {
        return "file_path is outside the working directory";
    }

    return first.Equals(".git", StringComparison.OrdinalIgnoreCase)
        ? "direct writes into .git are not allowed"
        : null;
}

// Follows symbolic links and junctions in every existing component of the path.
static string Resolve(string fullPath)
{
    string current = Path.GetPathRoot(fullPath)!;
    foreach (string part in fullPath[current.Length..].Split(
        [Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar], StringSplitOptions.RemoveEmptyEntries))
    {
        current = Path.Combine(current, part);
        FileSystemInfo info = Directory.Exists(current) ? new DirectoryInfo(current) : new FileInfo(current);
        if (info.LinkTarget is not null)
        {
            current = info.ResolveLinkTarget(returnFinalTarget: true)!.FullName;
        }
    }

    return current;
}

// Every command in a chain must start with a whitelisted program.
static string? CheckCommand(string command)
{
    // Escaped quotes are read differently by Bash and PowerShell, so they are rejected.
    if (command.Contains("\\\"") || command.Contains("\\'"))
    {
        return "escaped quotes are not allowed";
    }

    var words = new List<string>();
    var word = new System.Text.StringBuilder();
    var commands = new List<List<string>>();
    char quote = '\0';

    void EndWord()
    {
        if (word.Length > 0)
        {
            words.Add(word.ToString());
            word.Clear();
        }
    }

    void EndCommand()
    {
        EndWord();
        if (words.Count > 0)
        {
            commands.Add(words);
            words = [];
        }
    }

    foreach (char c in command)
    {
        // Substitution is expanded everywhere except inside single quotes.
        if (quote != '\'' && c is '$' or '`')
        {
            return "variables and command substitution are not allowed";
        }

        if (quote != '\0')
        {
            if (c == quote)
            {
                quote = '\0';
            }
            else
            {
                word.Append(c);
            }
        }
        else if (c is '"' or '\'')
        {
            quote = c;
        }
        else if (c is '<' or '>' or '(' or ')' or '{' or '}')
        {
            return "redirections, subshells and script blocks are not allowed";
        }
        else if (c is ';' or '|' or '&' or '\n' or '\r')
        {
            EndCommand();
        }
        else if (char.IsWhiteSpace(c))
        {
            EndWord();
        }
        else
        {
            word.Append(c);
        }
    }

    if (quote != '\0')
    {
        return "unterminated quote";
    }

    EndCommand();

    foreach (List<string> parts in commands)
    {
        if (parts[0] is not ("dotnet" or "git" or "gh"))
        {
            return "only dotnet, git and gh commands are allowed";
        }

        // These options and subcommands let a whitelisted program run anything.
        if (parts[0] == "git" && parts.Skip(1).Any(p => p == "-c" || p.StartsWith("--config-env") || p.StartsWith("--exec-path")))
        {
            return "git configuration overrides are not allowed";
        }

        if (parts[0] == "git" && parts.Count > 1 && parts[1] == "config")
        {
            return "git config is not allowed";
        }

        if (parts[0] == "gh" && parts.Count > 1 && parts[1] is "alias" or "extension" or "api")
        {
            return "gh alias, extension and api are not allowed";
        }
    }

    return commands.Count == 0 ? "empty command" : null;
}
