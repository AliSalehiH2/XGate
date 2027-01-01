using System.Text.Json;

namespace XGate.Core;

public static class StateStore
{
    public static string StatePath =>
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "XGate", "state.json");

    /// <summary>
    /// Populated if the last <see cref="Load"/> encountered a corrupted or unreadable state file.
    /// The damaged file is preserved alongside as <c>state.json.corrupt.&lt;unix&gt;.bak</c> so a subsequent
    /// Save never silently destroys the user's subscriptions.
    /// </summary>
    public static string? LastLoadWarning { get; private set; }

    private static readonly Lock IoLock = new();

    public static AppState Load(string? path = null)
    {
        lock (IoLock)
        {
            LastLoadWarning = null;
            var target = path ?? StatePath;
            try
            {
                if (!File.Exists(target)) return new AppState();
                var raw = File.ReadAllText(target).Trim();
                if (string.IsNullOrEmpty(raw)) return new AppState();

                bool wasPlaintext = !DpapiProtector.IsProtectedPayload(raw);
                var json = wasPlaintext ? raw : DpapiProtector.UnprotectString(raw);
                var state = JsonSerializer.Deserialize<AppState>(json)
                    ?? throw new InvalidDataException("Deserialized settings payload was null.");

                // Transparently migrate legacy plaintext state.json to DPAPI-encrypted at rest
                if (wasPlaintext && path == null)
                {
                    try { SaveLocked(state, target); } catch { }
                }
                return state;
            }
            catch (Exception ex)
            {
                string? backupPath = null;
                try
                {
                    if (File.Exists(target) && new FileInfo(target).Length > 0)
                    {
                        backupPath = $"{target}.corrupt.{DateTimeOffset.UtcNow.ToUnixTimeSeconds()}.bak";
                        File.Copy(target, backupPath, overwrite: true);
                    }
                }
                catch { }

                LastLoadWarning = backupPath != null
                    ? $"Your saved settings file could not be read ({ex.Message}). A backup of the original file was preserved at:\n{backupPath}"
                    : $"Your saved settings file could not be read ({ex.Message}). Starting with a fresh configuration.";
                return new AppState();
            }
        }
    }

    private static readonly JsonSerializerOptions IndentedJson = new() { WriteIndented = true };

    public static void Save(AppState state, string? path = null)
    {
        lock (IoLock)
        {
            SaveLocked(state, path ?? StatePath);
        }
    }

    private static void SaveLocked(AppState state, string target)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(target)!);
        var json = JsonSerializer.Serialize(state, IndentedJson);
        var protectedPayload = DpapiProtector.ProtectString(json);
        var tmp = $"{target}.{Guid.NewGuid():N}.tmp";
        try
        {
            File.WriteAllText(tmp, protectedPayload);
            File.Move(tmp, target, overwrite: true);
        }
        catch
        {
            try { if (File.Exists(tmp)) File.Delete(tmp); } catch { }
            throw;
        }
    }
}
