using System.Text.Json;

namespace XGate.Core;

public static class StateStore
{
    public static string StatePath =>
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "XGate", "state.json");

    public static AppState Load(string? path = null)
    {
        var target = path ?? StatePath;
        try
        {
            if (!File.Exists(target)) return new AppState();
            var raw = File.ReadAllText(target).Trim();
            if (string.IsNullOrEmpty(raw)) return new AppState();

            bool wasPlaintext = !DpapiProtector.IsProtectedPayload(raw);
            var json = wasPlaintext ? raw : DpapiProtector.UnprotectString(raw);
            var state = JsonSerializer.Deserialize<AppState>(json) ?? new AppState();

            // Transparently migrate legacy plaintext state.json to DPAPI-encrypted at rest
            if (wasPlaintext && path == null)
            {
                try { Save(state, target); } catch { }
            }
            return state;
        }
        catch
        {
            return new AppState();
        }
    }

    private static readonly JsonSerializerOptions IndentedJson = new() { WriteIndented = true };

    public static void Save(AppState state, string? path = null)
    {
        var target = path ?? StatePath;
        Directory.CreateDirectory(Path.GetDirectoryName(target)!);
        var json = JsonSerializer.Serialize(state, IndentedJson);
        var protectedPayload = DpapiProtector.ProtectString(json);
        var tmp = target + ".tmp";
        File.WriteAllText(tmp, protectedPayload);
        File.Move(tmp, target, overwrite: true);
    }
}
