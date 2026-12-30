using System.Runtime.InteropServices;
using System.Text;

namespace XGate.Core;

/// <summary>
/// Zero-dependency Windows DPAPI (CurrentUser scope) encryption for secrets at rest
/// (subscription links, UUIDs, Shadowsocks keys) in state.json.
/// </summary>
public static class DpapiProtector
{
    private const string Prefix = "XGATE-DPAPI-V1:";
    private static readonly byte[] Entropy = Encoding.UTF8.GetBytes("XGate.StateStore.v1");

    public static bool IsProtectedPayload(string content) =>
        content.StartsWith(Prefix, StringComparison.Ordinal);

    public static string ProtectString(string plaintext)
    {
        var plainBytes = Encoding.UTF8.GetBytes(plaintext);
        var protectedBytes = ProtectBytes(plainBytes);
        return Prefix + Convert.ToBase64String(protectedBytes);
    }

    public static string UnprotectString(string payload)
    {
        if (!IsProtectedPayload(payload))
            return payload;
        var cipherBytes = Convert.FromBase64String(payload[Prefix.Length..].Trim());
        var plainBytes = UnprotectBytes(cipherBytes);
        return Encoding.UTF8.GetString(plainBytes);
    }

    private static byte[] ProtectBytes(byte[] data)
    {
        var inBlob = AllocBlob(data);
        var entBlob = AllocBlob(Entropy);
        var outBlob = new DATA_BLOB();
        try
        {
            if (!CryptProtectData(ref inBlob, "XGateState", ref entBlob, IntPtr.Zero, IntPtr.Zero, CRYPTPROTECT_UI_FORBIDDEN, out outBlob))
                throw new InvalidOperationException($"DPAPI CryptProtectData failed (err={Marshal.GetLastWin32Error()}).");
            var res = new byte[outBlob.cbData];
            Marshal.Copy(outBlob.pbData, res, 0, outBlob.cbData);
            return res;
        }
        finally
        {
            FreeBlob(inBlob);
            FreeBlob(entBlob);
            if (outBlob.pbData != IntPtr.Zero) LocalFree(outBlob.pbData);
        }
    }

    private static byte[] UnprotectBytes(byte[] data)
    {
        var inBlob = AllocBlob(data);
        var entBlob = AllocBlob(Entropy);
        var outBlob = new DATA_BLOB();
        try
        {
            if (!CryptUnprotectData(ref inBlob, IntPtr.Zero, ref entBlob, IntPtr.Zero, IntPtr.Zero, CRYPTPROTECT_UI_FORBIDDEN, out outBlob))
                throw new InvalidOperationException($"DPAPI CryptUnprotectData failed (err={Marshal.GetLastWin32Error()}).");
            var res = new byte[outBlob.cbData];
            Marshal.Copy(outBlob.pbData, res, 0, outBlob.cbData);
            return res;
        }
        finally
        {
            FreeBlob(inBlob);
            FreeBlob(entBlob);
            if (outBlob.pbData != IntPtr.Zero) LocalFree(outBlob.pbData);
        }
    }

    private static DATA_BLOB AllocBlob(byte[] bytes)
    {
        var ptr = Marshal.AllocHGlobal(bytes.Length);
        Marshal.Copy(bytes, 0, ptr, bytes.Length);
        return new DATA_BLOB { cbData = bytes.Length, pbData = ptr };
    }

    private static void FreeBlob(DATA_BLOB blob)
    {
        if (blob.pbData != IntPtr.Zero) Marshal.FreeHGlobal(blob.pbData);
    }

    private const int CRYPTPROTECT_UI_FORBIDDEN = 0x1;

    [StructLayout(LayoutKind.Sequential)]
    private struct DATA_BLOB
    {
        public int cbData;
        public IntPtr pbData;
    }

    [DllImport("crypt32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern bool CryptProtectData(
        ref DATA_BLOB pDataIn,
        string szDataDescr,
        ref DATA_BLOB pOptionalEntropy,
        IntPtr pvReserved,
        IntPtr pPromptStruct,
        int dwFlags,
        out DATA_BLOB pDataOut);

    [DllImport("crypt32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern bool CryptUnprotectData(
        ref DATA_BLOB pDataIn,
        IntPtr ppszDataDescr,
        ref DATA_BLOB pOptionalEntropy,
        IntPtr pvReserved,
        IntPtr pPromptStruct,
        int dwFlags,
        out DATA_BLOB pDataOut);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr LocalFree(IntPtr hMem);
}
