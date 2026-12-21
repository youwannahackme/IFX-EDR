using System.Drawing;
using System.Drawing.Imaging;
using System.Runtime.InteropServices;
using System.Security.Cryptography;

namespace SysGuard.Backend.Services.Forensics;

public class ScreenCaptureService
{
    public const string DocumentedPurpose = "Visual desktop triage snapshot for unauthorized elevated execution investigation.";

    private const int SM_CXSCREEN = 0;
    private const int SM_CYSCREEN = 1;
    private const int SRCCOPY = 0x00CC0020;
    private const int CAPTUREBLT = 0x40000000;

    [DllImport("user32.dll")]
    private static extern IntPtr GetDesktopWindow();

    [DllImport("user32.dll")]
    private static extern IntPtr GetDC(IntPtr hWnd);

    [DllImport("user32.dll")]
    private static extern int ReleaseDC(IntPtr hWnd, IntPtr hDC);

    [DllImport("user32.dll")]
    private static extern int GetSystemMetrics(int nIndex);

    [DllImport("gdi32.dll")]
    private static extern IntPtr CreateCompatibleDC(IntPtr hdc);

    [DllImport("gdi32.dll")]
    private static extern IntPtr CreateCompatibleBitmap(IntPtr hdc, int nWidth, int nHeight);

    [DllImport("gdi32.dll")]
    private static extern IntPtr SelectObject(IntPtr hdc, IntPtr hgdiobj);

    [DllImport("gdi32.dll")]
    private static extern bool DeleteDC(IntPtr hdc);

    [DllImport("gdi32.dll")]
    private static extern bool DeleteObject(IntPtr hObject);

    [DllImport("gdi32.dll")]
    private static extern bool BitBlt(IntPtr hdcDest, int nXDest, int nYDest, int nWidth, int nHeight, IntPtr hdcSrc, int nXSrc, int nYSrc, int dwRop);

    /// <summary>
    /// Captures the primary desktop ONLY when explicit operator consent is granted,
    /// encodes PNG strictly in memory, encrypts with AES-256-GCM bound to incidentId,
    /// and writes only ciphertext to disk (never plaintext).
    /// </summary>
    public (bool Captured, string? PlaintextSha256) CaptureScreenEncrypted(
        string destinationPath,
        string incidentId,
        bool consentGranted,
        byte[]? overrideMediaKey = null)
    {
        if (!consentGranted)
        {
            Console.WriteLine("[ScreenCapture] Skipped: explicit operator consent (EnableScreenCapture) is not granted.");
            return (false, null);
        }

        byte[]? pngBytes = CapturePngBytesInMemory();
        if (pngBytes == null || pngBytes.Length == 0)
        {
            return (false, null);
        }

        try
        {
            string sha256 = Convert.ToHexString(SHA256.HashData(pngBytes)).ToLowerInvariant();
            EvidenceEncryptionService.EncryptBytesToFile(pngBytes, destinationPath, incidentId, "snapshot", overrideMediaKey);
            return (true, sha256);
        }
        catch (Exception ex)
        {
            Console.WriteLine($"[ScreenCapture] Encryption save error: {ex.Message}");
            return (false, null);
        }
        finally
        {
            Array.Clear(pngBytes, 0, pngBytes.Length);
        }
    }

    private byte[]? CapturePngBytesInMemory()
    {
        try
        {
            int width = GetSystemMetrics(SM_CXSCREEN);
            int height = GetSystemMetrics(SM_CYSCREEN);
            if (width <= 0) width = 1920;
            if (height <= 0) height = 1080;

            IntPtr hDesktopWnd = GetDesktopWindow();
            IntPtr hDesktopDC = GetDC(hDesktopWnd);
            IntPtr hMemoryDC = CreateCompatibleDC(hDesktopDC);
            IntPtr hBitmap = CreateCompatibleBitmap(hDesktopDC, width, height);
            IntPtr hOldBitmap = SelectObject(hMemoryDC, hBitmap);

            try
            {
                BitBlt(hMemoryDC, 0, 0, width, height, hDesktopDC, 0, 0, SRCCOPY | CAPTUREBLT);
                using var bmp = Image.FromHbitmap(hBitmap);
                using var ms = new MemoryStream();
                bmp.Save(ms, ImageFormat.Png);
                return ms.ToArray();
            }
            finally
            {
                SelectObject(hMemoryDC, hOldBitmap);
                DeleteObject(hBitmap);
                DeleteDC(hMemoryDC);
                ReleaseDC(hDesktopWnd, hDesktopDC);
            }
        }
        catch (Exception ex)
        {
            Console.WriteLine($"[ScreenCapture] GDI Capture Error: {ex.Message}. Falling back to Graphics.CopyFromScreen.");
            try
            {
                int width = GetSystemMetrics(SM_CXSCREEN);
                int height = GetSystemMetrics(SM_CYSCREEN);
                if (width <= 0) width = 1920;
                if (height <= 0) height = 1080;
                using var bmp = new Bitmap(width, height);
                using var g = Graphics.FromImage(bmp);
                g.CopyFromScreen(0, 0, 0, 0, new Size(width, height), CopyPixelOperation.SourceCopy);
                using var ms = new MemoryStream();
                bmp.Save(ms, ImageFormat.Png);
                return ms.ToArray();
            }
            catch (Exception ex2)
            {
                Console.WriteLine($"[ScreenCapture] Secondary Fallback Error: {ex2.Message}");
                return null;
            }
        }
    }
}
