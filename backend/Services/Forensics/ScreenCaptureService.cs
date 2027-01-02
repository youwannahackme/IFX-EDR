using System.Diagnostics;
using System.Drawing;
using System.Drawing.Imaging;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using SysGuard.Backend.Services.Native.Linux;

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

        byte[]? pngBytes = OperatingSystem.IsWindows()
            ? CapturePngBytesWindows()
            : (OperatingSystem.IsLinux() ? CapturePngBytesLinux() : null);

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

    /// <summary>
    /// Linux in-memory PNG desktop capture (Wayland via grim; X11 via ImageMagick import or ffmpeg x11grab).
    /// Streams PNG directly to stdout so plaintext screenshots never touch disk.
    /// </summary>
    private static byte[]? CapturePngBytesLinux()
    {
        // 1. Wayland (grim -t png -)
        if (!string.IsNullOrWhiteSpace(Environment.GetEnvironmentVariable("WAYLAND_DISPLAY")))
        {
            string? grim = LinuxNetworkApi.FindExecutable("grim", "/usr/bin/grim", "/bin/grim");
            if (grim != null)
            {
                byte[]? data = CaptureStdoutBytes(grim, 4000, "-t", "png", "-");
                if (IsValidPng(data)) return data;
            }
        }

        // 2. X11 (ImageMagick import -window root png:-)
        string? display = Environment.GetEnvironmentVariable("DISPLAY");
        if (!string.IsNullOrWhiteSpace(display))
        {
            string? importTool = LinuxNetworkApi.FindExecutable("import", "/usr/bin/import", "/bin/import");
            if (importTool != null)
            {
                byte[]? data = CaptureStdoutBytes(importTool, 4000, "-window", "root", "png:-");
                if (IsValidPng(data)) return data;
            }

            // 3. X11 fallback via ffmpeg x11grab piped to stdout
            string? ffmpeg = LinuxNetworkApi.FindExecutable("ffmpeg", "/usr/bin/ffmpeg", "/bin/ffmpeg");
            if (ffmpeg != null)
            {
                byte[]? data = CaptureStdoutBytes(
                    ffmpeg, 4000,
                    "-loglevel", "error",
                    "-f", "x11grab",
                    "-i", display,
                    "-frames:v", "1",
                    "-f", "image2pipe",
                    "-vcodec", "png",
                    "pipe:1");
                if (IsValidPng(data)) return data;
            }
        }

        Console.WriteLine("[ScreenCapture] Linux desktop capture unavailable (install grim for Wayland, or imagemagick/ffmpeg for X11).");
        return null;
    }

    private static bool IsValidPng(byte[]? data) =>
        data != null && data.Length > 16 &&
        data[0] == 0x89 && data[1] == 0x50 && data[2] == 0x4E && data[3] == 0x47;

    private static byte[]? CaptureStdoutBytes(string fileName, int timeoutMs, params string[] args)
    {
        try
        {
            var psi = new ProcessStartInfo
            {
                FileName = fileName,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                UseShellExecute = false,
                CreateNoWindow = true
            };
            foreach (string a in args) psi.ArgumentList.Add(a);

            using var proc = Process.Start(psi);
            if (proc == null) return null;

            using var ms = new MemoryStream();
            var copyTask = proc.StandardOutput.BaseStream.CopyToAsync(ms);
            var errTask = proc.StandardError.ReadToEndAsync();

            if (!proc.WaitForExit(timeoutMs))
            {
                try { proc.Kill(entireProcessTree: true); } catch { }
                return null;
            }

            copyTask.GetAwaiter().GetResult();
            _ = errTask.GetAwaiter().GetResult();
            return proc.ExitCode == 0 && ms.Length > 0 ? ms.ToArray() : null;
        }
        catch
        {
            return null;
        }
    }

    [SupportedOSPlatform("windows")]
    [MethodImpl(MethodImplOptions.NoInlining)]
    private byte[]? CapturePngBytesWindows()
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
