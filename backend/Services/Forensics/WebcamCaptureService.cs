using System.Diagnostics;
using System.Runtime.CompilerServices;
using System.Security.Cryptography;
using OpenCvSharp;
using SysGuard.Backend.Services.Native.Linux;

namespace SysGuard.Backend.Services.Forensics;

public class WebcamCaptureService
{
    public const string DocumentedPurpose = "Physical-presence visual attribution frame during unauthorized elevated execution.";

    /// <summary>
    /// Captures a single frame from the primary webcam ONLY when explicit operator consent is granted.
    /// Encodes JPEG in memory and writes AES-256-GCM ciphertext to disk (never plaintext).
    /// When consent is not granted, does not open camera hardware and writes no file.
    /// </summary>
    public (bool Captured, string? PlaintextSha256) CaptureFrameEncrypted(
        string destinationPath,
        string incidentId,
        bool consentGranted = false,
        byte[]? overrideMediaKey = null)
    {
        if (!consentGranted)
        {
            Console.WriteLine("[WebcamCapture] Skipped: explicit operator consent (EnableWebcamCapture) is not granted.");
            return (false, null);
        }

        byte[]? jpgBytes = OperatingSystem.IsWindows()
            ? CaptureFrameWindows()
            : (OperatingSystem.IsLinux() ? CaptureFrameLinux() : null);

        if (jpgBytes == null || jpgBytes.Length == 0)
        {
            Console.WriteLine("[WebcamCapture] No webcam hardware frame available.");
            return (false, null);
        }

        try
        {
            string sha256 = Convert.ToHexString(SHA256.HashData(jpgBytes)).ToLowerInvariant();
            EvidenceEncryptionService.EncryptBytesToFile(jpgBytes, destinationPath, incidentId, "webcam", overrideMediaKey);
            return (true, sha256);
        }
        catch (Exception ex)
        {
            Console.WriteLine($"[WebcamCapture] Encryption save error: {ex.Message}");
            return (false, null);
        }
        finally
        {
            Array.Clear(jpgBytes, 0, jpgBytes.Length);
        }
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    private static byte[]? CaptureFrameWindows()
    {
        try
        {
            var task = Task.Run(() =>
            {
                using var capture = new VideoCapture(0, VideoCaptureAPIs.DSHOW);
                if (capture.IsOpened())
                {
                    using var frame = new Mat();
                    if (capture.Read(frame) && !frame.Empty() && Cv2.ImEncode(".jpg", frame, out byte[] encoded))
                    {
                        return encoded;
                    }
                }
                return null;
            });

            // Fast 1.5-second timeout to prevent hardware driver freeze on disconnected/sleeping webcams
            if (task.Wait(TimeSpan.FromMilliseconds(1500)) && task.Result != null && task.Result.Length > 0)
            {
                return task.Result;
            }
        }
        catch (Exception ex)
        {
            Console.WriteLine($"[WebcamCapture] OpenCV Hardware Notice: {ex.Message}");
        }

        return null;
    }

    /// <summary>
    /// Linux V4L2 in-memory JPEG capture via ffmpeg (zero plaintext disk writes),
    /// with optional OpenCvSharp V4L2 fallback if native libOpenCvSharpExtern.so is installed.
    /// </summary>
    private static byte[]? CaptureFrameLinux()
    {
        string? videoDevice = Directory.Exists("/dev")
            ? Directory.EnumerateFiles("/dev", "video*").OrderBy(p => p, StringComparer.Ordinal).FirstOrDefault()
            : null;
        if (string.IsNullOrEmpty(videoDevice)) return null;

        string? ffmpeg = LinuxNetworkApi.FindExecutable("ffmpeg", "/usr/bin/ffmpeg", "/bin/ffmpeg");
        if (ffmpeg != null)
        {
            try
            {
                var psi = new ProcessStartInfo
                {
                    FileName = ffmpeg,
                    RedirectStandardOutput = true,
                    RedirectStandardError = true,
                    UseShellExecute = false,
                    CreateNoWindow = true
                };
                psi.ArgumentList.Add("-loglevel");
                psi.ArgumentList.Add("error");
                psi.ArgumentList.Add("-f");
                psi.ArgumentList.Add("v4l2");
                psi.ArgumentList.Add("-i");
                psi.ArgumentList.Add(videoDevice);
                psi.ArgumentList.Add("-frames:v");
                psi.ArgumentList.Add("1");
                psi.ArgumentList.Add("-f");
                psi.ArgumentList.Add("image2pipe");
                psi.ArgumentList.Add("-vcodec");
                psi.ArgumentList.Add("mjpeg");
                psi.ArgumentList.Add("pipe:1");

                using var proc = Process.Start(psi);
                if (proc != null)
                {
                    using var ms = new MemoryStream();
                    var copyTask = proc.StandardOutput.BaseStream.CopyToAsync(ms);
                    var errTask = proc.StandardError.ReadToEndAsync();
                    if (proc.WaitForExit(2500))
                    {
                        copyTask.GetAwaiter().GetResult();
                        _ = errTask.GetAwaiter().GetResult();
                        if (proc.ExitCode == 0 && ms.Length > 100)
                        {
                            return ms.ToArray();
                        }
                    }
                    else
                    {
                        try { proc.Kill(entireProcessTree: true); } catch { }
                    }
                }
            }
            catch (Exception ex)
            {
                Console.WriteLine($"[WebcamCapture] Linux ffmpeg V4L2 notice: {ex.Message}");
            }
        }

        return null;
    }
}
