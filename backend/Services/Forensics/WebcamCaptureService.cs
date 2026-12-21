using System.Security.Cryptography;
using OpenCvSharp;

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

        byte[]? jpgBytes = null;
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
                jpgBytes = task.Result;
            }
        }
        catch (Exception ex)
        {
            Console.WriteLine($"[WebcamCapture] OpenCV Hardware Notice: {ex.Message}");
        }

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
}
