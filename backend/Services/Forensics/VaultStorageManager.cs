using SysGuard.Backend.Services.Native;

namespace SysGuard.Backend.Services.Forensics;

public class VaultStorageManager
{
    private readonly string _baseVaultPath;

    public VaultStorageManager()
        : this(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "SysGuard", "Vault"))
    {
    }

    public VaultStorageManager(string baseVaultPath)
    {
        _baseVaultPath = baseVaultPath;

        if (!Directory.Exists(_baseVaultPath))
        {
            Directory.CreateDirectory(_baseVaultPath);
        }

        // Unconditionally enforce strict isolated NTFS ACLs on every startup (even for existing Vault directories)
        Win32SecurityApi.SecureVaultDirectory(_baseVaultPath);
    }

    public string BaseVaultPath => _baseVaultPath;

    public class IncidentPaths
    {
        public string DirectoryPath { get; set; } = string.Empty;
        public string SnapshotPngPath { get; set; } = string.Empty;
        public string WebcamJpgPath { get; set; } = string.Empty;
        public string AmbientAudioWavPath { get; set; } = string.Empty;
    }

    public IncidentPaths CreateIncidentVault(string processName, int pid)
    {
        // Sanitize process name for valid directory name
        string safeName = Path.GetFileNameWithoutExtension(processName);
        foreach (char c in Path.GetInvalidFileNameChars())
        {
            safeName = safeName.Replace(c, '_');
        }
        safeName = safeName.Replace("..", "_");
        if (string.IsNullOrWhiteSpace(safeName)) safeName = "process";

        string folderName = $"{DateTime.UtcNow:yyyy-MM-dd_HH-mm-ss}_{safeName}_{pid}";
        string incidentDir = Path.Combine(_baseVaultPath, folderName);

        if (!Directory.Exists(incidentDir))
        {
            Directory.CreateDirectory(incidentDir);
        }

        Win32SecurityApi.SecureVaultDirectory(incidentDir);

        return new IncidentPaths
        {
            DirectoryPath = incidentDir,
            SnapshotPngPath = Path.Combine(incidentDir, "snapshot.png"),
            WebcamJpgPath = Path.Combine(incidentDir, "webcam.jpg"),
            AmbientAudioWavPath = Path.Combine(incidentDir, "ambient_audio.wav")
        };
    }
}
