using System.ComponentModel.DataAnnotations;

namespace SysGuard.Backend.Data.Entities;

public class SettingRecord
{
    [Key]
    public string Key { get; set; } = string.Empty;

    public string Value { get; set; } = string.Empty;

    public DateTime UpdatedAt { get; set; } = DateTime.UtcNow;
}

