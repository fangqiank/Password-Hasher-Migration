using Microsoft.AspNetCore.Identity;

namespace PasswordHasherMigration
{
    public class User: IdentityUser
    {
        public DateTime CreatedAt { get; set; } = DateTime.UtcNow;
        public DateTime? LastLoginAt { get; set; }
        public DateTime? PasswordMigratedAt { get; set; }
        public string? HashAlgorithm { get; set; } = "PBKDF2"; // 存储当前使用的哈希算法
    }
}
