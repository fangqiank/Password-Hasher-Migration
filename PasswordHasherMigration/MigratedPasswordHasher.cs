using Konscious.Security.Cryptography;
using Microsoft.AspNetCore.Identity;
using System.Security.Cryptography;

namespace PasswordHasherMigration
{
    public class MigratedPasswordHasher : IPasswordHasher<User>
    {
        // 算法版本标识
        private const string PBKDF2_PREFIX = "PBKDF2";
        private const string ARGON2_PREFIX = "ARGON2";
        private const string BCRYPT_PREFIX = "BCRYPT";

        // PBKDF2 参数
        private const int PBKDF2_ITERATIONS = 10000;
        private const int PBKDF2_SALT_SIZE = 16; // 128位
        private const int PBKDF2_HASH_SIZE = 32; // 256位

        // Argon2 参数
        private const int ARGON2_DEGREE_PARALLELISM = 4;
        private const int ARGON2_MEMORY_SIZE = 65536; // 64 MB
        private const int ARGON2_ITERATIONS = 3;
        private const int ARGON2_SALT_SIZE = 16;
        public string HashPassword(User user, string password)
        {
            var hash = HashWithArgon2(password);
            if (hash is null)
            {
                throw new InvalidOperationException("HashWithArgon2 returned null unexpectedly.");
            }

            return hash;
        }

        public PasswordVerificationResult VerifyHashedPassword(
            User user,
            string hashedPassword,
            string providedPassword)
        {
            if (string.IsNullOrEmpty(hashedPassword))
                return PasswordVerificationResult.Failed;

            if (string.IsNullOrEmpty(providedPassword))
                return PasswordVerificationResult.Failed;

            try
            {
                bool isValid = false;
                string? newHash = null;

                if (hashedPassword.StartsWith(ARGON2_PREFIX))
                {
                    // 使用 Argon2 验证
                    isValid = VerifyArgon2Hash(hashedPassword, providedPassword);
                    user.HashAlgorithm = "ARGON2";
                }
                else if (hashedPassword.StartsWith(PBKDF2_PREFIX))
                {
                    // 使用 PBKDF2 验证
                    isValid = VerifyPBKDF2Hash(hashedPassword, providedPassword);

                    // 如果验证成功且是旧算法，则触发迁移
                    if (isValid)
                    {
                        newHash = HashWithArgon2(providedPassword);
                        user.HashAlgorithm = "ARGON2";
                        user.PasswordMigratedAt = DateTime.UtcNow;

                        Console.WriteLine($"用户 {user.UserName} 的密码已从 PBKDF2 迁移到 Argon2");
                    }
                }
                else if (hashedPassword.StartsWith(BCRYPT_PREFIX))
                {
                    // 支持 BCrypt（备用选项）
                    isValid = VerifyBCryptHash(hashedPassword, providedPassword);
                    if (isValid && user.HashAlgorithm != "BCRYPT")
                        user.HashAlgorithm = "BCRYPT";
                }
                else
                {
                    // 未知格式，尝试向后兼容（默认 PBKDF2）
                    isValid = VerifyPBKDF2Hash(
                        $"{PBKDF2_PREFIX}:{hashedPassword}",
                        providedPassword);
                }

                return isValid
                    ? (newHash != null
                        ? PasswordVerificationResult.SuccessRehashNeeded
                        : PasswordVerificationResult.Success)
                    : PasswordVerificationResult.Failed;
            }
            catch (Exception ex)
            {
                Console.WriteLine($"验证用户 {user.UserName} 的密码时出错: {ex.Message}");
                return PasswordVerificationResult.Failed;
            }
        }


        #region Argon2 实现
        public string? HashWithArgon2(string providedPassword)
        {
            if (providedPassword is null)
            {
                throw new ArgumentNullException(nameof(providedPassword));

            }
            byte[] salt = new byte[ARGON2_SALT_SIZE];
            RandomNumberGenerator.Fill(salt);

            using var argon2 = new Argon2id(System.Text.Encoding.UTF8.GetBytes(providedPassword))
            {
                Salt = salt,
                DegreeOfParallelism = ARGON2_DEGREE_PARALLELISM,
                MemorySize = ARGON2_MEMORY_SIZE,
                Iterations = ARGON2_ITERATIONS
            };

            byte[] hash = argon2.GetBytes(32); // 256位输出

            return $"{ARGON2_PREFIX}:{Convert.ToBase64String(salt)}:{Convert.ToBase64String(hash)}";
        }
        private bool VerifyArgon2Hash(string hashedPassword, string providedPassword)
        {
            if (hashedPassword is null)
                throw new ArgumentNullException(nameof(hashedPassword));

            if (providedPassword is null)
                throw new ArgumentNullException(nameof(providedPassword));

            try
            {
                var parts = hashedPassword.Split(':');
                if (parts.Length != 3 || parts[0] != ARGON2_PREFIX)
                    return false;

                byte[] salt = Convert.FromBase64String(parts[1]);
                byte[] expectedHash = Convert.FromBase64String(parts[2]);

                using var argon2 = new Argon2id(System.Text.Encoding.UTF8.GetBytes(providedPassword))
                {
                    Salt = salt,
                    DegreeOfParallelism = ARGON2_DEGREE_PARALLELISM,
                    MemorySize = ARGON2_MEMORY_SIZE,
                    Iterations = ARGON2_ITERATIONS
                };

                byte[] actualHash = argon2.GetBytes(32);
                return CryptographicOperations.FixedTimeEquals(expectedHash, actualHash);
            }
            catch
            {
                return false;
            }
        }
        #endregion

        #region BCrypt 实现
        private bool VerifyBCryptHash(string hashedPassword, string providedPassword)
        {
            if (hashedPassword is null)
                throw new ArgumentNullException(nameof(hashedPassword));

            if (providedPassword is null)
                throw new ArgumentNullException(nameof(providedPassword));

            try
            {
                var parts = hashedPassword.Split(':');
                if ((parts.Length != 2 || parts[0] != BCRYPT_PREFIX))
                    return false;

                return BCrypt.Net.BCrypt.Verify(providedPassword, parts[1]);
            }
            catch
            {
                return false;
            }
        }
        #endregion  

        #region PBKDF2 实现
        public string HashWithPBKDF2(string password)
        {
            if (password is null)
                throw new ArgumentNullException(nameof(password));

            byte[] salt = new byte[PBKDF2_SALT_SIZE];
            RandomNumberGenerator.Fill(salt);

            byte[] hash = Rfc2898DeriveBytes.Pbkdf2(
                password,
                salt,
                PBKDF2_ITERATIONS,
                HashAlgorithmName.SHA256,
                PBKDF2_HASH_SIZE);

            return $"{PBKDF2_PREFIX}:{Convert.ToBase64String(salt)}:{Convert.ToBase64String(hash)}";
        }
        private bool VerifyPBKDF2Hash(string hashedPassword, string providedPassword)
        {
            if (hashedPassword is null)
                throw new ArgumentNullException(nameof(hashedPassword));

            if (providedPassword is null)
                throw new ArgumentNullException(nameof(providedPassword));

            try
            {
                var parts = hashedPassword.Split(':');
                if (parts.Length != 3 || parts[0] != PBKDF2_PREFIX)
                    return false;

                byte[] salt = Convert.FromBase64String(parts[1]);
                byte[] expectedHash = Convert.FromBase64String(parts[2]);

                byte[] actualHash = Rfc2898DeriveBytes.Pbkdf2(
                providedPassword,
                salt,
                PBKDF2_ITERATIONS,
                HashAlgorithmName.SHA256,
                PBKDF2_HASH_SIZE);

                return CryptographicOperations.FixedTimeEquals(expectedHash, actualHash);
            }
            catch
            {
                return false;
            }
        }
        #endregion

        #region 生成旧的 PBKDF2 哈希（用于创建测试用户）
        public string CreateLegacyPBKDF2Hash(string password)
        {
            if (password is null)
                throw new ArgumentNullException(nameof(password));

            return HashWithPBKDF2(password);
        }

        // 解析哈希字符串，提取算法、盐和哈希值
        public HashInfo ParseHashString(string hashedPassword)
        {
            if (string.IsNullOrEmpty(hashedPassword))
            {
                throw new ArgumentException("哈希密码不能为空", nameof(hashedPassword));
            }

            var parts = hashedPassword.Split(':');

            return parts.Length switch
            {
                3 => new HashInfo(
                    algorithm: parts[0],
                    salt: parts[1],
                    hash: parts[2],
                    fullHashString: hashedPassword
                ),
                2 when parts[0] == BCRYPT_PREFIX => new HashInfo(
                    algorithm: parts[0],
                    salt: "N/A",  // BCrypt的盐包含在哈希字符串中
                    hash: parts[1],
                    fullHashString: hashedPassword
                ),
                _ => new HashInfo(
                    algorithm: "UNKNOWN",
                    salt: "N/A",
                    hash: hashedPassword,
                    fullHashString: hashedPassword
                )
            };
        }
        #endregion
    }

    public class HashInfo
    {
        public string Algorithm { get; }
        public string Salt { get; }
        public string Hash { get; }
        public string FullHashString { get; }

        public HashInfo(string algorithm, string salt, string hash, string fullHashString)
        {
            Algorithm = algorithm;
            Salt = salt;
            Hash = hash;
            FullHashString = fullHashString;
        }

        // 为了方便查看，添加解码后的盐和哈希（16进制格式）
        public string SaltHex => TryDecodeBase64(Salt) ?? Salt;
        public string HashHex => TryDecodeBase64(Hash) ?? Hash;

        private static string? TryDecodeBase64(string base64String)
        {
            try
            {
                byte[] bytes = Convert.FromBase64String(base64String);
                return BitConverter.ToString(bytes).Replace("-", "").ToLower();
            }
            catch
            {
                return null;
            }
        }
    }
}
