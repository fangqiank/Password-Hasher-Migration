using Microsoft.AspNetCore.Identity.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore;

namespace PasswordHasherMigration
{
    public class ApplicationDbContext(DbContextOptions<ApplicationDbContext> options)
        :IdentityDbContext<User>(options)
    {
        protected override void OnModelCreating(ModelBuilder builder)
        {
            base.OnModelCreating(builder);
            // 这里可以添加额外的模型配置

            builder.Entity<User>(entity =>
            {
                entity.Property(u => u.HashAlgorithm)
                .HasMaxLength(20)
                .HasDefaultValue("PBKDF2");
            });
        }
    }
}
