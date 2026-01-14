using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using PasswordHasherMigration;
using Scalar.AspNetCore;

var builder = WebApplication.CreateBuilder(args);

// Add services to the container.
// Learn more about configuring OpenAPI at https://aka.ms/aspnet/openapi
builder.Services.AddOpenApi();

builder.Services.AddDbContext<ApplicationDbContext>(options =>
    options.UseInMemoryDatabase("PasswordMigrationDemo"));

builder.Services.AddSingleton<MigratedPasswordHasher>();

builder.Services.AddIdentity<User, IdentityRole>(opts =>
{
    opts.Password.RequiredLength = 6;
    opts.Password.RequireDigit = false;
    opts.Password.RequireLowercase = false;
    opts.Password.RequireUppercase = false;
    opts.Password.RequireNonAlphanumeric = false;
})
    .AddEntityFrameworkStores<ApplicationDbContext>()
    .AddDefaultTokenProviders();

builder.Services.AddScoped<IPasswordHasher<User>, MigratedPasswordHasher>();

var app = builder.Build();

// Configure the HTTP request pipeline.
if (app.Environment.IsDevelopment())
{
    app.MapOpenApi();
    app.MapScalarApiReference();
}

app.UseHttpsRedirection();
app.UseStaticFiles();

// Default route redirects to index.html
app.MapGet("/", () => Results.Redirect("/index.html"));

using (var scope = app.Services.CreateScope())
{
    var dbContext = scope.ServiceProvider.GetRequiredService<ApplicationDbContext>();
    var userManager = scope.ServiceProvider.GetRequiredService<UserManager<User>>();

    var passwordHasher = scope.ServiceProvider.GetRequiredService<MigratedPasswordHasher>();

    dbContext.Database.EnsureCreated();

    var testUser = new User
    {
        UserName = "testuser@example.com",
        Email = "testuser@example.com",
        HashAlgorithm = "PBKDF2"
    };

    if(await userManager.FindByEmailAsync(testUser.Email) == null)
    {
        var pbkdf2Hash = passwordHasher.CreateLegacyPBKDF2Hash("OldPassword123!");

        testUser.PasswordHash = pbkdf2Hash;
        await userManager.CreateAsync(testUser);

        Console.WriteLine($"Created test user with algorithm: {testUser.HashAlgorithm}");
        Console.WriteLine($"Test user password hash: {pbkdf2Hash}");

        var hashInfo = passwordHasher.ParseHashString(pbkdf2Hash);
        Console.WriteLine($"Algorithm: {hashInfo.Algorithm}");
        Console.WriteLine($"Salt (Base64): {hashInfo.Salt}");
        Console.WriteLine($"Salt (Hex): {hashInfo.SaltHex}");
        Console.WriteLine($"Hash (Base64): {hashInfo.Hash}");
        Console.WriteLine($"Hash (Hex): {hashInfo.HashHex}");
    }
}

app.MapPost("/register", async (
    RegisterRequest request,
    UserManager<User> userManager,
    MigratedPasswordHasher passwordHasher) =>
{
    var user = new User
    {
        UserName = request.Email,
        Email = request.Email,
        HashAlgorithm = "ARGON2" // New users default to Argon2
    };

    var result = await userManager.CreateAsync(user, request.Password);

    if (result.Succeeded)
    {
        var hashInfo = passwordHasher.ParseHashString(user.PasswordHash!);

        return Results.Ok(new
        {
            Message = "User registered successfully.",
            UserId = user.Id,
            Algorithm = user.HashAlgorithm,
            HashInfo = new
            {
                Algorithm = hashInfo.Algorithm,
                SaltBase64 = hashInfo.Salt,
                SaltHex = hashInfo.SaltHex,
                HashBase64 = hashInfo.Hash,
                HashHex = hashInfo.HashHex,
                FullHashString = hashInfo.FullHashString
            },
            Timestamp = DateTime.UtcNow
        });
    }

    return Results.BadRequest(result.Errors);
})
    .WithName("Register");

app.MapPost("/login", async (
    LoginRequest request,
    SignInManager<User> signInManager,
    UserManager<User> userManager,
    MigratedPasswordHasher passwordHasher) =>
{
    var user = await userManager.FindByEmailAsync(request.Email);
    if (user == null)
        return Results.Unauthorized();

    var oldAlgorithm = user.HashAlgorithm;
    var oldHash = user.PasswordHash;

    var result = await signInManager.CheckPasswordSignInAsync(user, request.Password, false);

    if (result.Succeeded)
    {
        user.LastLoginAt = DateTime.UtcNow;
        await userManager.UpdateAsync(user);

        var currentHash = user.PasswordHash;
        var migrated = oldAlgorithm != user.HashAlgorithm;

        var oldHashInfo = passwordHasher.ParseHashString(oldHash!);

        var response = new LoginResponse
        {
            Message = "Login successful",
            UserId = user.Id,
            LoginTime = user.LastLoginAt,
            OldAlgorithm = oldAlgorithm ?? "UNKNOWN",
            CurrentAlgorithm = user.HashAlgorithm ?? "UNKNOWN",
            Migrated = migrated,
            MigrationTime = user.PasswordMigratedAt,
            OldHashInfo = new HashInfoDto
            {
                Algorithm = oldHashInfo.Algorithm,
                SaltBase64 = oldHashInfo.Salt,
                SaltHex = oldHashInfo.SaltHex,
                HashBase64 = oldHashInfo.Hash,
                HashHex = oldHashInfo.HashHex,
                FullHashString = oldHashInfo.FullHashString
            }
        };

        // If migration occurred, add new hash info
        if (migrated)
        {
            var migratedHashInfo = passwordHasher.ParseHashString(currentHash!);
            response.NewHashInfo = new HashInfoDto
            {
                Algorithm = migratedHashInfo.Algorithm,
                SaltBase64 = migratedHashInfo.Salt,
                SaltHex = migratedHashInfo.SaltHex,
                HashBase64 = migratedHashInfo.Hash,
                HashHex = migratedHashInfo.HashHex,
                FullHashString = migratedHashInfo.FullHashString
            };
            response.MigrationNote = "Password migrated from legacy to new algorithm";
        }

        return Results.Ok(response);
    }

    return Results.Unauthorized();
})
    .WithName("Login");

app.MapGet("/users/{id}", async (string id, UserManager<User> userManager, MigratedPasswordHasher passwordHasher) =>
{
    var user = await userManager.FindByIdAsync(id);
    if (user == null)
        return Results.NotFound();

    HashInfo? hashInfo = null;
    if (!string.IsNullOrEmpty(user.PasswordHash))
    {
        hashInfo = passwordHasher.ParseHashString(user.PasswordHash);
    }

    return Results.Ok(new
    {
        user.Id,
        user.UserName,
        user.Email,
        user.HashAlgorithm,
        user.PasswordMigratedAt,
        user.LastLoginAt,
        HashInfo = hashInfo != null ? new
        {
            Algorithm = hashInfo.Algorithm,
            SaltBase64 = hashInfo.Salt,
            SaltHex = hashInfo.SaltHex,
            HashBase64 = hashInfo.Hash,
            HashHex = hashInfo.HashHex,
            FullHashString = hashInfo.FullHashString
        } : null
    });
})
    .WithName("GetUser");

app.MapPost("/force-migrate", async (ForceMigrateRequest request, UserManager<User> userManager, MigratedPasswordHasher passwordHasher) =>
{
    var user = await userManager.FindByEmailAsync(request.Email);
    if (user == null)
        return Results.NotFound(new { Message = "User not found" });

    if (string.IsNullOrEmpty(request.CurrentPassword))
        return Results.BadRequest(new { Message = "Current password is required" });

    // Verify current password
    var isPasswordValid = await userManager.CheckPasswordAsync(user, request.CurrentPassword);
    if (!isPasswordValid)
        return Results.BadRequest(new { Message = "Current password is incorrect" });

    var oldAlgorithm = user.HashAlgorithm;
    var oldHash = user.PasswordHash;

    // Force migration by generating new Argon2 hash
    var newHash = passwordHasher.HashWithArgon2(request.CurrentPassword);

    // Update user
    user.PasswordHash = newHash;
    user.HashAlgorithm = "ARGON2";
    user.PasswordMigratedAt = DateTime.UtcNow;

    await userManager.UpdateAsync(user);

    // Parse old and new hash info
    var oldHashInfo = passwordHasher.ParseHashString(oldHash!);
    var newHashInfo = passwordHasher.ParseHashString(newHash!);

    return Results.Ok(new
    {
        Message = "Force migration successful",
        UserId = user.Id,
        OldAlgorithm = oldAlgorithm,
        NewAlgorithm = user.HashAlgorithm,
        MigrationTime = user.PasswordMigratedAt,
        OldHashInfo = new
        {
            Algorithm = oldHashInfo.Algorithm,
            SaltBase64 = oldHashInfo.Salt,
            SaltHex = oldHashInfo.SaltHex,
            HashBase64 = oldHashInfo.Hash,
            HashHex = oldHashInfo.HashHex,
            FullHashString = oldHashInfo.FullHashString
        },
        NewHashInfo = new
        {
            Algorithm = newHashInfo.Algorithm,
            SaltBase64 = newHashInfo.Salt,
            SaltHex = newHashInfo.SaltHex,
            HashBase64 = newHashInfo.Hash,
            HashHex = newHashInfo.HashHex,
            FullHashString = newHashInfo.FullHashString
        },
        Comparison = new
        {
            AlgorithmChanged = oldAlgorithm != user.HashAlgorithm,
            SaltChanged = oldHashInfo.Salt != newHashInfo.Salt,
            HashLengthChanged = oldHashInfo.Hash.Length != newHashInfo.Hash.Length
        }
    });
})
    .WithName("ForceMigrate");

app.MapGet("/hash/decode/{hashString}", (string hashString, MigratedPasswordHasher passwordHasher) =>
{
    try
    {
        var hashInfo = passwordHasher.ParseHashString(hashString);

        return Results.Ok(new
        {
            OriginalString = hashString,
            ParsedInfo = new
            {
                Algorithm = hashInfo.Algorithm,
                SaltBase64 = hashInfo.Salt,
                SaltHex = hashInfo.SaltHex,
                SaltBytes = TryGetBytes(hashInfo.Salt),
                HashBase64 = hashInfo.Hash,
                HashHex = hashInfo.HashHex,
                HashBytes = TryGetBytes(hashInfo.Hash),
                FullHashString = hashInfo.FullHashString
            }
        });
    }
    catch (Exception ex)
    {
        return Results.BadRequest(new { Error = ex.Message });
    }
})
    .WithName("DecodeHash");

// Helper function to convert Base64 to byte array
object? TryGetBytes(string base64String)
{
    try
    {
        var bytes = Convert.FromBase64String(base64String);
        return new
        {
            Length = bytes.Length,
            Bytes = bytes
        };
    }
    catch
    {
        return null;
    }
}

app.MapGet("/hash/generate", (string password, string algorithm, MigratedPasswordHasher passwordHasher) =>
{
    if (string.IsNullOrEmpty(password))
        return Results.BadRequest(new { Error = "Password cannot be empty" });

    string? hash;
    string algorithmName;

    switch (algorithm.ToUpper())
    {
        case "PBKDF2":
            hash = passwordHasher.HashWithPBKDF2(password);
            algorithmName = "PBKDF2";
            break;
        case "ARGON2":
            hash = passwordHasher.HashWithArgon2(password);
            algorithmName = "Argon2";
            break;
        default:
            return Results.BadRequest(new { Error = "Unsupported algorithm. Use PBKDF2 or ARGON2" });
    }

    var hashInfo = passwordHasher.ParseHashString(hash!);

    return Results.Ok(new
    {
        Password = password,
        Algorithm = algorithmName,
        GeneratedHash = hash,
        HashInfo = new
        {
            Algorithm = hashInfo.Algorithm,
            SaltBase64 = hashInfo.Salt,
            SaltHex = hashInfo.SaltHex,
            HashBase64 = hashInfo.Hash,
            HashHex = hashInfo.HashHex,
            FullHashString = hashInfo.FullHashString
        }
    });
})
    .WithName("GenerateHash");


app.Run();

public class LoginResponse
{
    public string Message { get; set; } = string.Empty;
    public string UserId { get; set; } = string.Empty;
    public DateTime? LoginTime { get; set; }
    public string OldAlgorithm { get; set; } = string.Empty;
    public string CurrentAlgorithm { get; set; } = string.Empty;
    public bool Migrated { get; set; }
    public DateTime? MigrationTime { get; set; }
    public HashInfoDto OldHashInfo { get; set; } = new();
    public HashInfoDto? NewHashInfo { get; set; }
    public string? MigrationNote { get; set; }
}

public class HashInfoDto
{
    public string Algorithm { get; set; } = string.Empty;
    public string SaltBase64 { get; set; } = string.Empty;
    public string SaltHex { get; set; } = string.Empty;
    public string HashBase64 { get; set; } = string.Empty;
    public string HashHex { get; set; } = string.Empty;
    public string FullHashString { get; set; } = string.Empty;
}

public record RegisterRequest(string Email, string Password);
public record LoginRequest(string Email, string Password);
public record ForceMigrateRequest(string Email, string CurrentPassword, string Algorithm = "PBKDF2");
