using Authentication.Api;
using Authentication.Api.Models;
using Authentication.Api.Services;
using Scalar.AspNetCore;

var builder = WebApplication.CreateBuilder(args);

builder.Services.AddOpenApi();
builder.Services.AddKeyedSingleton<IPasswordHasher, Pbkdf2PasswordHasher>("legacy");
builder.Services.AddKeyedSingleton<IPasswordHasher, BcryptPasswordHasher>("new");
builder.Services.AddSingleton<UserRepository>();

var app = builder.Build();

if (app.Environment.IsDevelopment())
{
    app.MapOpenApi();
    app.MapScalarApiReference();
}

app.UseHttpsRedirection();

// Register endpoint
app.MapPost("/register", async (
    RegisterRequest request,
    [FromKeyedServices("new")] IPasswordHasher passwordHasher,
    UserRepository userRepository) =>
{
    if (string.IsNullOrWhiteSpace(request.Email) || string.IsNullOrWhiteSpace(request.Password))
    {
        return Results.BadRequest(new { message = "Email and password are required." });
    }

    // Check if user already exists
    if (await userRepository.UserExistsAsync(request.Email))
    {
        return Results.Conflict(new { message = "User with this email already exists." });
    }

    // Hash the password
    var passwordHash = passwordHasher.Hash(request.Password);

    // Save user to file
    await userRepository.SaveUserAsync(request.Email, passwordHash);

    return Results.Ok(new { message = "User registered successfully." });
})
.WithName("Register");

// Login endpoint
app.MapPost("/login", async (
    LoginRequest request,
    [FromKeyedServices("legacy")] IPasswordHasher legacyPasswordHasher,
    [FromKeyedServices("new")] IPasswordHasher newPasswordHasher,
    UserRepository userRepository) =>
{
    if (string.IsNullOrWhiteSpace(request.Email) || string.IsNullOrWhiteSpace(request.Password))
    {
        return Results.BadRequest(new { message = "Email and password are required." });
    }

    // Get user's password hash from file
    var storedHash = await userRepository.GetPasswordHashAsync(request.Email);
    
    if (storedHash == null)
    {
        return Results.Unauthorized();
    }

    // -- FEATURE FLAG

    // Verify the password
    if (!newPasswordHasher.Verify(request.Password, storedHash))
    {
        if (legacyPasswordHasher.Verify(request.Password, storedHash))
        {
            var newPasswordHash = newPasswordHasher.Hash(request.Password);

            await userRepository.SaveUserAsync(request.Email, newPasswordHash);

            return Results.Ok(new { message = "Login successful." });
        }

        return Results.Unauthorized();
    }

    return Results.Ok(new { message = "Login successful." });
})
.WithName("Login");

app.Run();
