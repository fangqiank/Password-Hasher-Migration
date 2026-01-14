using System.Net;
using System.Net.Http.Json;
using Authentication.Api.Models;

namespace Authentication.Api.Tests;

public class AuthenticationTests : IClassFixture<CustomWebApplicationFactory>, IDisposable
{
    private readonly HttpClient _client;
    private readonly CustomWebApplicationFactory _factory;
    private const string UsersFilePath = "users.txt";

    public AuthenticationTests(CustomWebApplicationFactory factory)
    {
        _factory = factory;
        _client = factory.CreateClient();
    }

    public void Dispose()
    {
        // Clean up users file after each test
        if (File.Exists(UsersFilePath))
        {
            File.Delete(UsersFilePath);
        }
    }

    [Fact]
    public async Task Register_WithValidCredentials_ReturnsSuccess()
    {
        // Arrange
        var request = new RegisterRequest("test@example.com", "Password123!");

        // Act
        var response = await _client.PostAsJsonAsync("/register", request);

        // Assert
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        var content = await response.Content.ReadFromJsonAsync<dynamic>();
        Assert.NotNull(content);
    }

    [Fact]
    public async Task Register_WithMissingEmail_ReturnsBadRequest()
    {
        // Arrange
        var request = new RegisterRequest("", "Password123!");

        // Act
        var response = await _client.PostAsJsonAsync("/register", request);

        // Assert
        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
    }

    [Fact]
    public async Task Register_WithMissingPassword_ReturnsBadRequest()
    {
        // Arrange
        var request = new RegisterRequest("test@example.com", "");

        // Act
        var response = await _client.PostAsJsonAsync("/register", request);

        // Assert
        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
    }

    [Fact]
    public async Task Register_WithDuplicateEmail_ReturnsConflict()
    {
        // Arrange
        var email = $"duplicate{Guid.NewGuid()}@example.com";
        var request = new RegisterRequest(email, "Password123!");

        // Act
        var firstResponse = await _client.PostAsJsonAsync("/register", request);
        var secondResponse = await _client.PostAsJsonAsync("/register", request);

        // Assert
        Assert.Equal(HttpStatusCode.OK, firstResponse.StatusCode);
        Assert.Equal(HttpStatusCode.Conflict, secondResponse.StatusCode);
    }

    [Fact]
    public async Task Login_WithValidCredentials_ReturnsSuccess()
    {
        // Arrange
        var email = $"login{Guid.NewGuid()}@example.com";
        var password = "Password123!";
        var registerRequest = new RegisterRequest(email, password);
        var loginRequest = new LoginRequest(email, password);

        // Act
        var registerResponse = await _client.PostAsJsonAsync("/register", registerRequest);
        var loginResponse = await _client.PostAsJsonAsync("/login", loginRequest);

        // Assert
        Assert.Equal(HttpStatusCode.OK, registerResponse.StatusCode);
        Assert.Equal(HttpStatusCode.OK, loginResponse.StatusCode);
    }

    [Fact]
    public async Task Login_WithInvalidPassword_ReturnsUnauthorized()
    {
        // Arrange
        var email = $"invalid{Guid.NewGuid()}@example.com";
        var registerRequest = new RegisterRequest(email, "Password123!");
        var loginRequest = new LoginRequest(email, "WrongPassword!");

        // Act
        var registerResponse = await _client.PostAsJsonAsync("/register", registerRequest);
        var loginResponse = await _client.PostAsJsonAsync("/login", loginRequest);

        // Assert
        Assert.Equal(HttpStatusCode.OK, registerResponse.StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, loginResponse.StatusCode);
    }

    [Fact]
    public async Task Login_WithNonExistentUser_ReturnsUnauthorized()
    {
        // Arrange
        var loginRequest = new LoginRequest("nonexistent@example.com", "Password123!");

        // Act
        var loginResponse = await _client.PostAsJsonAsync("/login", loginRequest);

        // Assert
        Assert.Equal(HttpStatusCode.Unauthorized, loginResponse.StatusCode);
    }

    [Fact]
    public async Task Login_WithMissingEmail_ReturnsBadRequest()
    {
        // Arrange
        var loginRequest = new LoginRequest("", "Password123!");

        // Act
        var loginResponse = await _client.PostAsJsonAsync("/login", loginRequest);

        // Assert
        Assert.Equal(HttpStatusCode.BadRequest, loginResponse.StatusCode);
    }

    [Fact]
    public async Task Login_WithMissingPassword_ReturnsBadRequest()
    {
        // Arrange
        var loginRequest = new LoginRequest("test@example.com", "");

        // Act
        var loginResponse = await _client.PostAsJsonAsync("/login", loginRequest);

        // Assert
        Assert.Equal(HttpStatusCode.BadRequest, loginResponse.StatusCode);
    }
}
