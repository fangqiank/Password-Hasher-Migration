namespace Authentication.Api.Services;

public class UserRepository
{
    private const string UsersFilePath = "users.txt";

    public async Task<bool> UserExistsAsync(string email)
    {
        if (!File.Exists(UsersFilePath))
        {
            return false;
        }

        var lines = await File.ReadAllLinesAsync(UsersFilePath);
        
        return lines.Any(line => line.StartsWith($"{email}:", StringComparison.OrdinalIgnoreCase));
    }

    public async Task SaveUserAsync(string email, string passwordHash)
    {
        var line = $"{email}:{passwordHash}";
        await File.AppendAllTextAsync(UsersFilePath, line + Environment.NewLine);
    }

    public async Task<string?> GetPasswordHashAsync(string email)
    {
        if (!File.Exists(UsersFilePath))
        {
            return null;
        }

        var lines = await File.ReadAllLinesAsync(UsersFilePath);
        var userLine = lines.FirstOrDefault(line => 
            line.StartsWith($"{email}:", StringComparison.OrdinalIgnoreCase));

        if (userLine == null)
        {
            return null;
        }

        var parts = userLine.Split(':', 2);
        return parts.Length == 2 ? parts[1] : null;
    }

    public async Task<bool> UpdateUserAsync(string email, string passwordHash)
    {
        if (!File.Exists(UsersFilePath))
        {
            return false;
        }

        var lines = await File.ReadAllLinesAsync(UsersFilePath);
        var updated = false;
        var updatedLines = new List<string>();

        foreach (var line in lines)
        {
            if (line.StartsWith($"{email}:", StringComparison.OrdinalIgnoreCase))
            {
                updatedLines.Add($"{email}:{passwordHash}");
                updated = true;
            }
            else
            {
                updatedLines.Add(line);
            }
        }

        if (updated)
        {
            await File.WriteAllLinesAsync(UsersFilePath, updatedLines);
        }

        return updated;
    }
}
