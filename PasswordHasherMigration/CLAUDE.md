# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## 项目概述

这是一个密码哈希算法迁移演示项目，展示了如何在不影响用户体验的情况下，将用户密码从旧算法（PBKDF2）平滑迁移到新算法（Argon2id）。

## 技术栈

- .NET 10.0 (ASP.NET Core Minimal APIs)
- Microsoft.AspNetCore.Identity.EntityFrameworkCore - 身份验证框架
- Konscious.Security.Cryptography.Argon2 - Argon2id 哈希算法
- BCrypt.Net-Next - BCrypt 支持（备用）
- Entity Framework Core InMemory - 开发环境数据库
- Scalar.AspNetCore - OpenAPI 文档

## 构建和运行

```powershell
# 构建项目
dotnet build

# 运行项目
dotnet run

# 在开发环境运行（会自动启动 Scalar API 文档）
dotnet run --environment Development
```

运行后访问 `http://localhost:5000/scalar/v1` 查看 API 文档。

## 核心架构

### 密码哈希器 (`MigratedPasswordHasher`)

实现了 `IPasswordHasher<User>` 接口，支持多种哈希算法的验证和自动迁移：

**哈希格式**：
- PBKDF2: `PBKDF2:<base64-salt>:<base64-hash>`
- Argon2: `ARGON2:<base64-salt>:<base64-hash>`
- BCrypt: `BCRYPT:<bcrypt-hash-string>`

**迁移逻辑**：
1. `HashPassword()` - 新用户始终使用 Argon2id
2. `VerifyHashedPassword()` - 识别当前哈希算法
   - 如果是 Argon2：直接验证
   - 如果是 PBKDF2：验证成功后自动返回 `SuccessRehashNeeded`，触发迁移到 Argon2
   - 如果是 BCrypt：仅验证，不自动迁移

### 用户模型扩展

`User` 类继承自 `IdentityUser`，添加了以下字段：
- `HashAlgorithm` - 当前使用的哈希算法
- `PasswordMigratedAt` - 密码迁移时间
- `LastLoginAt` - 最后登录时间

### API 端点

| 端点 | 功能 |
|------|------|
| `POST /register` | 注册新用户（自动使用 Argon2） |
| `POST /login` | 登录验证，自动迁移旧密码 |
| `GET /users/{id}` | 查看用户信息和哈希详情 |
| `POST /force-migrate` | 手动触发密码迁移 |
| `GET /hash/decode/{hashString}` | 解码哈希字符串（调试用） |
| `GET /hash/generate` | 生成指定算法的哈希（测试用） |

## 服务注册 (Program.cs:15-28)

```csharp
// 密码哈希器注册为 Singleton
builder.Services.AddSingleton<MigratedPasswordHasher>();

// 注册为 IPasswordHasher<User> 以便 Identity 使用
builder.Services.AddScoped<IPasswordHasher<User>, MigratedPasswordHasher>();
```

**注意**：`MigratedPasswordHasher` 同时注册为 Singleton 和 Scoped，这是为了让 Identity 系统使用 Scoped 版本，同时允许其他代码直接注入 Singleton 版本。

## 初始化测试数据 (Program.cs:41-74)

应用启动时会创建一个测试用户：
- 邮箱：`testuser@example.com`
- 密码：`OldPassword123!`
- 哈希算法：PBKDF2

此用户用于演示登录时自动迁移到 Argon2 的功能。

## 重要设计决策

1. **哈希字符串可解析** - 所有算法都使用带前缀的格式，便于识别和迁移
2. **自动迁移** - 用户登录时自动触发迁移，无需用户操作
3. **向后兼容** - 支持识别和验证旧格式哈希
4. **时间戳记录** - 记录迁移时间便于审计和调试
