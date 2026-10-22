
using System.Security.Cryptography;
using System.Text;
using Microsoft.EntityFrameworkCore;
using MyCommerce.Auth.API.Data;
using MyCommerce.Auth.API.Models;

namespace MyCommerce.Auth.API.Services;

public record RefreshRotationResult(
    ApplicationUser User,
    string RefreshToken
);

public class RefreshTokenService
{
    private readonly AuthDbContext _context;

    public RefreshTokenService(AuthDbContext context)
    {
        _context = context;
    }

    // İlk Login sırasında Refresh Token oluşturur.
    public async Task<string> CreateAsync(
        ApplicationUser user)
    {
        var plainToken = GenerateToken();

        var refreshToken = new RefreshToken
        {
            UserId = user.Id,
            TokenHash = HashToken(plainToken),
            CreatedAt = DateTime.UtcNow,
            ExpiresAt = DateTime.UtcNow.AddDays(7),
            FamilyId = Guid.NewGuid()
        };

        _context.RefreshTokens.Add(refreshToken);

        await _context.SaveChangesAsync();

        return plainToken;
    }

    // Refresh Token'ı yeniler ve eski token'ı iptal eder.
    public async Task<RefreshRotationResult?> RotateAsync(
        string plainToken)
    {
        if (string.IsNullOrWhiteSpace(plainToken))
        {
            return null;
        }

        var tokenHash = HashToken(plainToken);

        await using var transaction =
            await _context.Database.BeginTransactionAsync();

        var existingToken = await _context.RefreshTokens
            .AsNoTracking()
            .FirstOrDefaultAsync(x => x.TokenHash == tokenHash);

        if (existingToken == null)
        {
            return null;
        }

        // İptal edilmiş token yeniden kullanılıyorsa
        // aynı ailedeki aktif token'ları iptal et.
        if (existingToken.IsRevoked)
        {
            var revokedAt = DateTime.UtcNow;

            await _context.RefreshTokens
                .Where(x =>
                    x.FamilyId == existingToken.FamilyId &&
                    x.RevokedAt == null)
                .ExecuteUpdateAsync(setters => setters
                    .SetProperty(x => x.RevokedAt, revokedAt));

            await transaction.CommitAsync();

            return null;
        }

        if (existingToken.IsExpired)
        {
            return null;
        }

        var user = await _context.Users
            .FirstOrDefaultAsync(
                x => x.Id == existingToken.UserId);

        if (user == null)
        {
            return null;
        }

        var newPlainToken = GenerateToken();
        var newTokenHash = HashToken(newPlainToken);
        var now = DateTime.UtcNow;

        // Eski token yalnızca hâlâ aktifse iptal edilir.
        var updatedRows = await _context.RefreshTokens
            .Where(x =>
                x.Id == existingToken.Id &&
                x.RevokedAt == null &&
                x.ExpiresAt > now)
            .ExecuteUpdateAsync(setters => setters
                .SetProperty(x => x.RevokedAt, now)
                .SetProperty(
                    x => x.ReplacedByTokenHash,
                    newTokenHash));

        if (updatedRows != 1)
        {
            // Başka bir istek bu token'ı kullanmış olabilir.
            // Başarısız işlemin transaction'ını geri al.
            await transaction.RollbackAsync();
            return null;
        }

        var newRefreshToken = new RefreshToken
        {
            UserId = user.Id,
            TokenHash = newTokenHash,
            CreatedAt = now,
            ExpiresAt = now.AddDays(7),
            FamilyId = existingToken.FamilyId
        };

        _context.RefreshTokens.Add(newRefreshToken);

        await _context.SaveChangesAsync();
        await transaction.CommitAsync();

        return new RefreshRotationResult(
            user,
            newPlainToken);
    }

    private static string GenerateToken()
    {
        var randomBytes =
            RandomNumberGenerator.GetBytes(64);

        return Convert.ToBase64String(randomBytes);
    }

    public static string HashToken(string token)
    {
        var bytes = Encoding.UTF8.GetBytes(token);
        var hash = SHA256.HashData(bytes);

        return Convert.ToHexString(hash);
    }

public async Task RevokeAsync(string plainToken)
{
    if (string.IsNullOrWhiteSpace(plainToken))
    {
        return;
    }

    var tokenHash = HashToken(plainToken);

    var token = await _context.RefreshTokens
        .AsNoTracking()
        .FirstOrDefaultAsync(x => x.TokenHash == tokenHash);

    if (token == null)
    {
        return;
    }

    var now = DateTime.UtcNow;

    // Bu oturumun bütün aktif Refresh Token'larını iptal et.
    await _context.RefreshTokens
        .Where(x =>
            x.FamilyId == token.FamilyId &&
            x.RevokedAt == null)
        .ExecuteUpdateAsync(setters => setters
            .SetProperty(x => x.RevokedAt, now));
}

}
