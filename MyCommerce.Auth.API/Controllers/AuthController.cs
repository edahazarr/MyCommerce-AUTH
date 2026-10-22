
using System.Security.Claims;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using MyCommerce.Auth.API.DTOs;
using MyCommerce.Auth.API.Models;
using MyCommerce.Auth.API.Services;

namespace MyCommerce.Auth.API.Controllers;

[ApiController]
[Route("api/auth")]
public class AuthController : ControllerBase
{
    private readonly UserManager<ApplicationUser> _userManager;
    private readonly JwtTokenService _jwtTokenService;
    private readonly RefreshTokenService _refreshTokenService;


    public AuthController(
        UserManager<ApplicationUser> userManager,
        JwtTokenService jwtTokenService,
        RefreshTokenService refreshTokenService)

    {
        _userManager = userManager;
        _jwtTokenService = jwtTokenService;
            _refreshTokenService = refreshTokenService;
    }

    [HttpGet("status")]
    public IActionResult GetStatus()
    {
        return Ok(new
        {
            Service = "MyCommerce-AUTH",
            Status = "Running"
        });
    }

    [HttpPost("register")]
    public async Task<IActionResult> Register(
        [FromBody] RegisterDto dto)
    {
        var email = dto.Email.Trim();

        var existingUser =
            await _userManager.FindByEmailAsync(email);

        if (existingUser != null)
        {
            return Conflict(new
            {
                message = "Bu e-posta adresi zaten kayıtlı."
            });
        }

        var user = new ApplicationUser
        {
            UserName = email,
            Email = email,
            FirstName = dto.FirstName.Trim(),
            LastName = dto.LastName.Trim()
        };

       
var result = await _userManager.CreateAsync(
    user, dto.Password);

// 1. Kullanıcı oluşturulamadıysa hata döndür.
if (!result.Succeeded)
{
    return BadRequest(new
    {
        errors = result.Errors.Select(e => new
        {
            code = e.Code,
            description = e.Description
        })
    });
}

// 2. Kullanıcı oluşturulduysa Customer rolü ata.
var roleResult = await _userManager.AddToRoleAsync(
    user, "Customer");

if (!roleResult.Succeeded)
{
    var deleteResult = await _userManager.DeleteAsync(user);

    if (!deleteResult.Succeeded)
    {
        throw new InvalidOperationException(
            "Rol ataması ve kayıt geri alma işlemi başarısız.");
    }

    return StatusCode(500, new
    {
        message = "Kullanıcı kaydı tamamlanamadı."
    });
}

// 3. Her şey başarılıysa 201 Created döndür.
        return StatusCode(
            StatusCodes.Status201Created,
            new
            {
                message = "Kullanıcı başarıyla oluşturuldu.",
                userId = user.Id,
                email = user.Email
            });
    }

[HttpPost("login")]
public async Task<IActionResult> Login(
    [FromBody] LoginDto dto)
{
    var user = await _userManager.FindByEmailAsync(
        dto.Email.Trim());

    if (user == null)
    {
        return Unauthorized(new
        {
            message = "E-posta veya parola hatalı."
        });
    }

    var passwordValid =
        await _userManager.CheckPasswordAsync(
            user, dto.Password);

    if (!passwordValid)
    {
        return Unauthorized(new
        {
            message = "E-posta veya parola hatalı."
        });
    }

    // 1. JWT Access Token oluştur
    var accessToken = await _jwtTokenService
        .GenerateTokenAsync(user);

    // 2. Refresh Token oluştur ve hash'ini kaydet
    var refreshToken = await _refreshTokenService
        .CreateAsync(user);

    // 3. İki token'ı birlikte döndür
    return Ok(new
    {
        accessToken,
        refreshToken,
        tokenType = "Bearer",
        expiresIn = 900
    });
}

    [Authorize]
    [HttpGet("me")]
    public IActionResult GetCurrentUser()
    {
        return Ok(new
        {
            userId = User.FindFirstValue("sub"),
            email = User.FindFirstValue("email"),
            isAuthenticated =
                User.Identity?.IsAuthenticated
        });
    }

[HttpPost("refresh")]
public async Task<IActionResult> Refresh(
    [FromBody] RefreshRequestDto dto)
{
    var result = await _refreshTokenService.RotateAsync(
        dto.RefreshToken);

    if (result == null)
    {
        return Unauthorized(new
        {
            message = "Refresh Token geçersiz veya süresi dolmuş."
        });
    }

    var accessToken = await _jwtTokenService
        .GenerateTokenAsync(result.User);

    return Ok(new
    {
        accessToken,
        refreshToken = result.RefreshToken,
        tokenType = "Bearer",
        expiresIn = 900
    });
}

[HttpPost("logout")]
public async Task<IActionResult> Logout(
    [FromBody] LogoutRequestDto dto)
{
    await _refreshTokenService.RevokeAsync(
        dto.RefreshToken);

    return NoContent();
}

}
