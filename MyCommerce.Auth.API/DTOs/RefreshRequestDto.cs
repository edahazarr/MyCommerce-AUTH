using System.ComponentModel.DataAnnotations;

namespace MyCommerce.Auth.API.DTOs;

public class RefreshRequestDto
{
    [Required]
    public string RefreshToken { get; set; } = string.Empty;
}
