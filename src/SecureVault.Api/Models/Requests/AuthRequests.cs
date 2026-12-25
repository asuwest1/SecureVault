using System.ComponentModel.DataAnnotations;

namespace SecureVault.Api.Models.Requests;

public record LoginRequest(
    [Required, StringLength(100)] string Username,
    [Required, StringLength(256)] string Password
);

public record MfaVerifyRequest(
    [Required] string MfaToken,
    [Required, StringLength(32, MinimumLength = 6)] string Code  // TOTP or recovery code
);

public record ChangePasswordRequest(
    [Required, StringLength(256)] string CurrentPassword,
    [Required] string NewPassword
);
