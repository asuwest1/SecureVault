using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Serialization;
using AspNetCoreRateLimit;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.HttpOverrides;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Hosting.WindowsServices;
using Microsoft.IdentityModel.Tokens;
using Serilog;
using Serilog.Core;
using Serilog.Events;
using SecureVault.Api.Middleware;
using SecureVault.Api.Services;
using SecureVault.Core.Interfaces;
using SecureVault.Infrastructure.Data;
using SecureVault.Infrastructure.Services;

if (await MaintenanceCommands.TryRunAsync(args) is { } exitCode) return exitCode;

// A Windows service starts in System32, so point it at its own files
var builder = WebApplication.CreateBuilder(new WebApplicationOptions
{
    Args = args,
    ContentRootPath = WindowsServiceHelpers.IsWindowsService() ? AppContext.BaseDirectory : default
});
builder.Services.AddWindowsService(options => options.ServiceName = "SecureVault");

// ─────────────────────────────────────────────────────────────────────────────
// Serilog — configured first; includes log-scrubbing for sensitive fields
// ─────────────────────────────────────────────────────────────────────────────
var logging = new LoggerConfiguration()
    .ReadFrom.Configuration(builder.Configuration)
    .Enrich.FromLogContext()
    .Destructure.ByTransforming<object>(obj => ScrubSensitiveFields(obj))
    .WriteTo.Console();
// A service has no console, so production sets this to a folder
if (builder.Configuration["Logging:Directory"] is { Length: > 0 } logDirectory)
    logging.WriteTo.File(Path.Combine(logDirectory, "securevault-.log"),
        rollingInterval: RollingInterval.Day, retainedFileCountLimit: 90);
Log.Logger = logging.CreateLogger();

builder.Host.UseSerilog();

// ─────────────────────────────────────────────────────────────────────────────
// Database — Microsoft SQL Server via Microsoft.EntityFrameworkCore.SqlServer
// ─────────────────────────────────────────────────────────────────────────────
builder.Services.AddDbContextFactory<AppDbContext>(options =>
    options.UseSqlServer(builder.Configuration.GetConnectionString("Default"))
           .UseSnakeCaseNamingConvention());

builder.Services.Configure<ForwardedHeadersOptions>(options =>
{
    options.ForwardedHeaders = ForwardedHeaders.XForwardedFor | ForwardedHeaders.XForwardedProto;
    options.ForwardLimit = 1;
    options.KnownIPNetworks.Clear();
    options.KnownProxies.Clear();
    options.KnownProxies.Add(System.Net.IPAddress.Loopback);
    options.KnownProxies.Add(System.Net.IPAddress.IPv6Loopback);
});

// ─────────────────────────────────────────────────────────────────────────────
// Services — Core & Infrastructure
// ─────────────────────────────────────────────────────────────────────────────
builder.Services.AddSingleton<IEncryptionService, EncryptionService>();
builder.Services.AddSingleton<SecretNotes>();
builder.Services.AddSingleton<AuditChain>();
builder.Services.AddScoped<IAuditService, AuditService>();
builder.Services.AddScoped<IPermissionService, PermissionService>();
builder.Services.AddSingleton<SyslogForwarder>();
builder.Services.AddScoped<TokenService>();
builder.Services.AddScoped<MfaService>();
builder.Services.AddScoped<FirstRunService>();

builder.Services.AddScoped<DirectoryAccountService>();

// Directory (AD) sign-in — only when Auth:Mode = "ldap"
var useDirectory = string.Equals(builder.Configuration["Auth:Mode"], "ldap", StringComparison.OrdinalIgnoreCase);
if (useDirectory)
{
    builder.Services.AddSingleton<ILdapService, LdapService>();
    builder.Services.AddHostedService<DirectorySyncJob>();
}

// Background job for retention/cleanup
builder.Services.AddHostedService<RetentionCleanupJob>();

// ─────────────────────────────────────────────────────────────────────────────
// JWT Authentication — RS256, no clock skew
// Single RsaSecurityKey instance shared between JWT validation and TokenService.
// Key loading is deferred to DI resolution so test config overrides are honored.
// ─────────────────────────────────────────────────────────────────────────────
builder.Services.AddSingleton<RsaSecurityKey>(sp =>
{
    var config = sp.GetRequiredService<IConfiguration>();
    var jwtKeyPath = config["Auth:JwtSigningKeyPath"]
        ?? throw new InvalidOperationException("Auth:JwtSigningKeyPath is required.");
    var rsa = RSA.Create();
    rsa.ImportFromPem(File.ReadAllText(jwtKeyPath));
    return new RsaSecurityKey(rsa);
});

builder.Services.AddAuthentication(JwtBearerDefaults.AuthenticationScheme)
    .AddJwtBearer(options =>
    {
        options.RequireHttpsMetadata = !builder.Environment.IsDevelopment();
        options.TokenValidationParameters = new TokenValidationParameters
        {
            ValidateIssuer = true,
            ValidIssuer = builder.Configuration["Auth:JwtIssuer"] ?? "SecureVault",
            ValidateAudience = true,
            ValidAudience = builder.Configuration["Auth:JwtAudience"] ?? "SecureVault",
            ValidateLifetime = true,
            ClockSkew = TimeSpan.Zero,
            ValidAlgorithms = [SecurityAlgorithms.RsaSha256]
        };
        options.Events = new JwtBearerEvents
        {
            OnTokenValidated = async ctx =>
            {
                var principal = ctx.Principal!;
                if (principal.FindFirst("purpose")?.Value != "access" ||
                    !Guid.TryParse(principal.FindFirst(System.Security.Claims.ClaimTypes.NameIdentifier)?.Value, out var userId) ||
                    !Guid.TryParse(principal.FindFirst("security_version")?.Value, out var version))
                {
                    ctx.Fail("Invalid access token.");
                    return;
                }
                var db = ctx.HttpContext.RequestServices.GetRequiredService<AppDbContext>();
                var user = await db.Users.AsNoTracking().Include(u => u.UserRoles)
                    .SingleOrDefaultAsync(u => u.Id == userId, ctx.HttpContext.RequestAborted);
                var roles = principal.FindAll("role_ids").Select(c => c.Value).ToHashSet();
                if (user == null || !user.IsActive || user.SecurityVersion != version ||
                    principal.FindFirst("is_super_admin")?.Value != user.IsSuperAdmin.ToString().ToLowerInvariant() ||
                    !roles.SetEquals(user.UserRoles.Select(r => r.RoleId.ToString())))
                {
                    ctx.Fail("Session revoked.");
                    return;
                }
                // The token's "name" claim is not mapped to this one, which the audit log's actor comes from
                ((System.Security.Claims.ClaimsIdentity)principal.Identity!).AddClaim(
                    new(System.Security.Claims.ClaimTypes.Name, user.Username));
            },
            OnChallenge = ctx =>
            {
                ctx.HandleResponse();
                ctx.Response.StatusCode = 401;
                ctx.Response.ContentType = "application/json";
                return ctx.Response.WriteAsync("{\"error\":\"Unauthorized\"}");
            },
            OnForbidden = ctx =>
            {
                ctx.Response.StatusCode = 403;
                ctx.Response.ContentType = "application/json";
                return ctx.Response.WriteAsync("{\"error\":\"Forbidden\"}");
            }
        };
    });

// Inject the signing key into JWT options after DI resolves the RsaSecurityKey
builder.Services.AddOptions<JwtBearerOptions>(JwtBearerDefaults.AuthenticationScheme)
    .Configure<RsaSecurityKey>((options, key) =>
    {
        options.TokenValidationParameters.IssuerSigningKey = key;
    });

builder.Services.AddAuthorization(options =>
{
    // Super-admin actions require an authenticated principal whose
    // is_super_admin claim is "true". JwtBearerEvents.OnForbidden above
    // ensures policy failures return 403, distinguishing "logged in but
    // forbidden" from "not authenticated".
    options.AddPolicy("SuperAdmin", policy =>
        policy.RequireAuthenticatedUser()
              .RequireClaim("is_super_admin", "true"));
});

// ─────────────────────────────────────────────────────────────────────────────
// Rate Limiting
// ─────────────────────────────────────────────────────────────────────────────
builder.Services.AddMemoryCache();
builder.Services.Configure<IpRateLimitOptions>(builder.Configuration.GetSection("IpRateLimiting"));
// By default the limiter believes an X-Real-IP header, which any caller can make up. The
// connection's address is already the real one, thanks to UseForwardedHeaders.
builder.Services.PostConfigure<IpRateLimitOptions>(options => options.RealIpHeader = "");
builder.Services.Configure<ClientRateLimitOptions>(builder.Configuration.GetSection("ClientRateLimiting"));
builder.Services.AddInMemoryRateLimiting();
builder.Services.AddSingleton<IRateLimitConfiguration, RateLimitConfiguration>();

// ─────────────────────────────────────────────────────────────────────────────
// CORS — restrictive; only configured origins. Production needs none: the web client
// comes from the same address as the API.
// ─────────────────────────────────────────────────────────────────────────────
builder.Services.AddCors(options =>
{
    options.AddDefaultPolicy(policy =>
    {
        var origins = builder.Configuration.GetSection("Cors:AllowedOrigins").Get<string[]>()
            ?? [];
        policy.WithOrigins(origins)
              .AllowCredentials()
              .AllowAnyHeader()
              .WithMethods("GET", "POST", "PUT", "DELETE", "OPTIONS");
    });
});

// ─────────────────────────────────────────────────────────────────────────────
// Controllers + Swagger
// ─────────────────────────────────────────────────────────────────────────────
builder.Services.AddControllers()
    .AddJsonOptions(opts =>
    {
        opts.JsonSerializerOptions.DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull;
        opts.JsonSerializerOptions.Converters.Add(new JsonStringEnumConverter());
    });

builder.Services.AddEndpointsApiExplorer();
builder.Services.AddSwaggerGen(c =>
{
    c.SwaggerDoc("v1", new() { Title = "SecureVault API", Version = "v1" });
    c.AddSecurityDefinition("Bearer", new Microsoft.OpenApi.OpenApiSecurityScheme
    {
        Type = Microsoft.OpenApi.SecuritySchemeType.Http,
        Scheme = "bearer",
        BearerFormat = "JWT"
    });
});

// Body size limit — 10 MB max
builder.WebHost.ConfigureKestrel(options =>
    options.Limits.MaxRequestBodySize = 10 * 1024 * 1024);

var app = builder.Build();

// Report wrong directory and syslog settings at startup, not at the first sign-in
if (useDirectory) app.Services.GetRequiredService<ILdapService>();
app.Services.GetRequiredService<SyslogForwarder>();

// ─────────────────────────────────────────────────────────────────────────────
// Middleware pipeline — exact order per TechSpec §7.2:
// Rate Limiter → CORS → Authentication → Authorization → Body Size → Controllers → Audit Logger
// ─────────────────────────────────────────────────────────────────────────────
app.UseForwardedHeaders();
app.UseMiddleware<GlobalExceptionMiddleware>();
app.UseSerilogRequestLogging();

app.UseIpRateLimiting();
app.UseCors();
app.Use(async (ctx, next) =>
{
    if (ctx.Request.Path.StartsWithSegments("/api"))
        ctx.Response.Headers.CacheControl = "no-store";
    await next();
});

app.UseStaticFiles();

app.UseStatusCodePages(async statusContext =>
{
    var http = statusContext.HttpContext;
    if (!http.Request.Path.StartsWithSegments("/api"))
        return;

    if (http.Response.HasStarted)
        return;

    var statusCode = http.Response.StatusCode;
    if (statusCode < 400)
        return;

    http.Response.ContentType = "application/json";
    await http.Response.WriteAsJsonAsync(new
    {
        error = statusCode switch
        {
            400 => "Bad request.",
            401 => "Unauthorized",
            403 => "Forbidden",
            404 => "Not found.",
            405 => "Method not allowed.",
            410 => "Gone.",
            _ => "Request failed."
        }
    });
});

// Setup check middleware: return 410 Gone for setup routes once initialized
app.UseWhen(
    ctx => ctx.Request.Path.StartsWithSegments("/api/v1/setup") &&
           ctx.Request.Path != "/api/v1/setup/status",
    setupApp => setupApp.Use(async (ctx, next) =>
    {
        var firstRun = ctx.RequestServices.GetRequiredService<FirstRunService>();
        if (await firstRun.IsInitializedAsync(ctx.RequestAborted))
        {
            ctx.Response.StatusCode = 410;
            await ctx.Response.WriteAsJsonAsync(new { error = "Setup already completed." });
            return;
        }
        await next();
    }));

app.UseAuthentication();
app.UseMiddleware<ApiTokenAuthMiddleware>();

// After an administrator's reset, or where MFA is mandatory but not set up yet, a session
// can only change the password or enroll. API tokens do not carry these claims, so
// automation keeps working.
app.Use(async (ctx, next) =>
{
    var mustChangePassword = ctx.User.HasClaim("must_change_password", "true");
    if ((mustChangePassword || ctx.User.HasClaim("must_enroll_mfa", "true")) &&
        !ctx.Request.Path.StartsWithSegments("/api/v1/auth"))
    {
        ctx.Response.StatusCode = 403;
        await ctx.Response.WriteAsJsonAsync(new
        {
            error = mustChangePassword ? "Password change required." : "MFA setup required."
        });
        return;
    }
    await next();
});
app.UseAuthorization();

if (app.Environment.IsDevelopment())
{
    app.UseSwagger();
    app.UseSwaggerUI(c => c.RoutePrefix = "api/docs");
}

app.MapControllers();

// SPA fallback — serve index.html for client-side routes
app.MapFallbackToFile("index.html");

try
{
    app.Run();
    return 0;
}
catch (Exception ex) when (ex is not HostAbortedException)
{
    Log.Fatal(ex, "SecureVault could not start");
    throw;
}
finally
{
    Log.CloseAndFlush();
}

// ─────────────────────────────────────────────────────────────────────────────
// Log scrubbing: remove sensitive field values from structured log output
// ─────────────────────────────────────────────────────────────────────────────
static object ScrubSensitiveFields(object obj)
{
    if (obj is not IDictionary<string, object> dict) return obj;

    var scrubbed = new Dictionary<string, object>(StringComparer.OrdinalIgnoreCase);

    foreach (var (key, value) in dict)
    {
        if (System.Text.RegularExpressions.Regex.IsMatch(key, @"password|secret|key|token|hash",
            System.Text.RegularExpressions.RegexOptions.IgnoreCase))
            scrubbed[key] = "[REDACTED]";
        else
            scrubbed[key] = value;
    }

    return scrubbed;
}

// Make Program accessible for integration tests
public partial class Program { }
