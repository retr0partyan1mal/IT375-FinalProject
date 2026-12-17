using Microsoft.AspNetCore.Antiforgery;
using Microsoft.AspNetCore.RateLimiting;
using Microsoft.Data.Sqlite;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Threading.RateLimiting;
using System.Linq;

// Fix 1: Rearranged builder statements, replaced hardcoded strings with environment variables and ASP.NET
// core configuration, and updated helper methods as well as all calls to them throughout application
var builder = WebApplication.CreateBuilder(args);

// Fix 10: Implement antiforgery tokens
builder.Services.AddAntiforgery();

// Fix 11: Implement rate-limiting
builder.Services.AddRateLimiter(options =>
{
    options.AddFixedWindowLimiter("login", limiter =>
    {
        limiter.PermitLimit = 5;
        limiter.Window = TimeSpan.FromMinutes(1);
        limiter.QueueLimit = 0;
    });
});

var secretKey = builder.Configuration["SecretKey"] ??
    throw new InvalidOperationException("SecretKey is not configured.");

// Fix 14: Encrypt sensitive data at rest
var encryptionKeyString = builder.Configuration["EncryptionKey"] ??
    throw new InvalidOperationException("EncryptionKey is not configured.");

byte[] encryptionKey = Convert.FromBase64String(encryptionKeyString);

if (encryptionKey.Length != 32)
    throw new InvalidOperationException("EncryptionKey must be 32 bytes.");

var dbConnectionString = builder.Configuration.GetConnectionString("Db") ??
    throw new InvalidOperationException("Database connection string is not configured.");

var app = builder.Build();

// Fix 11: Implement rate-limiting
app.UseRateLimiter();

// Fix 12: Remove developer exception page, replace with something more generic
app.UseExceptionHandler(errorApp =>
{
    errorApp.Run(async ctx =>
    {
        ctx.Response.StatusCode = 500;
        ctx.Response.ContentType = "text/plain";

        await ctx.Response.WriteAsync(
            "An unexpected error occurred."); // Generic error message
    });
});

InitDb(dbConnectionString, encryptionKey);

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

static SqliteConnection GetDb(string connectionString)
{
    var conn = new SqliteConnection(connectionString);
    conn.Open();

    // Fix 9: Enable SQLite foreign key enforcement
    using var cmd = conn.CreateCommand();
    cmd.CommandText = "PRAGMA foreign_keys = ON;";
    cmd.ExecuteNonQuery();

    return conn;
}

// Fix 14: Helper for encrypting sensitive data at rest
static string EncryptSensitiveData(string plaintext, byte[] key)
{
    byte[] nonce = RandomNumberGenerator.GetBytes(12);
    byte[] plaintextBytes = Encoding.UTF8.GetBytes(plaintext);
    byte[] ciphertext = new byte[plaintextBytes.Length];
    byte[] tag = new byte[16];

    using var aes = new AesGcm(key, 16);

    aes.Encrypt(nonce, plaintextBytes, ciphertext, tag);

    byte[] encryptedData = nonce.Concat(tag).Concat(ciphertext).ToArray();

    return Convert.ToBase64String(encryptedData);
}

static void InitDb(string connectionString, byte[] encryptionKey)
{
    using var db = GetDb(connectionString);
    var cmd = db.CreateCommand();

    // Fix 8: Improve how tables are created and handled
    cmd.CommandText = @"
        CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY, 
                                         username TEXT NOT NULL COLLATE NOCASE UNIQUE, 
                                         password TEXT NOT NULL,
                                         role TEXT NOT NULL DEFAULT 'user', 
                                         ssn TEXT);

        CREATE TABLE IF NOT EXISTS notes (id INTEGER PRIMARY KEY, 
                                         owner_id INTEGER NOT NULL, 
                                         title TEXT NOT NULL, 
                                         body TEXT NOT NULL, 
                                         FOREIGN KEY (owner_id) REFERENCES users(id));";
        
    cmd.ExecuteNonQuery();

    void AddUser(string u, string p, string role, string ssn)
    {
        var c = db.CreateCommand();

        // Prevent duplicate seed accounts
        var check = db.CreateCommand();
        check.CommandText = "SELECT COUNT(*) FROM users WHERE username = $u";
        check.Parameters.AddWithValue("$u", u);

        if (Convert.ToInt32(check.ExecuteScalar()) > 0)
            return;

        c.CommandText = "INSERT INTO users (username, password, role, ssn) VALUES ($u, $p, $r, $s)";
        c.Parameters.AddWithValue("$u", u);
        // Fix 6: Added BCrypt-based password hashing function w/ random salts
        c.Parameters.AddWithValue("$p", BCrypt.Net.BCrypt.HashPassword(p, workFactor: 12));
        c.Parameters.AddWithValue("$r", role);
        // Fix 14: Encrypt sensitive data at rest
        c.Parameters.AddWithValue("$s", EncryptSensitiveData(ssn, encryptionKey));
        c.ExecuteNonQuery();
    }
    AddUser("admin", "admin123", "admin", "000-00-0001");
    AddUser("alice", "password1", "user", "000-00-0002");

    cmd.CommandText = @"
        INSERT INTO notes (owner_id, title, body) VALUES (2, 'Welcome', 'My first note');
        INSERT INTO notes (owner_id, title, body) VALUES (1, 'Admin only', 'Backup code: 7731');";
    cmd.ExecuteNonQuery();
}

// Fix 2: Added helper function to check that a user is an admin AND has a valid session w/ a user ID
static bool IsAdmin(HttpContext ctx, string secretKey, string connectionString)
{
    var session = GetSession(ctx, secretKey);

    if (!session.TryGetValue("uid", out var uid))
        return false;

    using var db = new SqliteConnection(connectionString);
    db.Open();

    var cmd = db.CreateCommand();
    cmd.CommandText = @"SELECT role FROM users WHERE id = $id";
    cmd.Parameters.AddWithValue("$id", uid);

    return cmd.ExecuteScalar()?.ToString() == "admin";
}

// Session data lives in a cookie: base64(JSON) + "." + HMAC signature.
static string Sign(string data, string secretKey)
{
    using var h = new HMACSHA256(Encoding.UTF8.GetBytes(secretKey));
    return Convert.ToHexString(h.ComputeHash(Encoding.UTF8.GetBytes(data))).ToLower();
}
static Dictionary<string, string> GetSession(HttpContext ctx, string secretKey)
{
    var raw = ctx.Request.Cookies["session"];

    if (string.IsNullOrEmpty(raw) || raw.Length > 4096)
        return new();

    try
    {
        var parts = raw.Split('.');

        if (parts.Length != 2)
            return new();

        // Fix 7: Strengthening session handling
        byte[] suppliedSignature = Convert.FromHexString(parts[1]);
        byte[] expectedSignature = Convert.FromHexString(Sign(parts[0], secretKey));

        if (!CryptographicOperations.FixedTimeEquals(suppliedSignature, expectedSignature))
            return new(); // Prevent timing-based signature attacks

        byte[] payload = Convert.FromBase64String(parts[0]);

        var session = JsonSerializer.Deserialize<Dictionary<string, string>>(Encoding.UTF8.GetString(payload));

        if (session == null ||
            !session.TryGetValue("uid", out var uid) ||
            !int.TryParse(uid, out _) ||
            !session.TryGetValue("exp", out var expiration) ||
            !long.TryParse(expiration, out var exp))
        {
            return new();
        }

        if (DateTimeOffset.UtcNow.ToUnixTimeSeconds() >= exp)
            return new(); // Validate expiration timestamp independently of browser's cookie expiration

        return session;
    }
    catch (Exception ex) when (ex is FormatException || ex is JsonException || ex is ArgumentException)
    {
        return new();
    }
}

static void SetSession(HttpContext ctx, Dictionary<string, string> data, string secretKey)
{
    // Fix 7: Strengthening session handling
    data["exp"] = DateTimeOffset.UtcNow.AddHours(1).
        ToUnixTimeSeconds().ToString(); // Validate expiration timestamp even if cookie is copied to
                                        // another browser

    var payload = Convert.ToBase64String(Encoding.UTF8.GetBytes(JsonSerializer.Serialize(data)));

    ctx.Response.Cookies.Append("session", payload + "." + Sign(payload, secretKey),
        new CookieOptions {
            HttpOnly = true, // JavaScript cannot read cookie
            Secure = ctx.Request.IsHttps, // Cookie only transmitted over HTTPS
            SameSite = SameSiteMode.Strict, // Restrict cross-site cookie transmission
            Path = "/", // Cookie available throughout application
            MaxAge = TimeSpan.FromHours(1), // Cookie expires after one hour
            IsEssential = true });
}

static IResult Page(HttpContext ctx, string body, string secretKey)
{
    var s = GetSession(ctx, secretKey);
    string nav = s.ContainsKey("user")
        // Add HTML encoding
        ? $"Logged in as {System.Net.WebUtility.HtmlEncode(s["user"])} | <a href=\"/notes\">My notes</a> | <a href=\"/search\">Search</a> | " +
          "<a href=\"/admin\">Admin</a> | <a href=\"/logout\">Logout</a>"
        : "<a href=\"/login\">Login</a> | <a href=\"/register\">Register</a>";
    var html = "<!doctype html><title>SecureNotes</title><h1>SecureNotes</h1>" +
               $"<p>{nav}</p><hr>{body}";
    return Results.Content(html, "text/html");
}

// ---------------------------------------------------------------------------
// Routes
// ---------------------------------------------------------------------------

app.MapGet("/", (HttpContext ctx) => Page(ctx, "<p>Welcome to SecureNotes.</p>", secretKey));

// Fix 10: Implement antiforgery tokens
app.MapGet("/register", (HttpContext ctx, IAntiforgery antiforgery) =>
{
    var tokens = antiforgery.GetAndStoreTokens(ctx);

    return Page(ctx,
        $"<form method=\"post\">" +
        $"<input type=\"hidden\" name=\"{tokens.FormFieldName}\" " +
        $"value=\"{System.Net.WebUtility.HtmlEncode(tokens.RequestToken)}\">" +
        "User <input name=\"username\">" +
        "Password <input type=\"password\" name=\"password\">" +
        "<button>Register</button></form>",
        secretKey);
});

// Fix 10: Implement antiforgery tokens
app.MapPost("/register", async (HttpContext ctx, IAntiforgery antiforgery) =>
{
    try
    {
        await antiforgery.ValidateRequestAsync(ctx);
    }
    catch (AntiforgeryValidationException)
    {
        return Results.BadRequest("Invalid form submission.");
    }

    // Add request size limit
    if (ctx.Request.ContentLength > 10000)
        return Results.BadRequest("Request is too large.");

    var form = await ctx.Request.ReadFormAsync();

    string u = form["username"];
    string p = form["password"];

    // Fix 13: Add validation for username and password
    if (string.IsNullOrWhiteSpace(u) || string.IsNullOrWhiteSpace(p))
        return Page(ctx, "Error: Username and password are required.", secretKey);

    if (p.Length < 12)
        return Page(ctx, "Error: Password must be at least 12 characters.", secretKey);

    if (u.Length > 50 || Encoding.UTF8.GetByteCount(p) > 72)
        return Page(ctx, "Error: Username or password is too long.", secretKey);

    if (!System.Text.RegularExpressions.Regex.IsMatch(u, @"^[a-zA-Z0-9_]+$"))
    {
        return Page(ctx, "Error: Username contains invalid characters.", secretKey);
    }

    // Fix 6: Added BCrypt-based password hashing function w/ random salts
    string h = BCrypt.Net.BCrypt.HashPassword(p, workFactor: 12);

    using var db = GetDb(dbConnectionString);

    // Fix 3: Used parameterized queries instead of concatenating input directly into string
    var cmd = db.CreateCommand();
    cmd.CommandText = @"INSERT INTO users (username, password, role, ssn) VALUES ($u, $p, 'user', $s)";
    cmd.Parameters.AddWithValue("$u", u);
    cmd.Parameters.AddWithValue("$p", h);
    // Fix 14: Encrypt sensitive data at rest
    cmd.Parameters.AddWithValue("$s", EncryptSensitiveData("", encryptionKey));

    try
    {
        cmd.ExecuteNonQuery();
    }  
    catch (SqliteException ex) when (ex.SqliteErrorCode == 19)
    {
        return Page(ctx, "Error: That username is already taken.", secretKey);
    }
        
    return Results.Redirect("/login");
});

// Fix 10: Implement antiforgery tokens
app.MapGet("/login", (HttpContext ctx, IAntiforgery antiforgery) =>
{
    var tokens = antiforgery.GetAndStoreTokens(ctx);

    return Page(ctx,
        $"<form method=\"post\">" +
        $"<input type=\"hidden\" name=\"{tokens.FormFieldName}\" " +
        $"value=\"{System.Net.WebUtility.HtmlEncode(tokens.RequestToken)}\">" +
        "User <input name=\"username\">" +
        "Password <input type=\"password\" name=\"password\">" +
        "<button>Login</button></form>",
        secretKey);
});

// Fix 10: Implement antiforgery tokens
app.MapPost("/login", async (HttpContext ctx, IAntiforgery antiforgery) =>
{
    try
    {
        await antiforgery.ValidateRequestAsync(ctx);
    }
    catch (AntiforgeryValidationException)
    {
        return Results.BadRequest("Invalid form submission.");
    }

    // Add request size limit
    if (ctx.Request.ContentLength > 10000)
        return Results.BadRequest("Request is too large.");

    var form = await ctx.Request.ReadFormAsync();

    string u = form["username"];
    string p = form["password"];

    // Fix 13: Add validation for username and password
    if (string.IsNullOrWhiteSpace(u) || string.IsNullOrWhiteSpace(p) || u.Length > 50 || Encoding.UTF8.GetByteCount(p) > 72)
    {
        return Page(ctx, "Error: Invalid username or password.", secretKey);
    }

    using var db = GetDb(dbConnectionString);

    // Fix 3: Used parameterized queries instead of concatenating input directly into string
    var cmd = db.CreateCommand();
    cmd.CommandText = @"SELECT * FROM users WHERE username = $u";
    cmd.Parameters.AddWithValue("$u", u);

    using var r = cmd.ExecuteReader();
    if (r.Read())
    {
        // Fix 6: Added BCrypt-based password hashing function w/ random salts
        string storedHash = r["password"].ToString()!;
        string username = r["username"].ToString()!;
        string uid = r["id"].ToString()!;
        string role = r["role"].ToString()!;

        if(BCrypt.Net.BCrypt.Verify(p, storedHash))
        {
            SetSession(ctx, new Dictionary<string, string>
            {
                ["user"] = username,
                ["uid"] = uid,
            }, secretKey);
            return Results.Redirect("/notes");
        }
    }

    // Fix 4: Rewrote error message so it does not specifiy whether username or password was incorrect; generic
    return Page(ctx, "Error: Incorrect username or password. Please try again.", secretKey);

}).RequireRateLimiting("login");

app.MapGet("/logout", (HttpContext ctx) =>
{
    // Fix 7: Strengthening session handling
    ctx.Response.Cookies.Delete("session", new CookieOptions
    {
        HttpOnly = true, // JavaScript cannot read cookie
        Secure = ctx.Request.IsHttps, // Cookie only transmitted over HTTPS
        SameSite = SameSiteMode.Strict, // Restrict cross-site cookie transmission
        Path = "/" // Cookie available throughout application
    });
    return Results.Redirect("/");
});

// Fix 10: Implement antiforgery tokens
async Task<IResult> Notes(HttpContext ctx, IAntiforgery antiforgery)
{
    var s = GetSession(ctx, secretKey);
    if (!s.ContainsKey("uid")) return Results.Redirect("/login");
    using var db = GetDb(dbConnectionString);
    if (HttpMethods.IsPost(ctx.Request.Method))
    {
        try
        {
            await antiforgery.ValidateRequestAsync(ctx);
        }
        catch (AntiforgeryValidationException)
        {
            return Results.BadRequest("Invalid form submission.");
        }

        // Add request size limit
        if (ctx.Request.ContentLength > 10000)
            return Results.BadRequest("Request is too large.");

        var form = await ctx.Request.ReadFormAsync();

        string title = form["title"].ToString();
        string body = form["body"].ToString();

        // Fix 13: Add validation for note title and body
        if (string.IsNullOrWhiteSpace(title) || string.IsNullOrWhiteSpace(body) || title.Length > 100 || body.Length > 5000)
        {
            return Page(ctx, "Error: Invalid note title or body.", secretKey);
        }

        var ins = db.CreateCommand();
        ins.CommandText = "INSERT INTO notes (owner_id, title, body) VALUES ($o, $t, $b)";
        ins.Parameters.AddWithValue("$o", s["uid"]);
        ins.Parameters.AddWithValue("$t", title);
        ins.Parameters.AddWithValue("$b", body);

        ins.ExecuteNonQuery();
    }
    var cmd = db.CreateCommand();
    cmd.CommandText = "SELECT * FROM notes WHERE owner_id = $o";
    cmd.Parameters.AddWithValue("$o", s["uid"]);
    var items = new StringBuilder();
    using (var r = cmd.ExecuteReader())

    // Add HTML encoding
    while (r.Read())
        items.Append($"<li><a href='/note/{r["id"]}'>" +
        $"{System.Net.WebUtility.HtmlEncode(r["title"].ToString())}</a></li>");

    var tokens = antiforgery.GetAndStoreTokens(ctx);

    var formHtml =
    $"<form method=\"post\">" +
    $"<input type=\"hidden\" name=\"{tokens.FormFieldName}\" " +
    $"value=\"{System.Net.WebUtility.HtmlEncode(tokens.RequestToken)}\">" +
    "Title <input name=\"title\">" +
    "Body <input name=\"body\">" +
    "<button>Add note</button></form>";

    return Page(ctx, $"<h2>My notes</h2><ul>{items}</ul>{formHtml}", secretKey);
}
app.MapMethods("/notes", new[] { "GET", "POST" },
    (HttpContext ctx, IAntiforgery antiforgery) => Notes(ctx, antiforgery));

app.MapGet("/note/{noteId:int}", (HttpContext ctx, int noteId) =>
{
    if (noteId <= 0)
        return Results.BadRequest("Error: Invalid note ID.");

    var s = GetSession(ctx, secretKey);

    if (!s.TryGetValue("uid", out var uid)) 
        return Results.Redirect("/login");

    using var db = GetDb(dbConnectionString);

    // Fix 3: Rewrote to use parameterized queries
    // Fix 5: Check that requested note exists AND belongs to logged-in user
    var cmd = db.CreateCommand();
    cmd.CommandText = @"SELECT title, body FROM notes WHERE id = $id AND owner_id = $owner";
    cmd.Parameters.AddWithValue("$id", noteId);
    cmd.Parameters.AddWithValue("$owner", uid);

    using var r = cmd.ExecuteReader();
    // Return same error message regardless if note is nonexistent or should not be accessible
    if (!r.Read())
        return Results.NotFound("Error: Note not found.");

    // Add HTML encoding
    string title = System.Net.WebUtility.HtmlEncode(r["title"].ToString());
    string body = System.Net.WebUtility.HtmlEncode(r["body"].ToString());
        
    return Page(ctx, $"<h2>{title}</h2><p>{body}</p>", secretKey);
});

app.MapGet("/search", (HttpContext ctx) =>
{
    string q = ctx.Request.Query["q"].ToString();

    // Fix 13: Add validation for search
    if (q.Length > 100)
    {
        return Page(ctx, "Error: Search query is too long.", secretKey);
    }

    string results = "";
    if (q != "")
    {
        using var db = GetDb(dbConnectionString);

        // Fix 3: Rewrote to treat search term as data instead of executable SQL
        var cmd = db.CreateCommand();
        cmd.CommandText = "SELECT title FROM notes WHERE title LIKE $q";
        cmd.Parameters.AddWithValue("$q", $"%{q}%");

        var sb = new StringBuilder();
        using (var r = cmd.ExecuteReader())
        // Add HTML encoding
            while (r.Read())
                sb.Append($"<li>{System.Net.WebUtility.HtmlEncode(r["title"].ToString())}</li>");
        results = $"<p>Results for {System.Net.WebUtility.HtmlEncode(q)}:</p><ul>{sb}</ul>";
    }
    return Page(ctx, "<form>Search <input name=\"q\"><button>Go</button></form>" + results, secretKey);
});

app.MapGet("/admin", (HttpContext ctx) =>
{
    if (!IsAdmin(ctx, secretKey, dbConnectionString))
    {
        return Results.Redirect("/login");
    }

    using var db = GetDb(dbConnectionString);

    var cmd = db.CreateCommand();
    cmd.CommandText = "SELECT * FROM users";

    var rows = new StringBuilder();

    using (var u = cmd.ExecuteReader())
        while (u.Read())
            rows.Append($"<tr><td>{u["id"]}</td><td>{u["username"]}</td>" +
                        $"<td>{u["role"]}</td></tr>"); // Removed password hashes and SSNs

    return Page(ctx, $"<h2>Admin: all users</h2><table border=1>{rows}</table>", secretKey);
});

app.Run("https://0.0.0.0:5000");