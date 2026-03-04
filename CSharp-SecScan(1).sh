#!/usr/bin/env bash
# =============================================================================
#  CSharp-SecScan.sh  -  C# Backend Source Code Security Analyzer
#  OWASP Top 10 / CWE Aligned
#
#  Usage:
#    chmod +x CSharp-SecScan.sh
#    ./CSharp-SecScan.sh /path/to/csharp/project
#    ./CSharp-SecScan.sh /path/to/csharp/project /path/to/output
#
#  Scans: *.cs files recursively, skipping build/generated directories.
#  Output: <output_dir>/CSharp_SecScan_<timestamp>.html
#           <output_dir>/CSharp_SecScan_<timestamp>.txt
# =============================================================================
set -uo pipefail

# ---------------------------------------------------------------------------
# ARGUMENTS
# ---------------------------------------------------------------------------
if [[ $# -lt 1 ]]; then
    echo "Usage: $0 <target_directory> [output_directory]"
    exit 1
fi

TARGET_DIR="${1%/}"
OUTPUT_DIR="${2:-$(pwd)}"
TIMESTAMP=$(date '+%Y-%m-%d %H:%M:%S')
SAFE_TS=$(date '+%Y%m%d_%H%M%S')
HTML_REPORT="${OUTPUT_DIR}/CSharp_SecScan_${SAFE_TS}.html"
TEXT_REPORT="${OUTPUT_DIR}/CSharp_SecScan_${SAFE_TS}.txt"

if [[ ! -d "$TARGET_DIR" ]]; then
    echo "ERROR: Target directory does not exist: $TARGET_DIR"
    exit 1
fi
mkdir -p "$OUTPUT_DIR"

# ---------------------------------------------------------------------------
# COLOURS (console)
# ---------------------------------------------------------------------------
RED='\033[0;31m'; YELLOW='\033[1;33m'; CYAN='\033[0;36m'
GREEN='\033[0;32m'; GRAY='\033[0;37m'; NC='\033[0m'

# ---------------------------------------------------------------------------
# EXCLUDED DIRECTORIES  (build artefacts, third-party, IDE metadata)
# ---------------------------------------------------------------------------
EXCLUDED_DIRS="bin|obj|.git|.vs|packages|node_modules|TestResults|Generated|Migrations|Scaffolded|wwwroot/lib"

# ---------------------------------------------------------------------------
# TEMPORARY STORAGE
# Raw findings are appended as pipe-delimited records:
#   SEV|ID|CATEGORY|NAME|CONFIDENCE|FILEPATH|LINENUM|SNIPPET|DESCRIPTION
# ---------------------------------------------------------------------------
TMP_FINDINGS=$(mktemp /tmp/cs_sec_findings.XXXXXX)
trap 'rm -f "$TMP_FINDINGS"' EXIT

# ---------------------------------------------------------------------------
# COUNTERS
# ---------------------------------------------------------------------------
FILES_SCANNED=0
declare -A SEV_COUNT=( [CRITICAL]=0 [HIGH]=0 [MEDIUM]=0 [LOW]=0 [INFO]=0 )

# =============================================================================
#  RULE ENGINE
#  add_rule SEV ID CATEGORY NAME CONFIDENCE DESCRIPTION PATTERN [NEGATE_PATTERN]
#
#  Each call registers one rule.  The scanner iterates every .cs file line-by-
#  line matching PATTERN (extended regex).  If NEGATE_PATTERN is supplied, a
#  line that also matches it is skipped (reduces false positives).
#  Lines that are pure comments (leading //) are skipped for most rules unless
#  the rule explicitly opts in via a SCAN_COMMENTS flag at the end.
# =============================================================================
declare -a RULE_SEV RULE_ID RULE_CAT RULE_NAME RULE_CONF RULE_DESC RULE_PAT RULE_NEG RULE_COMMENTS
RULE_COUNT=0

add_rule() {
    local sev="$1" id="$2" cat="$3" name="$4" conf="$5" desc="$6" pat="$7"
    local neg="${8:-}"
    local scan_comments="${9:-0}"
    RULE_SEV[$RULE_COUNT]="$sev"
    RULE_ID[$RULE_COUNT]="$id"
    RULE_CAT[$RULE_COUNT]="$cat"
    RULE_NAME[$RULE_COUNT]="$name"
    RULE_CONF[$RULE_COUNT]="$conf"
    RULE_DESC[$RULE_COUNT]="$desc"
    RULE_PAT[$RULE_COUNT]="$pat"
    RULE_NEG[$RULE_COUNT]="$neg"
    RULE_COMMENTS[$RULE_COUNT]="$scan_comments"
    RULE_COUNT=$(( RULE_COUNT + 1 ))
}

# =============================================================================
#  RULES
#  All patterns are POSIX extended regular expressions (grep -E).
#  Patterns are deliberately specific to minimize false positives:
#    - Require assignment/call context where possible
#    - Use word boundaries \b via grep -P where needed
#    - Quote characters in patterns use character classes to avoid shell issues
# =============================================================================

# ---------------------------------------------------------------------------
# HARDCODED SECRETS & CREDENTIALS
# ---------------------------------------------------------------------------
add_rule "CRITICAL" "HC001" "Hardcoded Secrets" \
    "Hardcoded Password in Assignment" "High" \
    "A string literal assigned to a variable/property whose name contains 'password', 'passwd' or 'pwd'. Credentials must never be stored in source." \
    '(?i)(password|passwd|pwd)\s*=\s*"[^"]{4,}"' ""

add_rule "CRITICAL" "HC002" "Hardcoded Secrets" \
    "Hardcoded API Key or Secret Token" "High" \
    "Variable/property name contains 'apikey', 'api_key', 'apisecret', 'clientsecret', 'accesstoken' or 'authtoken' assigned a non-empty literal." \
    '(?i)(apiKey|api_key|apiSecret|client_?secret|access_?token|auth_?token|bearer_?token)\s*=\s*"[A-Za-z0-9\-_.+/]{10,}"' ""

add_rule "CRITICAL" "HC003" "Hardcoded Secrets" \
    "Hardcoded Connection String with Credentials" "High" \
    "Connection string literal containing 'Password=' or 'pwd=' indicates hardcoded database credentials." \
    '(?i)(connectionString|connStr|dbConnection)\s*=\s*"[^"]*[Pp]assword\s*=\s*[^;"]{3,}' ""

add_rule "CRITICAL" "HC004" "Hardcoded Secrets" \
    "AWS Access Key ID Pattern Detected" "High" \
    "AWS Access Key ID (AKIA...) found in source. Exposure grants cloud resource access." \
    'AKIA[0-9A-Z]{16}' ""

add_rule "CRITICAL" "HC005" "Hardcoded Secrets" \
    "PEM Private Key Block in Source" "High" \
    "PEM private key header detected. Private keys must never be stored in source code." \
    '-----BEGIN (RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----' "" "1"

add_rule "CRITICAL" "HC006" "Hardcoded Secrets" \
    "Hardcoded JWT Secret or Signing Key" "High" \
    "JWT secret/signing key literal assigned in code. Must be loaded from environment variables or key vault." \
    '(?i)(jwtSecret|jwt_secret|signingKey|signing_key|tokenSecret|secretKey|hmacKey)\s*=\s*"[^"]{8,}"' ""

add_rule "HIGH" "HC007" "Hardcoded Secrets" \
    "Hardcoded Encryption or AES Key" "High" \
    "Encryption key variable assigned a literal value. Encryption keys must be stored in a key management system." \
    '(?i)(encryptionKey|aesKey|cipher_?key|encryption_?key|iv\s*=\s*new\s+byte)\s*[\s=({]+\s*"[^"]{8,}"' ""

add_rule "HIGH" "HC008" "Hardcoded Secrets" \
    "Stripe Live Key Detected" "High" \
    "Stripe live publishable or secret key pattern found in source code." \
    '(sk_live_|pk_live_)[0-9A-Za-z]{20,}' ""

add_rule "MEDIUM" "HC009" "Hardcoded Secrets" \
    "Hardcoded Username in Assignment" "Medium" \
    "Variable named 'username', 'userName', 'user_name' or 'login' assigned a non-empty string literal." \
    '(?i)\b(userName|user_name|loginUser|dbUser|sqlUser)\s*=\s*"[^"]{3,}"' ""

add_rule "HIGH" "HC010" "Hardcoded Secrets" \
    "Hardcoded Salt or IV Value" "Medium" \
    "Static salt, IV or nonce assigned a hardcoded byte/string literal makes encrypted output predictable." \
    '(?i)(salt|nonce|initVector|initialization_?vector)\s*=\s*(new\s+byte\s*\[\s*\]\s*\{|"[A-Fa-f0-9]{8,}")' ""

# ---------------------------------------------------------------------------
# WEAK CRYPTOGRAPHY
# ---------------------------------------------------------------------------
add_rule "HIGH" "CR001" "Weak Cryptography" \
    "MD5 Hash Algorithm Used" "High" \
    "MD5 is cryptographically broken and unsuitable for password hashing or data integrity. Use SHA-256 or bcrypt." \
    '(?i)(MD5\.Create|MD5CryptoServiceProvider|HashAlgorithm\.Create\s*\(\s*"MD5"|new\s+MD5Cng)' ""

add_rule "HIGH" "CR002" "Weak Cryptography" \
    "SHA-1 Hash Algorithm Used" "High" \
    "SHA-1 is deprecated for security use. Migrate to SHA-256 or SHA-3." \
    '(?i)(SHA1\.Create|SHA1CryptoServiceProvider|SHA1Managed|HashAlgorithm\.Create\s*\(\s*"SHA1"|new\s+SHA1Cng)' ""

add_rule "HIGH" "CR003" "Weak Cryptography" \
    "DES or 3DES Symmetric Cipher Used" "High" \
    "DES is broken and 3DES is deprecated. Use AES-256-GCM." \
    '(?i)(DESCryptoServiceProvider|TripleDES|DES\.Create|3DES|RC2CryptoServiceProvider|new\s+DESCng)' ""

add_rule "HIGH" "CR004" "Weak Cryptography" \
    "AES ECB Mode - Deterministic Cipher" "High" \
    "CipherMode.ECB does not provide semantic security. Use CipherMode.GCM or CipherMode.CBC with a random IV." \
    '(?i)CipherMode\s*\.\s*ECB' ""

add_rule "HIGH" "CR005" "Weak Cryptography" \
    "Weak Key Size - RSA Below 2048 Bits" "High" \
    "RSA key sizes of 512, 768 or 1024 bits are computationally breakable. Use at least 2048 bits." \
    '(?i)(RSACryptoServiceProvider|RSA\.Create)\s*\(\s*(512|768|1024)\s*\)' ""

add_rule "MEDIUM" "CR006" "Weak Cryptography" \
    "Non-Cryptographic Random Number Generator" "Medium" \
    "System.Random is not a CSPRNG. Use RNGCryptoServiceProvider or RandomNumberGenerator for security purposes." \
    '(?i)\bnew\s+Random\s*\(\s*\)|\bRandom\s+\w+\s*=\s*new\s+Random' ""

add_rule "HIGH" "CR007" "Weak Cryptography" \
    "Hardcoded Byte Array as Key or IV" "Medium" \
    "Hardcoded byte array used as encryption key or IV. Keys must be randomly generated and securely stored." \
    '(?i)(key|iv|salt)\s*=\s*new\s+byte\s*\[\s*\]\s*\{[^}]{6,}\}' ""

add_rule "HIGH" "CR008" "Weak Cryptography" \
    "Password Stored with MD5 or SHA1 (No Salt)" "High" \
    "Hashing passwords with MD5 or SHA1 without bcrypt/Argon2/PBKDF2 is insufficient for credential storage." \
    '(?i)(MD5|SHA1)\s*\.\s*(Hash|ComputeHash)\s*\(.*[Pp]assword' ""

add_rule "HIGH" "CR009" "Weak Cryptography" \
    "RC4 or RC2 Stream Cipher Used" "High" \
    "RC4 and RC2 are broken stream ciphers. Use AES-256-GCM." \
    '(?i)(RC4|RC2CryptoServiceProvider|ARC4)' ""

add_rule "MEDIUM" "CR010" "Weak Cryptography" \
    "SSL3 or TLS 1.0/1.1 Protocol Configured" "High" \
    "SSLv3, TLS 1.0 and TLS 1.1 are deprecated. Enforce TLS 1.2 minimum via SecurityProtocolType.Tls12." \
    '(?i)(SecurityProtocolType\s*\.\s*(Ssl3|Tls[^1]|Tls10|Tls11)|SslProtocols\s*\.\s*(Ssl2|Ssl3|Tls$|Tls10|Tls11|Default))' ""

# ---------------------------------------------------------------------------
# INJECTION VULNERABILITIES
# ---------------------------------------------------------------------------
add_rule "CRITICAL" "INJ001" "Injection" \
    "SQL Injection - String Concatenation in Query" "High" \
    "SQL query constructed by string concatenation with a variable. Use parameterised queries or an ORM to prevent SQL injection." \
    '(?i)(ExecuteQuery|ExecuteNonQuery|ExecuteScalar|ExecuteReader|SqlCommand|DbCommand)\s*[\s\S]{0,80}("|\s)\s*\+\s*\w' ""

add_rule "CRITICAL" "INJ002" "Injection" \
    "SQL Injection - Raw String Interpolation in Query" "High" \
    "SQL query constructed with C# string interpolation (\$\"...\"). User input in interpolated SQL is exploitable." \
    '(?i)(SELECT|INSERT|UPDATE|DELETE|FROM|WHERE|ORDER BY)\s.*\$"' ""

add_rule "CRITICAL" "INJ003" "Injection" \
    "SQL Injection - FromSqlRaw / ExecuteSqlRaw with Interpolation" "High" \
    "EF Core FromSqlRaw or ExecuteSqlRaw with an interpolated/concatenated string bypasses parameterisation. Use FromSqlInterpolated or parameters." \
    '(?i)(FromSqlRaw|ExecuteSqlRaw)\s*\(\s*\$"' ""

add_rule "HIGH" "INJ004" "Injection" \
    "LDAP Injection Risk - Filter Built from Input" "Medium" \
    "LDAP filter string constructed by concatenation. Sanitize all user-supplied values used in LDAP queries." \
    '(?i)(DirectorySearcher|LdapConnection|SearchRequest)\s*[\s\S]{0,120}Filter\s*[\+=]' ""

add_rule "HIGH" "INJ005" "Injection" \
    "OS Command Injection - Process.Start with Variable" "High" \
    "Process.Start or ProcessStartInfo.FileName/Arguments includes a variable. User input must never reach shell commands." \
    '(?i)(Process\.Start|ProcessStartInfo)\s*[\s\S]{0,80}(FileName|Arguments)\s*=\s*[^"]*\+' ""

add_rule "HIGH" "INJ006" "Injection" \
    "XPath Injection - Dynamic XPath Query" "Medium" \
    "XPath query built by concatenation. Use parameterised XPathExpression to prevent XPath injection." \
    '(?i)(SelectNodes|SelectSingleNode|XPathExpression)\s*[\s\S]{0,80}"\s*\+' ""

add_rule "HIGH" "INJ007" "Injection" \
    "XML External Entity (XXE) - DTD Processing Enabled" "High" \
    "XmlReaderSettings.DtdProcessing = Parse or ProhibitDtd = false allows XXE attacks. Set DtdProcessing.Prohibit." \
    '(?i)(DtdProcessing\s*=\s*DtdProcessing\s*\.\s*Parse|ProhibitDtd\s*=\s*false)' ""

add_rule "HIGH" "INJ008" "Injection" \
    "Deserialization - BinaryFormatter Usage" "High" \
    "BinaryFormatter.Deserialize can execute arbitrary code with attacker-controlled input. Use System.Text.Json or protobuf." \
    '(?i)(BinaryFormatter|NetDataContractSerializer|ObjectStateFormatter)\s*[\s\S]{0,40}(Deserialize|Serialize)\s*\(' ""

add_rule "HIGH" "INJ009" "Injection" \
    "Deserialization - TypeNameHandling All/Objects/Auto" "High" \
    "Json.NET TypeNameHandling.All/Objects/Auto with untrusted input enables gadget-chain RCE. Use None or a strict SerializationBinder." \
    '(?i)TypeNameHandling\s*\.\s*(All|Objects|Auto|Arrays)' ""

add_rule "HIGH" "INJ010" "Injection" \
    "NoSQL Injection - MongoDB String Concatenation Filter" "Medium" \
    "MongoDB filter constructed with string concatenation. Use typed LINQ expressions or BsonDocument parameters." \
    '(?i)(BsonDocument|FilterDefinition|Find\s*\()\s*[\s\S]{0,80}"\s*\+' ""

# ---------------------------------------------------------------------------
# AUTHENTICATION AND AUTHORIZATION
# ---------------------------------------------------------------------------
add_rule "CRITICAL" "AUTH001" "Authentication and Authorization" \
    "API Controller Missing [Authorize] Attribute" "High" \
    "A public controller or action method with an HTTP verb attribute has no [Authorize], [RequireScope], or authorization policy. Unauthenticated access is possible." \
    '(?i)\[(HttpGet|HttpPost|HttpPut|HttpDelete|HttpPatch|Route)\b' \
    '(?i)\[Authorize|AllowAnonymous|RequireScope|Authorize\(|RequireAuthorization'

add_rule "HIGH" "AUTH002" "Authentication and Authorization" \
    "[AllowAnonymous] on Sensitive Endpoint" "Medium" \
    "[AllowAnonymous] bypasses all authorization. Verify that endpoints decorated with it do not expose sensitive data or operations." \
    '(?i)\[AllowAnonymous\]' ""

add_rule "HIGH" "AUTH003" "Authentication and Authorization" \
    "Hard-Coded Role Name in [Authorize]" "Medium" \
    "Hard-coded role name in [Authorize(Roles=...)] is brittle and may be misconfigured. Use policy-based authorization instead." \
    '(?i)\[Authorize\s*\(\s*Roles\s*=' ""

add_rule "CRITICAL" "AUTH004" "Authentication and Authorization" \
    "JWT Signature Validation Disabled (ValidateIssuerSigningKey=false)" "High" \
    "Setting ValidateIssuerSigningKey=false disables JWT signature verification, allowing forged tokens to be accepted." \
    '(?i)ValidateIssuerSigningKey\s*=\s*false' ""

add_rule "CRITICAL" "AUTH005" "Authentication and Authorization" \
    "JWT Audience or Issuer Validation Disabled" "High" \
    "Disabling JWT audience or issuer validation allows tokens issued for other services to be accepted." \
    '(?i)(ValidateAudience|ValidateIssuer)\s*=\s*false' ""

add_rule "HIGH" "AUTH006" "Authentication and Authorization" \
    "JWT Algorithm None Attack - Algorithm Acceptance" "High" \
    "Explicitly listing 'none' as a valid JWT algorithm allows signature-stripped tokens to pass validation." \
    '(?i)(alg|algorithm)\s*.*none' ""

add_rule "HIGH" "AUTH007" "Authentication and Authorization" \
    "Password Compared with Plain Equals" "High" \
    "Password compared using String.Equals or == is vulnerable to timing attacks. Use a constant-time comparison." \
    '(?i)(password|passwd|pwd)\s*(==|\.Equals\s*\()' ""

add_rule "CRITICAL" "AUTH008" "Authentication and Authorization" \
    "Authentication Bypass - Comment-Out of Auth Check" "High" \
    "Authorization or authentication check appears commented out, possibly indicating an intentional bypass left in code." \
    '(?i)//\s*(if|return)\s*.*\b(isAuthenticated|IsInRole|Authorize|HasPermission|claims|principal)\b' "" "1"

add_rule "MEDIUM" "AUTH009" "Authentication and Authorization" \
    "InsecurePasswordHash - MD5/SHA1 for Credential Storage" "High" \
    "Using MD5 or SHA1 to hash passwords is insufficient. Use BCrypt, Argon2 or PBKDF2 with a per-user salt." \
    '(?i)(MD5|SHA1|SHA256)\s*\.\s*(ComputeHash|Hash)\s*\([^)]*[Pp]assword' ""

# ---------------------------------------------------------------------------
# SENSITIVE DATA EXPOSURE
# ---------------------------------------------------------------------------
add_rule "HIGH" "SDE001" "Sensitive Data Exposure" \
    "Sensitive Data Logged (Password / Token / Secret)" "High" \
    "Log statement contains keywords suggesting passwords, tokens or secrets are being logged. Sensitive fields must be redacted." \
    '(?i)(ILogger|_logger|Log\.|Console\.Write|Debug\.Write)\s*[\s\S]{0,60}\b(password|passwd|token|secret|apikey|credential|ssn|creditcard|cvv)\b' ""

add_rule "HIGH" "SDE002" "Sensitive Data Exposure" \
    "Stack Trace Returned in HTTP Response" "High" \
    "Returning exception stack traces to clients exposes internal architecture. Use a global exception handler to return generic errors." \
    '(?i)(return\s+.*(ex\.StackTrace|Exception\.ToString|ex\.Message)|Ok\s*\(\s*ex\s*\))' ""

add_rule "HIGH" "SDE003" "Sensitive Data Exposure" \
    "Sensitive Property Not Marked [JsonIgnore] or [XmlIgnore]" "Medium" \
    "Model property named Password, Secret, Token or SSN without an ignore attribute will be serialized in API responses." \
    '(?i)public\s+string\s+(Password|PasswordHash|Secret|ApiKey|Token|SSN|CreditCard)' \
    '(?i)\[JsonIgnore\]|\[XmlIgnore\]|\[IgnoreDataMember\]'

add_rule "MEDIUM" "SDE004" "Sensitive Data Exposure" \
    "Personally Identifiable Information - SSN / Card Number Pattern" "Medium" \
    "Variable or property name suggests storage or processing of SSN, credit card or DOB. Verify PCI/GDPR controls." \
    '(?i)(ssn|social_?security|credit_?card|card_?number|cvv|date_?of_?birth)\s*[=:{]' ""

add_rule "MEDIUM" "SDE005" "Sensitive Data Exposure" \
    "Connection String in appsettings / Configuration Read in Code" "Info" \
    "Connection string accessed directly in source. Ensure the actual value is supplied via environment variables or Azure Key Vault." \
    '(?i)GetConnectionString\s*\(\s*"[^"]*"' ""

# ---------------------------------------------------------------------------
# INSECURE CONFIGURATION
# ---------------------------------------------------------------------------
add_rule "CRITICAL" "CFG001" "Insecure Configuration" \
    "CORS AllowAnyOrigin with AllowCredentials" "High" \
    "Combining AllowAnyOrigin() with AllowCredentials() violates the CORS spec and is rejected by browsers, but indicates misconfiguration." \
    '(?i)AllowAnyOrigin\s*\(\s*\)' \
    '(?i)WithOrigins\s*\('

add_rule "HIGH" "CFG002" "Insecure Configuration" \
    "CORS AllowAnyHeader and AllowAnyMethod Overly Permissive" "Medium" \
    "Combining AllowAnyOrigin, AllowAnyHeader and AllowAnyMethod creates a fully open CORS policy." \
    '(?i)(AllowAnyHeader|AllowAnyMethod)\s*\(\s*\)' ""

add_rule "CRITICAL" "CFG003" "Insecure Configuration" \
    "HTTPS Requirement Disabled (RequireHttpsMetadata=false)" "High" \
    "RequireHttpsMetadata=false disables HTTPS enforcement for identity/token endpoints. Must be true in production." \
    '(?i)RequireHttpsMetadata\s*=\s*false' ""

add_rule "HIGH" "CFG004" "Insecure Configuration" \
    "HSTS or Secure Cookie Not Enforced" "Medium" \
    "HttpOnly or Secure cookie flag not set, or HSTS middleware missing. Cookies without Secure/HttpOnly flags are vulnerable." \
    '(?i)(HttpOnly\s*=\s*false|Secure\s*=\s*false|SameSite\s*=\s*SameSiteMode\s*\.\s*None)' ""

add_rule "HIGH" "CFG005" "Insecure Configuration" \
    "Anti-CSRF Token Validation Disabled" "High" \
    "[IgnoreAntiforgeryToken] or [ValidateAntiForgeryToken] absent on state-changing endpoints disables CSRF protection." \
    '(?i)\[IgnoreAntiforgeryToken\]' ""

add_rule "HIGH" "CFG006" "Insecure Configuration" \
    "Debug Mode or Developer Exception Page in Production" "High" \
    "UseDeveloperExceptionPage() or app.UseDatabaseErrorPage() should only run in Development environment." \
    '(?i)(UseDeveloperExceptionPage|UseDatabaseErrorPage)\s*\(\s*\)' \
    '(?i)IsDevelopment\s*\(\s*\)'

add_rule "MEDIUM" "CFG007" "Insecure Configuration" \
    "Session Timeout Not Configured or Too Long" "Medium" \
    "Session IdleTimeout not configured. Long or missing session expiry increases the window for session hijacking." \
    '(?i)(SessionOptions|IdleTimeout)\s*[={]' ""

add_rule "HIGH" "CFG008" "Insecure Configuration" \
    "Rate Limiting Not Applied to Authentication Endpoint" "Medium" \
    "Login, token or register endpoint identified without visible rate-limiting middleware. Enables brute-force attacks." \
    '(?i)\[(HttpPost)\s*\(\s*"[^"]*([Ll]ogin|[Tt]oken|[Aa]uth|[Ss]ign[Ii]n|[Rr]egister)[^"]*"\s*\)' \
    '(?i)(RateLimit|Throttle|AspNetRateLimit|EnableRateLimiting)'

add_rule "HIGH" "CFG009" "Insecure Configuration" \
    "Open Redirect via Redirect(url) with Unvalidated Input" "High" \
    "Redirect() or LocalRedirect() called with a variable. Validate the target URL is local to prevent open redirect." \
    '(?i)(return\s+Redirect\s*\([^"]+\)|return\s+LocalRedirect\s*\([^"]+\))' ""

add_rule "MEDIUM" "CFG010" "Insecure Configuration" \
    "Missing Security Headers Middleware" "Medium" \
    "No X-Frame-Options, X-Content-Type-Options or Content-Security-Policy middleware detected. Configure security headers." \
    '(?i)(X-Frame-Options|X-Content-Type-Options|Content-Security-Policy|NWebsec|SecurityHeaders)\s*' ""

# ---------------------------------------------------------------------------
# INSECURE FILE OPERATIONS
# ---------------------------------------------------------------------------
add_rule "HIGH" "FIO001" "Insecure File Operations" \
    "Path Traversal - Path.Combine with Unvalidated Input" "High" \
    "Path.Combine used with a variable not validated for path separators. An attacker can supply '../../../' to escape the base path." \
    '(?i)Path\.Combine\s*\([^)]*\+|Path\.Combine\s*\([^)]*\w+\s*,\s*\w+\s*\)' \
    '(?i)(Path\.GetFileName|NormalizePath|IsPathRooted|PathValidat)'

add_rule "HIGH" "FIO002" "Insecure File Operations" \
    "Path Traversal - File.ReadAllText/WriteAllText with Variable" "High" \
    "File operation performed on a path derived from a variable. Validate and canonicalise the path before use." \
    '(?i)(File\.(ReadAllText|ReadAllBytes|WriteAllText|WriteAllBytes|Delete|Move|Copy))\s*\([^"]*\+' ""

add_rule "HIGH" "FIO003" "Insecure File Operations" \
    "Unrestricted File Upload - MIME Type Not Validated" "High" \
    "IFormFile uploaded without content-type or extension validation. Attackers can upload scripts and achieve RCE." \
    '(?i)(IFormFile|HttpPostedFile)\s+\w+[^;{]*\n?[^;{]*\.(FileName|ContentType|CopyTo)' \
    '(?i)(ContentType|Extension|AllowedExtensions|IsValidFile|ValidateMimeType)'

add_rule "MEDIUM" "FIO004" "Insecure File Operations" \
    "Temporary File Created with Predictable Name" "Medium" \
    "Temporary file created using a predictable or fixed name. Use Path.GetTempFileName() or a GUID-based name." \
    '(?i)(Path\.GetTempPath\s*\(\s*\)\s*\+\s*"|new\s+FileStream\s*\(\s*"tmp)' ""

# ---------------------------------------------------------------------------
# CRYPTOGRAPHY - IMPLEMENTATION ISSUES
# ---------------------------------------------------------------------------
add_rule "HIGH" "IMPL001" "Implementation Flaws" \
    "Padding Oracle Risk - CBC Mode Without Authentication" "High" \
    "AES-CBC mode used without HMAC or GCM authentication tag. CBC without authenticated encryption is vulnerable to padding oracle attacks." \
    '(?i)CipherMode\s*\.\s*CBC' \
    '(?i)(HMAC|GCM|AuthenticatedEncryption|AesGcm)'

add_rule "HIGH" "IMPL002" "Implementation Flaws" \
    "Symmetric Key Derived from Password Without PBKDF2" "High" \
    "Rfc2898DeriveBytes / PBKDF2 should be used to derive keys from passwords. Direct use of password strings as keys is insecure." \
    '(?i)(Encoding\.(UTF8|ASCII|Unicode)\.GetBytes\s*\(\s*\w*[Pp]assword)' ""

add_rule "HIGH" "IMPL003" "Implementation Flaws" \
    "ECB Mode Padding or Static IV Assignment" "High" \
    "Symmetric cipher IV assigned a fixed or empty byte array. IV must be randomly generated for each encryption operation." \
    '(?i)\.(IV|iv)\s*=\s*new\s+byte\s*\[\s*[0-9]+\s*\]\s*(;|\{)' ""

add_rule "MEDIUM" "IMPL004" "Implementation Flaws" \
    "Exception Swallowed - Empty Catch Block" "Medium" \
    "Empty catch block silently discards exceptions. Security-relevant failures (auth, crypto) must be logged and handled." \
    '(?i)catch\s*(\([^)]*\))?\s*\{\s*\}' ""

add_rule "MEDIUM" "IMPL005" "Implementation Flaws" \
    "Thread.Sleep in Request Pipeline (Potential DoS)" "Low" \
    "Thread.Sleep in a controller or service method ties up a thread pool thread and can be exploited to DoS the server." \
    '(?i)Thread\.Sleep\s*\([^)]+\)' ""

add_rule "HIGH" "IMPL006" "Implementation Flaws" \
    "Insecure Randomness for Security Token Generation" "High" \
    "System.Random used to generate tokens, session IDs or passwords. Use RNGCryptoServiceProvider or RandomNumberGenerator." \
    '(?i)(new\s+Random|Random\s+\w+\s*=)\s*[\s\S]{0,60}(token|session|secret|password|key|nonce|otp)' ""

add_rule "HIGH" "IMPL007" "Implementation Flaws" \
    "Unsafe Deserialization via JsonConvert.DeserializeObject with Untyped Object" "High" \
    "Deserializing to 'object' or 'dynamic' with TypeNameHandling enabled may allow type confusion attacks." \
    '(?i)JsonConvert\.DeserializeObject\s*(<\s*(object|dynamic)\s*>)?\s*\(' \
    '(?i)TypeNameHandling\s*\.\s*None'

# ---------------------------------------------------------------------------
# DEBUG AND DIAGNOSTIC CODE
# ---------------------------------------------------------------------------
add_rule "LOW" "DBG001" "Debug Code" \
    "Console.WriteLine / Console.Write in Production Code" "Low" \
    "Console output in production code may leak sensitive information. Use structured logging (ILogger) instead." \
    '(?i)Console\.(WriteLine|Write|Error\.Write)\s*\(' \
    '(?i)//\s*Console'

add_rule "MEDIUM" "DBG002" "Debug Code" \
    "TODO / FIXME Comment Referencing Security Logic" "Medium" \
    "Comment indicates incomplete security implementation that may leave the application vulnerable." \
    '(?i)//\s*(TODO|FIXME|HACK|XXX|WORKAROUND)\s*:?\s*.*(auth|authori|secur|password|encrypt|crypt|token|bypass|vuln)' "" "1"

add_rule "LOW" "DBG003" "Debug Code" \
    "Debugger.Break() or Debugger.Launch() Left in Code" "High" \
    "Debugger invocation left in production code. Remove before deployment." \
    '(?i)(Debugger\.(Break|Launch)|System\.Diagnostics\.Debugger)' ""

add_rule "MEDIUM" "DBG004" "Debug Code" \
    "Diagnostic Endpoint - /debug or /test Route Left Exposed" "High" \
    "A route named 'debug', 'test' or 'health/details' found without [Authorize]. Diagnostic routes must be secured or removed." \
    '(?i)\[Route\s*\(\s*"[^"]*/(debug|test|diagnostic|probe|ping)[^"]*"' \
    '(?i)\[Authorize'

add_rule "LOW" "DBG005" "Debug Code" \
    "Trace.Write or Trace.WriteLine in Production" "Low" \
    "System.Diagnostics.Trace statements should be removed or guarded with DEBUG preprocessor directives." \
    '(?i)Trace\.(Write|WriteLine|TraceError|TraceWarning|TraceInformation)\s*\(' ""

add_rule "LOW" "DBG006" "Debug Code" \
    "#if DEBUG Block with Security-Sensitive Code" "Medium" \
    "DEBUG-conditional block that contains auth, crypto or configuration bypass logic. Ensure it is never compiled into release." \
    '(?i)#\s*if\s+DEBUG' "" "1"

# ---------------------------------------------------------------------------
# API ENDPOINT ANALYSIS - UNPROTECTED ROUTES
# ---------------------------------------------------------------------------
add_rule "CRITICAL" "API001" "API Security" \
    "HTTP GET Endpoint Without [Authorize]" "High" \
    "Public GET action found with no [Authorize], policy or scope requirement. Verify this endpoint does not return sensitive data." \
    '(?i)\[HttpGet(\s*\([^)]*\))?\s*\]' \
    '(?i)\[Authorize|\[RequireScope|\[AllowAnonymous|Authorize\s*\('

add_rule "CRITICAL" "API002" "API Security" \
    "HTTP POST Endpoint Without [Authorize]" "High" \
    "Public POST action found with no authorization attribute. State-changing endpoints must always be authenticated and authorised." \
    '(?i)\[HttpPost(\s*\([^)]*\))?\s*\]' \
    '(?i)\[Authorize|\[RequireScope|\[AllowAnonymous|Authorize\s*\('

add_rule "CRITICAL" "API003" "API Security" \
    "HTTP PUT Endpoint Without [Authorize]" "High" \
    "Public PUT action found with no authorization attribute. Update endpoints must be protected." \
    '(?i)\[HttpPut(\s*\([^)]*\))?\s*\]' \
    '(?i)\[Authorize|\[RequireScope|\[AllowAnonymous|Authorize\s*\('

add_rule "CRITICAL" "API004" "API Security" \
    "HTTP DELETE Endpoint Without [Authorize]" "High" \
    "Public DELETE action found with no authorization attribute. Deletion endpoints must require authentication and explicit permission." \
    '(?i)\[HttpDelete(\s*\([^)]*\))?\s*\]' \
    '(?i)\[Authorize|\[RequireScope|\[AllowAnonymous|Authorize\s*\('

add_rule "CRITICAL" "API005" "API Security" \
    "HTTP PATCH Endpoint Without [Authorize]" "High" \
    "Public PATCH action found with no authorization attribute." \
    '(?i)\[HttpPatch(\s*\([^)]*\))?\s*\]' \
    '(?i)\[Authorize|\[RequireScope|\[AllowAnonymous|Authorize\s*\('

add_rule "HIGH" "API006" "API Security" \
    "Controller Action Accepts User-Controlled Model Without Validation" "Medium" \
    "Public action method with model parameter has no [ApiController] data annotation validation. Missing [Required] or ModelState checks allow malformed input." \
    '(?i)public\s+(IActionResult|ActionResult|Task<)\s*\w+\s*\([^)]*\b(dto|request|model|command|input|body)\b' \
    '(?i)ModelState\.IsValid|\[ApiController\]'

add_rule "HIGH" "API007" "API Security" \
    "Mass Assignment Risk - Binding of Sensitive Properties" "High" \
    "[Bind] attribute or model with Password/Role/IsAdmin in binding scope allows mass assignment of sensitive fields." \
    '(?i)\[Bind\s*\(\s*"[^"]*[Pp]assword|[Rr]ole|[Ii]sAdmin' ""

add_rule "MEDIUM" "API008" "API Security" \
    "API Versioning Missing - No [ApiVersion] or Route Version" "Info" \
    "API controller without [ApiVersion] or versioned route prefix makes deprecation and security patching harder." \
    '(?i)\[ApiController\]' \
    '(?i)\[ApiVersion|/v[0-9]|/api/v[0-9]'

add_rule "HIGH" "API009" "API Security" \
    "Sensitive Data in Query String / Route Parameter" "Medium" \
    "Token, password or secret passed as a GET query parameter or route segment. Use POST body with TLS for sensitive values." \
    '(?i)\[FromQuery\]\s+string\s+(token|password|secret|apiKey|auth)' ""

add_rule "HIGH" "API010" "API Security" \
    "IDOR Risk - Resource ID from Route Without Ownership Check" "Medium" \
    "Action method retrieves a resource by ID from route/query without a visible ownership or permission check (Insecure Direct Object Reference)." \
    '(?i)(GetById|GetByUserId|FindById|\.Find\s*\(\s*id)\s*' \
    '(?i)(userId|currentUser|HttpContext\.User|ClaimsPrincipal|GetUserId)'

# ---------------------------------------------------------------------------
# INSECURE DIRECT OBJECT REFERENCE & ACCESS CONTROL
# ---------------------------------------------------------------------------
add_rule "HIGH" "IDOR001" "Access Control" \
    "User ID Taken from Request Without Validation (IDOR)" "High" \
    "UserId, AccountId or similar taken from request body/query instead of authenticated claims. Allows horizontal privilege escalation." \
    '(?i)(userId|accountId|customerId|ownerId)\s*=\s*(request\.|model\.|dto\.|query\.|param\.)' \
    '(?i)(ClaimsPrincipal|GetUserId|User\.FindFirst|HttpContext\.User)'

add_rule "HIGH" "IDOR002" "Access Control" \
    "Role or Permission Elevation via Client-Supplied Value" "High" \
    "IsAdmin, IsRoot or Role property set from request input allows clients to self-elevate privileges." \
    '(?i)(isAdmin|isRoot|isStaff|Role)\s*=\s*(dto|request|model|body)\.' ""

add_rule "HIGH" "IDOR003" "Access Control" \
    "Authorization Policy Not Checked for Resource Owner" "Medium" \
    "Resource accessed by ID without an explicit owner/policy check. Use IAuthorizationService.AuthorizeAsync for resource-based auth." \
    '(?i)(repository|_db|_context)\.(Get|Find|First)\s*[\s\S]{0,60}(id|Id)\s*[)=]' \
    '(?i)(AuthorizeAsync|GetUserId|ClaimsPrincipal|userId\s*==\s*)'

# ---------------------------------------------------------------------------
# SSRF - SERVER SIDE REQUEST FORGERY
# ---------------------------------------------------------------------------
add_rule "HIGH" "SSRF001" "SSRF" \
    "SSRF Risk - HttpClient.GetAsync with Unvalidated URL" "High" \
    "HttpClient makes a request to a URL derived from user input. Validate the URL against an allowlist to prevent SSRF." \
    '(?i)(HttpClient|_httpClient|httpClient)\s*\.\s*(GetAsync|PostAsync|SendAsync|GetStringAsync)\s*\([^"]+\)' \
    '(?i)(allowedHosts|IsAllowed|whitelist|ValidateUrl|Uri\.IsLoopback)'

add_rule "HIGH" "SSRF002" "SSRF" \
    "SSRF Risk - WebRequest or WebClient with Variable URL" "High" \
    "WebRequest.Create or new WebClient used with a variable URL. User-controlled URLs must be validated." \
    '(?i)(WebRequest\.Create|new\s+WebClient)\s*\([^"]+\)' ""

# ---------------------------------------------------------------------------
# DEPENDENCY AND PACKAGE CONFIGURATION
# ---------------------------------------------------------------------------
add_rule "MEDIUM" "DEP001" "Dependency Risk" \
    "Known Insecure NuGet Package Reference" "Medium" \
    "Reference to a historically vulnerable package (Newtonsoft.Json <13, Log4Net, BouncyCastle old). Verify version and apply patches." \
    '(?i)(Newtonsoft\.Json|log4net|BouncyCastle|DotNetNuke)\s*(Version\s*=\s*"[0-9]+\.[0-9]+|\.dll)' ""

add_rule "INFO" "DEP002" "Dependency Risk" \
    "Package Reference Without Pinned Version" "Info" \
    "NuGet package reference uses a floating version ('*' or range). Pin exact versions to prevent unexpected updates." \
    '(?i)<PackageReference\s+Include="[^"]+"\s+Version="[^"]*\*' ""

# =============================================================================
#  SCAN ENGINE
# =============================================================================
scan_file() {
    local filepath="$1"
    local linenum=0

    # Read file into array for context-aware scanning
    mapfile -t FILE_LINES < "$filepath"
    local total_lines="${#FILE_LINES[@]}"

    for (( linenum=1; linenum<=total_lines; linenum++ )); do
        local line="${FILE_LINES[$((linenum-1))]}"

        # Skip blank lines for speed
        [[ -z "${line// }" ]] && continue

        for (( ri=0; ri<RULE_COUNT; ri++ )); do
            local scan_comments="${RULE_COMMENTS[$ri]}"

            # Skip pure comment lines for most rules
            if [[ "$scan_comments" == "0" ]]; then
                local stripped="${line#"${line%%[! ]*}"}"  # ltrim
                [[ "$stripped" == //* ]] && continue
            fi

            local pat="${RULE_PAT[$ri]}"
            local neg="${RULE_NEG[$ri]}"

            # Primary match
            if echo "$line" | grep -qP "$pat" 2>/dev/null; then
                # Negative match check (context: also check surrounding 10 lines)
                if [[ -n "$neg" ]]; then
                    # Look at the surrounding window for the negate pattern
                    local ctx_start=$(( linenum > 15 ? linenum - 15 : 1 ))
                    local ctx_end=$(( linenum + 10 < total_lines ? linenum + 10 : total_lines ))
                    local ctx_text=""
                    for (( ci=ctx_start-1; ci<ctx_end; ci++ )); do
                        ctx_text+="${FILE_LINES[$ci]}"$'\n'
                    done
                    if echo "$ctx_text" | grep -qP "$neg" 2>/dev/null; then
                        continue
                    fi
                fi

                # Sanitize snippet for storage (pipe-delimited format)
                local snip="${line//|/!}"   # replace pipe to preserve delimiter
                snip="${snip:0:140}"
                snip="${snip//	/ }"        # replace tabs

                printf '%s|%s|%s|%s|%s|%s|%s|%s|%s\n' \
                    "${RULE_SEV[$ri]}" \
                    "${RULE_ID[$ri]}" \
                    "${RULE_CAT[$ri]}" \
                    "${RULE_NAME[$ri]}" \
                    "${RULE_CONF[$ri]}" \
                    "$filepath" \
                    "$linenum" \
                    "$snip" \
                    "${RULE_DESC[$ri]}" \
                    >> "$TMP_FINDINGS"

                # Only record the FIRST matching rule per line (suppress cascading)
                break
            fi
        done
    done
}

# ---------------------------------------------------------------------------
# COLLECT FILES
# ---------------------------------------------------------------------------
echo ""
echo -e "${CYAN}+============================================================+${NC}"
echo -e "${CYAN}|    C# BACKEND SOURCE CODE SECURITY ANALYZER               |${NC}"
echo -e "${CYAN}|    OWASP Top 10 / CWE Aligned                             |${NC}"
echo -e "${CYAN}+============================================================+${NC}"
echo ""
echo -e "${YELLOW}  Target  : ${TARGET_DIR}${NC}"
echo -e "${YELLOW}  Output  : ${OUTPUT_DIR}${NC}"
echo -e "${YELLOW}  Started : ${TIMESTAMP}${NC}"
echo ""
echo -e "${GREEN}[+] Collecting .cs files...${NC}"

# Build file list, excluding generated/build directories
mapfile -t ALL_FILES < <(
    find "$TARGET_DIR" -type f -name "*.cs" \
    | grep -vE "/($EXCLUDED_DIRS)/" \
    | sort
)

echo -e "${GRAY}    Found ${#ALL_FILES[@]} files${NC}"
echo -e "${GREEN}[+] Scanning...${NC}"

for f in "${ALL_FILES[@]}"; do
    FILES_SCANNED=$(( FILES_SCANNED + 1 ))
    if [[ $(( FILES_SCANNED % 100 )) -eq 0 ]]; then
        echo -e "${GRAY}    Processed ${FILES_SCANNED} / ${#ALL_FILES[@]} ...${NC}"
    fi
    scan_file "$f"
done

echo -e "${GRAY}    Complete${NC}"
echo ""

# ---------------------------------------------------------------------------
# SORT FINDINGS: CRITICAL -> HIGH -> MEDIUM -> LOW -> INFO
# ---------------------------------------------------------------------------
# Add sort key prefix, sort, strip prefix
TMP_SORTED=$(mktemp /tmp/cs_sec_sorted.XXXXXX)

while IFS= read -r line; do
    sev="${line%%|*}"
    case "$sev" in
        CRITICAL) echo "0|$line" ;;
        HIGH)     echo "1|$line" ;;
        MEDIUM)   echo "2|$line" ;;
        LOW)      echo "3|$line" ;;
        INFO)     echo "4|$line" ;;
        *)        echo "5|$line" ;;
    esac
done < "$TMP_FINDINGS" | sort -t'|' -k1,1 -k4,4 -k6,6 | sed 's/^[0-9]|//' > "$TMP_SORTED"

# ---------------------------------------------------------------------------
# COUNT SEVERITIES
# ---------------------------------------------------------------------------
while IFS='|' read -r sev rest; do
    case "$sev" in
        CRITICAL) SEV_COUNT[CRITICAL]=$(( ${SEV_COUNT[CRITICAL]} + 1 )) ;;
        HIGH)     SEV_COUNT[HIGH]=$(( ${SEV_COUNT[HIGH]} + 1 ))     ;;
        MEDIUM)   SEV_COUNT[MEDIUM]=$(( ${SEV_COUNT[MEDIUM]} + 1 ))   ;;
        LOW)      SEV_COUNT[LOW]=$(( ${SEV_COUNT[LOW]} + 1 ))      ;;
        INFO)     SEV_COUNT[INFO]=$(( ${SEV_COUNT[INFO]} + 1 ))     ;;
    esac
done < "$TMP_SORTED"

TOTAL_FINDINGS=$(wc -l < "$TMP_SORTED")

# =============================================================================
#  TEXT REPORT
# =============================================================================
{
echo "================================================================================"
echo "  C# BACKEND SOURCE CODE SECURITY SCAN REPORT"
echo "  OWASP Top 10 / CWE Aligned"
echo "================================================================================"
echo "Scan Date     : ${TIMESTAMP}"
echo "Target        : ${TARGET_DIR}"
echo "Files Scanned : ${FILES_SCANNED}"
echo "Rules Applied : ${RULE_COUNT}"
echo "Total Findings: ${TOTAL_FINDINGS}"
echo ""
echo "SEVERITY SUMMARY:"
echo "  CRITICAL : ${SEV_COUNT[CRITICAL]}"
echo "  HIGH     : ${SEV_COUNT[HIGH]}"
echo "  MEDIUM   : ${SEV_COUNT[MEDIUM]}"
echo "  LOW      : ${SEV_COUNT[LOW]}"
echo "  INFO     : ${SEV_COUNT[INFO]}"
echo ""
echo "--------------------------------------------------------------------------------"
echo "DETAILED FINDINGS"
echo "--------------------------------------------------------------------------------"

n=1
while IFS='|' read -r sev id cat name conf filepath linenum snip desc; do
    rel="${filepath#"$TARGET_DIR"/}"
    echo ""
    echo "[$n] [$sev] [$id] $name"
    echo "    Category   : $cat"
    echo "    Confidence : $conf"
    echo "    File       : $filepath"
    echo "    Line       : $linenum"
    echo "    Snippet    : $snip"
    echo "    Detail     : $desc"
    n=$(( n + 1 ))
done < "$TMP_SORTED"
} > "$TEXT_REPORT"

echo -e "${GREEN}[+] Text report  : ${TEXT_REPORT}${NC}"

# =============================================================================
#  HTML REPORT
# =============================================================================
# Build table rows
HTML_ROWS=""
n=1
while IFS='|' read -r sev id cat name conf filepath linenum snip desc; do
    rel="${filepath#"$TARGET_DIR"/}"

    # HTML-escape the four fields that come from source code
    snip_e=$(echo "$snip" | sed 's/&/\&amp;/g; s/</\&lt;/g; s/>/\&gt;/g; s/"/\&quot;/g')
    desc_e=$(echo "$desc" | sed 's/&/\&amp;/g; s/</\&lt;/g; s/>/\&gt;/g; s/"/\&quot;/g')
    rel_e=$(echo "$rel"   | sed 's/&/\&amp;/g; s/</\&lt;/g; s/>/\&gt;/g; s/"/\&quot;/g')
    path_e=$(echo "$filepath" | sed 's/&/\&amp;/g; s/</\&lt;/g; s/>/\&gt;/g; s/"/\&quot;/g')
    name_e=$(echo "$name" | sed 's/&/\&amp;/g; s/</\&lt;/g; s/>/\&gt;/g; s/"/\&quot;/g')

    case "$sev" in
        CRITICAL) col="#ff3860" ;;
        HIGH)     col="#ff7043" ;;
        MEDIUM)   col="#ffb300" ;;
        LOW)      col="#4fc3f7" ;;
        *)        col="#78909c" ;;
    esac

    HTML_ROWS+="<tr class=\"fr\" data-sev=\"${sev}\" data-cat=\"${cat}\">"
    HTML_ROWS+="<td class=\"ni\">${n}</td>"
    HTML_ROWS+="<td><span class=\"badge\" style=\"background:${col}\">${sev}</span></td>"
    HTML_ROWS+="<td><code class=\"rid\">${id}</code></td>"
    HTML_ROWS+="<td class=\"nm\">${name_e}</td>"
    HTML_ROWS+="<td class=\"cat\">${cat}</td>"
    HTML_ROWS+="<td class=\"fp\" title=\"${path_e}\">${rel_e}</td>"
    HTML_ROWS+="<td class=\"ln\">${linenum}</td>"
    HTML_ROWS+="<td class=\"cf\">${conf}</td>"
    HTML_ROWS+="<td class=\"sn\"><code>${snip_e}</code></td>"
    HTML_ROWS+="<td class=\"ds\">${desc_e}</td>"
    HTML_ROWS+="</tr>"$'\n'
    n=$(( n + 1 ))
done < "$TMP_SORTED"

# Category cards
declare -A CAT_COUNTS
while IFS='|' read -r sev id cat rest; do
    CAT_COUNTS["$cat"]=$(( ${CAT_COUNTS["$cat"]:-0} + 1 ))
done < "$TMP_SORTED"

CAT_CARDS=""
for cat in $(echo "${!CAT_COUNTS[@]}" | tr ' ' '\n' | sort); do
    cnt="${CAT_COUNTS[$cat]:-0}"
    cat_e=$(echo "$cat" | sed 's/&/\&amp;/g; s/</\&lt;/g; s/>/\&gt;/g')
    CAT_CARDS+="<div class='cc'><span class='cn'>${cnt}</span><span class='cl'>${cat_e}</span></div>"
done

# Write HTML
cat > "$HTML_REPORT" << HTMLEOF
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8"/>
<title>C# Backend Security Scan Report</title>
<meta name="viewport" content="width=device-width,initial-scale=1"/>
<style>
:root{
  --bg:#0d1117;--sf:#161b22;--sf2:#1c2333;--bd:#30363d;
  --tx:#e6edf3;--mu:#8b949e;--ac:#58a6ff;
  --cr:#ff3860;--hi:#ff7043;--me:#ffb300;--lo:#4fc3f7;--info:#78909c;
  --mo:'JetBrains Mono','Fira Code','Consolas','Courier New',monospace;
  --pur:#b57bee;
}
*{box-sizing:border-box;margin:0;padding:0}
body{background:var(--bg);color:var(--tx);font-family:'Segoe UI',system-ui,sans-serif;font-size:13px}

.hdr{background:linear-gradient(135deg,#0d1117 0%,#161b22 60%,#0d1117 100%);
  border-bottom:2px solid var(--pur);padding:28px 36px 20px;position:relative;overflow:hidden}
.hdr::before{content:'';position:absolute;top:-50px;right:-50px;width:280px;height:280px;
  background:radial-gradient(circle,rgba(181,123,238,.10) 0%,transparent 70%);pointer-events:none}
.hdr h1{font-size:21px;font-weight:700;color:#fff;letter-spacing:.3px}
.hdr h1 .hl{color:var(--pur)}
.hdr .sub{font-size:11px;color:var(--mu);margin-top:4px;letter-spacing:.5px}
.hdr .meta{margin-top:10px;color:var(--mu);font-size:12px;display:flex;gap:22px;flex-wrap:wrap}
.hdr .meta strong{color:var(--tx)}

.sbar{display:flex;gap:10px;flex-wrap:wrap;padding:16px 36px;border-bottom:1px solid var(--bd);background:var(--sf)}
.sc{display:flex;flex-direction:column;align-items:center;padding:10px 22px;
  border-radius:8px;border:1px solid var(--bd);min-width:94px;background:var(--bg)}
.sl{font-size:9px;font-weight:800;letter-spacing:1.2px;text-transform:uppercase}
.snum{font-size:26px;font-weight:800;margin-top:2px}
.sC .sl,.sC .snum{color:var(--cr)} .sH .sl,.sH .snum{color:var(--hi)}
.sM .sl,.sM .snum{color:var(--me)} .sL .sl,.sL .snum{color:var(--lo)}
.sI .sl,.sI .snum{color:var(--info)}

.cats{padding:12px 36px;border-bottom:1px solid var(--bd);background:var(--bg)}
.cats h2{font-size:9px;text-transform:uppercase;letter-spacing:1px;color:var(--mu);margin-bottom:8px}
.cg{display:flex;gap:7px;flex-wrap:wrap}
.cc{background:var(--sf);border:1px solid var(--bd);border-radius:5px;
  padding:5px 12px;display:flex;align-items:center;gap:8px;font-size:11px}
.cn{color:var(--ac);font-size:14px;font-weight:700}.cl{color:var(--mu)}

.ctrl{padding:11px 36px;background:var(--sf);border-bottom:1px solid var(--bd);
  display:flex;gap:9px;flex-wrap:wrap;align-items:center}
.ctrl label{font-size:11px;color:var(--mu);margin-right:2px}
select,input[type=text]{background:var(--bg);border:1px solid var(--bd);
  color:var(--tx);padding:5px 9px;border-radius:4px;font-size:12px}
select:focus,input:focus{outline:none;border-color:var(--ac)}
.cbd{margin-left:auto;font-size:12px;color:var(--mu);white-space:nowrap}
#vc{color:var(--ac);font-weight:700}

.tw{overflow-x:auto;padding:0 36px 50px}
table{width:100%;border-collapse:collapse;margin-top:14px;font-size:12px}
thead th{background:var(--sf);border-bottom:2px solid var(--bd);padding:8px 10px;
  text-align:left;font-size:9px;text-transform:uppercase;letter-spacing:.8px;
  color:var(--mu);position:sticky;top:0;z-index:2;white-space:nowrap;
  cursor:pointer;user-select:none}
thead th:hover{color:var(--tx)}
thead th.sa::after{content:" \25B2"}thead th.sd::after{content:" \25BC"}
tbody tr{border-bottom:1px solid var(--bd);transition:background .1s}
tbody tr:hover{background:var(--sf2)}tbody td{padding:7px 10px;vertical-align:top}
tr.hr{display:none}
.ni{color:var(--mu);text-align:right;width:36px;font-size:11px}
.nm{font-weight:600;color:var(--tx);min-width:165px}
.cat{color:var(--mu);font-size:11px;min-width:145px;white-space:nowrap}
.fp{font-family:var(--mo);font-size:10px;color:var(--ac);
  max-width:220px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.ln{text-align:center;font-family:var(--mo);color:var(--mu);white-space:nowrap}
.cf{text-align:center;font-size:11px}
.sn{max-width:275px;overflow:hidden}
.sn code{font-family:var(--mo);font-size:10px;color:#a5d6ff;
  white-space:pre;display:block;overflow:hidden;text-overflow:ellipsis}
.ds{color:var(--mu);font-size:11px;max-width:240px}
.badge{display:inline-block;padding:2px 7px;border-radius:3px;
  font-size:9px;font-weight:800;letter-spacing:.6px;text-transform:uppercase;color:#000}
.rid{font-family:var(--mo);font-size:10px;color:var(--mu);
  background:var(--sf2);padding:1px 5px;border-radius:3px}
.ftr{padding:14px 36px;border-top:1px solid var(--bd);
  text-align:center;color:var(--mu);font-size:11px}
</style>
</head>
<body>

<div class="hdr">
  <h1>&#x1F6E1;&#xFE0F; C# Backend <span class="hl">Source Code</span> Security Scan</h1>
  <div class="sub">OWASP Top 10 &nbsp;|&nbsp; CWE Aligned &nbsp;|&nbsp; ASP.NET Core / .NET Backend</div>
  <div class="meta">
    <span><strong>Target:</strong> ${TARGET_DIR}</span>
    <span><strong>Date:</strong> ${TIMESTAMP}</span>
    <span><strong>Files Scanned:</strong> ${FILES_SCANNED}</span>
    <span><strong>Rules Applied:</strong> ${RULE_COUNT}</span>
    <span><strong>Total Findings:</strong> ${TOTAL_FINDINGS}</span>
  </div>
</div>

<div class="sbar">
  <div class="sc sC"><div class="sl">Critical</div><div class="snum">${SEV_COUNT[CRITICAL]}</div></div>
  <div class="sc sH"><div class="sl">High</div>    <div class="snum">${SEV_COUNT[HIGH]}</div></div>
  <div class="sc sM"><div class="sl">Medium</div>  <div class="snum">${SEV_COUNT[MEDIUM]}</div></div>
  <div class="sc sL"><div class="sl">Low</div>     <div class="snum">${SEV_COUNT[LOW]}</div></div>
  <div class="sc sI"><div class="sl">Info</div>    <div class="snum">${SEV_COUNT[INFO]}</div></div>
</div>

<div class="cats">
  <h2>Findings by Category</h2>
  <div class="cg">${CAT_CARDS}</div>
</div>

<div class="ctrl">
  <label>Severity:</label>
  <select id="sf">
    <option value="">All</option>
    <option value="CRITICAL">Critical</option>
    <option value="HIGH">High</option>
    <option value="MEDIUM">Medium</option>
    <option value="LOW">Low</option>
    <option value="INFO">Info</option>
  </select>
  <label style="margin-left:9px">Category:</label>
  <select id="cf"><option value="">All</option></select>
  <label style="margin-left:9px">Search:</label>
  <input type="text" id="sb" placeholder="file, rule ID, snippet..." style="width:210px"/>
  <span class="cbd">Showing <span id="vc">${TOTAL_FINDINGS}</span> of ${TOTAL_FINDINGS}</span>
</div>

<div class="tw">
  <table>
    <thead>
      <tr>
        <th class="ni">#</th>
        <th data-c="1">Severity</th>
        <th data-c="2">ID</th>
        <th data-c="3">Finding Name</th>
        <th data-c="4">Category</th>
        <th data-c="5">File Path</th>
        <th data-c="6">Line</th>
        <th data-c="7">Confidence</th>
        <th>Code Snippet</th>
        <th>Description</th>
      </tr>
    </thead>
    <tbody id="tb">
${HTML_ROWS}
    </tbody>
  </table>
</div>

<div class="ftr">
  CSharp-SecScan.sh &nbsp;|&nbsp; OWASP Top 10 / CWE Aligned &nbsp;|&nbsp; All findings require manual review &nbsp;|&nbsp; ${TIMESTAMP}
</div>

<script>
(function(){
  var tb=document.getElementById('tb');
  var sfE=document.getElementById('sf');
  var cfE=document.getElementById('cf');
  var sbE=document.getElementById('sb');
  var vc=document.getElementById('vc');
  var rows=Array.from(tb.querySelectorAll('tr.fr'));

  var cats=[];
  rows.forEach(function(r){
    if(cats.indexOf(r.dataset.cat)===-1) cats.push(r.dataset.cat);
  });
  cats.sort().forEach(function(c){
    var o=document.createElement('option');
    o.value=c;o.textContent=c;cfE.appendChild(o);
  });

  function applyFilter(){
    var s=sfE.value,c=cfE.value,q=sbE.value.toLowerCase(),v=0;
    rows.forEach(function(r){
      var ok=(!s||r.dataset.sev===s)&&(!c||r.dataset.cat===c)&&(!q||r.textContent.toLowerCase().indexOf(q)>=0);
      r.classList.toggle('hr',!ok);
      if(ok)v++;
    });
    vc.textContent=v;
  }
  sfE.addEventListener('change',applyFilter);
  cfE.addEventListener('change',applyFilter);
  sbE.addEventListener('input',applyFilter);

  var lc=null,dir=1;
  document.querySelectorAll('thead th[data-c]').forEach(function(th){
    th.addEventListener('click',function(){
      var ci=parseInt(th.dataset.c);
      dir=(lc===ci)?-dir:1;lc=ci;
      document.querySelectorAll('thead th').forEach(function(t){t.classList.remove('sa','sd');});
      th.classList.add(dir===1?'sa':'sd');
      var sl=rows.slice().sort(function(a,b){
        var av=a.cells[ci].textContent.trim();
        var bv=b.cells[ci].textContent.trim();
        if(ci===6){return((parseInt(av)||0)-(parseInt(bv)||0))*dir;}
        return av.localeCompare(bv)*dir;
      });
      sl.forEach(function(r){tb.appendChild(r);});
    });
  });
})();
</script>
</body>
</html>
HTMLEOF

echo -e "${GREEN}[+] HTML report  : ${HTML_REPORT}${NC}"

# ---------------------------------------------------------------------------
# CONSOLE SUMMARY
# ---------------------------------------------------------------------------
echo ""
echo -e "${CYAN}+------------------------------------------+${NC}"
echo -e "${CYAN}|           SCAN SUMMARY                   |${NC}"
echo -e "${CYAN}+------------------------------------------+${NC}"
printf "${CYAN}| %-26s : %-12s |${NC}\n" "Files Scanned"  "${FILES_SCANNED}"
printf "${CYAN}| %-26s : %-12s |${NC}\n" "Rules Applied"  "${RULE_COUNT}"
printf "${CYAN}| %-26s : %-12s |${NC}\n" "Total Findings" "${TOTAL_FINDINGS}"
printf "${RED}| %-26s : %-12s |${NC}\n"  "CRITICAL"       "${SEV_COUNT[CRITICAL]}"
printf "${YELLOW}| %-26s : %-12s |${NC}\n" "HIGH"          "${SEV_COUNT[HIGH]}"
printf "${YELLOW}| %-26s : %-12s |${NC}\n" "MEDIUM"        "${SEV_COUNT[MEDIUM]}"
printf "${CYAN}| %-26s : %-12s |${NC}\n"  "LOW"           "${SEV_COUNT[LOW]}"
printf "${GRAY}| %-26s : %-12s |${NC}\n"  "INFO"          "${SEV_COUNT[INFO]}"
echo -e "${CYAN}+------------------------------------------+${NC}"
echo ""
echo -e "${GREEN}[OK] HTML : ${HTML_REPORT}${NC}"
echo -e "${GREEN}[OK] TXT  : ${TEXT_REPORT}${NC}"
echo ""
echo -e "${YELLOW}[!] All findings require manual review. Prioritise CRITICAL and HIGH first.${NC}"
echo -e "${YELLOW}    API001-API005 findings indicate HTTP endpoints with no [Authorize] detected.${NC}"
echo -e "${YELLOW}    Run 'dotnet list package --vulnerable' for NuGet CVE checks.${NC}"
echo ""

rm -f "$TMP_SORTED"
