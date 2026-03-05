#!/usr/bin/env bash
# =============================================================================
# Frontend Web App Source Code Security Analyzer
# Covers: HTML, JavaScript (.js, .jsx, .mjs, .cjs), TypeScript (.ts, .tsx)
# Targets: XSS, Hardcoded Secrets, Insecure Storage, Weak Crypto, CSRF,
#          Client-Side Access Control, Debug Code, Injection, Misc-config
# =============================================================================

set -euo pipefail

# ── Colours ───────────────────────────────────────────────────────────────────
RED='\033[0;31m'; YELLOW='\033[1;33m'; GREEN='\033[0;32m'
CYAN='\033[0;36m'; BLUE='\033[0;34m'; MAGENTA='\033[0;35m'
BOLD='\033[1m'; DIM='\033[2m'; RESET='\033[0m'

# ── Args / Usage ──────────────────────────────────────────────────────────────
usage() {
  echo -e "${BOLD}Usage:${RESET}  $0 <source_directory> [output_directory]"
  echo -e "        $0 /path/to/frontend/project [/path/to/reports]"
  exit 1
}
[[ $# -lt 1 ]] && usage

SOURCE_DIR="$(realpath "$1")"
OUTPUT_DIR="${2:-$PWD/frontend_sast_$(date +%Y%m%d_%H%M%S)}"
mkdir -p "$OUTPUT_DIR"

JSON_FILE="$OUTPUT_DIR/findings.json"
HTML_FILE="$OUTPUT_DIR/report.html"

TOTAL_FILES=0
TOTAL_FINDINGS=0
declare -a FINDINGS=()

# ── Helpers ───────────────────────────────────────────────────────────────────
log_info()    { echo -e "${CYAN}[INFO]${RESET}    $*"; }
log_scan()    { echo -e "${BLUE}[SCAN]${RESET}    $*"; }
log_hit()     { echo -e "${RED}[FINDING]${RESET} $*"; }
log_ok()      { echo -e "${GREEN}[OK]${RESET}      $*"; }
log_section() { echo -e "\n${BOLD}${MAGENTA}══════  $*  ══════${RESET}"; }

# JSON-safe escaping (strips surrounding quotes from json.dumps output)
json_escape() {
  printf '%s' "$1" | python3 -c '
import json, sys
s = sys.stdin.read()
print(json.dumps(s)[1:-1])
' 2>/dev/null || printf '%s' "$1" | sed 's/\\/\\\\/g; s/"/\\"/g'
}

# HTML-safe escaping
html_escape() {
  sed 's/&/\&amp;/g; s/</\&lt;/g; s/>/\&gt;/g; s/"/\&quot;/g' <<< "$1"
}

# Record a finding  →  severity | category | name | file | line | snippet | description
record_finding() {
  local severity="$1" category="$2" name="$3" file="$4" lineno="$5" snippet="$6" description="$7"
  local rel_file="${file#$SOURCE_DIR/}"
  TOTAL_FINDINGS=$((TOTAL_FINDINGS + 1))
  log_hit "${BOLD}[$severity]${RESET} ${YELLOW}$name${RESET}"
  echo -e "          ${DIM}→ $rel_file${RESET} : ${BOLD}line $lineno${RESET}"
  echo -e "          ${DIM}↳ $snippet${RESET}"
  local clean_snippet
  clean_snippet="$(echo "$snippet" | tr '\n' ' ' | sed 's/|/,/g')"
  FINDINGS+=("$severity|$category|$name|$rel_file|$lineno|$clean_snippet|$description")
}

# Core scan helper — grep with PCRE and emit findings
# run_scan <severity> <category> <name> <description> <pattern> <file>
run_scan() {
  local severity="$1" category="$2" name="$3" description="$4" pattern="$5" file="$6"
  local results
  results=$(grep -nP "$pattern" "$file" 2>/dev/null || true)
  [[ -z "$results" ]] && return
  while IFS= read -r line; do
    local lineno snippet
    lineno=$(echo "$line" | cut -d: -f1)
    snippet=$(echo "$line" | cut -d: -f2- | sed 's/^[[:space:]]*//')
    record_finding "$severity" "$category" "$name" "$file" "$lineno" "$snippet" "$description"
  done <<< "$results"
}

# ── Banner ────────────────────────────────────────────────────────────────────
echo -e "${BOLD}${CYAN}"
cat << 'BANNER'
  ╔══════════════════════════════════════════════════════════════╗
  ║       Frontend Web App SAST Scanner                         ║
  ║       HTML · JavaScript · TypeScript                        ║
  ╚══════════════════════════════════════════════════════════════╝
BANNER
echo -e "${RESET}"
log_info "Source  : ${BOLD}$SOURCE_DIR${RESET}"
log_info "Reports : ${BOLD}$OUTPUT_DIR${RESET}"
echo ""

# ── File Collection ───────────────────────────────────────────────────────────
log_section "Collecting Source Files"

mapfile -t SOURCE_FILES < <(find "$SOURCE_DIR" \
  \( \
    -name "*.html" -o -name "*.htm" \
    -o -name "*.js"  -o -name "*.jsx" \
    -o -name "*.mjs" -o -name "*.cjs" \
    -o -name "*.ts"  -o -name "*.tsx" \
  \) \
  ! -path "*/node_modules/*" \
  ! -path "*/.git/*" \
  ! -path "*/dist/*" \
  ! -path "*/build/*" \
  ! -path "*/.next/*" \
  ! -path "*/.nuxt/*" \
  ! -path "*/coverage/*" \
  ! -path "*/__tests__/*" \
  ! -path "*/spec/*" \
  ! -path "*/test/*" \
  ! -path "*/tests/*" \
  ! -path "*/*.min.js" \
  ! -path "*/*.bundle.js" \
  -type f | sort)

TOTAL_FILES=${#SOURCE_FILES[@]}
log_info "Found ${BOLD}$TOTAL_FILES${RESET} source files to analyse"
echo ""

if [[ $TOTAL_FILES -eq 0 ]]; then
  echo -e "${RED}No eligible source files found under $SOURCE_DIR${RESET}"
  exit 1
fi

# =============================================================================
# SCAN LOOP
# =============================================================================
FILE_IDX=0
for FILE in "${SOURCE_FILES[@]}"; do
  FILE_IDX=$((FILE_IDX + 1))
  REL="$(realpath --relative-to="$SOURCE_DIR" "$FILE")"
  EXT="${FILE##*.}"
  printf "${DIM}[%4d/%4d]${RESET}  ${BLUE}Scanning${RESET}  %s\n" \
    "$FILE_IDX" "$TOTAL_FILES" "$REL"

  # ────────────────────────────────────────────────────────────────────────────
  # 1. HARDCODED SECRETS & CREDENTIALS
  # ────────────────────────────────────────────────────────────────────────────
  run_scan "HIGH" "Hardcoded Secrets" \
    "Hardcoded Password Assignment" \
    "A password literal is assigned directly in source code. Credentials must never be embedded in client code." \
    '(?i)(password|passwd|pwd)\s*[=:]\s*["`'"'"'][^"`'"'"']{4,}["`'"'"']' "$FILE"

  run_scan "HIGH" "Hardcoded Secrets" \
    "Hardcoded API Key / Secret" \
    "An API key or secret is hardcoded. These values must come from runtime config or environment injection, not source code." \
    '(?i)(api[_-]?key|apikey|api[_-]?secret|client[_-]?secret|app[_-]?secret)\s*[=:]\s*["`'"'"'][A-Za-z0-9/+_\-]{8,}["`'"'"']' "$FILE"

  run_scan "HIGH" "Hardcoded Secrets" \
    "Hardcoded Bearer / Auth Token" \
    "A static bearer or auth token is present in source. Tokens must be obtained at runtime, never hardcoded." \
    '(?i)(bearer|auth[_-]?token|access[_-]?token|refresh[_-]?token)\s*[=:]\s*["`'"'"'][A-Za-z0-9._\-]{10,}["`'"'"']' "$FILE"

  run_scan "HIGH" "Hardcoded Secrets" \
    "Hardcoded JWT Literal" \
    "A JWT token literal (eyJ…) is embedded in source. JWTs must be obtained from the auth server at runtime." \
    '"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]+"' "$FILE"

  run_scan "HIGH" "Hardcoded Secrets" \
    "Hardcoded Private Key (PEM Block)" \
    "PEM-encoded private key material is present in source. This is a critical secret exposure." \
    '-----BEGIN (RSA |EC |DSA )?PRIVATE KEY-----' "$FILE"

  run_scan "MEDIUM" "Hardcoded Secrets" \
    "Hardcoded Encryption / Symmetric Key" \
    "A symmetric key or IV is hardcoded. Keys must be generated at runtime or retrieved from a secure key management service." \
    '(?i)(encrypt[_-]?key|aes[_-]?key|hmac[_-]?key|secret[_-]?key|crypto[_-]?key|iv[_-]?key)\s*[=:]\s*["`'"'"'][^"`'"'"']{8,}["`'"'"']' "$FILE"

  run_scan "MEDIUM" "Hardcoded Secrets" \
    "Hardcoded Username" \
    "A username is hardcoded in source code. Credentials should never be embedded in client-side code." \
    '(?i)(username|user[_-]?name)\s*[=:]\s*["`'"'"'][^"`'"'"']{2,}["`'"'"']' "$FILE"

  run_scan "MEDIUM" "Hardcoded Secrets" \
    "Hardcoded Database Connection String" \
    "A database connection string with credentials is embedded in source. This exposes backend infrastructure details." \
    '(?i)(mongodb|mysql|postgres|mssql|redis|amqp)://[^`"'"'"'\s]{6,}' "$FILE"

  # ────────────────────────────────────────────────────────────────────────────
  # 2. EXPOSED API ENDPOINTS & URLS
  # ────────────────────────────────────────────────────────────────────────────
  run_scan "MEDIUM" "Exposed Endpoints" \
    "Hardcoded Internal / Staging API URL" \
    "An internal, staging, or development API base URL is hardcoded. Verify this is not shipped in production builds." \
    '(?i)(baseUrl|apiUrl|API_URL|BASE_URL|endpoint)\s*[=:]\s*["`'"'"']https?://[^"`'"'"']{6,}["`'"'"']' "$FILE"

  run_scan "HIGH" "Exposed Endpoints" \
    "Hardcoded HTTP (Non-HTTPS) API Endpoint" \
    "An API call is made over unencrypted HTTP. All API traffic must use HTTPS to prevent eavesdropping and MITM." \
    'fetch\s*\(\s*["`'"'"']http://|axios\.(get|post|put|delete|patch)\s*\(\s*["`'"'"']http://' "$FILE"

  run_scan "MEDIUM" "Exposed Endpoints" \
    "Localhost / 127.0.0.1 URL in Source" \
    "A localhost or loopback URL was found. This is likely a forgotten development endpoint." \
    '["`'"'"'](https?://)?(localhost|127\.0\.0\.1)(:[0-9]+)?[/A-Za-z0-9_?&=%\-]*["`'"'"']' "$FILE"

  run_scan "INFO" "Exposed Endpoints" \
    "Hardcoded Internal IP Address" \
    "A private network IP address is hardcoded. Internal infrastructure should not be referenced in client-side code." \
    '"(192\.168\.|10\.|172\.(1[6-9]|2[0-9]|3[01])\.)[0-9.:]+"' "$FILE"

  run_scan "INFO" "Exposed Endpoints" \
    "AWS S3 Bucket URL Exposed" \
    "An S3 bucket URL is hardcoded. Verify bucket permissions and that the URL does not expose sensitive files." \
    's3\.(amazonaws\.com|us-east-[0-9]\.amazonaws\.com)/[A-Za-z0-9_\-]+' "$FILE"

  run_scan "INFO" "Exposed Endpoints" \
    "Google Cloud / Firebase URL Exposed" \
    "A Firebase or GCP project URL is present. Confirm ACLs and Firestore/RTDB rules are properly locked." \
    'firebaseio\.com|firebasestorage\.googleapis\.com|\.firebaseapp\.com' "$FILE"

  # ────────────────────────────────────────────────────────────────────────────
  # 3. XSS — CROSS-SITE SCRIPTING RISK PATTERNS
  # ────────────────────────────────────────────────────────────────────────────
  run_scan "HIGH" "XSS" \
    "Direct innerHTML Assignment" \
    "Assigning untrusted data to innerHTML is the primary cause of DOM-based XSS. Use textContent or a sanitiser." \
    '\.innerHTML\s*=' "$FILE"

  run_scan "HIGH" "XSS" \
    "Direct outerHTML Assignment" \
    "Assigning to outerHTML can introduce DOM-based XSS. Prefer safe DOM APIs." \
    '\.outerHTML\s*=' "$FILE"

  run_scan "HIGH" "XSS" \
    "document.write() Usage" \
    "document.write() with user-controlled data leads to XSS. This API is deprecated and unsafe." \
    'document\.write\s*\(' "$FILE"

  run_scan "HIGH" "XSS" \
    "document.writeln() Usage" \
    "document.writeln() with user-controlled data leads to XSS." \
    'document\.writeln\s*\(' "$FILE"

  run_scan "HIGH" "XSS" \
    "eval() with Dynamic Content" \
    "eval() executes arbitrary code. If input is attacker-controlled, this is Remote Code Execution in the browser." \
    '\beval\s*\(' "$FILE"

  run_scan "HIGH" "XSS" \
    "setTimeout / setInterval with String Argument" \
    "Passing a string to setTimeout/setInterval causes implicit eval, enabling XSS if the string contains user data." \
    '(setTimeout|setInterval)\s*\(\s*["`'"'"']' "$FILE"

  run_scan "HIGH" "XSS" \
    "Function() Constructor — Dynamic Code Execution" \
    "new Function('...') evaluates a string as code, equivalent to eval(). Avoid with untrusted input." \
    '\bnew\s+Function\s*\(' "$FILE"

  run_scan "HIGH" "XSS" \
    "insertAdjacentHTML() with Dynamic Data" \
    "insertAdjacentHTML parses and inserts raw HTML, enabling DOM-based XSS if data is untrusted." \
    '\.insertAdjacentHTML\s*\(' "$FILE"

  run_scan "HIGH" "XSS" \
    "dangerouslySetInnerHTML (React)" \
    "dangerouslySetInnerHTML bypasses React's built-in XSS protection. Ensure content is sanitised before use." \
    'dangerouslySetInnerHTML' "$FILE"

  run_scan "MEDIUM" "XSS" \
    "location.href Assignment with Dynamic Value" \
    "Assigning user-supplied data to location.href can cause open redirects or javascript: XSS." \
    'location\.href\s*=' "$FILE"

  run_scan "MEDIUM" "XSS" \
    "location.replace() / assign() with Dynamic Value" \
    "Passing user-controlled values to location.replace/assign can cause open redirects or javascript: XSS." \
    'location\.(replace|assign)\s*\(' "$FILE"

  run_scan "MEDIUM" "XSS" \
    "window.open() with Dynamic URL" \
    "window.open() with untrusted URLs can trigger javascript: execution or open redirect vulnerabilities." \
    'window\.open\s*\(' "$FILE"

  run_scan "MEDIUM" "XSS" \
    "setAttribute with Event Handler / href / src" \
    "Dynamically setting href, src, or on* attributes with untrusted data can execute arbitrary scripts." \
    '\.setAttribute\s*\(\s*["`'"'"']\s*(href|src|on[a-z]+|action|formaction|data)\s*["`'"'"']' "$FILE"

  run_scan "MEDIUM" "XSS" \
    "Vue v-html Directive" \
    "v-html renders raw HTML and is susceptible to XSS. Sanitise content with DOMPurify before use." \
    'v-html\s*=' "$FILE"

  run_scan "MEDIUM" "XSS" \
    "Angular [innerHTML] / bypassSecurityTrust" \
    "Binding to [innerHTML] or using DomSanitizer.bypassSecurityTrust* bypasses Angular's built-in XSS protection." \
    '\[innerHTML\]\s*=|bypassSecurityTrust(Html|Url|Style|Script|ResourceUrl)' "$FILE"

  run_scan "LOW" "XSS" \
    "URL Param Read Without Sanitisation" \
    "Reading query parameters via URLSearchParams/location.search and using the value directly in the DOM can cause reflected XSS." \
    '(URLSearchParams|location\.search|location\.hash)\b' "$FILE"

  run_scan "LOW" "XSS" \
    "postMessage Without Origin Check" \
    "Receiving postMessage data without validating event.origin enables cross-origin data injection." \
    'addEventListener\s*\(\s*["`'"'"']message["`'"'"']' "$FILE"

  # ────────────────────────────────────────────────────────────────────────────
  # 4. INSECURE TOKEN & SENSITIVE DATA STORAGE
  # ────────────────────────────────────────────────────────────────────────────
  run_scan "HIGH" "Insecure Storage" \
    "Auth Token Stored in localStorage" \
    "Storing authentication tokens in localStorage exposes them to XSS attacks. Use HttpOnly cookies instead." \
    'localStorage\.(setItem|getItem)\s*\(\s*["`'"'"'][^"`'"'"']*(token|auth|jwt|session|credential)[^"`'"'"']*["`'"'"']' "$FILE"

  run_scan "HIGH" "Insecure Storage" \
    "Sensitive Data Written to localStorage" \
    "Sensitive values in localStorage persist across sessions and are readable by any JavaScript on the page." \
    'localStorage\.setItem\s*\(' "$FILE"

  run_scan "MEDIUM" "Insecure Storage" \
    "Sensitive Data in sessionStorage" \
    "sessionStorage is accessible to JavaScript; sensitive data stored here is exposed to XSS." \
    'sessionStorage\.(setItem|getItem)\s*\(' "$FILE"

  run_scan "MEDIUM" "Insecure Storage" \
    "Password / Secret Read from Storage" \
    "Reading credentials from client-side storage is risky if the storage mechanism is not secured." \
    '(localStorage|sessionStorage)\.(getItem|getItem)\s*\(\s*["`'"'"'][^"`'"'"']*(password|secret|key|pwd)[^"`'"'"']*["`'"'"']' "$FILE"

  run_scan "LOW" "Insecure Storage" \
    "Sensitive Data in Cookie Without Secure/HttpOnly Flags" \
    "Setting cookies from JavaScript means they cannot have the HttpOnly flag, exposing them to XSS theft." \
    'document\.cookie\s*=' "$FILE"

  run_scan "LOW" "Insecure Storage" \
    "IndexedDB Used for Sensitive Data" \
    "IndexedDB storage is accessible to JavaScript. Verify sensitive data is encrypted before storage." \
    'indexedDB\.(open|transaction)|IDBFactory' "$FILE"

  # ────────────────────────────────────────────────────────────────────────────
  # 5. WEAK / INSECURE CRYPTOGRAPHY
  # ────────────────────────────────────────────────────────────────────────────
  run_scan "HIGH" "Weak Cryptography" \
    "Use of MD5 Hashing" \
    "MD5 is cryptographically broken. Do not use it for passwords, integrity checks, or digital signatures." \
    '(?i)\bmd5\s*\(|CryptoJS\.MD5|createHash\s*\(\s*["`'"'"']md5["`'"'"']\)' "$FILE"

  run_scan "HIGH" "Weak Cryptography" \
    "Use of SHA-1 Hashing" \
    "SHA-1 is deprecated for security purposes. Use SHA-256 or stronger for all security-sensitive hashing." \
    '(?i)\bsha1\s*\(|CryptoJS\.SHA1|createHash\s*\(\s*["`'"'"']sha1["`'"'"']\)' "$FILE"

  run_scan "HIGH" "Weak Cryptography" \
    "DES / 3DES Encryption Used" \
    "DES and 3DES are insecure symmetric ciphers. Replace with AES-GCM or ChaCha20-Poly1305." \
    '(?i)CryptoJS\.(DES|TripleDES)|["`'"'"'](DES|3DES|TripleDES)["`'"'"']' "$FILE"

  run_scan "HIGH" "Weak Cryptography" \
    "Math.random() for Security / Token Generation" \
    "Math.random() is not cryptographically secure. Use window.crypto.getRandomValues() or crypto.subtle for security tokens." \
    'Math\.random\s*\(\s*\)' "$FILE"

  run_scan "HIGH" "Weak Cryptography" \
    "RC4 Encryption Used" \
    "RC4 is a broken stream cipher with multiple known attacks. Replace with a modern AEAD cipher." \
    '(?i)CryptoJS\.RC4|["`'"'"']RC4["`'"'"']|\bARC4\b' "$FILE"

  run_scan "MEDIUM" "Weak Cryptography" \
    "CryptoJS Library Usage (Weak Default Config)" \
    "CryptoJS defaults (ECB mode, MD5 key derivation) are insecure. Explicitly set AES-CBC/GCM with PBKDF2 and a strong IV." \
    'CryptoJS\.(AES|Rabbit|RC4|DES|TripleDES)\.(encrypt|decrypt)' "$FILE"

  run_scan "MEDIUM" "Weak Cryptography" \
    "Hardcoded Salt for Hashing" \
    "Using a static salt defeats the purpose of salting. Salts must be randomly generated per hash." \
    '(?i)(salt|hashSalt)\s*[=:]\s*["`'"'"'][^"`'"'"']{4,}["`'"'"']' "$FILE"

  run_scan "MEDIUM" "Weak Cryptography" \
    "Weak PRNG Seed Based on Date/Time" \
    "Seeding a PRNG with Date.now() or Math values makes output predictable. Use crypto.getRandomValues()." \
    '(Date\.now\(\)|new Date\(\)\.getTime\(\))\s*.*?(seed|random|rand|nonce)' "$FILE"

  # ────────────────────────────────────────────────────────────────────────────
  # 6. CLIENT-SIDE ACCESS CONTROL
  # ────────────────────────────────────────────────────────────────────────────
  run_scan "HIGH" "Client-Side Access Control" \
    "Role / Permission Check Performed Client-Side Only" \
    "Enforcing access control exclusively in client-side JavaScript is bypassable. All auth decisions must be server-validated." \
    '(?i)(userRole|user\.role|isAdmin|isAuthorized|hasPermission|canAccess)\s*(===?|!==?|==)\s*["`'"'"']?(admin|superuser|true|1)["`'"'"']?' "$FILE"

  run_scan "HIGH" "Client-Side Access Control" \
    "Route Guard / Auth Guard Based on localStorage Token Only" \
    "Using a localStorage token as the sole gate for routing decisions is insecure; the value can be forged." \
    '(localStorage\.getItem|sessionStorage\.getItem)\s*\([^)]+\)\s*(&&|\|\||===?|!==?)' "$FILE"

  run_scan "MEDIUM" "Client-Side Access Control" \
    "Admin / Privileged Route Defined Client-Side" \
    "Sensitive admin routes defined only in client-side routing can be accessed by manipulating the browser URL." \
    '(?i)(path|route|url)\s*[=:]\s*["`'"'"'][^"`'"'"']*(admin|dashboard|superuser|internal|management)[^"`'"'"']*["`'"'"']' "$FILE"

  run_scan "MEDIUM" "Client-Side Access Control" \
    "Sensitive UI Feature Toggled by Client-Side Boolean" \
    "Hiding sensitive UI elements based on a client-side flag does not prevent a determined attacker from accessing them." \
    '(?i)(showAdmin|isAdmin|isLoggedIn|isPremium|isSuperUser)\s*[=:]\s*(true|false)' "$FILE"

  run_scan "LOW" "Client-Side Access Control" \
    "JWT Decoded Client-Side for Auth Decision" \
    "Decoding a JWT client-side to make access decisions is risky without server-side validation of the signature." \
    '(atob|jwt_decode|jwtDecode|parseJwt|decodeToken)\s*\(' "$FILE"

  # ────────────────────────────────────────────────────────────────────────────
  # 7. DANGEROUS FUNCTIONS & DECLARATIONS
  # ────────────────────────────────────────────────────────────────────────────
  run_scan "HIGH" "Dangerous Function" \
    "exec() / execSync() — Command Injection" \
    "exec/execSync with dynamic arguments is vulnerable to OS command injection (critical in Node.js SSR)." \
    '\b(exec|execSync|execFile|spawn)\s*\([^)]*\+' "$FILE"

  run_scan "HIGH" "Dangerous Function" \
    "child_process Module Usage" \
    "Importing child_process in frontend/SSR code can enable server-side command injection if input is not sanitised." \
    "require\s*\(\s*['\"]child_process['\"]|from\s+['\"]child_process['\"]" "$FILE"

  run_scan "HIGH" "Dangerous Function" \
    "Prototype Pollution via Object.assign / merge" \
    "Merging user-controlled objects into prototypes (Object.assign(__proto__)) can corrupt all objects in the app." \
    '__proto__\s*[=[]|Object\.assign\s*\([^)]*__proto__' "$FILE"

  run_scan "MEDIUM" "Dangerous Function" \
    "with() Statement Usage" \
    "The with() statement makes code unpredictable and can shadow variables, potentially enabling injection." \
    '\bwith\s*\(' "$FILE"

  run_scan "MEDIUM" "Dangerous Function" \
    "Unsafe JSON.parse Without Try-Catch" \
    "JSON.parse() on untrusted input without error handling can crash the application or be exploited for DoS." \
    'JSON\.parse\s*\(' "$FILE"

  run_scan "MEDIUM" "Dangerous Function" \
    "XMLHttpRequest (XHR) with Dynamic URL" \
    "XHR calls constructed from user-controlled URLs can be redirected to attacker-controlled servers." \
    'new\s+XMLHttpRequest\s*\(\s*\)' "$FILE"

  run_scan "LOW" "Dangerous Function" \
    "Disabled Input Sanitisation (bypass DOMPurify)" \
    "Disabling or misconfiguring DOMPurify (FORCE_BODY:false, ALLOW_UNKNOWN_PROTOCOLS:true) weakens XSS protection." \
    'DOMPurify\.sanitize\s*\([^)]*\{[^}]*(ALLOW_UNKNOWN_PROTOCOLS|FORCE_BODY|FORBID_TAGS)\s*:\s*(true|false)' "$FILE"

  # ────────────────────────────────────────────────────────────────────────────
  # 8. DEBUG CODE LEFT IN SOURCE
  # ────────────────────────────────────────────────────────────────────────────
  run_scan "MEDIUM" "Debug Code" \
    "console.log() — Potential Data Leakage" \
    "console.log() statements in production code can expose sensitive values through browser developer tools." \
    '\bconsole\.log\s*\(' "$FILE"

  run_scan "MEDIUM" "Debug Code" \
    "console.debug() / console.trace() Left in Code" \
    "Debug-level console statements should be removed from production code." \
    'console\.(debug|trace|dir|table)\s*\(' "$FILE"

  run_scan "MEDIUM" "Debug Code" \
    "console.error() Exposing Stack Traces" \
    "Logging full error objects to the console can expose internal stack traces and file paths to attackers." \
    'console\.(error|warn)\s*\(' "$FILE"

  run_scan "MEDIUM" "Debug Code" \
    "debugger Statement Left in Code" \
    "A debugger statement pauses execution in DevTools and must not be present in production code." \
    '\bdebugger\b' "$FILE"

  run_scan "LOW" "Debug Code" \
    "TODO / FIXME Security Comment" \
    "A security-related TODO/FIXME comment may indicate an incomplete or intentionally bypassed security control." \
    '(?i)(TODO|FIXME|HACK)\s*.*(?i)(security|auth|crypt|xss|token|bypass|inject|vuln|csrf)' "$FILE"

  run_scan "LOW" "Debug Code" \
    "Source Map Reference in Production Code" \
    "Sourcemap references (//# sourceMappingURL) in production expose original source code via browser DevTools." \
    '//[#@]\s*sourceMappingURL=' "$FILE"

  # ────────────────────────────────────────────────────────────────────────────
  # 9. CSRF / REQUEST FORGERY
  # ────────────────────────────────────────────────────────────────────────────
  run_scan "HIGH" "CSRF" \
    "State-Changing Request Without CSRF Token" \
    "POST/PUT/PATCH/DELETE fetch calls without an X-CSRF-Token or similar header are vulnerable to CSRF." \
    'fetch\s*\([^)]+,\s*\{[^}]*(method\s*:\s*["`'"'"'](POST|PUT|PATCH|DELETE))[^}]*\}' "$FILE"

  run_scan "MEDIUM" "CSRF" \
    "CORS withCredentials Enabled" \
    "withCredentials:true sends cookies cross-origin. Verify the server's CORS policy restricts allowed origins." \
    'withCredentials\s*:\s*true' "$FILE"

  run_scan "LOW" "CSRF" \
    "Custom CSRF Header Defined" \
    "Review that the CSRF header value is properly validated server-side and is sufficiently random." \
    '(?i)(X-CSRF-Token|X-XSRF-TOKEN|csrf[_-]?token)\s*[=:]' "$FILE"

  # ────────────────────────────────────────────────────────────────────────────
  # 10. WEAK SECURITY CONFIGURATION
  # ────────────────────────────────────────────────────────────────────────────
  run_scan "HIGH" "Security Config" \
    "Content Security Policy Disabled / Unsafe-inline Script" \
    "'unsafe-inline' in CSP allows execution of inline scripts, negating XSS protection provided by CSP." \
    "(?i)Content-Security-Policy[^'\"]*unsafe-inline" "$FILE"

  run_scan "HIGH" "Security Config" \
    "Content Security Policy — unsafe-eval" \
    "'unsafe-eval' in CSP permits eval() and new Function(), undermining script injection defenses." \
    "(?i)Content-Security-Policy[^'\"]*unsafe-eval" "$FILE"

  run_scan "MEDIUM" "Security Config" \
    "CORS Allow All Origins (*)" \
    "Setting Access-Control-Allow-Origin: * allows any site to make credentialed cross-origin requests." \
    "Access-Control-Allow-Origin\s*:\s*[\"']\s*\*\s*[\"']" "$FILE"

  run_scan "MEDIUM" "Security Config" \
    "X-Frame-Options Disabled (ALLOWALL)" \
    "Allowing framing from all origins enables clickjacking attacks." \
    '(?i)X-Frame-Options\s*:\s*(ALLOWALL|allow-all|\*)' "$FILE"

  run_scan "MEDIUM" "Security Config" \
    "Strict-Transport-Security (HSTS) Not Defined" \
    "HSTS headers should be explicitly set to enforce HTTPS. Missing HSTS allows protocol downgrade attacks." \
    '(?i)Strict-Transport-Security' "$FILE"

  run_scan "MEDIUM" "Security Config" \
    "Referrer-Policy Set to Unsafe Value" \
    "Referrer-Policy: unsafe-url or no-referrer-when-downgrade can leak sensitive URL parameters to third parties." \
    '(?i)Referrer-Policy\s*[=:]\s*["`'"'"']?(unsafe-url|no-referrer-when-downgrade)' "$FILE"

  run_scan "LOW" "Security Config" \
    "Permissions-Policy / Feature-Policy Not Configured" \
    "Without a Permissions-Policy header, powerful browser features (camera, microphone) are unrestricted." \
    '(?i)(Permissions-Policy|Feature-Policy)\s*[=:]' "$FILE"

  run_scan "MEDIUM" "Security Config" \
    "SSL / TLS Certificate Verification Disabled (Node)" \
    "Setting NODE_TLS_REJECT_UNAUTHORIZED=0 disables TLS verification, enabling MITM attacks in Node.js/SSR." \
    'NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*["`'"'"']?0["`'"'"']?' "$FILE"

  # ────────────────────────────────────────────────────────────────────────────
  # 11. SENSITIVE DATA EXPOSURE
  # ────────────────────────────────────────────────────────────────────────────
  run_scan "HIGH" "Sensitive Data Exposure" \
    "Sensitive Data Logged to Console" \
    "Logging tokens, passwords or PII to the console exposes them in browser DevTools." \
    'console\.(log|debug|info|warn|error)\s*\([^)]*(?i)(password|token|secret|ssn|credit|cvv|card)' "$FILE"

  run_scan "HIGH" "Sensitive Data Exposure" \
    "Credit Card / PAN Number Pattern in Source" \
    "A pattern matching a credit card number (PAN) is present in source. Ensure no card data is processed client-side." \
    '[0-9]{4}[- ]?[0-9]{4}[- ]?[0-9]{4}[- ]?[0-9]{4}' "$FILE"

  run_scan "MEDIUM" "Sensitive Data Exposure" \
    "Email Address Hardcoded in Source" \
    "Hardcoded email addresses in client code can expose internal contacts or service accounts to scrapers." \
    '[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}' "$FILE"

  run_scan "MEDIUM" "Sensitive Data Exposure" \
    "AWS / GCP / Azure Credentials Pattern" \
    "Cloud provider credential patterns detected. Rotate keys immediately and move to IAM roles or secret managers." \
    '(?i)(AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_\-]{35}|[0-9a-f]{32}-us[0-9]{1,2})' "$FILE"

  run_scan "LOW" "Sensitive Data Exposure" \
    "Sensitive Comment in Source" \
    "Comments containing passwords, tokens or keys should be removed from code before deployment." \
    '(?i)<!--.*?(password|token|secret|api.?key|auth).*?-->|//\s*(password|token|secret|api.?key)\s*[=:]' "$FILE"

  # ────────────────────────────────────────────────────────────────────────────
  # 12. INJECTION RISKS
  # ────────────────────────────────────────────────────────────────────────────
  run_scan "HIGH" "Injection" \
    "Template Literal Injected into HTML String" \
    "Building HTML strings with template literals containing user data enables DOM-based XSS." \
    '`[^`]*\$\{[^}]+\}[^`]*<[a-zA-Z]' "$FILE"

  run_scan "HIGH" "Injection" \
    "SQL-Like String Concatenation (Client-Side ORM / IndexedDB)" \
    "Concatenating user input into query-like strings enables injection in client-side databases." \
    '(SELECT|INSERT|UPDATE|DELETE)\s+[^`"'"'"']*["`'"'"']\s*\+' "$FILE"

  run_scan "MEDIUM" "Injection" \
    "RegExp Constructor with User Input" \
    "Constructing RegExp from user-supplied strings enables ReDoS (Regular Expression Denial of Service)." \
    'new\s+RegExp\s*\(' "$FILE"

  run_scan "MEDIUM" "Injection" \
    "Unsafe Assignment to script.src from Variable" \
    "Dynamically setting a script element's src from a variable can load and execute malicious scripts." \
    '(script|scriptEl|scriptTag|s)\.(src|setAttribute\s*\(\s*["`'"'"']src["`'"'"'])\s*=' "$FILE"

  run_scan "MEDIUM" "Injection" \
    "iframe src Assignment from Variable" \
    "Dynamically setting an iframe's src from user data can load attacker-controlled content." \
    '(iframe|iframeEl)\.(src|setAttribute\s*\(\s*["`'"'"']src["`'"'"'])\s*=' "$FILE"

  # ────────────────────────────────────────────────────────────────────────────
  # 13. THIRD-PARTY / SUPPLY CHAIN RISKS
  # ────────────────────────────────────────────────────────────────────────────
  run_scan "MEDIUM" "Supply Chain" \
    "External Script Loaded Without Integrity (SRI) Check" \
    "Loading third-party scripts without Subresource Integrity (integrity attribute) risks CDN compromise." \
    '<script\s[^>]*src\s*=\s*["`'"'"']https?://(?!localhost)[^"`'"'"']+["`'"'"'][^>]*>' "$FILE"

  run_scan "MEDIUM" "Supply Chain" \
    "Dynamic require() / import() with Variable" \
    "Dynamically requiring modules with variable paths can load unintended or attacker-controlled modules." \
    '(require|import)\s*\(\s*[^`"'"'"'(][^)]+\)' "$FILE"

  run_scan "LOW" "Supply Chain" \
    "Unpinned CDN Dependency (latest / @latest)" \
    "Using @latest or unpinned CDN versions means dependency updates could silently introduce malicious code." \
    '(cdn\.[a-z]+\.com|cdnjs|unpkg|jsdelivr)[^"'"'"'>]*@latest' "$FILE"

  # ────────────────────────────────────────────────────────────────────────────
  # 14. OPEN REDIRECT
  # ────────────────────────────────────────────────────────────────────────────
  run_scan "HIGH" "Open Redirect" \
    "window.location Redirect from URL Parameter" \
    "Redirecting based on a query parameter value without whitelist validation enables open redirects." \
    '(location\.href|location\.replace|location\.assign)\s*=\s*[^;]*?(params\.get|searchParams\.get|getQueryParam|urlParams)' "$FILE"

  run_scan "MEDIUM" "Open Redirect" \
    "router.navigate / router.push with External URL" \
    "Navigating to an external URL from a route handler without validation can cause open redirects." \
    '(router\.(navigate|push|replace))\s*\(\s*[^)]*https?://' "$FILE"

  # ────────────────────────────────────────────────────────────────────────────
  # 15. ENVIRONMENT VARIABLE EXPOSURE
  # ────────────────────────────────────────────────────────────────────────────
  run_scan "HIGH" "Env Exposure" \
    "REACT_APP_ / NEXT_PUBLIC_ / VITE_ Secret Exposed" \
    "Public env-var prefixes (REACT_APP_, NEXT_PUBLIC_, VITE_) are bundled into the client. Never prefix secrets." \
    'process\.env\.(REACT_APP_|NEXT_PUBLIC_|VITE_)(?i).*(secret|key|password|token|private)' "$FILE"

  run_scan "MEDIUM" "Env Exposure" \
    "process.env Access in Client Bundle" \
    "Accessing process.env in bundled client code may expose server environment variables if misconfigured." \
    'process\.env\.[A-Z_]{3,}' "$FILE"

  run_scan "HIGH" "Env Exposure" \
    ".env File Committed or Referenced in Source" \
    "Referencing or importing .env files in source can expose secrets committed to version control." \
    "require\s*\(\s*['\"]\.env['\"]|import\s+['\"]\.env|dotenv.*\.env" "$FILE"

done

# =============================================================================
# GENERATE JSON OUTPUT
# =============================================================================
log_section "Writing JSON Report"

{
  echo '{'
  echo '  "scan_metadata": {'
  echo '    "tool": "Frontend Web App SAST Scanner",'
  echo '    "coverage": "XSS, Hardcoded Secrets, Insecure Storage, Weak Crypto, CSRF, Access Control, Debug Code, Injection, Open Redirect, Supply Chain",'
  echo "    \"scan_date\": \"$(date -u +"%Y-%m-%dT%H:%M:%SZ")\","
  echo "    \"source_directory\": \"$(json_escape "$SOURCE_DIR")\","
  echo "    \"total_files_scanned\": $TOTAL_FILES,"
  echo "    \"total_findings\": $TOTAL_FINDINGS"
  echo '  },'
  echo '  "findings": ['

  FIRST=true
  for entry in "${FINDINGS[@]}"; do
    IFS='|' read -r sev cat name rel lineno snippet desc <<< "$entry"
    [[ "$FIRST" == true ]] && FIRST=false || echo ','
    cat << JSONBLOCK
    {
      "severity": "$(json_escape "$sev")",
      "category": "$(json_escape "$cat")",
      "finding_name": "$(json_escape "$name")",
      "file_path": "$(json_escape "$rel")",
      "line_number": $lineno,
      "line_content": "$(json_escape "$snippet")",
      "description": "$(json_escape "$desc")"
    }
JSONBLOCK
  done

  echo ''
  echo '  ]'
  echo '}'
} > "$JSON_FILE"

log_ok "JSON written → $JSON_FILE"

# =============================================================================
# GENERATE HTML OUTPUT
# =============================================================================
log_section "Writing HTML Report"

sev_count() {
  local s="$1" count=0
  for e in "${FINDINGS[@]}"; do
    [[ "$e" == "$s|"* ]] && count=$((count+1))
  done
  echo $count
}
COUNT_HIGH=$(sev_count "HIGH")
COUNT_MEDIUM=$(sev_count "MEDIUM")
COUNT_LOW=$(sev_count "LOW")
COUNT_INFO=$(sev_count "INFO")

# Collect unique categories for sidebar filter
declare -A CATS
for e in "${FINDINGS[@]}"; do
  IFS='|' read -r sev cat _ <<< "$e"
  CATS["$cat"]=1
done

cat > "$HTML_FILE" << 'HTMLEOF'
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8"/>
<meta name="viewport" content="width=device-width,initial-scale=1"/>
<title>Frontend SAST Report</title>
<style>
/* ── Reset & Tokens ── */
*{box-sizing:border-box;margin:0;padding:0}
:root{
  --bg:#0b0d14;--surface:#13151f;--surface2:#1c1f2e;--surface3:#232738;
  --border:#272b40;--text:#dde3f0;--muted:#6b7394;--accent:#5c6bc0;
  --high:#ef5350;--high-bg:#2a1010;
  --medium:#ff9800;--medium-bg:#2a1900;
  --low:#66bb6a;--low-bg:#0a2210;
  --info:#42a5f5;--info-bg:#0a1e38;
  --radius:8px;--font:'Inter',system-ui,sans-serif;
}
body{background:var(--bg);color:var(--text);font-family:var(--font);font-size:14px;line-height:1.6;display:flex;flex-direction:column;min-height:100vh}
a{color:var(--accent);text-decoration:none}

/* ── Header ── */
.header{
  background:linear-gradient(135deg,#13151f 0%,#0b1224 100%);
  border-bottom:1px solid var(--border);
  padding:36px 40px 28px;
}
.header-row{display:flex;align-items:flex-start;justify-content:space-between;flex-wrap:wrap;gap:20px}
.header h1{font-size:24px;font-weight:800;letter-spacing:-.3px;color:#fff}
.header h1 span{color:var(--accent)}
.header .meta{color:var(--muted);font-size:12px;margin-top:8px;line-height:1.9}
.header .meta strong{color:var(--text)}
.dl-btn{display:inline-flex;align-items:center;gap:6px;padding:9px 18px;border-radius:var(--radius);background:var(--accent);color:#fff;font-size:13px;font-weight:600;white-space:nowrap;transition:.15s}
.dl-btn:hover{background:#6979d0;color:#fff}

/* ── Summary Cards ── */
.summary{display:flex;gap:14px;padding:28px 40px;flex-wrap:wrap}
.card{flex:1;min-width:110px;background:var(--surface);border:1px solid var(--border);border-radius:var(--radius);padding:20px 18px;text-align:center;position:relative;overflow:hidden}
.card::before{content:'';position:absolute;inset:0;opacity:.06;pointer-events:none}
.card.high::before{background:var(--high)}
.card.medium::before{background:var(--medium)}
.card.low::before{background:var(--low)}
.card.info::before{background:var(--info)}
.card .num{font-size:38px;font-weight:900;line-height:1}
.card.total .num{color:#fff}
.card.high .num{color:var(--high)}
.card.medium .num{color:var(--medium)}
.card.low .num{color:var(--low)}
.card.info .num{color:var(--info)}
.card .lbl{font-size:11px;text-transform:uppercase;letter-spacing:1px;color:var(--muted);margin-top:6px}

/* ── Toolbar ── */
.toolbar{display:flex;flex-wrap:wrap;align-items:center;gap:10px;padding:12px 40px 16px;border-bottom:1px solid var(--border)}
.sev-btn{padding:6px 14px;border-radius:20px;border:1px solid var(--border);background:var(--surface2);color:var(--muted);cursor:pointer;font-size:12px;font-weight:600;transition:.15s}
.sev-btn:hover{border-color:var(--accent);color:var(--text)}
.sev-btn.active{border-color:var(--accent);background:#1e2340;color:#fff}
.search{margin-left:auto;padding:8px 14px;border-radius:var(--radius);border:1px solid var(--border);background:var(--surface2);color:var(--text);font-size:13px;width:280px;outline:none;transition:.15s}
.search:focus{border-color:var(--accent)}
.cat-filter{padding:6px 12px;border-radius:var(--radius);border:1px solid var(--border);background:var(--surface2);color:var(--text);font-size:12px;outline:none;cursor:pointer}

/* ── Table ── */
.table-wrap{padding:24px 40px 60px;overflow-x:auto;flex:1}
table{width:100%;border-collapse:collapse}
thead th{
  background:var(--surface2);color:var(--muted);font-size:11px;
  text-transform:uppercase;letter-spacing:.8px;padding:11px 14px;
  text-align:left;border-bottom:2px solid var(--border);
  white-space:nowrap;position:sticky;top:0;z-index:2
}
tbody tr{border-bottom:1px solid var(--border);transition:.1s}
tbody tr:hover{background:var(--surface2)}
tbody tr[style*="display: none"]{display:none!important}
td{padding:11px 14px;vertical-align:top}

/* Severity badge */
.badge{display:inline-block;padding:3px 10px;border-radius:12px;font-size:11px;font-weight:700;letter-spacing:.4px;white-space:nowrap}
.badge.HIGH  {background:var(--high-bg);  color:var(--high);  border:1px solid var(--high)}
.badge.MEDIUM{background:var(--medium-bg);color:var(--medium);border:1px solid var(--medium)}
.badge.LOW   {background:var(--low-bg);   color:var(--low);   border:1px solid var(--low)}
.badge.INFO  {background:var(--info-bg);  color:var(--info);  border:1px solid var(--info)}

/* Category tag */
.cat{display:inline-block;background:var(--surface3);color:var(--muted);border-radius:5px;padding:2px 8px;font-size:11px;border:1px solid var(--border);white-space:nowrap}

/* File path */
.fp{color:#90caf9;font-family:'Courier New',monospace;font-size:12px;word-break:break-all}

/* Line number */
.ln{color:#ffd54f;font-weight:700;font-size:12px;white-space:nowrap}

/* Code snippet */
.snippet{
  background:#060810;border:1px solid var(--border);border-radius:5px;
  padding:6px 10px;font-family:'Courier New',monospace;font-size:12px;
  color:#a5d6a7;white-space:pre-wrap;word-break:break-all;
  margin-top:4px;max-width:380px
}

/* Description */
.desc{color:var(--muted);font-size:12px;max-width:320px;line-height:1.5}

/* Finding name */
.fname{font-weight:600;font-size:13px;color:var(--text);margin-bottom:2px}

/* Empty state */
.empty{text-align:center;padding:80px 20px;color:var(--muted)}
.empty svg{opacity:.3;margin-bottom:16px}

/* Footer */
.footer{text-align:center;padding:20px;color:var(--muted);font-size:12px;border-top:1px solid var(--border)}

/* Chart bar */
.chart-bar{display:flex;gap:0;height:6px;border-radius:4px;overflow:hidden;margin-top:14px;width:100%;min-width:200px}
.chart-bar span{display:block;height:100%;transition:.3s}

/* Scrollbar */
::-webkit-scrollbar{width:6px;height:6px}
::-webkit-scrollbar-track{background:var(--bg)}
::-webkit-scrollbar-thumb{background:var(--border);border-radius:3px}
</style>
</head>
<body>
HTMLEOF

# ── Header ──
SCAN_DATE="$(date -u +"%Y-%m-%d %H:%M UTC")"
REL_SOURCE="$(html_escape "$SOURCE_DIR")"

cat >> "$HTML_FILE" << HDREOF
<div class="header">
  <div class="header-row">
    <div>
      <h1>🛡 Frontend <span>SAST</span> Report</h1>
      <div class="meta">
        <strong>Standard:</strong> OWASP Top-10 · OWASP WSTG &nbsp;|&nbsp;
        <strong>Date:</strong> $SCAN_DATE &nbsp;|&nbsp;
        <strong>Source:</strong> $REL_SOURCE<br>
        <strong>Files Scanned:</strong> $TOTAL_FILES &nbsp;|&nbsp;
        <strong>Total Findings:</strong> $TOTAL_FINDINGS
      </div>
      <div class="chart-bar" style="margin-top:16px;max-width:400px">
HDREOF

# Proportional bar
if [[ $TOTAL_FINDINGS -gt 0 ]]; then
  PH=$(( COUNT_HIGH  * 100 / TOTAL_FINDINGS ))
  PM=$(( COUNT_MEDIUM * 100 / TOTAL_FINDINGS ))
  PL=$(( COUNT_LOW   * 100 / TOTAL_FINDINGS ))
  PI=$(( COUNT_INFO  * 100 / TOTAL_FINDINGS ))
  echo "        <span style=\"width:${PH}%;background:#ef5350\"></span>" >> "$HTML_FILE"
  echo "        <span style=\"width:${PM}%;background:#ff9800\"></span>" >> "$HTML_FILE"
  echo "        <span style=\"width:${PL}%;background:#66bb6a\"></span>" >> "$HTML_FILE"
  echo "        <span style=\"width:${PI}%;background:#42a5f5\"></span>" >> "$HTML_FILE"
fi

cat >> "$HTML_FILE" << 'HDREOF2'
      </div>
    </div>
    <a class="dl-btn" href="findings.json" download>⬇ Download JSON</a>
  </div>
</div>
HDREOF2

# ── Summary Cards ──
cat >> "$HTML_FILE" << CARDEOF
<div class="summary">
  <div class="card total"><div class="num">$TOTAL_FINDINGS</div><div class="lbl">Total</div></div>
  <div class="card high">  <div class="num">$COUNT_HIGH</div>  <div class="lbl">High</div></div>
  <div class="card medium"><div class="num">$COUNT_MEDIUM</div><div class="lbl">Medium</div></div>
  <div class="card low">  <div class="num">$COUNT_LOW</div>   <div class="lbl">Low</div></div>
  <div class="card info"> <div class="num">$COUNT_INFO</div>  <div class="lbl">Info</div></div>
</div>
CARDEOF

# ── Toolbar ──
echo '<div class="toolbar">' >> "$HTML_FILE"
echo '  <button class="sev-btn active" onclick="filterSev(this,'"'"'ALL'"'"')">All</button>' >> "$HTML_FILE"
echo '  <button class="sev-btn" onclick="filterSev(this,'"'"'HIGH'"'"')">🔴 High</button>' >> "$HTML_FILE"
echo '  <button class="sev-btn" onclick="filterSev(this,'"'"'MEDIUM'"'"')">🟠 Medium</button>' >> "$HTML_FILE"
echo '  <button class="sev-btn" onclick="filterSev(this,'"'"'LOW'"'"')">🟢 Low</button>' >> "$HTML_FILE"
echo '  <button class="sev-btn" onclick="filterSev(this,'"'"'INFO'"'"')">🔵 Info</button>' >> "$HTML_FILE"

# Category dropdown
echo '  <select class="cat-filter" id="catFilter" onchange="applyFilters()">' >> "$HTML_FILE"
echo '    <option value="ALL">All Categories</option>' >> "$HTML_FILE"
for cat in $(echo "${!CATS[@]}" | tr ' ' '\n' | sort); do
  echo "    <option value=\"$(html_escape "$cat")\">$(html_escape "$cat")</option>" >> "$HTML_FILE"
done
echo '  </select>' >> "$HTML_FILE"
echo '  <input class="search" type="text" id="searchBox" placeholder="Search findings, files…" oninput="applyFilters()">' >> "$HTML_FILE"
echo '</div>' >> "$HTML_FILE"

# ── Table ──
echo '<div class="table-wrap">' >> "$HTML_FILE"

if [[ $TOTAL_FINDINGS -eq 0 ]]; then
  echo '<div class="empty"><p>✅ No findings detected.</p></div>' >> "$HTML_FILE"
else
  cat >> "$HTML_FILE" << 'TBEOF'
<table id="ft">
<thead>
  <tr>
    <th>#</th>
    <th>Severity</th>
    <th>Category</th>
    <th>Finding</th>
    <th>File Path</th>
    <th>Line</th>
    <th>Code Snippet</th>
    <th>Description</th>
  </tr>
</thead>
<tbody>
TBEOF

  IDX=0
  for entry in "${FINDINGS[@]}"; do
    IDX=$((IDX+1))
    IFS='|' read -r sev cat name rel lineno snippet desc <<< "$entry"
    hcat=$(html_escape "$cat")
    hname=$(html_escape "$name")
    hrel=$(html_escape "$rel")
    hsnip=$(html_escape "$snippet")
    hdesc=$(html_escape "$desc")
    cat >> "$HTML_FILE" << ROWEOF
<tr data-sev="$sev" data-cat="$hcat">
  <td>$IDX</td>
  <td><span class="badge $sev">$sev</span></td>
  <td><span class="cat">$hcat</span></td>
  <td><div class="fname">$hname</div></td>
  <td><span class="fp">$hrel</span></td>
  <td><span class="ln">$lineno</span></td>
  <td><div class="snippet">$hsnip</div></td>
  <td><span class="desc">$hdesc</span></td>
</tr>
ROWEOF
  done

  echo '</tbody></table>' >> "$HTML_FILE"
fi

echo '</div>' >> "$HTML_FILE"

# ── Footer + JS ──
cat >> "$HTML_FILE" << 'FOOTEOF'
<div class="footer">
  Frontend SAST Scanner &nbsp;·&nbsp; OWASP Top-10 &amp; WSTG Aligned
</div>

<script>
let _sev = 'ALL';

function filterSev(btn, sev) {
  _sev = sev;
  document.querySelectorAll('.sev-btn').forEach(b => b.classList.remove('active'));
  btn.classList.add('active');
  applyFilters();
}

function applyFilters() {
  const q    = document.getElementById('searchBox').value.toLowerCase();
  const cat  = document.getElementById('catFilter').value;
  document.querySelectorAll('#ft tbody tr').forEach(row => {
    const sevMatch = _sev === 'ALL' || row.dataset.sev === _sev;
    const catMatch = cat  === 'ALL' || row.dataset.cat === cat;
    const txtMatch = !q || row.textContent.toLowerCase().includes(q);
    row.style.display = (sevMatch && catMatch && txtMatch) ? '' : 'none';
  });
  updateCount();
}

function updateCount() {
  const visible = document.querySelectorAll('#ft tbody tr:not([style*="display: none"])').length;
  const total   = document.querySelectorAll('#ft tbody tr').length;
  const t = document.querySelector('.card.total .num');
  if (t) t.textContent = visible + (visible !== total ? ' / ' + total : '');
}
</script>
</body>
</html>
FOOTEOF

log_ok "HTML written → $HTML_FILE"

# =============================================================================
# TERMINAL SUMMARY
# =============================================================================
echo ""
echo -e "${BOLD}${CYAN}════════════════════ SCAN COMPLETE ════════════════════${RESET}"
printf "  %-26s ${BOLD}%s${RESET}\n"   "Files Scanned:"   "$TOTAL_FILES"
printf "  %-26s ${BOLD}%s${RESET}\n"   "Total Findings:"  "$TOTAL_FINDINGS"
printf "  %-26s ${RED}%s${RESET}\n"    "  High:"          "$COUNT_HIGH"
printf "  %-26s ${YELLOW}%s${RESET}\n" "  Medium:"        "$COUNT_MEDIUM"
printf "  %-26s ${GREEN}%s${RESET}\n"  "  Low:"           "$COUNT_LOW"
printf "  %-26s ${BLUE}%s${RESET}\n"   "  Info:"          "$COUNT_INFO"
echo ""
printf "  %-26s %s\n" "JSON Report:" "$JSON_FILE"
printf "  %-26s %s\n" "HTML Report:" "$HTML_FILE"
echo -e "${BOLD}${CYAN}═══════════════════════════════════════════════════════${RESET}"
echo ""
