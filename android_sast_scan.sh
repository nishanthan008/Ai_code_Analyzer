#!/usr/bin/env bash
# =============================================================================
# Android Frontend Source Code Security Analyzer
# OWASP MASTG-aligned Static Analysis Tool
# Covers: Kotlin (.kt), Kotlin Script (.kts), Java (.java)
# =============================================================================

set -euo pipefail

# ── Colours ──────────────────────────────────────────────────────────────────
RED='\033[0;31m'; YELLOW='\033[1;33m'; GREEN='\033[0;32m'
CYAN='\033[0;36m'; BLUE='\033[0;34m'; MAGENTA='\033[0;35m'
BOLD='\033[1m'; DIM='\033[2m'; RESET='\033[0m'

# ── Usage / Args ─────────────────────────────────────────────────────────────
usage() {
  echo -e "${BOLD}Usage:${RESET}  $0 <source_directory> [output_directory]"
  echo -e "        $0 /path/to/android/project [/path/to/reports]"
  exit 1
}
[[ $# -lt 1 ]] && usage

SOURCE_DIR="$(realpath "$1")"
OUTPUT_DIR="${2:-$PWD/android_sast_report_$(date +%Y%m%d_%H%M%S)}"
mkdir -p "$OUTPUT_DIR"

JSON_FILE="$OUTPUT_DIR/findings.json"
HTML_FILE="$OUTPUT_DIR/report.html"

TOTAL_FILES=0; TOTAL_FINDINGS=0
declare -a FINDINGS=()

# ── Helpers ───────────────────────────────────────────────────────────────────
log_info()    { echo -e "${CYAN}[INFO]${RESET}  $*"; }
log_scan()    { echo -e "${BLUE}[SCAN]${RESET}  $*"; }
log_hit()     { echo -e "${RED}[FINDING]${RESET} $*"; }
log_ok()      { echo -e "${GREEN}[OK]${RESET}    $*"; }
log_section() { echo -e "\n${BOLD}${MAGENTA}══════ $* ══════${RESET}"; }

# Escape strings for JSON (returns the inner value without surrounding quotes)
json_escape() {
  printf '%s' "$1" | python3 -c '
import json, sys
s = sys.stdin.read()
# json.dumps adds surrounding quotes; strip them for inline embedding
print(json.dumps(s)[1:-1])
' 2>/dev/null || printf '%s' "$1" | sed 's/\\/\\\\/g; s/"/\\"/g'
}

# Escape strings for HTML
html_escape() { sed 's/&/\&amp;/g; s/</\&lt;/g; s/>/\&gt;/g; s/"/\&quot;/g' <<< "$1"; }

# Record a finding
#   record_finding  <severity>  <category>  <name>  <file>  <line>  <snippet>  <description>
record_finding() {
  local severity="$1" category="$2" name="$3" file="$4" lineno="$5" snippet="$6" description="$7"
  local rel_file="${file#$SOURCE_DIR/}"
  TOTAL_FINDINGS=$((TOTAL_FINDINGS + 1))
  log_hit "${BOLD}[$severity]${RESET} ${YELLOW}$name${RESET} → ${DIM}$rel_file${RESET}:${BOLD}$lineno${RESET}"
  echo -e "        ${DIM}↳ $snippet${RESET}"

  # Store as pipe-delimited record (no newlines in snippet for storage)
  local clean_snippet
  clean_snippet="$(echo "$snippet" | tr '\n' ' ' | sed 's/|/,/g')"
  FINDINGS+=("$severity|$category|$name|$rel_file|$lineno|$clean_snippet|$description")
}

# Scan helper — run grep and emit findings
#   run_scan  <severity>  <category>  <finding_name>  <description>  <grep_pattern>  <file>
run_scan() {
  local severity="$1" category="$2" name="$3" description="$4" pattern="$5" file="$6"
  local results
  results=$(grep -nP "$pattern" "$file" 2>/dev/null || true)
  if [[ -n "$results" ]]; then
    while IFS= read -r line; do
      local lineno snippet
      lineno=$(echo "$line" | cut -d: -f1)
      snippet=$(echo "$line" | cut -d: -f2- | sed 's/^[[:space:]]*//')
      record_finding "$severity" "$category" "$name" "$file" "$lineno" "$snippet" "$description"
    done <<< "$results"
  fi
}

# ── Banner ────────────────────────────────────────────────────────────────────
echo -e "${BOLD}${CYAN}"
cat << 'EOF'
  ╔══════════════════════════════════════════════════════════╗
  ║     Android Frontend SAST Scanner  (OWASP MASTG)        ║
  ╚══════════════════════════════════════════════════════════╝
EOF
echo -e "${RESET}"
log_info "Source  : ${BOLD}$SOURCE_DIR${RESET}"
log_info "Reports : ${BOLD}$OUTPUT_DIR${RESET}"
echo ""

# ── File Collection ───────────────────────────────────────────────────────────
log_section "Collecting Source Files"
mapfile -t SOURCE_FILES < <(find "$SOURCE_DIR" \
  \( -name "*.kt" -o -name "*.kts" -o -name "*.java" \) \
  ! -path "*/build/*" \
  ! -path "*/.gradle/*" \
  ! -path "*/generated/*" \
  ! -path "*/test/*" \
  ! -path "*/androidTest/*" \
  -type f | sort)

TOTAL_FILES=${#SOURCE_FILES[@]}
log_info "Found ${BOLD}$TOTAL_FILES${RESET} source files to analyse"
echo ""

if [[ $TOTAL_FILES -eq 0 ]]; then
  echo -e "${RED}No .kt/.kts/.java files found under $SOURCE_DIR${RESET}"
  exit 1
fi

# =============================================================================
# SCAN EACH FILE
# =============================================================================
FILE_IDX=0
for FILE in "${SOURCE_FILES[@]}"; do
  FILE_IDX=$((FILE_IDX + 1))
  REL="$(realpath --relative-to="$SOURCE_DIR" "$FILE")"
  printf "${DIM}[%3d/%3d]${RESET} ${BLUE}Scanning${RESET} %s\n" "$FILE_IDX" "$TOTAL_FILES" "$REL"

  # ──────────────────────────────────────────────────────────────────────────
  # 1. HARDCODED SECRETS & CREDENTIALS
  # ──────────────────────────────────────────────────────────────────────────
  run_scan "HIGH" "Hardcoded Secrets" \
    "Hardcoded Password / Secret String" \
    "A password or secret value is assigned directly in source code. Attackers with access to the APK can extract it." \
    '(?i)(password|passwd|secret|apiSecret|client_secret)\s*[=:]\s*"[^"]{4,}"' "$FILE"

  run_scan "HIGH" "Hardcoded Secrets" \
    "Hardcoded API Key" \
    "An API key is embedded in source code. Should be stored in a secure vault or environment variable, not in code." \
    '(?i)(api_key|apiKey|api-key|access_key|accessKey|auth_token|authToken|bearer)\s*[=:]\s*"[A-Za-z0-9/+_\-]{10,}"' "$FILE"

  run_scan "HIGH" "Hardcoded Secrets" \
    "Hardcoded Private Key / Certificate Content" \
    "PEM-encoded private key content found in source. This is a critical secret exposure." \
    '-----BEGIN (RSA |EC |DSA )?PRIVATE KEY-----' "$FILE"

  run_scan "MEDIUM" "Hardcoded Secrets" \
    "Hardcoded Username" \
    "A username is hardcoded in source code. Credentials should never be embedded in client code." \
    '(?i)(username|user_name|uname)\s*[=:]\s*"[^"]{2,}"' "$FILE"

  run_scan "MEDIUM" "Hardcoded Secrets" \
    "Hardcoded JWT / Bearer Token" \
    "A JWT or bearer token literal found. Tokens must not be hard-coded; rotate immediately." \
    '"(eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})"' "$FILE"

  run_scan "MEDIUM" "Hardcoded Secrets" \
    "Hardcoded Encryption Key / IV" \
    "A symmetric key or IV appears to be hard-coded. Keys must be generated at runtime or retrieved from a secure store." \
    '(?i)(encryptionKey|aesKey|hmacKey|secretKey|ivKey|initVector)\s*[=:]\s*"[^"]{8,}"' "$FILE"

  # ──────────────────────────────────────────────────────────────────────────
  # 2. HARDCODED URLS / IP ADDRESSES / ENDPOINTS
  # ──────────────────────────────────────────────────────────────────────────
  run_scan "INFO" "Exposed Endpoints" \
    "Hardcoded HTTP URL (Non-HTTPS)" \
    "An HTTP (plaintext) URL is hardcoded. All traffic should use HTTPS." \
    '"http://[a-zA-Z0-9./_?&=%\-]+"' "$FILE"

  run_scan "INFO" "Exposed Endpoints" \
    "Hardcoded HTTPS Endpoint" \
    "An HTTPS endpoint is hardcoded in source. Verify this is not an internal/staging endpoint shipped in production." \
    '"https://[a-zA-Z0-9./_?&=%\-]+"' "$FILE"

  run_scan "MEDIUM" "Exposed Endpoints" \
    "Hardcoded Internal IP Address" \
    "A private/RFC-1918 IP address is hardcoded. Internal infrastructure details should not be in client code." \
    '"(192\.168\.|10\.|172\.(1[6-9]|2[0-9]|3[01])\.)[0-9.:]+"' "$FILE"

  run_scan "MEDIUM" "Exposed Endpoints" \
    "Hardcoded Localhost / Loopback URL" \
    "localhost or 127.0.0.1 found in code. This is likely a forgotten development endpoint." \
    '"(http://)?(localhost|127\.0\.0\.1)(:[0-9]+)?[^"]*"' "$FILE"

  # ──────────────────────────────────────────────────────────────────────────
  # 3. WEAK / BROKEN CRYPTOGRAPHY
  # ──────────────────────────────────────────────────────────────────────────
  run_scan "HIGH" "Weak Cryptography" \
    "Use of Broken Hash Algorithm (MD5)" \
    "MD5 is cryptographically broken and must not be used for security-sensitive hashing (passwords, integrity checks)." \
    'MessageDigest\.getInstance\("MD5"\)|DigestUtils\.md5' "$FILE"

  run_scan "HIGH" "Weak Cryptography" \
    "Use of Broken Hash Algorithm (SHA-1)" \
    "SHA-1 is deprecated for security use. Use SHA-256 or stronger." \
    'MessageDigest\.getInstance\("SHA-1"\)|DigestUtils\.sha1' "$FILE"

  run_scan "HIGH" "Weak Cryptography" \
    "Use of Weak Cipher (DES / 3DES)" \
    "DES and 3DES are considered weak. Use AES-GCM or ChaCha20-Poly1305." \
    'Cipher\.getInstance\("DES[^"]*"\)|Cipher\.getInstance\("TripleDES[^"]*"\)' "$FILE"

  run_scan "HIGH" "Weak Cryptography" \
    "AES in ECB Mode" \
    "AES/ECB mode does not provide semantic security (identical plaintext blocks produce identical ciphertext). Use AES/GCM." \
    'Cipher\.getInstance\("AES/ECB[^"]*"\)|Cipher\.getInstance\("AES"\b' "$FILE"

  run_scan "MEDIUM" "Weak Cryptography" \
    "Cipher Without Explicit Mode/Padding" \
    "Calling Cipher.getInstance(\"AES\") without specifying mode/padding relies on provider defaults which may be insecure." \
    'Cipher\.getInstance\(\s*"AES"\s*\)' "$FILE"

  run_scan "MEDIUM" "Weak Cryptography" \
    "Weak RSA Key Size Indicator (<2048)" \
    "RSA keys smaller than 2048 bits are considered weak. Ensure key sizes of at least 2048 bits." \
    'KeyPairGenerator\b.*1024|keySize\s*=\s*(512|1024)\b' "$FILE"

  run_scan "MEDIUM" "Weak Cryptography" \
    "Static / Predictable IV" \
    "Using a static or all-zeros IV negates the security of CBC/GCM modes. IVs must be randomly generated per encryption." \
    'IvParameterSpec\(\s*(new\s+byte|ByteArray)\s*\(\s*[0-9]+\s*\)\s*\)' "$FILE"

  run_scan "MEDIUM" "Weak Cryptography" \
    "Random Seeded with Constant Value" \
    "Seeding Random/SecureRandom with a constant makes output predictable." \
    '(Random|SecureRandom)\(\s*[0-9]+\s*\)' "$FILE"

  run_scan "HIGH" "Weak Cryptography" \
    "Use of java.util.Random for Security" \
    "java.util.Random is not cryptographically secure. Use java.security.SecureRandom for security-sensitive randomness." \
    '\bnew\s+Random\(\)' "$FILE"

  # ──────────────────────────────────────────────────────────────────────────
  # 4. INSECURE DATA STORAGE
  # ──────────────────────────────────────────────────────────────────────────
  run_scan "HIGH" "Insecure Data Storage" \
    "Sensitive Data Written to SharedPreferences in Plaintext" \
    "Storing sensitive values (tokens, passwords) in SharedPreferences without encryption (EncryptedSharedPreferences) is insecure on rooted devices." \
    '\.edit\(\)\.(putString|putInt|putBoolean|putFloat|putLong)\s*\(' "$FILE"

  run_scan "MEDIUM" "Insecure Data Storage" \
    "Logging Sensitive Data" \
    "Log statements can expose sensitive runtime data in logcat, readable by other apps on older Android versions." \
    '\bLog\.(d|v|i|w|e)\s*\(' "$FILE"

  run_scan "HIGH" "Insecure Data Storage" \
    "Sensitive Data Written to External Storage" \
    "Writing data to external/SD card storage makes it accessible to other apps and users without permissions." \
    'getExternalStorage|getExternalFilesDir|Environment\.getExternalStorageDirectory' "$FILE"

  run_scan "MEDIUM" "Insecure Data Storage" \
    "World-Readable / World-Writable File Mode" \
    "MODE_WORLD_READABLE and MODE_WORLD_WRITEABLE expose files to all apps on the device." \
    'MODE_WORLD_READABLE|MODE_WORLD_WRITEABLE' "$FILE"

  run_scan "MEDIUM" "Insecure Data Storage" \
    "Clipboard Usage with Potentially Sensitive Data" \
    "Copying sensitive data to the clipboard (ClipboardManager) can expose it to background apps that monitor clipboard events." \
    'ClipboardManager|setPrimaryClip|getPrimaryClip' "$FILE"

  run_scan "LOW" "Insecure Data Storage" \
    "SQLite Database Creation Without Encryption" \
    "openOrCreateDatabase / SQLiteOpenHelper create unencrypted databases. Consider SQLCipher for sensitive data." \
    'openOrCreateDatabase|SQLiteOpenHelper|SQLiteDatabase\.openDatabase' "$FILE"

  # ──────────────────────────────────────────────────────────────────────────
  # 5. INSECURE NETWORK COMMUNICATION
  # ──────────────────────────────────────────────────────────────────────────
  run_scan "HIGH" "Insecure Network" \
    "SSL/TLS Certificate Validation Disabled (TrustManager)" \
    "Overriding X509TrustManager to accept all certificates disables SSL validation, enabling MITM attacks." \
    'checkClientTrusted|checkServerTrusted|getAcceptedIssuers' "$FILE"

  run_scan "HIGH" "Insecure Network" \
    "Hostname Verification Disabled" \
    "Returning true for all hosts in HostnameVerifier.verify() allows MITM attacks via certificate mismatch." \
    'HostnameVerifier|ALLOW_ALL_HOSTNAME_VERIFIER|setHostnameVerifier' "$FILE"

  run_scan "HIGH" "Insecure Network" \
    "SSLSocket Created Without Hostname Verification" \
    "SSLSocket usage without explicit hostname verification bypasses certificate CN/SAN checks." \
    'SSLSocketFactory|SSLSocket\b' "$FILE"

  run_scan "MEDIUM" "Insecure Network" \
    "HTTP Connection Used Directly" \
    "Using HttpURLConnection over HTTP (not HTTPS) transmits data in plaintext." \
    'HttpURLConnection|URL\("http://' "$FILE"

  run_scan "LOW" "Insecure Network" \
    "Network Security Config Reference" \
    "Verify the network_security_config.xml does not allow cleartext traffic or add untrusted CAs." \
    'network_security_config|cleartextTrafficPermitted|usesCleartextTraffic' "$FILE"

  run_scan "MEDIUM" "Insecure Network" \
    "WebView — loadUrl with HTTP" \
    "Loading HTTP URLs in WebView transmits data in plaintext and is susceptible to MITM attacks." \
    'loadUrl\s*\(\s*"http://' "$FILE"

  # ──────────────────────────────────────────────────────────────────────────
  # 6. WEBVIEW SECURITY
  # ──────────────────────────────────────────────────────────────────────────
  run_scan "HIGH" "WebView Security" \
    "JavaScript Enabled in WebView" \
    "Enabling JavaScript in WebView increases attack surface (XSS, remote code via JavaScript bridges)." \
    'setJavaScriptEnabled\s*\(\s*true\s*\)' "$FILE"

  run_scan "HIGH" "WebView Security" \
    "JavaScript Interface Exposed to WebView" \
    "addJavascriptInterface exposes Java/Kotlin methods to JavaScript. Malicious pages can invoke native code." \
    'addJavascriptInterface\s*\(' "$FILE"

  run_scan "HIGH" "WebView Security" \
    "WebView File Access Enabled" \
    "setAllowFileAccess(true) allows WebView pages to read local files via file:// URIs." \
    'setAllowFileAccess\s*\(\s*true\s*\)' "$FILE"

  run_scan "HIGH" "WebView Security" \
    "WebView Universal File Access From File URLs" \
    "setAllowUniversalAccessFromFileURLs(true) allows cross-origin file reads, leading to local file exfiltration." \
    'setAllowUniversalAccessFromFileURLs\s*\(\s*true\s*\)' "$FILE"

  run_scan "MEDIUM" "WebView Security" \
    "WebView — SSL Errors Ignored (onReceivedSslError proceed)" \
    "Calling handler.proceed() in onReceivedSslError ignores SSL certificate errors, enabling MITM." \
    'onReceivedSslError.*handler\.proceed|handler\.proceed.*onReceivedSslError' "$FILE"

  run_scan "MEDIUM" "WebView Security" \
    "WebView evaluateJavascript with External/User Input" \
    "Passing unvalidated user or server-supplied strings into evaluateJavascript can lead to XSS." \
    'evaluateJavascript\s*\(' "$FILE"

  run_scan "LOW" "WebView Security" \
    "WebView Cache Not Disabled" \
    "Cached WebView content (cookies, pages) may contain sensitive data. Verify cache is cleared on session end." \
    'setAppCacheEnabled|setCacheMode' "$FILE"

  # ──────────────────────────────────────────────────────────────────────────
  # 7. INTENT & IPC SECURITY
  # ──────────────────────────────────────────────────────────────────────────
  run_scan "MEDIUM" "Intent Security" \
    "Implicit Intent Used for Sensitive Action" \
    "Sending implicit Intents can expose sensitive data to unintended receiver apps. Use explicit Intents." \
    '\bnew\s+Intent\(\s*"[^"]+"' "$FILE"

  run_scan "MEDIUM" "Intent Security" \
    "Sensitive Data Passed via Intent Extras" \
    "Passing sensitive values (token, password) via Intent extras can be intercepted by malicious apps." \
    '\.putExtra\s*\(\s*"[^"]*(?i)(token|password|secret|key|auth)[^"]*"' "$FILE"

  run_scan "MEDIUM" "Intent Security" \
    "PendingIntent Without FLAG_IMMUTABLE" \
    "PendingIntents without FLAG_IMMUTABLE or FLAG_ONE_SHOT can be hijacked by malicious apps on Android 12+." \
    'PendingIntent\.(getActivity|getBroadcast|getService)\s*\(' "$FILE"

  run_scan "LOW" "Intent Security" \
    "Unprotected Dynamic BroadcastReceiver Registration" \
    "Registering BroadcastReceiver without a permission allows any app to send broadcasts to it." \
    'registerReceiver\s*\(' "$FILE"

  # ──────────────────────────────────────────────────────────────────────────
  # 8. AUTHENTICATION & SESSION MANAGEMENT
  # ──────────────────────────────────────────────────────────────────────────
  run_scan "HIGH" "Authentication" \
    "Biometric / PIN Fallback — CryptoObject Not Used" \
    "BiometricPrompt without CryptoObject means authentication result is not bound to a cryptographic operation and can be bypassed." \
    'BiometricPrompt\.Builder\|authenticate\s*\(\s*cancellation' "$FILE"

  run_scan "MEDIUM" "Authentication" \
    "Token Stored in Plain SharedPreferences" \
    "Auth tokens stored in plain SharedPreferences are accessible on rooted devices. Use EncryptedSharedPreferences or Android Keystore." \
    '(?i)(token|access_token|refresh_token|auth_token)\s*,\s*"[^"]+"' "$FILE"

  run_scan "MEDIUM" "Authentication" \
    "Password Visible in EditText (inputType not password)" \
    "EditText for password fields should use inputType=\"textPassword\" to mask input." \
    'inputType\s*=\s*"text"' "$FILE"

  # ──────────────────────────────────────────────────────────────────────────
  # 9. DANGEROUS ANDROID API USAGE
  # ──────────────────────────────────────────────────────────────────────────
  run_scan "HIGH" "Dangerous API" \
    "Runtime.exec() — Command Injection Risk" \
    "Runtime.exec() with unvalidated input is vulnerable to OS command injection." \
    'Runtime\.getRuntime\(\)\.exec\s*\(' "$FILE"

  run_scan "HIGH" "Dangerous API" \
    "Dynamic Code Loading (DexClassLoader / PathClassLoader)" \
    "Loading DEX/JAR files at runtime from external sources can allow code injection." \
    'DexClassLoader|PathClassLoader|loadClass\s*\(' "$FILE"

  run_scan "HIGH" "Dangerous API" \
    "Reflection — Class/Method Loaded by Name" \
    "Using reflection with externally controlled class/method names can lead to unintended code execution." \
    'Class\.forName\s*\(|getDeclaredMethod\s*\(|invoke\s*\(' "$FILE"

  run_scan "MEDIUM" "Dangerous API" \
    "ObjectInputStream Deserialization" \
    "Deserializing untrusted data with ObjectInputStream can lead to remote code execution." \
    'ObjectInputStream\s*\(' "$FILE"

  run_scan "MEDIUM" "Dangerous API" \
    "Sticky Broadcast Usage" \
    "sendStickyBroadcast is deprecated and allows any app to read the last broadcast value." \
    'sendStickyBroadcast\s*\(' "$FILE"

  run_scan "MEDIUM" "Dangerous API" \
    "Accessibility Service — Potential Screen Scraping" \
    "Custom AccessibilityService can capture screen content. Verify legitimate use and ensure no data leakage." \
    'AccessibilityService|onAccessibilityEvent' "$FILE"

  run_scan "LOW" "Dangerous API" \
    "ClipData / DragEvent — Clipboard Data Access" \
    "Reading clipboard data can expose sensitive information copied by the user from other apps." \
    'ClipData|DragEvent\.getClipData\s*\(' "$FILE"

  # ──────────────────────────────────────────────────────────────────────────
  # 10. DEBUG CODE & INFORMATION DISCLOSURE
  # ──────────────────────────────────────────────────────────────────────────
  run_scan "MEDIUM" "Debug Code" \
    "Debug Flag / BuildConfig.DEBUG Used at Runtime" \
    "Leaving debug-specific code paths active can expose sensitive info or disable security controls in production." \
    'BuildConfig\.DEBUG|if\s*\(\s*DEBUG\s*\)' "$FILE"

  run_scan "MEDIUM" "Debug Code" \
    "TODO / FIXME / HACK Security Comment" \
    "Security-related TODO/FIXME comments may indicate incomplete or intentionally bypassed security controls." \
    '(?i)(TODO|FIXME|HACK)\s*.*(?i)(security|auth|crypt|ssl|password|token|secret|bypass|vuln)' "$FILE"

  run_scan "LOW" "Debug Code" \
    "printStackTrace() — Stack Trace Exposure" \
    "printStackTrace() outputs internal stack frames to logcat, which can aid reverse engineering." \
    '\.printStackTrace\s*\(\s*\)' "$FILE"

  run_scan "LOW" "Debug Code" \
    "System.out.println() in Production Code" \
    "System.out.println() outputs to logcat and may expose sensitive runtime data." \
    'System\.out\.println\s*\(' "$FILE"

  run_scan "LOW" "Debug Code" \
    "StrictMode Enabled" \
    "StrictMode should not be active in release builds as it may expose implementation details." \
    'StrictMode\.setThreadPolicy|StrictMode\.setVmPolicy' "$FILE"

  # ──────────────────────────────────────────────────────────────────────────
  # 11. INPUT VALIDATION
  # ──────────────────────────────────────────────────────────────────────────
  run_scan "HIGH" "Input Validation" \
    "SQL Query Built via String Concatenation" \
    "Building SQL queries by concatenating user input enables SQL injection. Use parameterized queries / Room DAO." \
    '"SELECT|INSERT|UPDATE|DELETE[^"]*"\s*\+' "$FILE"

  run_scan "HIGH" "Input Validation" \
    "Raw SQL Query Execution" \
    "rawQuery() / execSQL() with concatenated strings is vulnerable to SQL injection." \
    '\.rawQuery\s*\(|\.execSQL\s*\(' "$FILE"

  run_scan "MEDIUM" "Input Validation" \
    "URL / Deep Link Parameter Used Without Validation" \
    "Using intent.data or URI parameters directly without validation enables content/scheme injection." \
    'intent\.getData\s*\(\)|getQueryParameter\s*\(|Uri\.parse\s*\(' "$FILE"

  run_scan "MEDIUM" "Input Validation" \
    "HTML Content Set Directly to WebView (XSS Risk)" \
    "loadData/loadDataWithBaseURL with unescaped user content can introduce stored/reflected XSS." \
    'loadData\s*\(|loadDataWithBaseURL\s*\(' "$FILE"

  # ──────────────────────────────────────────────────────────────────────────
  # 12. ANDROID KEYSTORE & SECURE KEY MANAGEMENT
  # ──────────────────────────────────────────────────────────────────────────
  run_scan "MEDIUM" "Key Management" \
    "Keystore Key Without User Authentication Requirement" \
    "Keys generated without setUserAuthenticationRequired(true) can be used without user presence verification." \
    'KeyGenParameterSpec\.Builder' "$FILE"

  run_scan "MEDIUM" "Key Management" \
    "Key Stored Outside Android Keystore" \
    "Storing private keys in SharedPreferences or files instead of Android Keystore exposes them to extraction." \
    '(?i)(privateKey|keyStore)\s*=.*?(SharedPreferences|getFilesDir|openFileOutput)' "$FILE"

  # ──────────────────────────────────────────────────────────────────────────
  # 13. INSECURE DEEPLINKS / EXPORTED COMPONENTS
  # ──────────────────────────────────────────────────────────────────────────
  run_scan "MEDIUM" "Component Security" \
    "Exported Activity / Service / Receiver Without Permission" \
    "exported=true without a permission check allows any app to start this component." \
    'exported\s*=\s*true' "$FILE"

  run_scan "MEDIUM" "Component Security" \
    "Deep Link / App Link Handler Without Validation" \
    "Processing deep-link URI parameters without strict validation can lead to open redirects or data injection." \
    'onNewIntent|ACTION_VIEW.*scheme|handleDeepLink' "$FILE"

  # ──────────────────────────────────────────────────────────────────────────
  # 14. SENSITIVE DATA IN MEMORY / LOGGING
  # ──────────────────────────────────────────────────────────────────────────
  run_scan "MEDIUM" "Data Leakage" \
    "Sensitive Variable Name Logged" \
    "Logging variables with sensitive names (password, token, etc.) can expose secrets in logcat." \
    'Log\.(d|v|i|w|e)\s*\([^)]*(?i)(password|token|secret|key|auth|credential|ssn|cvv|card)' "$FILE"

  run_scan "MEDIUM" "Data Leakage" \
    "Sensitive Data in String (Immutable Memory)" \
    "Using String for passwords/keys keeps plaintext data in memory longer than necessary. Use CharArray/ByteArray." \
    '(?i)(password|secret)\s*:\s*String|(?i)(password|secret)\s*=\s*"' "$FILE"

  run_scan "LOW" "Data Leakage" \
    "Screenshot / Screen Capture Not Prevented" \
    "Without FLAG_SECURE, sensitive screens can be captured by recent-apps thumbnail or malicious apps." \
    'FLAG_SECURE' "$FILE"

  # ──────────────────────────────────────────────────────────────────────────
  # 15. FIREBASE / THIRD-PARTY SDK MISUSE
  # ──────────────────────────────────────────────────────────────────────────
  run_scan "MEDIUM" "Third-Party SDK" \
    "Firebase Realtime Database Rules Not Checked in Code" \
    "Direct Firebase DB references without server-side rule validation may expose data." \
    'FirebaseDatabase\.getInstance\(\)|getReference\s*\(' "$FILE"

  run_scan "LOW" "Third-Party SDK" \
    "Analytics / Crash SDK Sending Sensitive Data" \
    "Ensure PII or sensitive data is not passed to analytics/crash reporting SDKs." \
    'Crashlytics\.log\s*\(|FirebaseCrashlytics|Analytics\.logEvent\s*\(' "$FILE"

  # ──────────────────────────────────────────────────────────────────────────
  # 16. OBFUSCATION / ANTI-TAMPER BYPASS HINTS
  # ──────────────────────────────────────────────────────────────────────────
  run_scan "LOW" "Anti-Tamper" \
    "Emulator / Root Detection Check" \
    "Client-side root/emulator detection can be bypassed. Verify it is used as defence-in-depth only." \
    '(?i)(isRooted|isEmulator|detectRoot|RootBeer|checkRoot|isDebuggerConnected)' "$FILE"

  run_scan "LOW" "Anti-Tamper" \
    "Signature Verification in Code" \
    "Client-side signature checks can be bypassed. Do not rely solely on this for security." \
    'getPackageInfo.*GET_SIGNATURES|signatures\[0\]\.hashCode' "$FILE"

done

# =============================================================================
# OUTPUT: JSON
# =============================================================================
log_section "Writing JSON Report"
{
  echo '{'
  echo '  "scan_metadata": {'
  echo "    \"tool\": \"Android Frontend SAST Scanner\","
  echo "    \"standard\": \"OWASP MASTG\","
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
# OUTPUT: HTML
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

cat > "$HTML_FILE" << HTMLHEAD
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8"/>
<meta name="viewport" content="width=device-width,initial-scale=1"/>
<title>Android SAST Report</title>
<style>
  :root{--high:#e53935;--medium:#fb8c00;--low:#43a047;--info:#1e88e5;--bg:#0f1117;--surface:#1a1d27;--surface2:#22263a;--text:#e2e8f0;--muted:#94a3b8;--border:#2d3148;}
  *{box-sizing:border-box;margin:0;padding:0;}
  body{background:var(--bg);color:var(--text);font-family:'Segoe UI',system-ui,sans-serif;font-size:14px;line-height:1.6;}
  a{color:var(--info);text-decoration:none;}
  /* Header */
  .header{background:linear-gradient(135deg,#1a1d27 0%,#0d1b2a 100%);padding:40px 32px 32px;border-bottom:1px solid var(--border);}
  .header h1{font-size:26px;font-weight:700;color:#fff;letter-spacing:.5px;}
  .header p{color:var(--muted);font-size:13px;margin-top:6px;}
  /* Summary cards */
  .summary{display:flex;gap:16px;padding:28px 32px;flex-wrap:wrap;}
  .card{flex:1;min-width:120px;background:var(--surface);border-radius:10px;padding:18px 22px;border:1px solid var(--border);text-align:center;}
  .card .num{font-size:36px;font-weight:800;}
  .card .label{font-size:11px;text-transform:uppercase;letter-spacing:1px;color:var(--muted);margin-top:4px;}
  .card.high .num{color:var(--high);} .card.medium .num{color:var(--medium);}
  .card.low .num{color:var(--low);}   .card.info .num{color:var(--info);}
  .card.total .num{color:#fff;}
  /* Filters */
  .filters{padding:0 32px 18px;display:flex;gap:10px;flex-wrap:wrap;align-items:center;}
  .filter-btn{padding:6px 16px;border-radius:20px;border:1px solid var(--border);background:var(--surface2);color:var(--text);cursor:pointer;font-size:12px;font-weight:600;transition:.15s;}
  .filter-btn:hover,.filter-btn.active{border-color:#5c6bc0;background:#2d3569;}
  .search-box{margin-left:auto;padding:7px 14px;border-radius:8px;border:1px solid var(--border);background:var(--surface2);color:var(--text);font-size:13px;width:260px;}
  .search-box:focus{outline:none;border-color:#5c6bc0;}
  /* Table */
  .table-wrap{padding:0 32px 48px;overflow-x:auto;}
  table{width:100%;border-collapse:collapse;}
  thead th{background:var(--surface2);color:var(--muted);font-size:11px;text-transform:uppercase;letter-spacing:.8px;padding:12px 14px;text-align:left;border-bottom:2px solid var(--border);position:sticky;top:0;}
  tbody tr{border-bottom:1px solid var(--border);transition:.1s;}
  tbody tr:hover{background:var(--surface2);}
  td{padding:11px 14px;vertical-align:top;}
  .badge{display:inline-block;padding:3px 10px;border-radius:12px;font-size:11px;font-weight:700;letter-spacing:.5px;}
  .badge.HIGH{background:#3b1414;color:var(--high);border:1px solid var(--high);}
  .badge.MEDIUM{background:#3b2200;color:var(--medium);border:1px solid var(--medium);}
  .badge.LOW{background:#0a2e12;color:var(--low);border:1px solid var(--low);}
  .badge.INFO{background:#0d1f3c;color:var(--info);border:1px solid var(--info);}
  .cat-tag{display:inline-block;background:var(--surface2);color:var(--muted);border-radius:6px;padding:2px 8px;font-size:11px;border:1px solid var(--border);}
  .file-path{color:#90caf9;font-family:'Courier New',monospace;font-size:12px;}
  .lineno{color:#ffd54f;font-weight:700;font-size:12px;}
  .snippet{background:#0d1117;border:1px solid var(--border);border-radius:5px;padding:6px 10px;font-family:'Courier New',monospace;font-size:12px;color:#c8e6c9;white-space:pre-wrap;word-break:break-all;margin-top:4px;max-width:420px;}
  .desc{color:var(--muted);font-size:12px;max-width:340px;}
  /* Footer */
  .footer{text-align:center;padding:24px;color:var(--muted);font-size:12px;border-top:1px solid var(--border);}
  /* No findings */
  .no-findings{text-align:center;padding:60px;color:var(--muted);}
</style>
</head>
<body>

<div class="header">
  <h1>🔍 Android Frontend SAST Report</h1>
  <p>Standard: OWASP MASTG &nbsp;|&nbsp; Scanned: $(date -u +"%Y-%m-%d %H:%M UTC") &nbsp;|&nbsp; Source: $(html_escape "$SOURCE_DIR") &nbsp;|&nbsp; Files scanned: $TOTAL_FILES</p>
</div>

<div class="summary">
  <div class="card total"><div class="num">$TOTAL_FINDINGS</div><div class="label">Total Findings</div></div>
  <div class="card high"><div class="num">$COUNT_HIGH</div><div class="label">High</div></div>
  <div class="card medium"><div class="num">$COUNT_MEDIUM</div><div class="label">Medium</div></div>
  <div class="card low"><div class="num">$COUNT_LOW</div><div class="label">Low</div></div>
  <div class="card info"><div class="num">$COUNT_INFO</div><div class="label">Info</div></div>
</div>

<div class="filters">
  <button class="filter-btn active" onclick="filterSev('ALL')">All</button>
  <button class="filter-btn" onclick="filterSev('HIGH')">🔴 High</button>
  <button class="filter-btn" onclick="filterSev('MEDIUM')">🟠 Medium</button>
  <button class="filter-btn" onclick="filterSev('LOW')">🟢 Low</button>
  <button class="filter-btn" onclick="filterSev('INFO')">🔵 Info</button>
  <input class="search-box" type="text" id="searchBox" placeholder="Search findings, files, categories…" onkeyup="applySearch()">
</div>

<div class="table-wrap">
HTMLHEAD

if [[ $TOTAL_FINDINGS -eq 0 ]]; then
  echo '<div class="no-findings">✅ No findings detected.</div>' >> "$HTML_FILE"
else
  cat >> "$HTML_FILE" << 'TBHEAD'
<table id="findingsTable">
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
TBHEAD

  IDX=0
  for entry in "${FINDINGS[@]}"; do
    IDX=$((IDX+1))
    IFS='|' read -r sev cat name rel lineno snippet desc <<< "$entry"
    h_cat=$(html_escape "$cat")
    h_name=$(html_escape "$name")
    h_rel=$(html_escape "$rel")
    h_snip=$(html_escape "$snippet")
    h_desc=$(html_escape "$desc")
    cat >> "$HTML_FILE" << TROW
<tr data-sev="$sev">
  <td>$IDX</td>
  <td><span class="badge $sev">$sev</span></td>
  <td><span class="cat-tag">$h_cat</span></td>
  <td><strong>$h_name</strong></td>
  <td><span class="file-path">$h_rel</span></td>
  <td><span class="lineno">$lineno</span></td>
  <td><div class="snippet">$h_snip</div></td>
  <td><span class="desc">$h_desc</span></td>
</tr>
TROW
  done

  echo '</tbody></table>' >> "$HTML_FILE"
fi

cat >> "$HTML_FILE" << 'HTMLFOOT'
</div>

<div class="footer">
  Generated by Android Frontend SAST Scanner &nbsp;·&nbsp; OWASP MASTG Aligned &nbsp;·&nbsp;
  <a href="findings.json" target="_blank">Download JSON</a>
</div>

<script>
function filterSev(sev){
  document.querySelectorAll('.filter-btn').forEach(b=>b.classList.remove('active'));
  event.target.classList.add('active');
  document.querySelectorAll('#findingsTable tbody tr').forEach(row=>{
    row.style.display=(sev==='ALL'||row.dataset.sev===sev)?'':'none';
  });
  applySearch();
}
function applySearch(){
  const q=document.getElementById('searchBox').value.toLowerCase();
  if(!q)return;
  document.querySelectorAll('#findingsTable tbody tr').forEach(row=>{
    if(row.style.display==='none')return;
    row.style.display=row.textContent.toLowerCase().includes(q)?'':'none';
  });
}
</script>
</body>
</html>
HTMLFOOT

log_ok "HTML written → $HTML_FILE"

# =============================================================================
# FINAL SUMMARY
# =============================================================================
echo ""
echo -e "${BOLD}${CYAN}════════════════════ SCAN COMPLETE ════════════════════${RESET}"
printf "  %-22s %s\n" "Files Scanned:"    "${BOLD}$TOTAL_FILES${RESET}"
printf "  %-22s %s\n" "Total Findings:"   "${BOLD}$TOTAL_FINDINGS${RESET}"
printf "  %-22s ${RED}%s${RESET}\n"    "High:"            "$COUNT_HIGH"
printf "  %-22s ${YELLOW}%s${RESET}\n" "Medium:"          "$COUNT_MEDIUM"
printf "  %-22s ${GREEN}%s${RESET}\n"  "Low:"             "$COUNT_LOW"
printf "  %-22s ${BLUE}%s${RESET}\n"   "Info:"            "$COUNT_INFO"
echo ""
printf "  %-22s %s\n" "JSON Report:"  "$JSON_FILE"
printf "  %-22s %s\n" "HTML Report:"  "$HTML_FILE"
echo -e "${BOLD}${CYAN}═══════════════════════════════════════════════════════${RESET}"
echo ""
