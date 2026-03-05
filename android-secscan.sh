#!/usr/bin/env bash
# =============================================================================
#  android-secscan.sh  —  Android Frontend Source Code Security Analyzer
#  OWASP MASTG Aligned  |  Kotlin / Java / XML / Gradle
#
#  Usage:
#    chmod +x android-secscan.sh
#    ./android-secscan.sh /path/to/android/project
#    ./android-secscan.sh /path/to/android/project /path/to/output/dir
#
#  Scanned:  *.kt  *.kts  *.java  *.xml  *.gradle  *.gradle.kts
#  Excluded: build/ .gradle/ .idea/ .git/ intermediates/ generated/
#
#  Output:
#    <outdir>/Android_SecScan_<timestamp>.html
#    <outdir>/Android_SecScan_<timestamp>.json
# =============================================================================
set -uo pipefail

# ---------------------------------------------------------------------------
# ARGUMENTS
# ---------------------------------------------------------------------------
if [[ $# -lt 1 ]]; then
    echo "Usage: $0 <target_directory> [output_directory]"
    exit 1
fi
TARGET="${1%/}"
OUTDIR="${2:-$(pwd)}"
TS=$(date '+%Y-%m-%d %H:%M:%S')
SAFE_TS=$(date '+%Y%m%d_%H%M%S')
HTML_OUT="${OUTDIR}/Android_SecScan_${SAFE_TS}.html"
JSON_OUT="${OUTDIR}/Android_SecScan_${SAFE_TS}.json"

[[ ! -d "$TARGET" ]] && { echo "ERROR: Target not found: $TARGET"; exit 1; }
mkdir -p "$OUTDIR"

# ---------------------------------------------------------------------------
# COLORS
# ---------------------------------------------------------------------------
RED='\033[0;31m'; YELLOW='\033[1;33m'; CYAN='\033[0;36m'
GREEN='\033[0;32m'; GRAY='\033[0;37m'; BOLD='\033[1m'; NC='\033[0m'

# ---------------------------------------------------------------------------
# EXCLUDED DIRECTORIES
# ---------------------------------------------------------------------------
EXCL='build|\.gradle|\.idea|\.git|node_modules|intermediates|generated|\.cxx|ExternalBuild|lint'

# ---------------------------------------------------------------------------
# TEMP FILES
# ---------------------------------------------------------------------------
TMP_RULES=$(mktemp /tmp/android_rules.XXXXXX)
TMP_MATCHES=$(mktemp /tmp/android_matches.XXXXXX)
TMP_GREP_OUT=$(mktemp /tmp/android_grep.XXXXXX)
TMP_PY_PROC=$(mktemp /tmp/android_proc.XXXXXX.py)
trap 'rm -f "$TMP_RULES" "$TMP_MATCHES" "$TMP_GREP_OUT" "$TMP_PY_PROC"' EXIT

# Write the Python rule processor to a temp file
cat > "$TMP_PY_PROC" << 'PYPROCEOF'
import sys, re

rule_id  = sys.argv[1]
sev      = sys.argv[2]
cat      = sys.argv[3]
name     = sys.argv[4]
conf     = sys.argv[5]
desc     = sys.argv[6]
neg_pat  = sys.argv[7]
skip_cmt = sys.argv[8]
out_file = sys.argv[9]
grep_file= sys.argv[10]

file_cache = {}

def get_lines(path):
    if path in file_cache:
        return file_cache[path]
    try:
        with open(path, errors='replace') as f:
            lines = f.readlines()
        file_cache[path] = lines
        return lines
    except Exception:
        file_cache[path] = []
        return []

neg_re = re.compile(neg_pat, re.IGNORECASE) if neg_pat.strip() else None
comment_re = re.compile(r'^\s*(/\*|\*|//)')

emitted = 0
seen = set()

with open(grep_file) as gf:
    for match_line in gf:
        match_line = match_line.strip()
        if not match_line:
            continue
        parts = match_line.split(':', 2)
        if len(parts) < 3:
            continue
        fpath, linenum_str, code = parts[0], parts[1], parts[2]
        try:
            linenum = int(linenum_str)
        except ValueError:
            continue
        key = (fpath, linenum)
        if key in seen:
            continue
        seen.add(key)
        if skip_cmt == '1' and comment_re.match(code):
            continue
        if neg_re:
            all_lines = get_lines(fpath)
            start = max(0, linenum - 13)
            end   = min(len(all_lines), linenum + 12)
            ctx   = ''.join(all_lines[start:end])
            if neg_re.search(ctx):
                continue
        def js(s):
            return s.replace('\\', '\\\\').replace('"', '\\"') \
                    .replace('\n', '\\n').replace('\t', '\\t').replace('\r', '')
        code_clean = js(code.strip()[:200])
        desc_clean = js(desc)
        name_clean = js(name)
        path_clean = js(fpath)
        cat_clean  = js(cat)
        with open(out_file, 'a') as out:
            out.write(
                f'{"{"}"id":"{rule_id}","severity":"{sev}","category":"{cat_clean}",'
                f'"name":"{name_clean}","confidence":"{conf}",'
                f'"file":"{path_clean}","line":{linenum},'
                f'"code_line":"{code_clean}","description":"{desc_clean}"{"}"}
'
            )
        emitted += 1

print(emitted)
PYPROCEOF

# ---------------------------------------------------------------------------
# RULE REGISTRY
# Format written to TMP_RULES (tab-separated):
#   ID <TAB> SEVERITY <TAB> CATEGORY <TAB> NAME <TAB> CONFIDENCE <TAB>
#   DESCRIPTION <TAB> PATTERN <TAB> NEG_PATTERN <TAB> SKIP_COMMENTS <TAB> FILETYPES
# ---------------------------------------------------------------------------
R() {
    printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' \
        "$1" "$2" "$3" "$4" "$5" "$6" "$7" "${8:-}" "${9:-1}" "${10:-code}" \
        >> "$TMP_RULES"
}

# =============================================================================
#  RULE DEFINITIONS
#  Arg order: ID SEV CATEGORY NAME CONFIDENCE DESCRIPTION PATTERN NEG SKIP_CMT FILETYPES
#  FILETYPES: code | xml | gradle | all
# =============================================================================

# ---- HARDCODED SECRETS -------------------------------------------------------
R "HC001" "CRITICAL" "Hardcoded Secrets" \
  "Hardcoded API Key or Token" "High" \
  "API key or auth token assigned a literal string. Store in Android Keystore or retrieve from a secure backend — never in source code." \
  '(?i)(api[_-]?key|apikey|api[_-]?secret|access[_-]?token|auth[_-]?token|bearer[_-]?token|client[_-]?secret)\s*[=:]\s*["'"'"'][A-Za-z0-9\-_.+/]{10,}["'"'"']' \
  'BuildConfig\.|getString\(R\.|resources\.getString' "1" "code"

R "HC002" "CRITICAL" "Hardcoded Secrets" \
  "Hardcoded Password or Credential" "High" \
  "Variable name implies a password or credential assigned a non-empty literal. Use the Android Keystore or environment-injected secrets." \
  '(?i)\b(password|passwd|pwd|db[_-]?pass|db[_-]?password)\s*[=:]\s*["'"'"'][^"'"'"'\s]{4,}["'"'"']' \
  'BuildConfig\.|getString\(R\.|R\.string\.|test|mock|sample|placeholder|dummy|example' "1" "code"

R "HC003" "CRITICAL" "Hardcoded Secrets" \
  "Hardcoded JWT Signing Secret" "High" \
  "JWT signing secret or HMAC key hardcoded. Compromise exposes every token issued by the app." \
  '(?i)(jwt[_-]?secret|jwt[_-]?key|signing[_-]?key|token[_-]?secret|hmac[_-]?key)\s*[=:]\s*["'"'"'][^"'"'"'\s]{8,}["'"'"']' \
  '' "1" "code"

R "HC004" "CRITICAL" "Hardcoded Secrets" \
  "AWS Access Key ID Detected" "High" \
  "AWS Access Key ID (AKIA…) in source code. Exposure allows unauthorized cloud resource access." \
  'AKIA[0-9A-Z]{16}' '' "0" "code"

R "HC005" "CRITICAL" "Hardcoded Secrets" \
  "Stripe or Payment Processor Live Key" "High" \
  "Stripe live secret/publishable key found. Payment keys must be server-side only — never embedded in an APK." \
  '(sk_live_|pk_live_)[0-9A-Za-z]{20,}' '' "0" "code"

R "HC006" "HIGH" "Hardcoded Secrets" \
  "Hardcoded Encryption Key Material" "High" \
  "Encryption key constructed from a hardcoded string literal. Keys must be generated randomly and stored in the Android Keystore." \
  '(?i)SecretKeySpec\s*\(\s*["'"'"'][^"'"'"']{8,}["'"'"']\.toByteArray\(\)' \
  '' "1" "code"

R "HC007" "CRITICAL" "Hardcoded Secrets" \
  "Hardcoded Keystore Password in Gradle Build File" "High" \
  "Keystore or key password hardcoded in a Gradle build file. Repository access = ability to sign releases with the production key." \
  '(?i)(storePassword|keyPassword)\s*[=:]\s*["'"'"'][^"'"'"'\s]{3,}["'"'"']' \
  'System\.getenv\|properties\[' "1" "gradle"

R "HC008" "HIGH" "Hardcoded Secrets" \
  "Firebase / GCP API Key Literal" "High" \
  "Firebase server key or GCP API key literal. Should be injected at build time via google-services.json, not hardcoded." \
  'AIza[0-9A-Za-z\-_]{35}' '' "0" "code"

R "HC009" "CRITICAL" "Hardcoded Secrets" \
  "PEM Private Key Block in Source" "High" \
  "PEM private key block found in source. Private keys must never reside in APK assets or source files." \
  '-----BEGIN (RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----' '' "0" "code"

# ---- WEAK CRYPTOGRAPHY -------------------------------------------------------
R "CR001" "HIGH" "Weak Cryptography" \
  "MD5 Hash Algorithm Used" "High" \
  "MD5 is cryptographically broken (collision attacks). Use SHA-256 for integrity; bcrypt/PBKDF2/Argon2 for passwords." \
  '(?i)MessageDigest\.getInstance\s*\(\s*["'"'"']MD5["'"'"']' '' "1" "code"

R "CR002" "HIGH" "Weak Cryptography" \
  "SHA-1 Hash Algorithm Used" "High" \
  "SHA-1 is deprecated by NIST SP 800-131A. Migrate to SHA-256 or stronger for all security uses." \
  '(?i)MessageDigest\.getInstance\s*\(\s*["'"'"']SHA-?1["'"'"']' '' "1" "code"

R "CR003" "HIGH" "Weak Cryptography" \
  "DES or RC4 Cipher Used" "High" \
  "DES (56-bit, broken) and RC4 are insecure. 3DES is deprecated (NIST 2023). Use AES-256-GCM." \
  '(?i)Cipher\.getInstance\s*\(\s*["'"'"'](DES|DESede|3DES|RC2|RC4|ARCFOUR)[/"'"'"'/]' '' "1" "code"

R "CR004" "HIGH" "Weak Cryptography" \
  "AES ECB Mode — Deterministic Cipher" "High" \
  "AES/ECB encrypts identical plaintext blocks identically, leaking patterns. Use AES/GCM/NoPadding or AES/CBC with a random IV." \
  '(?i)Cipher\.getInstance\s*\(\s*["'"'"']AES\s*/\s*ECB' '' "1" "code"

R "CR005" "HIGH" "Weak Cryptography" \
  "Hardcoded Static IV for Symmetric Cipher" "High" \
  "IvParameterSpec instantiated with a zero or hardcoded byte array. IV must be randomly generated per encryption operation." \
  'IvParameterSpec\s*\(\s*(ByteArray\s*\(\s*[0-9]+\s*\)|byteArrayOf\s*\(0|new\s+byte\s*\[\s*[0-9]+\s*\]\s*\))' \
  'SecureRandom' "1" "code"

R "CR006" "HIGH" "Weak Cryptography" \
  "Non-Cryptographic PRNG (java.util.Random)" "High" \
  "java.util.Random is not a CSPRNG. Use java.security.SecureRandom for tokens, keys, PINs, OTPs and nonces." \
  '(?i)(java\.util\.Random|new\s+Random\s*\(\s*\))' \
  'test|mock|seed\s*=\|shuffle\|Collections\.shuffle\|SecureRandom' "1" "code"

R "CR007" "HIGH" "Weak Cryptography" \
  "RSA Key Size Below 2048 Bits" "High" \
  "RSA-512 and RSA-1024 are factored by nation-state actors. Use RSA-2048 minimum (prefer RSA-4096 or EC)." \
  '(?i)(KeyPairGenerator|RSAKeyGenParameterSpec)[\s\S]{0,60}(512|1024)\s*[,)]' '' "1" "code"

R "CR008" "MEDIUM" "Weak Cryptography" \
  "Base64 Misused as Encryption" "High" \
  "Base64 is encoding, not encryption — it provides zero confidentiality. Encrypt data with AES before encoding." \
  '(?i)Base64\.(encode|encodeToString)\s*[\s\S]{0,60}(secret|password|key|token|credential)' \
  'encrypt|cipher|aes|keystore' "1" "code"

# ---- SSL / TLS / CERTIFICATES ------------------------------------------------
R "TLS001" "CRITICAL" "Network Security" \
  "TrustManager That Accepts All Certificates" "High" \
  "Custom X509TrustManager with empty or no-op checkServerTrusted() accepts any certificate, enabling trivial MITM. Use the system trust store or OkHttp CertificatePinner." \
  '(?i)(override\s+fun|public\s+void)\s+checkServerTrusted\s*\(' \
  'throw\s*\(.*[Cc]ertificate|throw\s+new\s+Certificate|CertPathValidator\|super\.' "1" "code"

R "TLS002" "CRITICAL" "Network Security" \
  "HostnameVerifier Always Returns True" "High" \
  "HostnameVerifier that unconditionally returns true disables hostname verification, making MITM trivially possible." \
  '(?i)(hostnameVerifier\s*=\s*\{[^}]*->\s*true\s*\}|HostnameVerifier\s*\{[^}]*return\s+true)' \
  '' "1" "code"

R "TLS003" "HIGH" "Network Security" \
  "Cleartext HTTP Endpoint Hardcoded" "High" \
  "Non-HTTPS (http://) URL hardcoded in source. All production traffic must use HTTPS. Restrict http:// to debug builds only." \
  'http://(?!localhost|127\.0\.0\.1|10\.\d|192\.168\.\d)[A-Za-z0-9.\-]{4,}' \
  'BuildConfig\.DEBUG\|isDebug\|debugOnly\|//\s*test\|//\s*dev\|@Test' "1" "code"

R "TLS004" "HIGH" "Network Security" \
  "Network Security Config Permits Cleartext Traffic" "High" \
  "cleartextTrafficPermitted=\"true\" in network_security_config.xml enables plaintext HTTP. Remove or restrict to debug-overrides." \
  'cleartextTrafficPermitted\s*=\s*["'"'"']true["'"'"']' \
  'debug-overrides' "0" "xml"

R "TLS005" "HIGH" "Network Security" \
  "User-Installed CA Trusted in Network Config" "High" \
  "<certificates src=\"user\"> in base-config trusts user-installed CAs, enabling MITM by anyone who can install a CA. Restrict to debug-overrides." \
  '<certificates\s[^>]*src\s*=\s*["'"'"']user["'"'"']' \
  'debug-overrides' "0" "xml"

R "TLS006" "CRITICAL" "Network Security" \
  "WebView SSL Error Handler Proceeds on Error" "High" \
  "onReceivedSslError that calls handler.proceed() accepts any TLS error (expired, self-signed, wrong host), enabling MITM. Call handler.cancel() and inform the user." \
  'handler\s*\.\s*proceed\s*\(\s*\)' \
  'handler\s*\.\s*cancel' "1" "code"

# ---- INSECURE DATA STORAGE ---------------------------------------------------
R "DS001" "HIGH" "Insecure Data Storage" \
  "Sensitive Key Stored in SharedPreferences Unencrypted" "High" \
  "Password, token, credit-card or sensitive PII key written to SharedPreferences without EncryptedSharedPreferences. Data is plaintext XML, readable on rooted devices." \
  '(?i)(putString|putInt|putLong)\s*\(\s*["'"'"'][^"'"'"']*(password|passwd|auth[_-]?token|secret|pin|credit[_-]?card|cvv|private[_-]?key)[^"'"'"']*["'"'"']' \
  'EncryptedSharedPreferences\|MasterKey\|master_key' "1" "code"

R "DS002" "HIGH" "Insecure Data Storage" \
  "Sensitive Data Written to External Storage" "High" \
  "File written to /sdcard/ or EXTERNAL_STORAGE. External storage is world-readable and accessible to other apps on unrooted devices." \
  '(?i)(FileOutputStream|File\s*\(|writeText|PrintWriter)\s*[\s\S]{0,80}(/sdcard/|EXTERNAL_STORAGE|getExternalStorage|getExternalFilesDir)' \
  '' "1" "code"

R "DS003" "CRITICAL" "Insecure Data Storage" \
  "World-Readable or World-Writable File Mode" "High" \
  "MODE_WORLD_READABLE or MODE_WORLD_WRITABLE makes app files accessible to any installed application." \
  'MODE_WORLD_(READABLE|WRITABLE)' '' "1" "code"

R "DS004" "CRITICAL" "Insecure Data Storage" \
  "SQL Injection in SQLite rawQuery / execSQL" "High" \
  "SQLite query built by string concatenation or string interpolation with a variable. Use rawQuery with a selectionArgs array or Room with parameterised queries." \
  '(?i)(rawQuery|execSQL)\s*\(\s*["'"'"'][^"'"'"']*(SELECT|INSERT|UPDATE|DELETE)["'"'"']\s*\+|(rawQuery|execSQL)\s*\(\s*["'"'"'].*["'"'"']\s*\+' \
  'selectionArgs\|\?' "1" "code"

R "DS005" "MEDIUM" "Insecure Data Storage" \
  "SQLite Database Without Encryption (No SQLCipher)" "Medium" \
  "SQLiteOpenHelper or Room used without SQLCipher or equivalent encryption. Sensitive DB data is readable on rooted devices." \
  '(?i)(extends\s+SQLiteOpenHelper|SQLiteDatabase\.openOrCreate|Room\.databaseBuilder)' \
  'SQLCipher\|net\.zetetic\|SupportFactory\|passphrase\|EncryptedDatabase' "1" "code"

R "DS006" "MEDIUM" "Insecure Data Storage" \
  "Sensitive Data Placed in System Clipboard" "Medium" \
  "Password, token or card number placed in the clipboard is accessible to other apps and persists in clipboard history." \
  '(?i)(ClipData\.newPlainText|setPrimaryClip)\s*[\s\S]{0,120}(password|token|secret|card|cvv|key)' \
  '' "1" "code"

R "DS007" "MEDIUM" "Insecure Data Storage" \
  "Java Object Serialized to Untrusted Path" "Medium" \
  "ObjectOutputStream writes serialized Java objects. Objects stored on shared storage paths can be tampered with, enabling deserialization attacks when read back." \
  'ObjectOutputStream\s*\(\s*new\s+FileOutputStream' '' "1" "code"

# ---- LOGGING SENSITIVE DATA --------------------------------------------------
R "LOG001" "HIGH" "Sensitive Data in Logs" \
  "Password or Credential in Logcat Statement" "High" \
  "Log statement references a password or credential variable. Logcat is accessible via ADB on USB-debug-enabled devices." \
  '(?i)Log\s*\.\s*[deviwef]\s*\([^)]*\b(password|passwd|credential|private[_-]?key)\b' \
  '//.*Log\.' "1" "code"

R "LOG002" "HIGH" "Sensitive Data in Logs" \
  "Auth Token or API Key in Logcat Statement" "High" \
  "Log statement includes a token or API key value. Tokens logged to Logcat can be harvested to impersonate users." \
  '(?i)Log\s*\.\s*[deviwef]\s*\([^)]*\b(token|api[_-]?key|apiKey|access[_-]?token|session[_-]?id)\b' \
  '//.*Log\.' "1" "code"

R "LOG003" "HIGH" "Sensitive Data in Logs" \
  "Payment or PII Data in Logcat Statement" "High" \
  "Log statement references a credit card, CVV or SSN variable. Payment data must never appear in application logs." \
  '(?i)Log\s*\.\s*[deviwef]\s*\([^)]*\b(credit[_-]?card|card[_-]?number|cvv|ssn)\b' \
  '//.*Log\.' "1" "code"

R "LOG004" "LOW" "Sensitive Data in Logs" \
  "Debug-Level Log Statements in Production Code" "Medium" \
  "Log.d() or Log.v() left in production code may leak internal state. Strip via ProGuard/R8 or guard with BuildConfig.DEBUG." \
  '(?i)\bLog\s*\.\s*(d|v)\s*\(' \
  'BuildConfig\.DEBUG\|if\s*\(.*[Dd]ebug\|Timber\.' "1" "code"

# ---- WEBVIEW SECURITY --------------------------------------------------------
R "WV001" "HIGH" "WebView Security" \
  "JavaScript Enabled in WebView" "High" \
  "setJavaScriptEnabled(true) exposes the app to XSS if untrusted content is loaded. Enable only when necessary and validate all loaded URLs." \
  '(?i)(javaScriptEnabled\s*=\s*true|setJavaScriptEnabled\s*\(\s*true\s*\))' '' "1" "code"

R "WV002" "HIGH" "WebView Security" \
  "File Access Enabled in WebView" "High" \
  "allowFileAccess=true or allowFileAccessFromFileURLs=true allows JS to read local files, enabling sensitive data exfiltration." \
  '(?i)(allowFileAccess|allowFileAccessFromFileURLs|allowUniversalAccessFromFileURLs)\s*=\s*true' '' "1" "code"

R "WV003" "MEDIUM" "WebView Security" \
  "WebView SavePassword Enabled" "High" \
  "setSavePassword(true) stores credentials in the WebView database. Deprecated in API 18 — set to false." \
  '(?i)(savePassword\s*=\s*true|setSavePassword\s*\(\s*true\s*\))' '' "1" "code"

R "WV004" "HIGH" "WebView Security" \
  "addJavascriptInterface Bridges Java to WebView" "High" \
  "addJavascriptInterface() exposes Java objects to JavaScript. If the page is attacker-controlled, this is RCE." \
  '(?i)addJavascriptInterface\s*\(' '' "1" "code"

R "WV005" "HIGH" "WebView Security" \
  "WebView Loads URL from Unvalidated Intent Data" "High" \
  "WebView.loadUrl() called with a variable sourced from an Intent or Uri without scheme/host allowlist validation." \
  '(?i)(webView|wv|mWebView)\s*\.\s*(loadUrl|loadData)\s*\([^)"'"'"']*\b(intent|uri|url|link|target|data)\b' \
  'startsWith\s*\(\s*["'"'"']https\|isValid\|allowedHosts\|whitelist' "1" "code"

# ---- INTENT / IPC SECURITY ---------------------------------------------------
R "IPC001" "HIGH" "Intent and IPC Security" \
  "Deep Link Intent Data Used Without URI Validation" "High" \
  "intent.data or uri.getQueryParameter used without validating scheme or host. Malicious apps can craft deep links to attacker-controlled hosts." \
  '(?i)(intent\.data|getIntent\(\)\.data|uri\.getQueryParameter|uri\.getPath|getQueryParameter)\b' \
  'scheme\s*==\|host\s*==\|startsWith\s*\(\s*["'"'"']\|allowedSchemes\|validateUri' "1" "code"

R "IPC002" "MEDIUM" "Intent and IPC Security" \
  "PendingIntent Created with FLAG_MUTABLE" "Medium" \
  "FLAG_MUTABLE allows other apps to fill in or change the wrapped Intent. Use FLAG_IMMUTABLE unless mutability is specifically required." \
  'PendingIntent\.[A-Za-z]+\s*\([^)]+FLAG_MUTABLE' '' "1" "code"

R "IPC003" "HIGH" "Intent and IPC Security" \
  "Exported Component Without android:permission in Manifest" "High" \
  "android:exported=\"true\" without android:permission leaves the component accessible to any installed application." \
  '(?i)(activity|receiver|service|provider)[^>]*android:exported\s*=\s*["'"'"']true["'"'"'][^/>]*>' \
  'android:permission' "0" "xml"

# ---- ANDROID MANIFEST --------------------------------------------------------
R "MANI001" "CRITICAL" "Android Manifest" \
  "Application Debuggable Set to True" "High" \
  "android:debuggable=\"true\" must never ship in production. It allows ADB attachment, heap dumps and debugger injection." \
  'android:debuggable\s*=\s*["'"'"']true["'"'"']' '' "0" "xml"

R "MANI002" "MEDIUM" "Android Manifest" \
  "Application Backup Enabled (allowBackup=true)" "Medium" \
  "android:allowBackup=\"true\" allows ADB backup extraction of databases and SharedPreferences. Set false or configure fullBackupContent rules." \
  'android:allowBackup\s*=\s*["'"'"']true["'"'"']' '' "0" "xml"

R "MANI003" "MEDIUM" "Android Manifest" \
  "Custom Deep-Link Scheme Without App Link Verification" "Medium" \
  "Non-http(s) URI scheme in an intent filter cannot use Android App Links verification. Any app may intercept these intents. Prefer https with autoVerify=true." \
  '<data\s[^>]*android:scheme\s*=\s*["'"'"'](?!https?)[a-zA-Z][a-zA-Z0-9+.-]*["'"'"']' \
  'autoVerify\s*=\s*["'"'"']true["'"'"']' "0" "xml"

R "MANI004" "MEDIUM" "Android Manifest" \
  "Sensitive Permission: READ_CALL_LOG / RECORD_AUDIO / READ_CONTACTS" "Medium" \
  "High-risk permissions (READ_CALL_LOG, RECORD_AUDIO, READ_SMS, READ_CONTACTS) declared. Confirm each is necessary for core functionality." \
  '(READ_CALL_LOG|PROCESS_OUTGOING_CALLS|SEND_SMS|READ_SMS|RECEIVE_SMS|READ_CONTACTS|RECORD_AUDIO)\b' \
  '' "0" "xml"

# ---- BUILD CONFIGURATION -----------------------------------------------------
R "BUILD001" "HIGH" "Build Configuration" \
  "ProGuard/R8 Obfuscation Disabled for Release" "High" \
  "isMinifyEnabled=false in the release build type disables obfuscation, making the APK significantly easier to reverse engineer." \
  '(?i)(isMinifyEnabled|minifyEnabled)\s*[=:]\s*(false|False)' \
  'debug\s*\{|^[^{]*debug' "1" "gradle"

R "BUILD002" "HIGH" "Build Configuration" \
  "Release Build Signed with Debug Keystore" "High" \
  "Release build uses the debug signing config. Apps signed with the debug keystore can be trivially re-signed by an attacker." \
  '(?i)(signingConfig|signing_config)\s*[=:\s]+signingConfigs\.(debug|getByName\s*\(\s*["'"'"']debug["'"'"'])' \
  '' "1" "gradle"

R "BUILD003" "CRITICAL" "Build Configuration" \
  "Keystore Password Hardcoded in Gradle" "High" \
  "storePassword or keyPassword assigned a string literal in build.gradle. Use environment variables or a properties file excluded from version control." \
  '(?i)(storePassword|keyPassword)\s*[=:]\s*["'"'"'][^"'"'"'\s]{3,}["'"'"']' \
  'System\.getenv\|properties\[' "1" "gradle"

# ---- DANGEROUS FUNCTIONS -----------------------------------------------------
R "DFUNC001" "CRITICAL" "Dangerous Functions" \
  "Runtime.exec() — OS Command Execution" "High" \
  "Runtime.getRuntime().exec() executes OS commands. Android apps should never call arbitrary shell commands; with user-supplied input this is RCE." \
  '(?i)Runtime\s*\.\s*getRuntime\s*\(\s*\)\s*\.\s*exec\s*\(' '' "1" "code"

R "DFUNC002" "HIGH" "Dangerous Functions" \
  "Dynamic Code Loading (DexClassLoader)" "High" \
  "DexClassLoader loads code from external paths at runtime. Untrusted DEX files can introduce malicious logic." \
  '(?i)(DexClassLoader|InMemoryDexClassLoader|PathClassLoader)\s*\(' '' "1" "code"

R "DFUNC003" "MEDIUM" "Dangerous Functions" \
  "Reflection setAccessible(true) in Application Code" "Medium" \
  "setAccessible(true) bypasses Java access controls. Should not appear in production application logic." \
  '(?i)setAccessible\s*\(\s*true\s*\)' '' "1" "code"

# ---- DEBUG CODE --------------------------------------------------------------
R "DBG001" "MEDIUM" "Debug Code" \
  "Hardcoded Debug Flag Set to True" "High" \
  "Debug flag (DEBUG_MODE, IS_DEBUG, BYPASS_SSL, SKIP_AUTH) set to true in source. Debug flags left in production may disable security checks." \
  '(?i)\b(DEBUG_MODE|debugMode|IS_DEBUG|ENABLE_DEBUG|SKIP_AUTH|BYPASS_SSL|BYPASS_AUTH)\s*[=:]\s*(true|True|1)\b' \
  'BuildConfig\.DEBUG' "1" "code"

R "DBG002" "MEDIUM" "Debug Code" \
  "Security-Sensitive TODO or FIXME Comment" "Medium" \
  "Comment flags an incomplete or bypassed security implementation that may have been skipped." \
  '(?i)//\s*(TODO|FIXME|HACK|WORKAROUND)\s*:?\s*.*(auth|secur|crypt|ssl|tls|cert|password|token|bypass|vuln)' \
  '' "0" "code"

R "DBG003" "LOW" "Debug Code" \
  "StrictMode Left Active Without Debug Guard" "Low" \
  "StrictMode.setThreadPolicy/setVmPolicy should only run in debug builds. Wrap with if(BuildConfig.DEBUG)." \
  '(?i)StrictMode\.(setThreadPolicy|setVmPolicy|enableDefaults)' \
  'BuildConfig\.DEBUG\|if\s*\(.*[Dd]ebug' "1" "code"

# =============================================================================
RC=$(wc -l < "$TMP_RULES")

# ---------------------------------------------------------------------------
# COLLECT FILES
# ---------------------------------------------------------------------------
mapfile -t KT_FILES < <(find "$TARGET" -type f \( -name "*.kt" -o -name "*.kts" \) \
    | grep -vE "/($EXCL)/" | sort)
mapfile -t JAVA_FILES < <(find "$TARGET" -type f -name "*.java" \
    | grep -vE "/($EXCL)/" | sort)
mapfile -t XML_FILES < <(find "$TARGET" -type f -name "*.xml" \
    | grep -vE "/($EXCL)/" | sort)
mapfile -t GRADLE_FILES < <(find "$TARGET" -type f \( -name "*.gradle" -o -name "*.gradle.kts" \) \
    | grep -vE "/($EXCL)/" | sort)

FILES_KT="${#KT_FILES[@]}"
FILES_JAVA="${#JAVA_FILES[@]}"
FILES_XML="${#XML_FILES[@]}"
FILES_GRADLE="${#GRADLE_FILES[@]}"
TOTAL_FILES=$(( FILES_KT + FILES_JAVA + FILES_XML + FILES_GRADLE ))

# ---------------------------------------------------------------------------
# BANNER
# ---------------------------------------------------------------------------
echo ""
echo -e "${BOLD}${CYAN}╔══════════════════════════════════════════════════════════════╗${NC}"
echo -e "${BOLD}${CYAN}║   ANDROID FRONTEND SOURCE CODE SECURITY SCANNER              ║${NC}"
echo -e "${BOLD}${CYAN}║   OWASP MASTG Aligned  |  Kotlin / Java / XML / Gradle       ║${NC}"
echo -e "${BOLD}${CYAN}╚══════════════════════════════════════════════════════════════╝${NC}"
echo ""
echo -e "${YELLOW}  Target  : ${TARGET}${NC}"
echo -e "${YELLOW}  Output  : ${OUTDIR}${NC}"
echo -e "${YELLOW}  Started : ${TS}${NC}"
echo -e "${YELLOW}  Rules   : ${RC} detection rules across 11 categories${NC}"
echo ""
echo -e "${GREEN}[COLLECT] Gathering source files...${NC}"
echo -e "${GRAY}         Kotlin/KTS : ${FILES_KT} files${NC}"
echo -e "${GRAY}         Java       : ${FILES_JAVA} files${NC}"
echo -e "${GRAY}         XML        : ${FILES_XML} files${NC}"
echo -e "${GRAY}         Gradle     : ${FILES_GRADLE} files${NC}"
echo -e "${GRAY}         Total      : ${TOTAL_FILES} files${NC}"
echo ""

# ---------------------------------------------------------------------------
# SCANNING — grep per rule, context-check in Python, all findings → TMP_MATCHES
# ---------------------------------------------------------------------------
echo -e "${GREEN}[SCAN] Starting analysis...${NC}"
echo ""

# Build grep file sets
KT_JAVA_ARGS=()
[[ "${#KT_FILES[@]}" -gt 0 ]]   && KT_JAVA_ARGS+=("${KT_FILES[@]}")
[[ "${#JAVA_FILES[@]}" -gt 0 ]] && KT_JAVA_ARGS+=("${JAVA_FILES[@]}")
XML_ARGS=("${XML_FILES[@]}")
GRADLE_ARGS=("${GRADLE_FILES[@]}")

RULE_NUM=0
while IFS=$'\t' read -r id sev cat name conf desc pat neg skip_cmt ftype; do
    RULE_NUM=$(( RULE_NUM + 1 ))
    # Progress indicator
    printf "  ${CYAN}[%2d/%d]${NC} %-12s  %-48s" \
        "$RULE_NUM" "$RC" "[$id]" "${name:0:48}"

    # Select target files by type
    declare -a SCAN_FILES=()
    case "$ftype" in
        code)   [[ "${#KT_JAVA_ARGS[@]}" -gt 0 ]] && SCAN_FILES=("${KT_JAVA_ARGS[@]}") ;;
        xml)    [[ "${#XML_ARGS[@]}" -gt 0 ]]     && SCAN_FILES=("${XML_ARGS[@]}") ;;
        gradle) [[ "${#GRADLE_ARGS[@]}" -gt 0 ]]  && SCAN_FILES=("${GRADLE_ARGS[@]}") ;;
        all)
            [[ "${#KT_JAVA_ARGS[@]}" -gt 0 ]] && SCAN_FILES+=("${KT_JAVA_ARGS[@]}")
            [[ "${#XML_ARGS[@]}" -gt 0 ]]     && SCAN_FILES+=("${XML_ARGS[@]}")
            [[ "${#GRADLE_ARGS[@]}" -gt 0 ]]  && SCAN_FILES+=("${GRADLE_ARGS[@]}")
            ;;
    esac

    if [[ "${#SCAN_FILES[@]}" -eq 0 ]]; then
        echo -e "  ${GRAY}(no files)${NC}"
        continue
    fi

    # Run grep — output: filepath:linenum:code
    GREP_OUT=$(grep -nP "$pat" "${SCAN_FILES[@]}" 2>/dev/null || true)

    if [[ -z "$GREP_OUT" ]]; then
        echo -e "  ${GREEN}0 hits${NC}"
        continue
    fi

    # Count raw hits before negation
    RAW_HITS=$(echo "$GREP_OUT" | wc -l)

    # Context-window negation + emit findings via Python rule processor
    echo "$GREP_OUT" > "$TMP_GREP_OUT"
    FINDINGS_EMITTED=$(python3 "$TMP_PY_PROC" \
        "$id" "$sev" "$cat" "$name" "$conf" \
        "$desc" "$neg" "$skip_cmt" "$TMP_MATCHES" "$TMP_GREP_OUT" 2>/dev/null || echo 0)

    echo -e "  ${RED}${FINDINGS_EMITTED} finding(s)${NC}"

done < "$TMP_RULES"

echo ""
echo -e "${GREEN}[SCAN] Rule-based scan complete.${NC}"

# ---------------------------------------------------------------------------
# SPECIAL CHECKS — project-wide missing-control detections
# ---------------------------------------------------------------------------
echo ""
echo -e "${BLUE}[CHECK] Running project-wide checks...${NC}"

# Root / Tamper Detection
echo -ne "  ${CYAN}[CHK1]${NC} Root / integrity detection present...        "
ROOT_FOUND=0
for f in "${KT_FILES[@]}" "${JAVA_FILES[@]}"; do
    if grep -qP '(?i)(RootBeer|isRooted|safetyNet|PlayIntegrity|checkRoot|/system/bin/su|/system/xbin/su|test-keys)' "$f" 2>/dev/null; then
        ROOT_FOUND=1; break
    fi
done
if [[ "$ROOT_FOUND" == "0" ]]; then
    echo -e "${YELLOW}Not found (INFO)${NC}"
    python3 - "$TMP_MATCHES" << 'PYEOF'
import sys
out = sys.argv[1]
with open(out, 'a') as f:
    f.write('{"id":"TAMPER001","severity":"INFO","category":"Tamper Detection","name":"No Root or Integrity Detection Implemented","confidence":"Low","file":"(project-wide)","line":0,"code_line":"(no matching code found)","description":"No root detection (RootBeer, su binary check) or Play Integrity API usage found. Implement runtime integrity checks for high-security apps per OWASP MASTG MSTG-RESILIENCE-1."}\n')
PYEOF
else
    echo -e "${GREEN}Present${NC}"
fi

# Certificate Pinning
echo -ne "  ${CYAN}[CHK2]${NC} Certificate pinning present...               "
PIN_FOUND=0
for f in "${KT_FILES[@]}" "${JAVA_FILES[@]}"; do
    if grep -qP '(?i)(CertificatePinner|certificatePinner|pin=sha256|TrustKit|PinningHostnameVerifier|sha256/)' "$f" 2>/dev/null; then
        PIN_FOUND=1; break
    fi
done
for f in "${XML_FILES[@]}"; do
    if grep -qP '(?i)<pin\s' "$f" 2>/dev/null; then
        PIN_FOUND=1; break
    fi
done
if [[ "$PIN_FOUND" == "0" ]]; then
    echo -e "${YELLOW}Not found (INFO)${NC}"
    python3 - "$TMP_MATCHES" << 'PYEOF'
import sys
out = sys.argv[1]
with open(out, 'a') as f:
    f.write('{"id":"TLS007","severity":"INFO","category":"Network Security","name":"No Certificate Pinning Implemented","confidence":"Low","file":"(project-wide)","line":0,"code_line":"(no matching code found)","description":"No certificate pinning found (OkHttp CertificatePinner, network_security_config <pin-set>, TrustKit). Pinning prevents MITM even with a compromised CA. Recommended per OWASP MASTG MSTG-NETWORK-4."}\n')
PYEOF
else
    echo -e "${GREEN}Present${NC}"
fi

echo ""

# ---------------------------------------------------------------------------
# GENERATE REPORTS via single Python call
# ---------------------------------------------------------------------------
echo -e "${GREEN}[REPORT] Generating JSON and HTML reports...${NC}"

python3 - "$TMP_MATCHES" "$JSON_OUT" "$HTML_OUT" \
    "$TARGET" "$TS" "$(date '+%Y-%m-%d %H:%M:%S')" \
    "$TOTAL_FILES" "$FILES_KT" "$FILES_JAVA" "$FILES_XML" "$FILES_GRADLE" "$RC" << 'PYEOF'
import json, sys, collections, html as H

findings_file = sys.argv[1]
json_out      = sys.argv[2]
html_out      = sys.argv[3]
target        = sys.argv[4]
scan_start    = sys.argv[5]
scan_end      = sys.argv[6]
total_files   = int(sys.argv[7])
files_kt      = int(sys.argv[8])
files_java    = int(sys.argv[9])
files_xml     = int(sys.argv[10])
files_gradle  = int(sys.argv[11])
rules_count   = int(sys.argv[12])

SEV_ORDER = {"CRITICAL":0,"HIGH":1,"MEDIUM":2,"LOW":3,"INFO":4}
SEV_COLOR = {"CRITICAL":"#ff3860","HIGH":"#ff7043","MEDIUM":"#ffb300","LOW":"#4fc3f7","INFO":"#78909c"}

findings = []
seen = set()
with open(findings_file) as f:
    for line in f:
        line = line.strip()
        if not line:
            continue
        try:
            d = json.loads(line)
            key = (d.get('id'), d.get('file'), d.get('line'))
            if key in seen:
                continue
            seen.add(key)
            findings.append(d)
        except Exception:
            pass

findings.sort(key=lambda d: (
    SEV_ORDER.get(d.get('severity','INFO'),4),
    d.get('category',''),
    d.get('file',''),
    d.get('line',0)
))

total = len(findings)
sev_counts = collections.Counter(d['severity'] for d in findings)
cat_counts = collections.Counter(d['category'] for d in findings)

# --- JSON ---
json_data = {
    "scan_metadata": {
        "tool": "android-secscan.sh",
        "standard": "OWASP MASTG",
        "target": target,
        "scan_started": scan_start,
        "scan_finished": scan_end,
        "files_scanned": total_files,
        "rules_applied": rules_count,
        "total_findings": total,
        "severity_counts": {s: sev_counts.get(s,0) for s in ["CRITICAL","HIGH","MEDIUM","LOW","INFO"]}
    },
    "findings": findings
}
with open(json_out, "w", encoding="utf-8") as f:
    json.dump(json_data, f, indent=2, ensure_ascii=False)

# --- HTML ---
def e(s): return H.escape(str(s))

cat_cards = "".join(
    f"<div class='cc'><span class='cn'>{cnt}</span><span class='cl'>{e(cat)}</span></div>"
    for cat, cnt in sorted(cat_counts.items(), key=lambda x:-x[1])
)

rows = ""
for n, d in enumerate(findings, 1):
    sev  = d.get("severity","INFO")
    col  = SEV_COLOR.get(sev,"#78909c")
    rows += (
        f"<tr class='fr' data-sev='{sev}' data-cat='{e(d.get('category',''))}'>"
        f"<td class='ni'>{n}</td>"
        f"<td><span class='badge' style='background:{col}'>{sev}</span></td>"
        f"<td><code class='rid'>{e(d.get('id',''))}</code></td>"
        f"<td class='nm'>{e(d.get('name',''))}</td>"
        f"<td class='cat'>{e(d.get('category',''))}</td>"
        f"<td class='fp' title='{e(d.get('file',''))}'>{e(d.get('file',''))}</td>"
        f"<td class='ln'>{e(d.get('line',''))}</td>"
        f"<td class='cf'>{e(d.get('confidence',''))}</td>"
        f"<td class='sn'><code>{e(d.get('code_line',''))}</code></td>"
        f"<td class='ds'>{e(d.get('description',''))}</td>"
        "</tr>\n"
    )

html = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8"/>
<title>Android Security Scan</title>
<meta name="viewport" content="width=device-width,initial-scale=1"/>
<style>
:root{{--bg:#0d1117;--sf:#161b22;--sf2:#1c2333;--bd:#30363d;--tx:#e6edf3;--mu:#8b949e;
  --ac:#58a6ff;--cr:#ff3860;--hi:#ff7043;--me:#ffb300;--lo:#4fc3f7;--info:#78909c;
  --mo:'JetBrains Mono','Fira Code','Consolas',monospace;--android:#3ddc84}}
*{{box-sizing:border-box;margin:0;padding:0}}
body{{background:var(--bg);color:var(--tx);font-family:'Segoe UI',system-ui,sans-serif;font-size:13px;line-height:1.5}}
.hdr{{background:linear-gradient(135deg,#0d1117 0%,#161b22 55%,#0a1a0f 100%);
  border-bottom:2px solid var(--android);padding:28px 36px 22px;position:relative;overflow:hidden}}
.hdr::before{{content:'';position:absolute;top:-60px;right:-60px;width:320px;height:320px;
  background:radial-gradient(circle,rgba(61,220,132,.08) 0%,transparent 70%);pointer-events:none}}
.hdr h1{{font-size:22px;font-weight:700;color:#fff}}.hdr h1 .hl{{color:var(--android)}}
.hdr .sub{{font-size:11px;color:var(--mu);margin-top:5px;letter-spacing:.4px}}
.hdr .meta{{margin-top:12px;color:var(--mu);font-size:12px;display:flex;gap:24px;flex-wrap:wrap}}
.hdr .meta strong{{color:var(--tx)}}
.sbar{{display:flex;gap:10px;flex-wrap:wrap;padding:16px 36px;border-bottom:1px solid var(--bd);background:var(--sf)}}
.sc{{display:flex;flex-direction:column;align-items:center;padding:11px 24px;
  border-radius:8px;border:1px solid var(--bd);min-width:96px;background:var(--bg)}}
.sl{{font-size:9px;font-weight:800;letter-spacing:1.2px;text-transform:uppercase}}
.snum{{font-size:28px;font-weight:800;margin-top:2px}}
.sC .sl,.sC .snum{{color:var(--cr)}}.sH .sl,.sH .snum{{color:var(--hi)}}
.sM .sl,.sM .snum{{color:var(--me)}}.sL .sl,.sL .snum{{color:var(--lo)}}
.sI .sl,.sI .snum{{color:var(--info)}}
.cats{{padding:12px 36px;border-bottom:1px solid var(--bd);background:var(--bg)}}
.cats h2{{font-size:9px;text-transform:uppercase;letter-spacing:1px;color:var(--mu);margin-bottom:8px}}
.cg{{display:flex;gap:7px;flex-wrap:wrap}}
.cc{{background:var(--sf);border:1px solid var(--bd);border-radius:5px;
  padding:5px 13px;display:flex;align-items:center;gap:8px;font-size:11px}}
.cn{{color:var(--android);font-size:14px;font-weight:700}}.cl{{color:var(--mu)}}
.ctrl{{padding:11px 36px;background:var(--sf);border-bottom:1px solid var(--bd);
  display:flex;gap:10px;flex-wrap:wrap;align-items:center}}
.ctrl label{{font-size:11px;color:var(--mu)}}
select,input[type=text]{{background:var(--bg);border:1px solid var(--bd);
  color:var(--tx);padding:5px 9px;border-radius:4px;font-size:12px}}
select:focus,input:focus{{outline:none;border-color:var(--android)}}
.cbd{{margin-left:auto;font-size:12px;color:var(--mu);white-space:nowrap}}
#vc{{color:var(--android);font-weight:700}}
.tw{{overflow-x:auto;padding:0 36px 60px}}
table{{width:100%;border-collapse:collapse;margin-top:14px;font-size:12px}}
thead th{{background:var(--sf);border-bottom:2px solid var(--bd);padding:8px 10px;
  text-align:left;font-size:9px;text-transform:uppercase;letter-spacing:.8px;
  color:var(--mu);position:sticky;top:0;z-index:2;white-space:nowrap;
  cursor:pointer;user-select:none}}
thead th:hover{{color:var(--tx)}}
thead th.sa::after{{content:" ▲"}}thead th.sd::after{{content:" ▼"}}
tbody tr{{border-bottom:1px solid var(--bd);transition:background .1s}}
tbody tr:hover{{background:var(--sf2)}}tbody td{{padding:7px 10px;vertical-align:top}}
tr.hr{{display:none}}
.ni{{color:var(--mu);text-align:right;width:36px;font-size:11px}}
.nm{{font-weight:600;color:var(--tx);min-width:175px}}
.cat{{color:var(--mu);font-size:11px;min-width:145px;white-space:nowrap}}
.fp{{font-family:var(--mo);font-size:10px;color:var(--ac);
  max-width:220px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}}
.ln{{text-align:center;font-family:var(--mo);color:var(--mu);white-space:nowrap}}
.cf{{text-align:center;font-size:11px;white-space:nowrap}}
.sn{{max-width:280px;overflow:hidden}}
.sn code{{font-family:var(--mo);font-size:10px;color:#a5d6ff;
  white-space:pre;display:block;overflow:hidden;text-overflow:ellipsis}}
.ds{{color:var(--mu);font-size:11px;max-width:250px}}
.badge{{display:inline-block;padding:2px 7px;border-radius:3px;
  font-size:9px;font-weight:800;letter-spacing:.6px;text-transform:uppercase;color:#000}}
.rid{{font-family:var(--mo);font-size:10px;color:var(--mu);
  background:var(--sf2);padding:1px 5px;border-radius:3px;white-space:nowrap}}
.ftr{{padding:14px 36px;border-top:1px solid var(--bd);text-align:center;color:var(--mu);font-size:11px}}
</style>
</head>
<body>
<div class="hdr">
  <h1>&#x1F916; Android Frontend <span class="hl">Security</span> Scan</h1>
  <div class="sub">OWASP MASTG Aligned &nbsp;|&nbsp; Kotlin / Java / XML / Gradle &nbsp;|&nbsp; Frontend Perspective</div>
  <div class="meta">
    <span><strong>Target:</strong> {e(target)}</span>
    <span><strong>Date:</strong> {e(scan_start)}</span>
    <span><strong>Files:</strong> {total_files} ({files_kt}&nbsp;Kotlin, {files_java}&nbsp;Java, {files_xml}&nbsp;XML, {files_gradle}&nbsp;Gradle)</span>
    <span><strong>Rules:</strong> {rules_count}</span>
    <span><strong>Findings:</strong> {total}</span>
  </div>
</div>
<div class="sbar">
  <div class="sc sC"><div class="sl">Critical</div><div class="snum">{sev_counts.get('CRITICAL',0)}</div></div>
  <div class="sc sH"><div class="sl">High</div>    <div class="snum">{sev_counts.get('HIGH',0)}</div></div>
  <div class="sc sM"><div class="sl">Medium</div>  <div class="snum">{sev_counts.get('MEDIUM',0)}</div></div>
  <div class="sc sL"><div class="sl">Low</div>     <div class="snum">{sev_counts.get('LOW',0)}</div></div>
  <div class="sc sI"><div class="sl">Info</div>    <div class="snum">{sev_counts.get('INFO',0)}</div></div>
</div>
<div class="cats">
  <h2>Findings by Category</h2>
  <div class="cg">{cat_cards}</div>
</div>
<div class="ctrl">
  <label>Severity:</label>
  <select id="sf"><option value="">All</option><option>CRITICAL</option><option>HIGH</option><option>MEDIUM</option><option>LOW</option><option>INFO</option></select>
  <label style="margin-left:10px">Category:</label>
  <select id="cf"><option value="">All</option></select>
  <label style="margin-left:10px">Search:</label>
  <input type="text" id="sb" placeholder="rule ID, file, keyword..." style="width:220px"/>
  <span class="cbd">Showing <span id="vc">{total}</span> of {total}</span>
</div>
<div class="tw">
  <table>
    <thead><tr>
      <th class="ni">#</th><th data-c="1">Severity</th><th data-c="2">ID</th>
      <th data-c="3">Finding Name</th><th data-c="4">Category</th>
      <th data-c="5">File Path</th><th data-c="6">Line</th>
      <th data-c="7">Confidence</th><th>Code Line</th><th>Description</th>
    </tr></thead>
    <tbody id="tb">
{rows}
    </tbody>
  </table>
</div>
<div class="ftr">android-secscan.sh &nbsp;|&nbsp; OWASP MASTG Aligned &nbsp;|&nbsp; All findings require manual verification &nbsp;|&nbsp; {e(scan_start)}</div>
<script>
(function(){{
  var tb=document.getElementById('tb'),sfE=document.getElementById('sf'),
      cfE=document.getElementById('cf'),sbE=document.getElementById('sb'),
      vc=document.getElementById('vc'),rows=Array.from(tb.querySelectorAll('tr.fr'));
  var cats=[];rows.forEach(function(r){{if(cats.indexOf(r.dataset.cat)===-1)cats.push(r.dataset.cat);}});
  cats.sort().forEach(function(c){{var o=document.createElement('option');o.value=c;o.textContent=c;cfE.appendChild(o);}});
  function applyFilter(){{
    var s=sfE.value,c=cfE.value,q=sbE.value.toLowerCase(),v=0;
    rows.forEach(function(r){{
      var ok=(!s||r.dataset.sev===s)&&(!c||r.dataset.cat===c)&&(!q||r.textContent.toLowerCase().indexOf(q)>=0);
      r.classList.toggle('hr',!ok);if(ok)v++;
    }});vc.textContent=v;
  }}
  sfE.addEventListener('change',applyFilter);cfE.addEventListener('change',applyFilter);sbE.addEventListener('input',applyFilter);
  var lc=null,dir=1;
  document.querySelectorAll('thead th[data-c]').forEach(function(th){{
    th.addEventListener('click',function(){{
      var ci=parseInt(th.dataset.c);dir=(lc===ci)?-dir:1;lc=ci;
      document.querySelectorAll('thead th').forEach(function(t){{t.classList.remove('sa','sd');}});
      th.classList.add(dir===1?'sa':'sd');
      var sl=rows.slice().sort(function(a,b){{
        var av=a.cells[ci].textContent.trim(),bv=b.cells[ci].textContent.trim();
        if(ci===6)return((parseInt(av)||0)-(parseInt(bv)||0))*dir;
        return av.localeCompare(bv)*dir;
      }});sl.forEach(function(r){{tb.appendChild(r);}});
    }});
  }});
}})();
</script>
</body>
</html>"""

with open(html_out, "w", encoding="utf-8") as f:
    f.write(html)

# Print summary counts for shell to read
print(f"{total}|{sev_counts.get('CRITICAL',0)}|{sev_counts.get('HIGH',0)}|{sev_counts.get('MEDIUM',0)}|{sev_counts.get('LOW',0)}|{sev_counts.get('INFO',0)}")
PYEOF

# ---------------------------------------------------------------------------
# PRINT SUMMARY
# ---------------------------------------------------------------------------
REPORT_SUMMARY=$(python3 - "$TMP_MATCHES" << 'PYEOF'
import json, sys, collections
findings = []
seen = set()
with open(sys.argv[1]) as f:
    for line in f:
        line = line.strip()
        if not line: continue
        try:
            d = json.loads(line)
            key = (d.get('id'), d.get('file'), d.get('line'))
            if key not in seen:
                seen.add(key)
                findings.append(d)
        except: pass
sc = collections.Counter(d['severity'] for d in findings)
print(f"{len(findings)}|{sc.get('CRITICAL',0)}|{sc.get('HIGH',0)}|{sc.get('MEDIUM',0)}|{sc.get('LOW',0)}|{sc.get('INFO',0)}")
PYEOF
)

IFS='|' read -r FINDING_NUM COUNT_CRITICAL COUNT_HIGH COUNT_MEDIUM COUNT_LOW COUNT_INFO <<< "$REPORT_SUMMARY"

echo ""
echo -e "${BOLD}${CYAN}╔══════════════════════════════╗${NC}"
echo -e "${BOLD}${CYAN}║         SCAN SUMMARY          ║${NC}"
echo -e "${BOLD}${CYAN}╠══════════════════════════════╣${NC}"
printf "${CYAN}║  %-22s : %-5s ║${NC}\n" "Files Scanned"  "$TOTAL_FILES"
printf "${CYAN}║  %-22s : %-5s ║${NC}\n" "Rules Applied"  "$RC"
printf "${CYAN}║  %-22s : %-5s ║${NC}\n" "Total Findings" "$FINDING_NUM"
echo -e "${CYAN}╠══════════════════════════════╣${NC}"
printf "${RED}║  %-22s : %-5s ║${NC}\n"    "CRITICAL"       "$COUNT_CRITICAL"
printf "${YELLOW}║  %-22s : %-5s ║${NC}\n"  "HIGH"           "$COUNT_HIGH"
printf "${YELLOW}║  %-22s : %-5s ║${NC}\n"  "MEDIUM"         "$COUNT_MEDIUM"
printf "${CYAN}║  %-22s : %-5s ║${NC}\n"   "LOW"            "$COUNT_LOW"
printf "${GRAY}║  %-22s : %-5s ║${NC}\n"   "INFO"           "$COUNT_INFO"
echo -e "${CYAN}╚══════════════════════════════╝${NC}"
echo ""
echo -e "${GREEN}  JSON : ${JSON_OUT}${NC}"
echo -e "${GREEN}  HTML : ${HTML_OUT}${NC}"
echo ""
echo -e "${YELLOW}  ⚠  All findings require manual verification. Prioritise CRITICAL first.${NC}"
echo -e "${YELLOW}     Complement with: mobsf, apktool, dependency-check, jadx${NC}"
echo ""
