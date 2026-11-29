import { GO, JVM, CS, PHP, RB, JS, PY, SECRETISH, type CodeRule } from './shared'

/** Go, Java/Kotlin/Scala, C#, PHP and Ruby. */
export const BACKEND_RULES: CodeRule[] = [
  /* ===================== Go ===================== */
  {
    id: 'go-tls-skip', title: 'TLS verification disabled (InsecureSkipVerify)', severity: 'high', cwe: 295, owasp: 'A02', exts: GO,
    re: /\bInsecureSkipVerify\s*:\s*true\b/g, confidence: 'high',
    message: 'The client accepts any certificate, so traffic can be intercepted.',
    fix: 'Remove InsecureSkipVerify, or supply RootCAs with your internal CA.',
  },
  {
    id: 'go-sql-injection', title: 'SQL query built with fmt.Sprintf or concatenation', severity: 'high', cwe: 89, owasp: 'A03', exts: GO,
    re: /\.(?:Query|QueryRow|Exec|QueryContext|QueryRowContext|ExecContext|Raw|Where)\s*\(\s*(?:ctx\s*,\s*)?(?:fmt\.Sprintf\s*\(|"[^"\n]*(?:SELECT|INSERT|UPDATE|DELETE|WHERE)[^"\n]*"\s*\+)/gi, confidence: 'high',
    message: 'Building SQL text from values allows injection.',
    fix: 'Use placeholders: db.Query("SELECT … WHERE id = $1", id).',
  },
  {
    id: 'go-exec-shell', title: 'Command run through a shell', severity: 'medium', cwe: 78, owasp: 'A03', exts: GO,
    re: /exec\.Command(?:Context)?\s*\(\s*(?:ctx\s*,\s*)?"(?:sh|bash|zsh|cmd|cmd\.exe|powershell)"\s*,\s*"(?:-c|\/c|\/C|-Command)"/g, confidence: 'medium', inStrings: true,
    message: 'Passing a command string to a shell means any interpolated value can inject commands.',
    fix: 'Call the program directly with exec.Command(name, args...).',
  },
  {
    id: 'go-weak-crypto', title: 'Weak crypto package imported', severity: 'low', cwe: 327, owasp: 'A02', exts: GO,
    re: /"crypto\/(?:md5|sha1|des|rc4)"/g, confidence: 'medium', inStrings: true,
    message: 'MD5, SHA-1, DES and RC4 are broken for security purposes.',
    fix: 'Use crypto/sha256, crypto/aes with GCM, or golang.org/x/crypto/argon2 for passwords.',
  },
  {
    id: 'go-math-rand', title: 'math/rand used for a security value', severity: 'medium', cwe: 338, owasp: 'A02', exts: GO,
    re: /\brand\.(?:Int|Intn|Int63|Read|Uint32|Uint64)\s*\(/g, requires: /"math\/rand(?:\/v2)?"/, confidence: 'medium',
    refine: ({ line }) => (SECRETISH.test(line) ? undefined : false),
    message: 'math/rand is deterministic and predictable.',
    fix: 'Use crypto/rand.',
  },
  {
    id: 'go-http-no-timeout', title: 'HTTP server without timeouts', severity: 'low', cwe: 400, owasp: 'A05', exts: GO,
    re: /\bhttp\.ListenAndServe(?:TLS)?\s*\(/g, confidence: 'medium',
    message: 'http.ListenAndServe uses a server with no read or write timeouts, so slow clients can exhaust connections (Slowloris).',
    fix: 'Create an http.Server with ReadHeaderTimeout, ReadTimeout, WriteTimeout and IdleTimeout set.',
  },
  {
    id: 'go-text-template-html', title: 'text/template used to render HTML', severity: 'medium', cwe: 79, owasp: 'A03', exts: GO,
    re: /"text\/template"/g, requires: /http\.ResponseWriter/, confidence: 'medium', inStrings: true,
    message: 'text/template does not escape HTML, so user data becomes XSS.',
    fix: 'Use html/template, which escapes contextually.',
  },
  {
    id: 'go-unsafe', title: 'unsafe package imported', severity: 'info', cwe: 242, owasp: 'A04', exts: GO,
    re: /"unsafe"/g, confidence: 'low', inStrings: true,
    message: 'unsafe bypasses Go\'s memory safety; bugs here can corrupt memory.',
    fix: 'Keep unsafe usage isolated, documented and covered by tests.',
  },

  /* ===================== JVM ===================== */
  {
    id: 'java-sql-injection', title: 'SQL built with string concatenation', severity: 'high', cwe: 89, owasp: 'A03', exts: JVM,
    re: /\b(?:executeQuery|executeUpdate|execute|prepareStatement|createQuery|createNativeQuery|addBatch)\s*\(\s*"[^"\n]*(?:SELECT|INSERT|UPDATE|DELETE|WHERE)[^"\n]*"\s*\+/gi, confidence: 'high', inStrings: true,
    message: 'Concatenating values into SQL allows injection, even inside prepareStatement.',
    fix: 'Use PreparedStatement placeholders (?) and setString/setInt, or JPA named parameters.',
  },
  {
    id: 'java-command-exec', title: 'Runtime.exec()', severity: 'medium', cwe: 78, owasp: 'A03', exts: JVM,
    re: /\bRuntime\.getRuntime\s*\(\s*\)\s*\.exec\s*\(/g, confidence: 'medium',
    message: 'Runtime.exec with a single string splits on spaces and can be abused if any part is user-controlled.',
    fix: 'Use ProcessBuilder with a list of arguments and validate inputs.',
  },
  {
    id: 'java-deserialization', title: 'Java native deserialization', severity: 'high', cwe: 502, owasp: 'A08', exts: JVM,
    re: /\bnew\s+ObjectInputStream\s*\(|\bXMLDecoder\s*\(|enableDefaultTyping\s*\(/g, confidence: 'medium',
    message: 'Deserializing untrusted Java objects allows gadget-chain remote code execution.',
    fix: 'Use JSON with explicit types, or an ObjectInputFilter allow-list.',
  },
  {
    id: 'java-weak-crypto', title: 'Weak hash or cipher', severity: 'medium', cwe: 327, owasp: 'A02', exts: JVM,
    re: /\b(?:MessageDigest\.getInstance\s*\(\s*"(?:MD5|SHA-?1|MD2)"|Cipher\.getInstance\s*\(\s*"(?:DES|DESede|RC4|RC2|Blowfish|AES"|AES\/ECB)[^"]*"?)/gi, confidence: 'high', inStrings: true,
    message: 'MD5/SHA-1 and DES/RC4 are broken; "AES" alone defaults to ECB mode, which leaks patterns.',
    fix: 'Use SHA-256 and AES/GCM/NoPadding with a random IV.',
  },
  {
    id: 'java-trust-all', title: 'Certificate or hostname checks disabled', severity: 'high', cwe: 295, owasp: 'A02', exts: JVM,
    re: /\b(?:ALLOW_ALL_HOSTNAME_VERIFIER|NoopHostnameVerifier|TrustAllStrategy|TrustSelfSignedStrategy)\b|setHostnameVerifier\s*\(\s*\(?\s*\w*\s*,?\s*\w*\s*\)?\s*->\s*true/g, confidence: 'high',
    message: 'Accepting any certificate or hostname makes TLS useless against interception.',
    fix: 'Use the default trust manager and hostname verifier; add internal CAs to a truststore.',
  },
  {
    id: 'java-insecure-random', title: 'java.util.Random used for a security value', severity: 'medium', cwe: 338, owasp: 'A02', exts: JVM,
    re: /\bnew\s+Random\s*\(/g, confidence: 'medium',
    refine: ({ line }) => (SECRETISH.test(line) ? undefined : false),
    message: 'java.util.Random is predictable.',
    fix: 'Use java.security.SecureRandom.',
  },
  {
    id: 'spring-csrf-disabled', title: 'Spring Security CSRF protection disabled', severity: 'medium', cwe: 352, owasp: 'A01', exts: JVM,
    re: /\.csrf\s*\(\s*\)\s*\.disable\s*\(|csrf\s*\(\s*(?:AbstractHttpConfigurer::disable|\w+\s*->\s*\w+\.disable\s*\(\s*\))|csrf\s*\{\s*(?:it\.)?disable\s*\(\s*\)/g, confidence: 'high',
    message: 'With CSRF protection off, other sites can submit state-changing requests using a logged-in user\'s cookies.',
    fix: 'Keep CSRF on for cookie-authenticated endpoints; disable it only for stateless token-auth APIs.',
  },
  {
    id: 'java-xxe', title: 'XML parser without XXE protection', severity: 'medium', cwe: 611, owasp: 'A05', exts: JVM,
    re: /\b(?:DocumentBuilderFactory|SAXParserFactory|XMLInputFactory)\.newInstance\s*\(/g, confidence: 'low',
    refine: ({ text }) => (/disallow-doctype-decl|FEATURE_SECURE_PROCESSING|SUPPORT_DTD|external-general-entities/.test(text) ? false : undefined),
    message: 'Default Java XML parsers resolve external entities, letting crafted XML read local files or make network requests.',
    fix: 'Set the feature http://apache.org/xml/features/disallow-doctype-decl to true.',
  },

  /* ===================== C# ===================== */
  {
    id: 'cs-sql-injection', title: 'SQL built with string concatenation', severity: 'high', cwe: 89, owasp: 'A03', exts: CS,
    re: /\b(?:SqlCommand|ExecuteSqlRaw|FromSqlRaw|ExecuteSqlCommand)\s*\(\s*(?:\$"[^"\n]*(?:SELECT|INSERT|UPDATE|DELETE|WHERE)[^"\n]*\{|"[^"\n]*(?:SELECT|INSERT|UPDATE|DELETE|WHERE)[^"\n]*"\s*\+)/gi, confidence: 'high', inStrings: true,
    message: 'Interpolated SQL allows injection.',
    fix: 'Use SqlParameter or FromSqlInterpolated, which parameterises values.',
  },
  {
    id: 'cs-binaryformatter', title: 'BinaryFormatter deserialization', severity: 'high', cwe: 502, owasp: 'A08', exts: CS,
    re: /\bnew\s+(?:BinaryFormatter|NetDataContractSerializer|SoapFormatter|LosFormatter)\s*\(/g, confidence: 'high',
    message: 'BinaryFormatter is unsafe by design and enables remote code execution on untrusted data.',
    fix: 'Use System.Text.Json or a contract-based serializer.',
  },

  /* ===================== PHP ===================== */
  {
    id: 'php-code-exec', title: 'Command or code execution', severity: 'medium', cwe: 78, owasp: 'A03', exts: PHP,
    re: /\b(?:eval|assert|system|exec|shell_exec|passthru|popen|proc_open|pcntl_exec)\s*\(/g, confidence: 'medium',
    refine: ({ line }) => (/\$_(?:GET|POST|REQUEST|COOKIE|SERVER)/.test(line) ? 'critical' : undefined),
    message: 'These functions run code or shell commands; request data reaching them is remote code execution.',
    fix: 'Avoid them, or use escapeshellarg() on every argument and validate against an allow-list.',
  },
  {
    id: 'php-sql-injection', title: 'Request data in an SQL query', severity: 'critical', cwe: 89, owasp: 'A03', exts: PHP,
    re: /\b(?:mysql_query|mysqli_query|pg_query|->query|->exec)\s*\([^;]*\$_(?:GET|POST|REQUEST|COOKIE)/g, confidence: 'high',
    message: 'Superglobal input is interpolated into SQL.',
    fix: 'Use PDO prepared statements with bound parameters.',
  },
  {
    id: 'php-file-inclusion', title: 'File inclusion from request data', severity: 'critical', cwe: 98, owasp: 'A03', exts: PHP,
    re: /\b(?:include|require)(?:_once)?\s*\(?\s*[^;]*\$_(?:GET|POST|REQUEST|COOKIE)/g, confidence: 'high',
    message: 'Including a path from the request allows local or remote file inclusion and code execution.',
    fix: 'Map allowed page names to fixed file paths.',
  },
  {
    id: 'php-xss', title: 'Request data echoed without escaping', severity: 'high', cwe: 79, owasp: 'A03', exts: PHP,
    re: /\b(?:echo|print)\s+[^;]*\$_(?:GET|POST|REQUEST|COOKIE)/g, confidence: 'high',
    refine: ({ line }) => (/htmlspecialchars|htmlentities|esc_html|intval/.test(line) ? false : undefined),
    message: 'Printing raw request data creates reflected XSS.',
    fix: 'Wrap output in htmlspecialchars($value, ENT_QUOTES, "UTF-8").',
  },
  {
    id: 'php-unserialize', title: 'unserialize() on input', severity: 'high', cwe: 502, owasp: 'A08', exts: PHP,
    re: /\bunserialize\s*\(/g, confidence: 'medium',
    refine: ({ line }) => (/\$_(?:GET|POST|REQUEST|COOKIE)/.test(line) ? 'critical' : undefined),
    message: 'unserialize() on attacker data enables object injection.',
    fix: 'Use json_decode, or pass ["allowed_classes" => false].',
  },

  /* ===================== Ruby ===================== */
  {
    id: 'rb-sql-injection', title: 'SQL string interpolation in ActiveRecord', severity: 'high', cwe: 89, owasp: 'A03', exts: RB,
    re: /\.(?:where|order|group|having|joins|find_by_sql|exists\?|pluck|select)\s*\(\s*"[^"\n]*#\{/g, confidence: 'high', inStrings: true,
    message: 'Interpolating values into ActiveRecord SQL fragments allows injection.',
    fix: 'Use hash conditions (where(id: x)) or placeholders (where("id = ?", x)).',
  },
  {
    id: 'rb-command-injection', title: 'Shell command with interpolation', severity: 'high', cwe: 78, owasp: 'A03', exts: RB,
    re: /\b(?:system|exec|spawn|`|%x\()\s*\(?\s*"[^"\n]*#\{/g, confidence: 'medium', inStrings: true,
    message: 'Interpolated shell commands allow injection.',
    fix: 'Pass arguments separately: system("cmd", arg1, arg2).',
  },
  {
    id: 'rb-unsafe-load', title: 'Unsafe YAML/Marshal load', severity: 'high', cwe: 502, owasp: 'A08', exts: RB,
    re: /\b(?:YAML\.load|Marshal\.load|YAML\.unsafe_load)\s*\(/g, confidence: 'medium',
    message: 'YAML.load (Psych < 4) and Marshal.load can instantiate arbitrary objects.',
    fix: 'Use YAML.safe_load and JSON for untrusted data.',
  },
  {
    id: 'rb-html-safe', title: 'html_safe / raw bypasses escaping', severity: 'medium', cwe: 79, owasp: 'A03', exts: RB,
    re: /\.html_safe\b|\braw\s*\(/g, confidence: 'low',
    message: 'Marking strings as HTML-safe disables Rails escaping.',
    fix: 'Use sanitize() or content_tag, and keep user data escaped.',
  },
]
