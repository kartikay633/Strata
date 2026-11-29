import { PY, SECRETISH, USER_INPUT, type CodeRule } from './shared'

/** Python: eval/exec, pickle, yaml.load, subprocess, SQL formatting, Flask/Django misconfiguration. */
export const PYTHON_RULES: CodeRule[] = [
  /* ===================== Python ===================== */
  {
    id: 'py-eval-exec', title: 'Dynamic code execution with eval()/exec()', severity: 'high', cwe: 95, owasp: 'A03', exts: PY,
    re: /(?<![\w.])(?:eval|exec)\s*\(/g, confidence: 'medium',
    refine: ({ line }) => (USER_INPUT.test(line) || /input\(/.test(line) ? 'critical' : undefined),
    message: 'eval()/exec() run arbitrary Python. If the string can come from a user, a file or the network, this is remote code execution.',
    fix: 'Use ast.literal_eval for literals, json.loads for data, or an explicit dispatch dictionary.',
  },
  {
    id: 'py-pickle', title: 'Pickle-based file loaded', severity: 'low', cwe: 502, owasp: 'A08', exts: PY,
    re: /\b(?:c?[Pp]ickle|dill|joblib|shelve|_pickle)\.(?:loads?|Unpickler|open)\s*\(/g, confidence: 'medium',
    // loading a model file your own pipeline wrote is normal; it is dangerous when the file can come from someone else
    refine: ({ line }) => (USER_INPUT.test(line) || /request|recv\(|urlopen|upload|download|requests\.get|\.content\b/.test(line) ? 'critical' : undefined),
    message: 'Unpickling runs code chosen by whoever made the file. That is fine for model files your own pipeline wrote, but loading one from a user, an upload or the network gives them code execution.',
    fix: 'Use JSON, msgpack or protobuf for data you did not produce. For ML models, prefer safetensors or verify a signature first.',
  },
  {
    id: 'py-yaml-load', title: 'yaml.load without SafeLoader', severity: 'high', cwe: 502, owasp: 'A08', exts: PY,
    re: /\byaml\.(?:load|load_all|unsafe_load)\s*\((?![^)]*Loader\s*=\s*(?:yaml\.)?C?SafeLoader)/g, confidence: 'high',
    message: 'yaml.load with the default or full loader can construct arbitrary Python objects, which leads to code execution on crafted YAML.',
    fix: 'Use yaml.safe_load(), or pass Loader=yaml.SafeLoader.',
  },
  {
    id: 'py-subprocess-shell', title: 'subprocess called with shell=True', severity: 'high', cwe: 78, owasp: 'A03', exts: PY,
    re: /\bsubprocess\.(?:call|run|Popen|check_output|check_call|getoutput|getstatusoutput)\s*\([^)]*shell\s*=\s*True/g, confidence: 'medium',
    refine: ({ match }) => (/f["']|%\s*\(|\.format\(|\+\s*\w/.test(match[0]) ? 'critical' : undefined),
    message: 'shell=True hands the command to /bin/sh. Any interpolated value can inject extra commands.',
    fix: 'Pass a list of arguments with shell=False (the default), and use shlex.quote if a shell is unavoidable.',
  },
  {
    id: 'py-os-system', title: 'os.system / os.popen', severity: 'medium', cwe: 78, owasp: 'A03', exts: PY,
    re: /\bos\.(?:system|popen|popen2|popen3)\s*\(/g, confidence: 'medium',
    refine: ({ line }) => (/f["']|%\s|\.format\(|\+/.test(line) ? 'high' : undefined),
    message: 'os.system and os.popen always go through a shell, so interpolated values can inject commands.',
    fix: 'Use subprocess.run([...], check=True) with an argument list.',
  },
  {
    id: 'py-sql-injection', title: 'SQL query built with string formatting', severity: 'high', cwe: 89, owasp: 'A03', exts: PY,
    re: /\.(?:execute|executemany|executescript|raw|extra|text)\s*\(\s*(?:f["'](?:\s|[^"'])*?(?:SELECT|INSERT|UPDATE|DELETE|WHERE)\b[^"']*\{|["'][^"']*(?:SELECT|INSERT|UPDATE|DELETE|WHERE)\b[^"']*["']\s*(?:%|\.format\(|\+))/gi,
    confidence: 'high', inStrings: true,
    refine: ({ line }) => (USER_INPUT.test(line) ? 'critical' : undefined),
    message: 'Formatting values into SQL text lets crafted input rewrite the query.',
    fix: 'Pass values as parameters: cursor.execute("SELECT * FROM t WHERE id = %s", (id,)), or use the ORM\'s filter methods.',
  },
  {
    id: 'py-tls-disabled', title: 'TLS verification disabled', severity: 'high', cwe: 295, owasp: 'A02', exts: PY,
    re: /\bverify\s*=\s*False\b|ssl\._create_unverified_context|\bCERT_NONE\b|check_hostname\s*=\s*False/g, confidence: 'high',
    refine: ({ line }) => (/jwt\.decode/.test(line) ? false : undefined), // reported by py-jwt-no-verify
    message: 'Turning off certificate checks lets a network attacker impersonate the server and read or modify traffic.',
    fix: 'Remove verify=False. For private CAs, pass verify="/path/to/ca.pem".',
  },
  {
    id: 'py-flask-debug', title: 'Flask app run with debug=True', severity: 'high', cwe: 489, owasp: 'A05', exts: PY,
    re: /\.run\s*\([^)]*debug\s*=\s*True/g, confidence: 'high',
    message: 'The Werkzeug debugger allows arbitrary Python execution from the browser. If this runs anywhere reachable, it is remote code execution.',
    fix: 'Read debug from an environment variable that defaults to False, and use a production server (gunicorn, uvicorn) in deployment.',
  },
  {
    id: 'py-django-debug', title: 'Django DEBUG = True in settings', severity: 'medium', cwe: 489, owasp: 'A05', exts: PY,
    re: /^DEBUG\s*=\s*True\b/gm, confidence: 'medium',
    refine: ({ path }) => (/settings|config/i.test(path) && !/dev|local|test/i.test(path) ? undefined : false),
    message: 'With DEBUG on, Django shows full stack traces, settings and SQL to anyone who triggers an error.',
    fix: 'DEBUG = os.environ.get("DJANGO_DEBUG") == "1", and keep it off in production.',
  },
  {
    id: 'py-django-secret', title: 'Django SECRET_KEY hardcoded', severity: 'high', cwe: 798, owasp: 'A07', exts: PY,
    re: /^SECRET_KEY\s*=\s*["'][^"']{10,}["']/gm, confidence: 'high', inStrings: true,
    refine: ({ line }) => (/insecure|dev|changeme|example/i.test(line) ? 'low' : undefined),
    message: 'The SECRET_KEY signs sessions, password-reset tokens and CSRF tokens. Anyone who has it can forge them.',
    fix: 'Load it from the environment (os.environ["DJANGO_SECRET_KEY"]) and rotate the committed value.',
  },
  {
    id: 'py-csrf-exempt', title: 'View exempted from CSRF protection', severity: 'medium', cwe: 352, owasp: 'A01', exts: PY,
    re: /@csrf_exempt\b/g, confidence: 'medium',
    message: 'This view accepts cross-site form posts, so another site can make a logged-in user perform the action.',
    fix: 'Remove @csrf_exempt, or use token auth (not cookies) for API endpoints that need it.',
  },
  {
    id: 'py-mark-safe', title: 'HTML marked safe (autoescape bypass)', severity: 'medium', cwe: 79, owasp: 'A03', exts: PY,
    re: /\b(?:mark_safe|Markup|SafeString)\s*\(/g, confidence: 'low',
    refine: ({ line }) => (/f["']|\.format\(|%|\+/.test(line) ? 'high' : undefined),
    message: 'mark_safe/Markup tell the template engine not to escape the string. Any user data inside it becomes stored or reflected XSS.',
    fix: 'Use format_html() (Django) or escape() on every interpolated value.',
  },
  {
    id: 'py-jinja-autoescape', title: 'Jinja2 autoescape disabled', severity: 'high', cwe: 79, owasp: 'A03', exts: PY,
    re: /\bautoescape\s*=\s*False\b|Environment\s*\((?![^)]*autoescape)[^)]*\)/g, requires: /jinja2/, confidence: 'medium',
    message: 'Without autoescaping, every variable rendered into HTML is a potential XSS sink.',
    fix: 'Use Environment(autoescape=select_autoescape(["html", "xml"])).',
  },
  {
    id: 'py-weak-hash', title: 'Weak hash algorithm (MD5/SHA-1)', severity: 'low', cwe: 327, owasp: 'A02', exts: PY,
    re: /\bhashlib\.(?:md5|sha1)\s*\((?![^)]*usedforsecurity\s*=\s*False)/g, confidence: 'medium',
    refine: ({ line }) => (/passw|pwd|secret|token|sign/i.test(line) ? 'high' : undefined),
    message: 'MD5 and SHA-1 are not collision-resistant and are far too fast for passwords.',
    fix: 'Use hashlib.sha256 for integrity, and argon2/bcrypt/scrypt for passwords. Pass usedforsecurity=False for non-security uses.',
  },
  {
    id: 'py-insecure-random', title: 'random module used for a security value', severity: 'medium', cwe: 338, owasp: 'A02', exts: PY,
    re: /\brandom\.(?:random|randint|choice|choices|randrange|getrandbits|sample)\s*\(/g, confidence: 'medium',
    refine: ({ line }) => (SECRETISH.test(line) ? undefined : false),
    message: 'The random module is a predictable Mersenne Twister; tokens made with it can be reconstructed.',
    fix: 'Use the secrets module: secrets.token_urlsafe(), secrets.choice().',
  },
  {
    id: 'py-mktemp', title: 'Race-prone tempfile.mktemp()', severity: 'medium', cwe: 377, owasp: 'A01', exts: PY,
    re: /\btempfile\.mktemp\s*\(/g, confidence: 'high',
    message: 'mktemp returns a name without creating the file, so another process can create it first (symlink attacks).',
    fix: 'Use tempfile.NamedTemporaryFile() or tempfile.mkstemp().',
  },
  {
    id: 'py-xml-xxe', title: 'XML parsed with the standard library', severity: 'low', cwe: 611, owasp: 'A05', exts: PY,
    re: /\b(?:xml\.etree\.(?:c?ElementTree)\.(?:parse|fromstring)|ET\.(?:parse|fromstring)|minidom\.parse(?:String)?|xml\.sax\.parse|lxml\.etree\.(?:parse|fromstring))\s*\(/g, confidence: 'low',
    message: 'The standard XML parsers are vulnerable to entity-expansion attacks (billion laughs) and lxml can resolve external entities.',
    fix: 'Parse untrusted XML with defusedxml.',
  },
  {
    id: 'py-world-writable', title: 'File permissions set to 777', severity: 'medium', cwe: 732, owasp: 'A01', exts: PY,
    re: /\bos\.chmod\s*\([^,]+,\s*0o?777\b/g, confidence: 'high',
    message: 'World-writable files can be modified by any user on the machine.',
    fix: 'Use the narrowest permissions needed, such as 0o600 for secrets and 0o644 for shared files.',
  },
  {
    id: 'py-ssh-autoadd', title: 'Paramiko trusts unknown host keys', severity: 'medium', cwe: 295, owasp: 'A07', exts: PY,
    re: /\bAutoAddPolicy\s*\(\s*\)|WarningPolicy\s*\(\s*\)/g, confidence: 'high',
    message: 'Accepting any host key disables SSH\'s protection against man-in-the-middle attacks.',
    fix: 'Load known hosts (client.load_system_host_keys()) and use RejectPolicy.',
  },
  {
    id: 'py-jwt-no-verify', title: 'JWT decoded without verifying the signature', severity: 'high', cwe: 347, owasp: 'A07', exts: PY,
    re: /\bjwt\.decode\s*\([^)]*(?:verify_signature["']?\s*:\s*False|verify\s*=\s*False)/g, confidence: 'high', inStrings: true,
    message: 'With signature verification off, anyone can forge tokens with whatever claims they like.',
    fix: 'Always verify: jwt.decode(token, key, algorithms=["HS256"]).',
  },
  {
    id: 'py-bind-all', title: 'Server binds to 0.0.0.0', severity: 'info', cwe: 605, owasp: 'A05', exts: PY,
    re: /\bhost\s*=\s*["']0\.0\.0\.0["']/g, confidence: 'low', inStrings: true,
    message: 'Binding to every interface exposes the service on all networks the host is attached to.',
    fix: 'Bind to 127.0.0.1 unless the service must be reachable externally (for example inside a container).',
  },
  {
    id: 'py-assert-auth', title: 'assert used for an access check', severity: 'medium', cwe: 617, owasp: 'A01', exts: PY,
    re: /^\s*assert\s+[^\n]*(?:is_admin|is_authenticated|has_perm|permission|authorized|is_staff|is_superuser|owner)/gm, confidence: 'medium',
    message: 'assert statements are removed when Python runs with -O, silently deleting the check.',
    fix: 'Use an explicit if-check that raises PermissionError or returns 403.',
  },
]
