import type { Severity } from './types'

/**
 * Static security rules (SAST). Each rule is a regular expression run over a file's source.
 *
 * To keep false positives down:
 *  - a match only counts when it starts in real code, not inside a comment or a string literal
 *    (the scanner checks the match offset against a masked copy of the file);
 *  - `requires` limits a rule to files that use the relevant API at all (e.g. `child_process`);
 *  - `refine` can drop or re-grade a match after looking at the line around it.
 */

export interface RuleContext {
  /** the full line containing the match */
  line: string
  match: RegExpMatchArray
  /** the whole file */
  text: string
  path: string
}

export interface CodeRule {
  id: string
  title: string
  severity: Severity
  cwe: number
  owasp: string
  exts: string[]
  re: RegExp
  requires?: RegExp
  /** return false to drop the match, a severity to re-grade it, or undefined to keep it */
  refine?: (c: RuleContext) => Severity | false | void
  /** allow matches that start inside a string (for rules about string contents) */
  inStrings?: boolean
  confidence: 'high' | 'medium' | 'low'
  message: string
  fix: string
}

export const JS = ['ts', 'tsx', 'js', 'jsx', 'mjs', 'cjs', 'mts', 'cts', 'vue', 'svelte', 'astro']
const PY = ['py']
const GO = ['go']
const JVM = ['java', 'kt', 'scala']
const PHP = ['php']
const RB = ['rb']
const C = ['c', 'cc', 'cpp', 'h', 'hpp']
const RS = ['rs']
const CS = ['cs']

const SECRETISH = /token|secret|passw|pwd|salt|nonce|otp|api[_-]?key|session|csrf|reset|verification|invite|auth/i
const USER_INPUT = /req\.(?:query|params|body|headers|cookies)|request\.(?:args|form|values|json|GET|POST|data|query_params)|\$_(?:GET|POST|REQUEST|COOKIE)|params\[|r\.URL\.Query|r\.FormValue|ctx\.(?:query|params|request\.body)|event\.(?:body|queryStringParameters)/

export const CODE_RULES: CodeRule[] = [
  /* ===================== JavaScript / TypeScript ===================== */
  {
    id: 'js-eval', title: 'Dynamic code execution with eval()', severity: 'high', cwe: 95, owasp: 'A03', exts: JS,
    re: /(?<![\w$.])eval\s*\(/g, confidence: 'medium',
    refine: ({ line }) => (USER_INPUT.test(line) ? 'critical' : undefined),
    message: 'eval() runs any string as code with full privileges. If any part of the string can be influenced by a user, a request or a file, this is remote code execution.',
    fix: 'Replace eval with a safe alternative: JSON.parse for data, a lookup table for dynamic dispatch, or a sandboxed expression parser.',
  },
  {
    id: 'js-new-function', title: 'Code built from strings with new Function()', severity: 'high', cwe: 95, owasp: 'A03', exts: JS,
    re: /\bnew\s+Function\s*\(/g, confidence: 'medium',
    message: 'new Function() compiles a string into code, which has the same injection risk as eval().',
    fix: 'Avoid compiling strings. Use closures, a dispatch map or a dedicated, sandboxed template engine.',
  },
  {
    id: 'js-string-timer', title: 'setTimeout/setInterval with a string', severity: 'medium', cwe: 95, owasp: 'A03', exts: JS,
    re: /\bset(?:Timeout|Interval)\s*\(\s*["'`]/g, confidence: 'high',
    message: 'Passing a string to setTimeout or setInterval makes the browser eval() it.',
    fix: 'Pass a function instead: setTimeout(() => doThing(), 100).',
  },
  {
    id: 'js-command-injection', title: 'Shell command built from variables', severity: 'high', cwe: 78, owasp: 'A03', exts: JS,
    re: /(?<![\w$])(?:exec|execSync)\s*\(\s*(?:`[^`]*\$\{|["'][^"'\n]*["']\s*\+|[\w$.]+\s*\+)/g,
    requires: /child_process|shelljs|['"]execa['"]/, confidence: 'medium',
    refine: ({ line }) => (USER_INPUT.test(line) ? 'critical' : undefined),
    message: 'exec() passes its argument to a shell. Interpolating variables into the command lets anyone who controls them run arbitrary commands (e.g. a filename like `x; rm -rf ~`).',
    fix: 'Use execFile/spawn with an argument array (no shell), and validate inputs against an allow-list.',
  },
  {
    id: 'js-spawn-shell', title: 'Child process spawned with shell: true', severity: 'medium', cwe: 78, owasp: 'A03', exts: JS,
    re: /\bshell\s*:\s*true\b/g, requires: /child_process|['"]execa['"]|cross-spawn/, confidence: 'medium',
    message: 'shell: true makes spawn/execFile interpret metacharacters, which re-opens command injection.',
    fix: 'Drop shell: true and pass arguments as an array.',
  },
  {
    id: 'js-vm-run', title: 'Code executed with the vm module', severity: 'medium', cwe: 95, owasp: 'A03', exts: JS,
    re: /\bvm\.(?:runInNewContext|runInThisContext|runInContext|compileFunction)\s*\(/g, confidence: 'medium',
    message: "Node's vm module is not a security sandbox; code run through it can escape to the host process.",
    fix: 'Do not run untrusted code with vm. Use an isolated process or a real sandbox (isolated-vm, a worker with no privileges).',
  },
  {
    id: 'js-inner-html', title: 'HTML assigned with innerHTML/outerHTML', severity: 'medium', cwe: 79, owasp: 'A03', exts: JS,
    re: /\.(?:inner|outer)HTML\s*\+?=(?!=)\s*([^;\n]*)/g, confidence: 'medium',
    refine: ({ match }) => {
      const rhs = (match[1] ?? '').trim()
      if (/^(["'])[^"'$]*\1\s*;?$/.test(rhs) || /^``$/.test(rhs) || rhs === '' ) return false // a constant string
      if (/DOMPurify|sanitize|escapeHtml|escape\(/.test(rhs)) return false
      return USER_INPUT.test(rhs) || /location\.|hash|search|URLSearchParams/.test(rhs) ? 'high' : undefined
    },
    message: 'Writing a dynamic string to innerHTML parses it as HTML, so any user-controlled part can inject <script> or event handlers (cross-site scripting).',
    fix: 'Use textContent for text, build elements with createElement, or sanitize with DOMPurify before assigning.',
  },
  {
    id: 'js-document-write', title: 'document.write()', severity: 'medium', cwe: 79, owasp: 'A03', exts: JS,
    re: /\bdocument\.write(?:ln)?\s*\(/g, confidence: 'medium',
    message: 'document.write injects raw HTML into the page and is a classic XSS sink.',
    fix: 'Create DOM nodes explicitly or use a framework that escapes output.',
  },
  {
    id: 'js-insert-adjacent-html', title: 'insertAdjacentHTML()', severity: 'medium', cwe: 79, owasp: 'A03', exts: JS,
    re: /\binsertAdjacentHTML\s*\(/g, confidence: 'low',
    message: 'insertAdjacentHTML parses its argument as HTML; dynamic content can inject script.',
    fix: 'Use insertAdjacentText or sanitize the HTML with DOMPurify first.',
  },
  {
    id: 'react-dangerous-html', title: 'dangerouslySetInnerHTML', severity: 'medium', cwe: 79, owasp: 'A03', exts: JS,
    re: /\bdangerouslySetInnerHTML\s*=?\s*\{?/g, confidence: 'medium',
    refine: ({ text }) => (/DOMPurify|sanitize-html|sanitize\(|xss\(|isomorphic-dompurify/.test(text) ? 'low' : undefined),
    message: "React escapes output by default; dangerouslySetInnerHTML opts out. If the HTML includes anything user-supplied (comments, markdown, CMS content) it can run script in your users' sessions.",
    fix: 'Render as text where possible. When HTML is required, sanitize it with DOMPurify (or sanitize-html on the server) right before rendering.',
  },
  {
    id: 'js-sql-injection', title: 'SQL query built with string interpolation', severity: 'high', cwe: 89, owasp: 'A03', exts: JS,
    re: /\.(?:query|execute|raw|run|all|get|prepare|\$queryRawUnsafe|\$executeRawUnsafe|unsafe)\s*\(\s*(?:`\s*(?:SELECT|INSERT|UPDATE|DELETE|WITH|REPLACE|MERGE)\b[^`]*\$\{|["']\s*(?:SELECT|INSERT|UPDATE|DELETE|WITH|REPLACE)\b[^"'\n]*["']\s*\+)/gi,
    confidence: 'high', refine: ({ line }) => (USER_INPUT.test(line) ? 'critical' : undefined),
    message: 'The SQL text is assembled from variables, so a crafted value can change the query (read other users\' data, drop tables, bypass login).',
    fix: 'Use parameterised queries: db.query("SELECT * FROM users WHERE id = $1", [id]), or a query builder / ORM that binds values.',
  },
  {
    id: 'js-prisma-unsafe', title: 'Prisma raw query with Unsafe API', severity: 'high', cwe: 89, owasp: 'A03', exts: JS,
    re: /\$(?:queryRawUnsafe|executeRawUnsafe)\s*\(/g, confidence: 'medium',
    message: '$queryRawUnsafe/$executeRawUnsafe do not escape interpolated values.',
    fix: 'Use the tagged-template forms $queryRaw`…${value}` which bind parameters safely.',
  },
  {
    id: 'js-nosql-injection', title: 'Request body passed straight into a MongoDB query', severity: 'high', cwe: 943, owasp: 'A03', exts: JS,
    re: /\.(?:find|findOne|findOneAndUpdate|updateOne|updateMany|deleteOne|deleteMany|countDocuments|where)\s*\(\s*req\.(?:body|query)\b/g, confidence: 'high',
    message: 'Passing req.body/req.query directly lets an attacker send operators like {"$ne": null} to bypass filters or log in without a password.',
    fix: 'Pick and validate individual fields (zod, joi), cast them to strings, or use express-mongo-sanitize.',
  },
  {
    id: 'js-path-traversal', title: 'File path built from request input', severity: 'high', cwe: 22, owasp: 'A01', exts: JS,
    re: /\b(?:readFile|readFileSync|createReadStream|writeFile|writeFileSync|appendFile|unlink|unlinkSync|rm|rmSync|sendFile|download|readdir|access|stat|open)\s*\([^)\n]*\breq\.(?:query|params|body)/g,
    confidence: 'high',
    message: 'A user-controlled value reaches a filesystem call. Inputs like ../../etc/passwd can read or overwrite files outside the intended folder.',
    fix: 'Resolve the path with path.resolve(base, input) and reject it unless it still starts with base; better, map IDs to known filenames.',
  },
  {
    id: 'js-path-join-input', title: 'path.join with request input', severity: 'medium', cwe: 22, owasp: 'A01', exts: JS,
    re: /\bpath\.(?:join|resolve)\s*\([^)\n]*\breq\.(?:query|params|body)/g, confidence: 'medium',
    message: 'path.join does not stop ../ sequences, so the result can escape the base directory.',
    fix: 'After joining, check that path.relative(base, result) does not start with ".." and is not absolute.',
  },
  {
    id: 'js-ssrf', title: 'Outbound request to a user-supplied URL', severity: 'high', cwe: 918, owasp: 'A10', exts: JS,
    re: /\b(?:fetch|axios(?:\.(?:get|post|put|delete|request))?|got|needle|request|superagent\.get|http\.get|https\.get)\s*\(\s*(?:`[^`]*\$\{\s*)?req\.(?:query|body|params)/g, confidence: 'high',
    message: 'The server fetches a URL chosen by the client. Attackers can point it at internal services or cloud metadata (169.254.169.254) to steal credentials.',
    fix: 'Allow-list destination hosts, block private IP ranges after DNS resolution, and disable redirects for user-supplied URLs.',
  },
  {
    id: 'js-open-redirect', title: 'Redirect to a user-supplied URL', severity: 'medium', cwe: 601, owasp: 'A01', exts: JS,
    re: /\b(?:res\.redirect|redirect|ctx\.redirect|reply\.redirect)\s*\(\s*(?:\d{3}\s*,\s*)?req\.(?:query|body|params)/g, confidence: 'high',
    message: 'Redirecting to a value from the request lets attackers craft links on your domain that bounce victims to phishing sites.',
    fix: 'Only redirect to relative paths or to an allow-list of known URLs.',
  },
  {
    id: 'js-reflected-xss', title: 'Request input echoed into a response', severity: 'medium', cwe: 79, owasp: 'A03', exts: JS,
    re: /\bres\.(?:send|write|end)\s*\(\s*(?:`[^`]*\$\{\s*req\.(?:query|params|body)|[^)\n]*\+\s*req\.(?:query|params|body))/g, confidence: 'high',
    message: 'User input is written into the HTTP response without escaping, which allows reflected XSS when the response is HTML.',
    fix: 'Return JSON (res.json) or escape the value with a template engine that auto-escapes.',
  },
  {
    id: 'js-weak-hash', title: 'Weak hash algorithm (MD5/SHA-1)', severity: 'low', cwe: 327, owasp: 'A02', exts: JS,
    re: /\bcreateHash\s*\(\s*["'](?:md5|sha1|md4)["']/gi, confidence: 'medium',
    refine: ({ line }) => (/passw|pwd|secret|token|sign/i.test(line) ? 'high' : undefined),
    message: 'MD5 and SHA-1 are broken for security use: collisions are cheap and they are far too fast for password hashing.',
    fix: 'Use SHA-256 for integrity checks, and bcrypt, scrypt or argon2 for passwords. MD5 is fine only for non-security uses such as cache keys.',
  },
  {
    id: 'js-weak-cipher', title: 'Weak or deprecated cipher', severity: 'medium', cwe: 327, owasp: 'A02', exts: JS,
    re: /\bcreateCipher(?:iv)?\s*\(\s*["'](?:des|des-ede|des-ede3|rc4|rc2|bf|blowfish|aes-\d+-ecb)[^"']*["']|\bcreateCipher\s*\(/gi, confidence: 'high',
    message: 'DES, RC4, Blowfish and ECB mode are broken or leak patterns; crypto.createCipher (no IV) is deprecated because it derives keys insecurely.',
    fix: 'Use crypto.createCipheriv with aes-256-gcm, a random 12-byte IV per message, and check the auth tag.',
  },
  {
    id: 'js-insecure-random', title: 'Math.random() used for a security value', severity: 'medium', cwe: 338, owasp: 'A02', exts: JS,
    re: /Math\.random\s*\(\s*\)/g, confidence: 'medium',
    refine: ({ line }) => (SECRETISH.test(line) ? undefined : false),
    message: 'Math.random() is predictable. Tokens, IDs or codes generated with it can be guessed.',
    fix: 'Use crypto.randomUUID(), crypto.getRandomValues() in browsers, or crypto.randomBytes() in Node.',
  },
  {
    id: 'js-tls-disabled', title: 'TLS certificate verification disabled', severity: 'high', cwe: 295, owasp: 'A02', exts: JS,
    re: /\brejectUnauthorized\s*:\s*false\b|NODE_TLS_REJECT_UNAUTHORIZED["'\]]?\s*=\s*["']?0/g, confidence: 'high', inStrings: true,
    message: 'With certificate checks off, anyone on the network path can impersonate the server and read or alter the traffic (man-in-the-middle).',
    fix: 'Keep verification on. For self-signed internal certs, pass the CA with the `ca` option instead of disabling checks.',
  },
  {
    id: 'js-cors-wildcard', title: 'CORS allows any origin', severity: 'medium', cwe: 942, owasp: 'A05', exts: JS,
    re: /\borigin\s*:\s*["']\*["']|Access-Control-Allow-Origin["']?\s*[,:]\s*["']\*["']/g, confidence: 'medium', inStrings: true,
    refine: ({ text }) => (/credentials\s*:\s*true/.test(text) ? 'high' : undefined),
    message: 'Any website can call this API from a visitor\'s browser. Combined with credentials or cookie auth, that exposes user data to other sites.',
    fix: 'List the exact origins that need access, and never combine a wildcard or reflected origin with credentials: true.',
  },
  {
    id: 'js-cors-reflect', title: 'CORS reflects any origin with credentials', severity: 'high', cwe: 942, owasp: 'A05', exts: JS,
    re: /\borigin\s*:\s*(?:true|\(\s*\w*\s*,\s*(?:cb|callback)\s*\)\s*=>\s*(?:cb|callback)\s*\(\s*null\s*,\s*true\s*\))/g, requires: /credentials\s*:\s*true/, confidence: 'medium',
    message: 'origin: true echoes back whatever Origin header the browser sends. With credentials enabled, every site on the internet can make authenticated requests as your users.',
    fix: 'Validate the origin against an allow-list before reflecting it.',
  },
  {
    id: 'js-jwt-none', title: 'JWT accepts the "none" algorithm', severity: 'critical', cwe: 347, owasp: 'A07', exts: JS,
    re: /algorithms?\s*:\s*\[?\s*["']none["']/gi, confidence: 'high', inStrings: true,
    message: 'Allowing alg "none" means tokens are accepted without any signature, so anyone can forge a session.',
    fix: 'Pin the expected algorithm, e.g. jwt.verify(token, key, { algorithms: ["RS256"] }).',
  },
  {
    id: 'js-jwt-decode-only', title: 'JWT decoded without verification', severity: 'medium', cwe: 345, owasp: 'A07', exts: JS,
    re: /\bjwt\.decode\s*\(/g, requires: /jsonwebtoken/, confidence: 'low',
    refine: ({ text }) => (/jwt\.verify\s*\(/.test(text) ? false : undefined),
    message: 'jwt.decode() only base64-decodes the token; it does not check the signature. Trusting its claims lets users edit their own role or user ID.',
    fix: 'Use jwt.verify() with the secret or public key and an explicit algorithms list.',
  },
  {
    id: 'js-jwt-hardcoded-secret', title: 'JWT signed with a hardcoded secret', severity: 'high', cwe: 798, owasp: 'A07', exts: JS,
    re: /\bjwt\.(?:sign|verify)\s*\([^,\n]+,\s*["'`][^"'`\n]{2,}["'`]/g, confidence: 'high',
    message: 'The signing secret is in source code, so anyone with repo access can mint valid tokens for any user.',
    fix: 'Load the secret from an environment variable or secret manager, and rotate the current one.',
  },
  {
    id: 'js-cookie-flags', title: 'Cookie without HttpOnly or Secure', severity: 'medium', cwe: 1004, owasp: 'A05', exts: JS,
    re: /\b(?:httpOnly|secure)\s*:\s*false\b/g, requires: /cookie|session/i, confidence: 'medium',
    message: 'Session cookies without HttpOnly can be stolen by any XSS; without Secure they are sent over plain HTTP.',
    fix: 'Set httpOnly: true, secure: true and sameSite: "lax" (or "strict") on session cookies.',
  },
  {
    id: 'js-token-localstorage', title: 'Credential stored in localStorage', severity: 'low', cwe: 922, owasp: 'A07', exts: JS,
    re: /\blocalStorage\.setItem\s*\(\s*([\w$.]+|["'`][^"'`]*["'`])/g, confidence: 'low',
    refine: ({ match, text }) => {
      const k = match[1]
      if (/token|jwt|auth|session|passw|secret|api[_-]?key|credential/i.test(k)) return undefined
      // the key may be a named constant: look up its value in the file
      const def = text.match(new RegExp(`\\b${k.replace(/[.$]/g, '\\$&')}\\s*=\\s*["'\`]([^"'\`]+)["'\`]`))
      return def && /token|jwt|auth|session|passw|secret|key|credential/i.test(def[1]) ? undefined : false
    },
    message: 'Anything in localStorage is readable by every script on the page, so one XSS bug leaks the credential. It also persists after the tab closes.',
    fix: 'Prefer HttpOnly, Secure cookies for session tokens. If a client-side key is unavoidable (bring-your-own-key apps), say so clearly and keep a strict Content-Security-Policy.',
  },
  {
    id: 'js-postmessage-wildcard', title: 'postMessage to any origin', severity: 'medium', cwe: 345, owasp: 'A01', exts: JS,
    re: /\.postMessage\s*\([^;\n]*,\s*["']\*["']\s*\)/g, confidence: 'high', inStrings: true,
    message: 'Sending with targetOrigin "*" delivers the message to whatever page is loaded in that window, including an attacker\'s.',
    fix: 'Pass the exact expected origin, and check event.origin in message listeners.',
  },
  {
    id: 'js-message-no-origin', title: 'message listener without an origin check', severity: 'low', cwe: 346, owasp: 'A01', exts: JS,
    re: /addEventListener\s*\(\s*["']message["']/g, confidence: 'low', inStrings: true,
    refine: ({ text }) => (/\.origin\b/.test(text) ? false : undefined),
    message: 'Any window can post messages to this page. Without checking event.origin, a malicious site can trigger the handler.',
    fix: 'Return early unless event.origin matches the origin you expect.',
  },
  {
    id: 'js-regex-injection', title: 'RegExp built from request input (ReDoS)', severity: 'medium', cwe: 1333, owasp: 'A03', exts: JS,
    re: /new\s+RegExp\s*\([^)\n]*\breq\.(?:query|body|params)/g, confidence: 'high',
    message: 'A user-supplied pattern can be crafted to take exponential time and freeze the Node event loop.',
    fix: 'Escape the input before building the regex, or use a plain string match.',
  },
  {
    id: 'js-unsafe-deserialize', title: 'Unsafe deserialization', severity: 'high', cwe: 502, owasp: 'A08', exts: JS,
    re: /\b(?:serialize\.unserialize|unserialize)\s*\(/g, requires: /node-serialize|serialize-to-js|funcster/, confidence: 'high',
    message: 'node-serialize and similar libraries can execute functions embedded in the payload, giving remote code execution.',
    fix: 'Use JSON.parse for data exchange and never deserialize untrusted input with a library that revives functions.',
  },
  {
    id: 'js-target-blank', title: 'target="_blank" without rel="noopener"', severity: 'info', cwe: 1022, owasp: 'A05', exts: ['tsx', 'jsx', 'vue', 'svelte', 'astro'],
    re: /target\s*=\s*["{']?_blank["'}]?/g, confidence: 'low', inStrings: true,
    refine: ({ line }) => (/rel\s*=\s*["{'][^"'}]*no(?:opener|referrer)/.test(line) ? false : undefined),
    message: 'In older browsers the opened page can navigate your tab through window.opener (reverse tabnabbing). Modern browsers imply noopener, so the risk is small.',
    fix: 'Add rel="noopener noreferrer" to links that open a new tab.',
  },
  {
    id: 'js-listen-all-interfaces', title: 'Server binds to all network interfaces', severity: 'info', cwe: 605, owasp: 'A05', exts: JS,
    re: /\.listen\s*\([^)\n]*["']0\.0\.0\.0["']/g, confidence: 'low', inStrings: true,
    message: 'Binding to 0.0.0.0 exposes the service on every network the machine is on. That is expected in containers, but risky on a developer laptop.',
    fix: 'Bind to 127.0.0.1 for local-only services, or document why the service must be reachable externally.',
  },

  /* ===================== Python ===================== */
  {
    id: 'py-eval-exec', title: 'Dynamic code execution with eval()/exec()', severity: 'high', cwe: 95, owasp: 'A03', exts: PY,
    re: /(?<![\w.])(?:eval|exec)\s*\(/g, confidence: 'medium',
    refine: ({ line }) => (USER_INPUT.test(line) || /input\(/.test(line) ? 'critical' : undefined),
    message: 'eval()/exec() run arbitrary Python. If the string can come from a user, a file or the network, this is remote code execution.',
    fix: 'Use ast.literal_eval for literals, json.loads for data, or an explicit dispatch dictionary.',
  },
  {
    id: 'py-pickle', title: 'Untrusted data deserialized with pickle', severity: 'medium', cwe: 502, owasp: 'A08', exts: PY,
    re: /\b(?:c?[Pp]ickle|dill|joblib|shelve|_pickle)\.(?:loads?|Unpickler|open)\s*\(/g, confidence: 'medium',
    refine: ({ line }) => (USER_INPUT.test(line) || /request|recv\(|urlopen/.test(line) ? 'critical' : undefined),
    message: 'Unpickling runs code chosen by whoever made the file. Loading a pickle from a user, an upload or the network gives them code execution.',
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

  /* ===================== C / C++ ===================== */
  {
    id: 'c-gets', title: 'gets() — unbounded read', severity: 'high', cwe: 242, owasp: 'A04', exts: C,
    re: /(?<![\w.>])gets\s*\(/g, confidence: 'high',
    message: 'gets() cannot limit input length and always allows buffer overflows. It was removed from C11.',
    fix: 'Use fgets(buf, sizeof buf, stdin).',
  },
  {
    id: 'c-unsafe-string', title: 'Unbounded string function', severity: 'medium', cwe: 120, owasp: 'A04', exts: C,
    re: /(?<![\w.>])(?:strcpy|strcat|sprintf|vsprintf|wcscpy|wcscat)\s*\(/g, confidence: 'medium',
    message: 'These functions do not check the destination size and are a common cause of buffer overflows.',
    fix: 'Use bounded versions (snprintf, strlcpy/strlcat) and pass the buffer size.',
  },
  {
    id: 'c-system', title: 'system() / popen()', severity: 'medium', cwe: 78, owasp: 'A03', exts: C,
    re: /(?<![\w.>])(?:system|popen)\s*\(/g, confidence: 'low',
    message: 'system() runs a shell; any interpolated data can inject commands.',
    fix: 'Use execve/posix_spawn with an argument vector.',
  },
  {
    id: 'c-format-string', title: 'printf with a non-literal format string', severity: 'medium', cwe: 134, owasp: 'A03', exts: C,
    re: /(?<![\w.>])(?:printf|fprintf\s*\(\s*\w+\s*,|syslog\s*\(\s*\w+\s*,)\s*\(?\s*[a-zA-Z_]\w*\s*\)/g, confidence: 'medium',
    message: 'Passing a variable as the format string lets %n and %x read or write memory.',
    fix: 'Always use a literal format: printf("%s", msg).',
  },

  /* ===================== Rust ===================== */
  {
    id: 'rs-tls-disabled', title: 'TLS certificate checks disabled', severity: 'high', cwe: 295, owasp: 'A02', exts: RS,
    re: /\.danger_accept_invalid_(?:certs|hostnames)\s*\(\s*true\s*\)/g, confidence: 'high',
    message: 'The client accepts invalid certificates or hostnames, enabling interception.',
    fix: 'Remove the danger_ call and add internal CAs with add_root_certificate.',
  },
  {
    id: 'rs-unsafe-block', title: 'unsafe block', severity: 'info', cwe: 242, owasp: 'A04', exts: RS,
    re: /\bunsafe\s*\{/g, confidence: 'low',
    message: 'unsafe opts out of the borrow checker; memory bugs inside it are possible.',
    fix: 'Keep unsafe blocks minimal, document the invariants with a // SAFETY: comment, and test them (Miri).',
  },
  {
    id: 'rs-sql-format', title: 'SQL built with format!()', severity: 'high', cwe: 89, owasp: 'A03', exts: RS,
    re: /\b(?:query|query_as|execute|sql_query)\s*(?:::<[^>]*>)?\s*\(\s*&?format!\s*\(\s*"[^"]*(?:SELECT|INSERT|UPDATE|DELETE|WHERE)/gi, confidence: 'high', inStrings: true,
    message: 'Formatting values into SQL allows injection.',
    fix: 'Use bind parameters: sqlx::query("… WHERE id = $1").bind(id).',
  },

  /* ===================== any language ===================== */
  {
    id: 'cleartext-http', title: 'Request sent over plain HTTP', severity: 'low', cwe: 319, owasp: 'A02', exts: [...JS, ...PY, ...GO, ...JVM, ...RB, ...PHP],
    re: /\b(?:fetch|axios\.\w+|axios|requests\.\w+|http\.Get|http\.Post|urlopen|got|HttpClient\.\w+|Net::HTTP\.get)\s*\(\s*["'`]http:\/\/(?!localhost|127\.|0\.0\.0\.0|\[::1\]|10\.|192\.168\.|example\.)/g, confidence: 'medium', inStrings: true,
    message: 'Data sent over http:// can be read and modified by anyone on the network path.',
    fix: 'Use https:// endpoints.',
  },
]
