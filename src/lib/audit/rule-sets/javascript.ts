import { isConstantString, jsxTag } from './jsx'
import { JS, SECRETISH, USER_INPUT, type CodeRule } from './shared'

/** JavaScript / TypeScript: eval, command and SQL injection, XSS sinks, TLS, CORS, JWT, SSRF, path traversal. */
export const JS_RULES: CodeRule[] = [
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
    refine: ({ line, text }) => {
      // a constant string defined in this file (an inline theme script, say) cannot carry user input
      const v = line.match(/__html:\s*([A-Za-z_$][\w$]*)\s*\}/)?.[1]
      if (v && isConstantString(text, v)) return false
      return /DOMPurify|sanitize-html|sanitize\(|xss\(|isomorphic-dompurify/.test(text) ? 'low' : undefined
    },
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
    // hashing to build ids, cache keys or ETags is not a security use
    refine: ({ line }) => (/passw|pwd|secret|token|sign/i.test(line) ? 'high' : /\b(id|key|cache|etag|hash|digest|fingerprint|dedupe?|checksum)\b/i.test(line) ? 'info' : undefined),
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
    // look at the whole JSX tag: rel often sits on another line
    refine: ({ match, text }) => (/\brel\s*=\s*["{'][^"'}]*no(?:opener|referrer)/.test(jsxTag(text, match.index!)) ? false : undefined),
    message: 'In older browsers the opened page can navigate your tab through window.opener (reverse tabnabbing). Modern browsers imply noopener, so the risk is small.',
    fix: 'Add rel="noopener noreferrer" to links that open a new tab.',
  },
  {
    id: 'js-listen-all-interfaces', title: 'Server binds to all network interfaces', severity: 'info', cwe: 605, owasp: 'A05', exts: JS,
    re: /\.listen\s*\([^)\n]*["']0\.0\.0\.0["']/g, confidence: 'low', inStrings: true,
    message: 'Binding to 0.0.0.0 exposes the service on every network the machine is on. That is expected in containers, but risky on a developer laptop.',
    fix: 'Bind to 127.0.0.1 for local-only services, or document why the service must be reachable externally.',
  },
]
