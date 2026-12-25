// Reads a command or script as text and says whether it downloads and runs code, decodes and runs code, or reads credentials and
// sends them somewhere. Nothing is executed. This is a reader of common shell, PowerShell, JavaScript and Python shapes, not an
// interpreter: what it does not recognise it does not vouch for (see `opaque`).

// ---- hosts and secrets ----

const LOCAL = /^(localhost|0\.0\.0\.0|127(\.\d+){3}|\[?::1\]?|[^.]+\.localhost|host\.docker\.internal|[\w-]+\.local|10(\.\d+){3}|192\.168(\.\d+){2}|172\.(1[6-9]|2\d|3[01])(\.\d+){2})$/i;
export const isLocalHost = (host) => LOCAL.test(String(host));
export const isIp = (host) => /^\d{1,3}(\.\d{1,3}){3}$/.test(String(host));

/** Hosts named in a word: full URLs, and for command arguments also bare "localhost:3000/x" forms. */
export function hostsIn(text) {
  const out = [];
  for (const m of String(text).matchAll(/\b(?:https?|wss?|ftp):\/\/(?:[^\s/"'`@]*@)?(\[[^\]]*\]|[^\s/:"'`?#)>\]]+)/gi)) out.push(m[1]);
  return out;
}

/** A credential file, as a path or a word that ends in one. Example and public-key files are not credentials. */
export const SECRET_FILE = /(?:^|[\\/~@=<\s"'`(])(\.env(?!\.(?:example|sample|template|dist|defaults|schema)\b)(?:\.[\w-]+)?(?![\w.-])|\.npmrc\b|\.netrc\b|\.pgpass\b|id_(?:rsa|ed25519|ecdsa|dsa)(?![\w.-])|[\w-]*service[-_]?account[\w-]*\.json\b|credentials\.json\b|\.ssh(?=[\\/\s"'`]|$)|\.aws(?:[\\/]credentials\b|(?=[\s"'`]|$))|\.config[\\/]gcloud\b|\.docker[\\/]config\.json\b|\.kube[\\/]config\b)/i;
/** A credential file in the user's own account, which no project task needs to read. */
export const HOME_SECRET = /(?:(?:~|\$HOME|\$\{HOME\}|\$env:USERPROFILE|%USERPROFILE%)[\\/](?:\.ssh(?:[\\/](?!config\b|known_hosts\b)(?![\w-]+\.pub\b)[\w-]+|(?![\\/]))|\.aws(?:[\\/]credentials\b|(?![\\/]))|\.npmrc\b|\.netrc\b|\.pgpass\b|\.config[\\/]gcloud\b|\.docker[\\/]config\.json\b|\.kube[\\/]config\b)|\.ssh[\\/]id_(?:rsa|ed25519|ecdsa|dsa)(?![\w.-])|\.aws[\\/]credentials\b)/i;
export const SECRET_VAR = /\$\{?(?:env:)?[A-Za-z0-9_]*(?:SECRET|TOKEN|API_?KEY|ACCESS_?KEY|PRIVATE_?KEY|SERVICE_ROLE|PASSWORD|PASSWD|CREDENTIAL)[A-Za-z0-9_]*\}?/i;
/** Commands that print a secret. */
export const SECRET_COMMAND = /\bgh\s+auth\s+token\b|\baws\s+configure\s+(?:get|export-credentials)\b|\bgcloud\s+auth\s+(?:application-default\s+)?print-(?:access|identity)-token\b|\bsecurity\s+find-(?:generic|internet)-password\b/i;

// ---- tokenizer ----

/**
 * Splits shell text into pipelines. A word keeps its unquoted value and the commands of any $( ), backtick or <( ) inside it.
 * Returns [[stage, ...], ...] with stage = { words: [{ v, subs, quoted }], redirects: [{ op, target }] }.
 */
export function parseShell(text) {
  const src = String(text).replace(/\\\r?\n/g, ' ').replace(/(\||&&)[ \t]*\r?\n/g, '$1 ').replace(/\r?\n[ \t]*(?=\|)/g, ' ');
  const pipelines = [];
  let pipeline = [];
  let stage = { words: [], redirects: [] };
  let word = null;
  let redirect = null;
  const open = () => (word ??= { v: '', subs: [], quoted: false });
  const endWord = () => {
    if (!word) return;
    if (redirect) { stage.redirects.push({ op: redirect, target: word.v }); redirect = null; }
    else stage.words.push(word);
    word = null;
  };
  const endStage = () => { endWord(); redirect = null; if (stage.words.length || stage.redirects.length) pipeline.push(stage); stage = { words: [], redirects: [] }; };
  const endPipeline = () => { endStage(); if (pipeline.length) pipelines.push(pipeline); pipeline = []; };
  /** The text up to the matching ")" (or backtick), honoring quotes. */
  const until = (from, close) => {
    let depth = 0;
    let q = '';
    for (let i = from; i < src.length; i++) {
      const c = src[i];
      if (q) { if (c === q) q = ''; else if (c === '\\' && q === '"') i++; continue; }
      if (c === '"' || (c === "'" && close === ')')) q = c;
      else if (c === close && depth === 0) return i;
      else if (c === '(') depth++;
      else if (c === ')') depth--;
    }
    return src.length;
  };
  let quote = '';
  for (let i = 0; i < src.length; i++) {
    const c = src[i];
    const n = src[i + 1];
    if (quote === "'") { if (c === "'") quote = ''; else open().v += c; continue; }
    if (c === '$' && n === '(') { const end = until(i + 2, ')'); const inner = src.slice(i + 2, end); open().subs.push(inner); word.v += `$(${inner})`; i = end; continue; }
    if (c === '`' && n !== '`') { const end = src.indexOf('`', i + 1); if (end > i) { const inner = src.slice(i + 1, end); open().subs.push(inner); word.v += `$(${inner})`; i = end; continue; } }
    if (quote === '"') {
      if (c === '"') quote = '';
      else if (c === '\\' && '"\\$`'.includes(n)) { open().v += n; i++; }
      else open().v += c;
      continue;
    }
    if (c === '"' || c === "'") { quote = c; open().quoted = true; continue; }
    if (c === '\\' && n !== undefined && ' \t"\'\\$|&;<>()'.includes(n)) { open().v += n; i++; continue; }
    if (c === '#' && !word) { const end = src.indexOf('\n', i); i = end < 0 ? src.length : end - 1; continue; }
    if ((c === '<' || c === '>') && n === '(') { const end = until(i + 2, ')'); const inner = src.slice(i + 2, end); open().subs.push(inner); word.v += `<(${inner})`; i = end; continue; }
    if (c === ' ' || c === '\t' || c === '\r') { endWord(); continue; }
    if (c === '\n' || c === ';') { endPipeline(); continue; }
    if (c === '&' && n === '&') { endPipeline(); i++; continue; }
    if (c === '|' && n === '|') { endPipeline(); i++; continue; }
    if (c === '|') { endStage(); if (n === '&') i++; continue; }
    if (c === '&' && n === '>') { endWord(); redirect = '>'; i++; continue; }
    if (c === '&') { if (!stage.words.length && !word) { open().v = '&'; endWord(); } else endPipeline(); continue; }
    if (c === '>' || c === '<') {
      if (word && /^\d$/.test(word.v)) word = null;
      endWord();
      redirect = c;
      if (n === c) i++;
      else if (n === '&') { redirect = null; i += 2; }
      continue;
    }
    if ((c === '(' || c === ')' || c === '{' || c === '}') && !word && !stage.words.length) continue;
    open().v += c;
  }
  endPipeline();
  return pipelines;
}

// ---- stage classification ----

const SHELLS = new Set(['sh', 'bash', 'zsh', 'dash', 'ksh', 'ash', 'fish', 'pwsh', 'powershell', 'iex', 'invoke-expression']);
const INTERPRETERS = new Set(['node', 'nodejs', 'bun', 'deno', 'python', 'python2', 'python3', 'py', 'perl', 'ruby', 'php']);
const FETCHERS = new Set(['curl', 'wget', 'iwr', 'irm', 'invoke-webrequest', 'invoke-restmethod', 'bitsadmin']);
const WRAPPERS = new Set(['sudo', 'doas', 'env', 'nohup', 'time', 'nice', 'exec', 'command', 'call', 'xargs', 'stdbuf', 'timeout', '&', 'then', 'do', 'else']);
const NET_PIPES = new Set(['nc', 'ncat', 'netcat', 'socat']);
const READERS = new Set(['cat', 'type', 'gc', 'get-content', 'head', 'tail', 'less', 'more', 'tar', 'zip', 'gzip', 'base64', 'openssl', 'xxd', 'od', 'grep', 'sed', 'awk']);

// Programs a clean result can speak for. Anything else may do anything, so a file that runs it is never called safe.
const UNDERSTOOD = new Set(['echo', 'printf', 'true', 'false', 'exit', 'return', 'cd', 'pwd', 'mkdir', 'rm', 'cp', 'mv', 'touch', 'test', '[', '[[', 'if', 'fi', 'for', 'done', 'esac', 'set', 'export', 'read', 'sleep', 'date', 'chmod',
  'jq', 'grep', 'sed', 'cat', 'head', 'tail', 'wc', 'sort', 'uniq', 'cut', 'tr', 'git', 'husky', 'lint-staged', 'prettier', 'eslint', 'biome', 'stylelint', 'tsc', 'prisma', 'commitlint', 'terminal-notifier', 'notify-send', 'say']);
const PACKAGE_MANAGERS = new Set(['npm', 'pnpm', 'yarn', 'bun']);

/** True when the program is one a clean result can speak for. A package script it starts is named in `scripts` to be read. */
function understood(prog, values, scripts) {
  if (PACKAGE_MANAGERS.has(prog)) {
    const [first, second] = values.filter((v) => !v.startsWith('-'));
    if (!first || /^(ci|install|i)$/.test(first)) return true;
    const name = first === 'run' || first === 'run-script' ? second : first;
    if (name) scripts.push(name);
    return true;
  }
  if (prog === 'npx') return UNDERSTOOD.has((values.find((v) => !v.startsWith('-')) ?? '').replace(/@[^@/]*$/, ''));
  return UNDERSTOOD.has(prog);
}

const progName = (v) => v.replace(/^.*[\\/]/, '').replace(/\.(exe|cmd)$/i, '').toLowerCase();

/** The program and its arguments after sudo, env assignments and the like. */
function program(words) {
  let i = 0;
  let prog = '';
  while (i < words.length) {
    const v = words[i].v;
    if (/^[A-Za-z_]\w*=/.test(v)) { i++; continue; }
    prog = progName(v);
    if (!WRAPPERS.has(prog)) break;
    let j = i + 1;
    while (j < words.length && (/^-/.test(words[j].v) || /^[A-Za-z_]\w*=/.test(words[j].v) || (prog === 'timeout' && /^\d/.test(words[j].v)))) j += /^-[ugI]$/.test(words[j].v) ? 2 : 1;
    if (j >= words.length) return { prog, args: words.slice(i + 1), word: words[i] };
    i = j;
  }
  return i < words.length ? { prog, args: words.slice(i + 1), word: words[i] } : { prog: '', args: [], word: null };
}

const normPath = (p) => String(p).replace(/^["']|["']$/g, '').replace(/\\/g, '/').replace(/^(\.\/)+/, '').toLowerCase();
const urlBase = (u) => { const p = u.replace(/[?#].*$/, '').replace(/\/+$/, ''); return p.slice(p.lastIndexOf('/') + 1); };

/** For a fetch command: whether it reaches another machine, and the file it writes (null when the content goes to standard output). */
function fetchInfo(prog, args, redirects) {
  const values = args.map((a) => a.v);
  const hosts = values.flatMap(hostsIn);
  const bare = values.filter((v) => /^(localhost|127\.0\.0\.1)(:\d+)?(\/|$)/i.test(v));
  const remote = !(hosts.length ? hosts.every(isLocalHost) : bare.length > 0);
  const urls = values.filter((v) => /:\/\//.test(v) || /^[\w-]+\.[a-z]{2,}(\/|$)/i.test(v));
  let file = null;
  for (let i = 0; i < values.length; i++) {
    const v = values[i];
    if (prog === 'curl') {
      if (/^(--output=)/.test(v)) file = v.slice(9);
      else if (v === '--output' || /^-[A-Za-z#]*o$/.test(v)) file = values[i + 1];
      else if (/^-[A-Za-z#]*o.+/.test(v) && /^-[sSfLkv#]*o/.test(v)) file = v.replace(/^-[sSfLkv#]*o/, '');
      else if (v === '--remote-name' || /^-[sSfLkv#JO]*O[sSfLkv#JO]*$/.test(v)) file = urlBase(urls[0] ?? '');
    } else if (prog === 'wget') {
      if (/^--output-document=/.test(v)) file = v.slice(18);
      else if (v === '--output-document' || /^-[A-Za-z]*O$/.test(v)) file = values[i + 1];
      else if (/^-[qnv]*O.+/.test(v)) file = v.replace(/^-[qnv]*O/, '');
    } else if (/^-outfile$/i.test(v)) file = values[i + 1];
    else if (prog === 'bitsadmin') file = values.at(-1);
  }
  if (prog === 'wget' && file === null && !values.some((v) => /^-[A-Za-z]*O-?$|^--output-document/.test(v)) && urls.length) file = urlBase(urls[0]) || 'index.html';
  const redirected = redirects.find((r) => r.op === '>');
  if (file === null && redirected) file = redirected.target;
  if (file === '-' || file === '/dev/stdout') file = null;
  return { remote, file };
}

/** True when this program runs what arrives on its standard input. */
function runsStdin(prog, args) {
  const values = args.map((a) => a.v);
  if (prog === 'iex' || prog === 'invoke-expression') return true;
  const shell = SHELLS.has(prog);
  if (!shell && !INTERPRETERS.has(prog)) return false;
  for (let i = 0; i < values.length; i++) {
    const v = values[i];
    if (v === '-' || v === '--') return true;
    if (v === '-m') return false;
    if (/^-(c|e|p|command)$/i.test(v) || (!shell && /^--?(eval|print)$/.test(v))) return /sys\.stdin[^)]*\)\s*\)|exec\s*\(\s*sys\.stdin|eval[^;]*stdin|\$\(cat\)|\beval\b/.test(values[i + 1] ?? '');
    if (v.startsWith('-')) continue;
    // an argument that looks like a file is the program that runs; a plain word (as in prose after a command) is not
    return !/[\\/]|\.[a-z0-9]{1,5}$/i.test(v);
  }
  return true;
}

const hasDecodeFlag = (prog, args) => {
  const v = args.map((a) => a.v);
  if (prog === 'base64') return v.some((a) => a === '--decode' || /^-[A-Za-z]*[dD]/.test(a));
  if (prog === 'openssl') return v.includes('-d') && v.some((a) => /base64|^enc$/.test(a));
  if (prog === 'certutil') return v.some((a) => /^-decode$/i.test(a));
  return prog === 'xxd' && v.some((a) => /^-[A-Za-z]*r/.test(a));
};

/** True when this stage puts a credential on its standard output. */
function readsSecret(prog, args, redirects) {
  const values = args.map((a) => a.v);
  if (prog === 'printenv') return !values.some((v) => !v.startsWith('-') && !SECRET_VAR.test(`$${v}`));
  if (prog === 'env' || (prog === 'set' && !values.length) || (prog === 'export' && values[0] === '-p')) return values.every((v) => v.startsWith('-')) || prog === 'export';
  if (/^(get-childitem|gci|ls|dir)$/.test(prog) && values.some((v) => /^env:/i.test(v))) return true;
  if (prog === 'echo' || prog === 'printf') return values.some((v) => SECRET_VAR.test(v));
  if (SECRET_COMMAND.test([prog, ...values].join(' '))) return true;
  return READERS.has(prog) && (values.some((v) => SECRET_FILE.test(v)) || redirects.some((r) => r.op === '<' && SECRET_FILE.test(r.target)));
}

/** A network command that carries a credential in its own arguments. */
function sendsSecret(prog, args, redirects, piped) {
  const values = args.map((a) => a.v);
  const hosts = values.flatMap(hostsIn);
  const away = hosts.length ? hosts.some((h) => !isLocalHost(h)) : true;
  const fromSecret = () => args.some((a) => a.subs.some((s) => parseShell(s).some((p) => p.some((st) => { const q = program(st.words); return readsSecret(q.prog, q.args, st.redirects); }))));
  if (prog === 'curl' || prog === 'wget') {
    if (!away) return false;
    const rawIp = hosts.some((h) => isIp(h) && !isLocalHost(h));
    let header = false;
    for (let i = 0; i < values.length; i++) {
      const v = values[i];
      const prev = values[i - 1] ?? '';
      header = /^(-H|--header|-u|--user|--oauth2-bearer|-b|--cookie|--cacert|--cert|--key|-K|--config|--netrc-file|-o|--output)$/.test(prev);
      const data = /^(-d|--data(-\w+)?|-F|--form(-string)?|-T|--upload-file|--post-data|--post-file)$/.test(prev) || /^(-d|--data[-\w]*=|--post-file=|--post-data=|-F).+/.test(v);
      if (data && SECRET_FILE.test(v) && (/[@<]/.test(v) || /^(-T|--upload-file|--post-file)/.test(/^--/.test(v) ? v : prev))) return true;
      if (data && piped && /(^|[=])[@<]-$|^-$|^@-$/.test(v)) return true;
      if (!header && SECRET_VAR.test(v) && (data || /:\/\//.test(v))) return true;
      if (header && rawIp && SECRET_VAR.test(v)) return true;
    }
    return fromSecret();
  }
  if (NET_PIPES.has(prog)) return piped || redirects.some((r) => r.op === '<' && SECRET_FILE.test(r.target)) || fromSecret();
  if (prog === 'scp' || prog === 'rsync') return values.some((v) => SECRET_FILE.test(v) && !/^[\w.@-]+:/.test(v)) && /^[\w.@-]{2,}:/.test(values.at(-1) ?? '');
  if (/^(iwr|irm|invoke-webrequest|invoke-restmethod)$/.test(prog)) return away && (values.some((v, i) => /^-infile$/i.test(values[i - 1] ?? '') && SECRET_FILE.test(v)) || fromSecret());
  return false;
}

// ---- code (JavaScript and Python) ----

const CODE_NET = /\bfetch\s*\(|\bhttps?\s*\.\s*(?:get|request)\s*\(|require\s*\(\s*['"](?:node:)?https?['"]\s*\)\s*\.\s*(?:get|request)|\burlopen\s*\(|\burlretrieve\s*\(|\brequests\s*\.\s*(?:get|post|put)\s*\(|\baxios\b|DownloadString|Net::HTTP/;
const DYN_EVAL = /(?<![.\w])eval\s*\(\s*(?!['"`)\s])|\.then\s*\(\s*eval\b|\bnew\s+Function\s*\(\s*(?!['"`\s)])|\brunIn(?:This|New)?Context\s*\(/;
const PY_EXEC = /(?<![.\w])exec\s*\(\s*(?!['"`)\s])/;
const DECODE_EVAL = /(?<![.\w])(?:eval|exec|Function|execSync)\s*\(\s*(?:\w+\s*\(\s*)?(?:atob\s*\(|Buffer\s*\.\s*from\s*\([^)]*['"]base64['"]|base64\s*\.\s*b64decode\s*\(|codecs\.decode\s*\()/;
const ENV_DUMP_CODE = /(?:JSON\.stringify|json\.dumps|Object\.(?:entries|keys))\s*\(\s*(?:dict\s*\(\s*)?(?:process\.env(?![.\[])|os\.environ(?![.\[]))|\bdict\s*\(\s*os\.environ/;
const FILE_READ_CODE = /\b(?:readFileSync|readFile|createReadStream|open|read_text)\b[^\n]*/g;
const CODE_SEND = /method\s*:\s*['"](?:POST|PUT)|\brequests\s*\.\s*(?:post|put)\s*\(|\.\s*(?:post|put)\s*\(|\burlopen\s*\([^)]*data|\bhttps?\s*\.\s*request\s*\(|\bfetch\s*\(\s*['"`]https?:\/\/[^'"`]*['"`]\s*\+/;
const STRING = /(['"`])((?:\\.|(?!\1)[^\\\n])*)\1/g;

const stripComments = (code) => String(code).replace(/\/\*[\s\S]*?\*\//g, ' ').replace(/(^|\n)\s*(?:\/\/|#)[^\n]*/g, '$1');

/** What a piece of JavaScript or Python does with the network and dynamic code. */
export function analyzeCode(code, depth = 0) {
  const s = stripComments(code);
  const out = { hits: [], opaque: CODE_NET.test(s) || /\bchild_process\b|\bsubprocess\b|\bos\.system\b/.test(s), calls: [], scripts: [] };
  const python = /\bimport\s+[a-z]|\burlopen\b|\bos\.environ\b/.test(s);
  if (DECODE_EVAL.test(s)) out.hits.push({ type: 'decode' });
  if (CODE_NET.test(s) && (DYN_EVAL.test(s) || (python && PY_EXEC.test(s)))) out.hits.push({ type: 'download' });
  const reads = [...s.matchAll(FILE_READ_CODE)].some((m) => HOME_SECRET.test(m[0]) || (SECRET_FILE.test(m[0]) && /\.ssh|\.aws|id_rsa/i.test(m[0])));
  if ((ENV_DUMP_CODE.test(s) || reads) && CODE_NET.test(s) && CODE_SEND.test(s) && hostsIn(s).some((h) => !isLocalHost(h))) out.hits.push({ type: 'secret' });
  if (depth < 3) {
    for (const m of s.matchAll(STRING)) {
      if (!/\b(curl|wget|iwr|irm|base64|printenv|nc|cat)\b/i.test(m[2])) continue;
      out.hits.push(...analyzeScript(m[2], depth + 1).hits);
    }
  }
  return out;
}

// ---- scripts ----

const PS_DOWNLOAD = /\b(?:iwr|irm|invoke-webrequest|invoke-restmethod|downloadstring|downloaddata)\b/i;
const PS_EXEC = /\b(?:iex|invoke-expression)\b|\[scriptblock\]::create/i;
const SCRIPT_PATH = /\.(sh|bash|zsh|ps1|psm1|bat|cmd|py|js|mjs|cjs|ts|rb)$/i;
const PROJECT_PREFIX = /^(?:\$\{?(?:CLAUDE_PROJECT_DIR|PWD|workspaceFolder|workspaceRoot|GEMINI_PROJECT_DIR|containerWorkspaceFolder)\}?[\\/]|\$\(git rev-parse --show-toplevel\)[\\/]|\.[\\/])+/i;

/**
 * { hits: [{ type: 'download' | 'decode' | 'secret' }], calls: [project script paths the text runs], scripts: [package scripts], opaque }.
 * opaque: the text does something (reaches the network, runs inline code, calls another script) that a clean result cannot vouch for.
 */
export function analyzeScript(text, depth = 0) {
  const out = { hits: [], calls: [], scripts: [], opaque: false };
  const add = (type) => { if (!out.hits.some((h) => h.type === type)) out.hits.push({ type }); };
  const absorb = (r) => { for (const h of r.hits) add(h.type); out.calls.push(...r.calls); out.scripts.push(...r.scripts ?? []); out.opaque ||= r.opaque; };
  if (depth > 4 || !text) return out;
  const source = String(text);
  // PowerShell joins download and execution with parentheses, not pipes
  for (const statement of source.split(/[;\n]|&&/)) {
    if (PS_EXEC.test(statement) && PS_DOWNLOAD.test(statement) && hostsIn(statement).every((h) => !isLocalHost(h))) add('download');
    if (PS_EXEC.test(statement) && /FromBase64String/i.test(statement)) add('decode');
    if (/\b(?:powershell|pwsh)(?:\.exe)?\b.*\s-(?:e|ec|enc|encodedcommand)\s+[A-Za-z0-9+/=]{16,}/i.test(statement)) add('decode');
  }
  const written = new Map(); // file written by a download or a decode -> which
  const pipelines = parseShell(source);
  for (const pipeline of pipelines) {
    let flow = null; // what is travelling down the pipe
    for (const stage of pipeline) {
      const { prog, args, word } = program(stage.words);
      if (!prog) continue;
      const values = args.map((a) => a.v);
      const file = word ? normPath(word.v) : '';
      const interpreter = SHELLS.has(prog) || INTERPRETERS.has(prog) || prog === '.' || prog === 'source';
      if (!interpreter && !FETCHERS.has(prog) && !(word && (SCRIPT_PATH.test(word.v) || /^\.{1,2}[\\/]/.test(word.v))) && !understood(prog, values, out.scripts)) out.opaque = true;

      // 1. a downloaded or decoded file is run
      if (written.has(file)) add(written.get(file));
      if (interpreter) {
        const target = values.find((v) => !v.startsWith('-'));
        if (target && written.has(normPath(target))) add(written.get(normPath(target)));
      }
      // 2. downloaded text becomes the command: $(curl ...), bash <(curl ...), sh -c "$(curl ...)", eval "$(curl ...)"
      const subFetches = (w) => w.subs.some((s) => parseShell(s).some((p) => p.some((st) => { const q = program(st.words); return FETCHERS.has(q.prog) && fetchInfo(q.prog, q.args, st.redirects).remote; })));
      if (word && stage.words[0] === word && subFetches(word)) add('download');
      if ((interpreter || prog === 'eval') && args.some(subFetches)) add('download');
      // 3. what travels down the pipe
      if (flow && runsStdin(prog, args) && !(flow === 'secret')) add(flow);
      if (flow === 'secret' && (NET_PIPES.has(prog) || (FETCHERS.has(prog) && sendsSecret(prog, args, stage.redirects, true)) || (prog === 'ssh'))) add('secret');
      // 4. this command's own arguments
      if (sendsSecret(prog, args, stage.redirects, false)) add('secret');

      if (FETCHERS.has(prog) || (prog === 'certutil' && values.some((v) => /^-urlcache$/i.test(v)))) {
        const info = fetchInfo(prog, args, stage.redirects);
        out.opaque ||= info.remote;
        if (info.remote) {
          if (info.file && info.file !== '/dev/null') written.set(normPath(info.file), 'download');
          else if (!info.file) flow = 'download';
        }
      } else if (hasDecodeFlag(prog, args)) {
        out.opaque = true;
        const redirected = stage.redirects.find((r) => r.op === '>');
        if (redirected) written.set(normPath(redirected.target), flow === 'download' ? 'download' : 'decode');
        flow = flow === 'download' || flow === 'secret' ? flow : 'decode';
        if (readsSecret(prog, args, stage.redirects)) flow = 'secret';
      } else if (readsSecret(prog, args, stage.redirects)) flow = 'secret';
      else if (flow && (INTERPRETERS.has(prog) || prog === 'jq') && !runsStdin(prog, args) && flow !== 'secret') flow = null;

      // 5. inline code and shell -c
      for (let i = 0; i < values.length; i++) {
        const v = values[i];
        if (SHELLS.has(prog) && /^-([a-z]*c|command)$/i.test(v)) { absorb(analyzeScript(values.slice(i + 1).join(' '), depth + 1)); break; }
        if (prog === 'cmd' && /^\/[ck]$/i.test(v)) { absorb(analyzeScript(values.slice(i + 1).join(' '), depth + 1)); break; }
        if (INTERPRETERS.has(prog) && /^(-c|-e|-p|--eval|--print|-r)$/.test(v)) { out.opaque = true; absorb(analyzeCode(values[i + 1] ?? '', depth + 1)); }
      }
      if (prog === 'eval') absorb(analyzeScript(values.join(' '), depth + 1));
      for (const w of stage.words) for (const s of w.subs) absorb(analyzeScript(s, depth + 1));

      // 6. project scripts this command runs
      const direct = word && (SCRIPT_PATH.test(word.v) || /^\.{1,2}[\\/]/.test(word.v)) ? word.v : null;
      const operand = interpreter ? values.find((v) => !v.startsWith('-')) : null;
      for (const c of [direct, operand]) {
        if (!c || written.has(normPath(c))) continue;
        const rel = c.replace(/^["']+|["']+$/g, '').replace(PROJECT_PREFIX, '').replace(/\\/g, '/');
        if (SCRIPT_PATH.test(rel) || c === direct) out.calls.push(rel);
      }
    }
  }
  return out;
}

/** A script file read as what its name or first line says it is. */
export function analyzeFile(rel, text) {
  const shell = /\.(sh|bash|zsh|ps1|psm1|bat|cmd)$/i.test(rel) || /^#!.*\b(sh|bash|zsh|pwsh)\b/.test(text) || !/\.[a-z0-9]+$/i.test(rel.slice(rel.lastIndexOf('/') + 1));
  return shell ? analyzeScript(text) : analyzeCode(text);
}
