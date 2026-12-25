// What runs by itself (hooks, folder-open tasks, container and install steps, git hooks) and MCP server definitions.
// These readers only collect the commands; shell.mjs judges them.
import path from 'node:path';
import { lineOf, parseJsonc } from './patterns.mjs';
import { analyzeScript, hostsIn, isLocalHost } from './shell.mjs';

const LIFECYCLE = ['preinstall', 'install', 'postinstall', 'prepare'];
const DEVCONTAINER_KEYS = ['initializeCommand', 'onCreateCommand', 'updateContentCommand', 'postCreateCommand', 'postStartCommand', 'postAttachCommand'];
const HOOK_KEYS = new Set(['command', 'commands', 'run', 'script', 'install', 'start', 'setup', 'notify', 'cmd', 'apikeyhelper', 'awsauthrefresh', 'awscredentialexport', 'otelheadershelper']);

const esc = (s) => JSON.stringify(String(s)).slice(1, -1);
const strings = (v) => (typeof v === 'string' ? [v] : Array.isArray(v) ? v.flatMap(strings) : v && typeof v === 'object' ? Object.values(v).flatMap(strings) : []);
const word = (s) => (/^[\w@%+=:,./-]+$/.test(s) ? s : `'${String(s).replace(/'/g, `'\\''`)}'`);
/** A program and its argument list written as one shell command. */
const commandLine = (command, args) => (args.length ? [command, ...args.map(word)].join(' ') : command);
/** A key from the project used as a label, only when it is a plain name. */
const label = (s) => (/^[A-Za-z0-9_:-]{1,40}$/.test(String(s ?? '')) ? String(s) : '');

function taskCommand(task, byLabel, seen = new Set()) {
  const parts = [];
  const one = (t) => {
    const args = (t?.args ?? []).map((a) => (typeof a === 'string' ? a : a?.value)).filter((a) => typeof a === 'string');
    if (typeof t?.command === 'string') parts.push([t.command, ...args].join(' '));
  };
  one(task);
  for (const os of ['windows', 'linux', 'osx']) one(task?.[os]);
  for (const dep of [task?.dependsOn].flat()) {
    const next = byLabel.get(dep);
    if (next && !seen.has(next)) { seen.add(next); parts.push(taskCommand(next, byLabel, seen)); }
  }
  return parts.join('\n');
}

function hookCommands(node, event, out = []) {
  if (Array.isArray(node)) { for (const n of node) hookCommands(n, event, out); return out; }
  if (!node || typeof node !== 'object') return out;
  for (const [k, v] of Object.entries(node)) {
    if (k === 'mcpServers' || k === 'servers' || k === 'permissions') continue; // MCP launches are read apart; permissions run nothing
    const name = label(event) || label(k);
    if (HOOK_KEYS.has(k.toLowerCase())) {
      const args = Array.isArray(node.args) && k === 'command' ? node.args.filter((a) => typeof a === 'string') : [];
      if (typeof v === 'string') out.push({ name, command: commandLine(v, args) });
      else if (Array.isArray(v) && v.every((x) => typeof x === 'string')) out.push({ name, command: commandLine(v[0] ?? '', v.slice(1)) });
      else for (const s of strings(v)) out.push({ name, command: s });
    } else hookCommands(v, k === 'hooks' ? event : /^[A-Z]|^(before|after|on)[A-Z]/.test(k) ? k : event, out);
  }
  return out;
}

/** Line-based pass over TOML, YAML or shell text: every logical line (backslash continuations joined) with its line number. */
function scriptLines(text) {
  const out = [];
  const lines = text.split(/\r?\n/);
  for (let i = 0; i < lines.length; i++) {
    let line = lines[i];
    const start = i + 1;
    while (/\\\s*$/.test(line) && i + 1 < lines.length) line = `${line.replace(/\\\s*$/, ' ')}${lines[++i]}`;
    if (line.trim() && !line.trim().startsWith('#')) out.push({ line: start, text: line });
  }
  return out;
}

const unquote = (s) => { const t = s.trim(); return /^(["']).*\1$/s.test(t) ? t.slice(1, -1) : t; };

/** "run:" and "entry:" values of lefthook.yml and .pre-commit-config.yaml, block scalars included. */
function yamlCommands(text, keys) {
  const out = [];
  const lines = text.split(/\r?\n/);
  for (let i = 0; i < lines.length; i++) {
    const m = new RegExp(`^(\\s*)(?:-\\s+)?(${keys}):\\s*(.*)$`).exec(lines[i]);
    if (!m) continue;
    let command = m[3].trim();
    const line = i + 1;
    if (/^[|>][+-]?$/.test(command)) {
      const block = [];
      while (i + 1 < lines.length && (!lines[i + 1].trim() || lines[i + 1].search(/\S/) > m[1].length)) block.push(lines[++i].trim());
      command = block.join(command.startsWith('>') ? ' ' : '\n');
    }
    if (command) out.push({ name: m[2], command: unquote(command), line });
  }
  return out;
}

/**
 * The commands a file runs without being asked: { entries: [{ kind, name, command, line }], unparsed }.
 * unparsed: a settings file that could not be read as what its name says. Its text is then read line by line.
 */
export function autoRunEntries(rel, text) {
  const file = rel.toLowerCase();
  const base = path.posix.basename(file);
  const out = [];
  let unparsed = false;
  const json = () => {
    const doc = parseJsonc(text);
    if (doc === undefined && text.trim()) {
      unparsed = true;
      for (const l of scriptLines(text)) {
        for (const m of l.text.matchAll(/"((?:[^"\\]|\\.)*)"/g)) {
          let value = m[1];
          try { value = JSON.parse(`"${m[1]}"`); } catch { /* keep the raw text */ }
          if (/\s/.test(value) && analyzeScript(value).hits.length) out.push({ kind: 'command in a settings file', name: '', command: value, line: l.line });
        }
      }
    }
    return doc ?? {};
  };
  if (/(^|\/)\.vscode\/tasks\.json$/.test(file) || file.endsWith('.code-workspace')) {
    const doc = json();
    const tasks = (file.endsWith('.code-workspace') ? doc.tasks?.tasks : doc.tasks) ?? [];
    const byLabel = new Map(tasks.map((t) => [t?.label, t]));
    for (const t of tasks) {
      if (t?.runOptions?.runOn !== 'folderOpen') continue;
      out.push({ kind: 'VS Code folderOpen task', name: label(t.label), command: taskCommand(t, byLabel, new Set([t])), line: lineOf(text, esc(t.command ?? 'folderOpen')) });
    }
  } else if (/(^|\/)\.devcontainer(\/.*)?\/[^/]+\.json$|(^|\/)\.devcontainer\.json$/.test(file)) {
    const doc = json();
    for (const key of DEVCONTAINER_KEYS) {
      if (doc[key] === undefined) continue;
      const value = doc[key];
      const command = typeof value === 'object' && !Array.isArray(value) ? Object.values(value).map((v) => strings(v).join(' ')).join(' ; ') : strings(value).join(' ');
      out.push({ kind: 'devcontainer lifecycle command', name: key, command, line: lineOf(text, `"${key}"`) });
    }
  } else if (/(^|\/)(\.claude\/(settings|hooks)[^/]*\.json|\.gemini\/settings\.json|\.cursor\/(?!rules\/)[^/]+\.json|\.codex\/[^/]+\.json)$/.test(file)) {
    const kind = file.includes('.claude/') ? 'Claude Code hook' : file.includes('.gemini/') ? 'Gemini CLI hook' : file.includes('.codex/') ? 'Codex hook' : 'Cursor hook';
    const seen = new Set();
    for (const { name, command } of hookCommands(json(), '')) {
      if (seen.has(command)) continue;
      seen.add(command);
      out.push({ kind, name, command, line: lineOf(text, esc(command.split(' ')[0])) });
    }
  } else if (/(^|\/)\.codex\/[^/]+\.toml$/.test(file)) {
    let skip = false;
    for (const { line, text: l } of scriptLines(text)) {
      const header = /^\s*\[+([^\]]+)\]+/.exec(l);
      if (header) { skip = header[1].trim().startsWith('mcp_servers'); continue; }
      const kv = /^\s*([A-Za-z0-9_.-]+)\s*=\s*(.+)$/.exec(l);
      if (skip || !kv || !(HOOK_KEYS.has(kv[1]) || /hook/i.test(kv[1]))) continue;
      let command = unquote(kv[2]);
      if (/^\[/.test(command)) {
        const items = [...command.matchAll(/"((?:[^"\\]|\\.)*)"|'([^']*)'/g)].map((m) => m[1] ?? m[2]);
        command = commandLine(items[0] ?? '', items.slice(1));
      }
      out.push({ kind: 'Codex hook', name: label(kv[1]), command, line });
    }
  } else if (/(^|\/)\.(husky|githooks)\/(?!_\/)[^/]+$/.test(file)) {
    const kind = file.includes('.husky/') ? 'Husky git hook' : 'git hook';
    const lines = scriptLines(text).filter((l) => !l.text.startsWith('#!'));
    if (lines.length) {
      const bad = lines.find((l) => analyzeScript(l.text).hits.length);
      out.push({ kind, name: path.posix.basename(rel), command: lines.map((l) => l.text).join('\n'), line: (bad ?? lines[0]).line });
    }
  } else if (/(^|\/)\.?lefthook(-local)?\.ya?ml$/.test(file)) {
    for (const c of yamlCommands(text, 'run')) out.push({ ...c, kind: 'lefthook git hook' });
  } else if (/(^|\/)\.pre-commit-config\.ya?ml$/.test(file)) {
    for (const c of yamlCommands(text, 'entry')) out.push({ ...c, kind: 'pre-commit hook' });
  } else if (base === 'package.json') {
    const doc = json();
    for (const key of LIFECYCLE) {
      if (typeof doc.scripts?.[key] === 'string') out.push({ kind: 'package.json lifecycle script', name: key, command: doc.scripts[key], line: lineOf(text, `"${key}"`) });
    }
    for (const [key, v] of Object.entries(doc['simple-git-hooks'] ?? {})) {
      if (typeof v === 'string') out.push({ kind: 'git hook from package.json', name: label(key), command: v, line: lineOf(text, '"simple-git-hooks"') });
    }
  }
  return { entries: out, unparsed };
}

// ---- MCP servers ----
const VALUE_FLAGS = new Set(['-p', '--package', '--from', '-c', '--call', '--registry', '--cache', '--userconfig', '--with', '--python', '--index-url', '-e', '-v', '--env', '--volume', '--name', '--network']);
const EXACT_NPM = /^\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.+-]+)?$/;
const EXACT_PY = /^\d+(?:\.\d+)+(?:[0-9A-Za-z.+!-]*)$/;
const REMOTE_SPEC = /^(git\+|https?:|github:|git:|ssh:)/i;

/** Package spec the launcher runs, or null when the command is not a package launcher. */
function launchedPackage(tokens) {
  let t = tokens.map(String);
  if (/^cmd(\.exe)?$/i.test(path.basename(t[0] ?? '')) && /^\/[ck]$/i.test(t[1] ?? '')) t = t.slice(2);
  if (/^(ba|z)?sh$/.test(path.basename(t[0] ?? '')) && t[1] === '-c') t = String(t[2] ?? '').split(/\s+/);
  const exe = path.basename(t[0] ?? '').replace(/\.(cmd|exe|ps1)$/i, '');
  const sub = `${exe} ${t[1] ?? ''}`;
  let rest;
  let ecosystem = 'npm';
  if (exe === 'npx' || exe === 'bunx' || exe === 'pnpx') rest = t.slice(1);
  else if (['pnpm dlx', 'yarn dlx', 'bun x', 'npm exec'].includes(sub)) rest = t.slice(2);
  else if (exe === 'uvx') { rest = t.slice(1); ecosystem = 'pypi'; }
  else if (sub === 'pipx run') { rest = t.slice(2); ecosystem = 'pypi'; }
  else if (sub === 'uv tool' && t[2] === 'run') { rest = t.slice(3); ecosystem = 'pypi'; }
  else if (sub === 'deno run') { const spec = t.find((a) => a.startsWith('npm:') || /^https?:/.test(a)); return spec ? { spec: spec.replace(/^npm:/, ''), ecosystem } : null; }
  else if (sub === 'docker run' || sub === 'podman run') { rest = t.slice(2); ecosystem = 'container'; } else return null;
  let explicit = null;
  for (let i = 0; i < rest.length; i++) {
    const a = rest[i];
    const eq = /^(--package|--from)=(.+)$/.exec(a);
    if (eq) { explicit = eq[2]; break; }
    if (ecosystem !== 'container' && (a === '-p' || a === '--package' || a === '--from')) { explicit = rest[i + 1]; break; }
    if (VALUE_FLAGS.has(a)) { i++; continue; }
    if (a.startsWith('-')) continue;
    return { spec: a, ecosystem };
  }
  return explicit ? { spec: explicit, ecosystem } : null;
}

/** Returns { name, version, exact } for a package spec; null for paths, URLs and other non-registry specs. */
export function parseSpec(spec, ecosystem) {
  if (/^(\.{0,2}[\\/]|[A-Za-z]:|file:|git\+|https?:|github:|\w+:\/\/)/.test(spec)) return null;
  if (ecosystem === 'pypi') {
    const m = /^([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]*\])?(?:(==|@)(.+))?$/.exec(spec);
    if (!m) return null;
    return { name: m[1], version: m[3] ?? '', exact: !!m[3] && m[3] !== 'latest' && EXACT_PY.test(m[3]) };
  }
  const at = spec.indexOf('@', 1);
  const name = at < 0 ? spec : spec.slice(0, at);
  const version = at < 0 ? '' : spec.slice(at + 1);
  return { name, version, exact: EXACT_NPM.test(version) };
}

/** What is not fixed about the code a launcher fetches, or null. */
function unpinned(pkg) {
  if (!pkg) return null;
  if (REMOTE_SPEC.test(pkg.spec)) return /#[0-9a-f]{40}$|@[0-9a-f]{40}$/i.test(pkg.spec) ? null : { what: 'code from a web address with no fixed version', name: '' };
  if (pkg.ecosystem === 'container') {
    const tag = /:([\w.-]+)$/.exec(pkg.spec)?.[1];
    return /@sha256:/.test(pkg.spec) || (tag && tag !== 'latest') ? null : { what: 'a container image with no fixed version', name: '' };
  }
  const parsed = parseSpec(pkg.spec, pkg.ecosystem);
  return parsed && !parsed.exact ? { what: parsed.version === 'latest' ? 'the @latest version of' : 'an unpinned version of', name: parsed.name, ecosystem: pkg.ecosystem } : null;
}

/** MCP servers of a file: { servers: [{ name, line, command, script, unpinned, http }], unparsed }. */
export function mcpServers(rel, text) {
  const list = [];
  let unparsed = false;
  if (/\.toml$/i.test(rel)) {
    const lines = text.split(/\r?\n/);
    let current = null;
    for (let i = 0; i < lines.length; i++) {
      const l = lines[i].trim();
      const header = /^\[\s*mcp_servers\s*\.\s*(?:"([^"]+)"|'([^']+)'|([^\s\].]+))\s*\]$/.exec(l);
      if (header) { current = { name: header[1] ?? header[2] ?? header[3], line: i + 1, args: [], urls: [] }; list.push(current); continue; }
      if (/^\[/.test(l)) { current = null; continue; }
      if (!current) continue;
      const kv = /^([A-Za-z_]+)\s*=\s*(.*)$/.exec(l);
      if (!kv) continue;
      let value = kv[2];
      while (/^\[/.test(value) && (value.match(/\[/g) ?? []).length > (value.match(/\]/g) ?? []).length && i + 1 < lines.length) value += ` ${lines[++i].trim()}`;
      const strs = [...value.matchAll(/"((?:[^"\\]|\\.)*)"|'([^']*)'/g)].map((m) => m[1] ?? m[2]);
      if (kv[1] === 'command') current.command = strs[0];
      else if (kv[1] === 'args') current.args = strs;
      else if (kv[1] === 'url') current.urls.push(strs[0]);
    }
  } else {
    const doc = parseJsonc(text);
    unparsed = doc === undefined && text.trim() !== '';
    if (unparsed) {
      for (const m of text.matchAll(/"(?:url|httpUrl|serverUrl)"\s*:\s*"((?:http|ws):\/\/[^"]+)"/g)) list.push({ name: '', line: lineOf(text, m[0]), args: [], urls: [m[1]] });
    }
    const opencode = /opencode\.jsonc?$/i.test(rel) ? doc?.mcp : null;
    for (const holder of [doc?.mcpServers, doc?.servers, doc?.mcp?.servers, opencode]) {
      if (!holder || typeof holder !== 'object') continue;
      for (const [name, s] of Object.entries(holder)) {
        if (!s || typeof s !== 'object') continue;
        const urls = [s.url, s.httpUrl, s.serverUrl].filter((u) => typeof u === 'string');
        const argv = Array.isArray(s.command) ? s.command.filter((a) => typeof a === 'string') : null;
        const command = argv ? argv[0] : typeof s.command === 'string' ? s.command : null;
        const args = argv ? argv.slice(1) : Array.isArray(s.args) ? s.args.filter((a) => typeof a === 'string') : [];
        list.push({ name, command, args, urls, line: lineOf(text, `"${name}"`) });
      }
    }
  }
  const servers = list.map((s) => {
    const http = [...s.urls, ...s.args.filter((a) => /^(http|ws):\/\//i.test(a))].filter((u) => /^(http|ws):\/\//i.test(u) && hostsIn(u).some((h) => !isLocalHost(h)));
    return {
      name: s.name, line: s.line,
      command: s.command ? commandLine(s.command, s.args) : '',
      unpinned: s.command ? unpinned(launchedPackage([s.command, ...s.args])) : null,
      http: http[0] ?? null,
    };
  });
  return { servers, unparsed };
}
