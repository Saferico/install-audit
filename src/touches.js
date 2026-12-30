'use strict';

// A tag says "network". This says which host. A tag says "credentials". This
// says which variable. The difference matters when you are reading a script at
// 2am and deciding whether to let it run.

const MAX_HOSTS = 8;
const MAX_ENV = 10;
const MAX_PATHS = 8;

const HOST_RE = /https?:\/\/([a-z0-9][a-z0-9.-]{0,80}\.[a-z]{2,})/gi;
const ENV_DOT_RE = /process\.env\.([A-Za-z_][A-Za-z0-9_]*)/g;
const ENV_INDEX_RE = /process\.env\[\s*['"]([A-Za-z_][A-Za-z0-9_]*)['"]\s*\]/g;
// `${JSON.stringify(x)}` is a JS template expression, not a shell variable:
// a shell read is `${NAME}` or `$NAME`, never `$NAME.` or `$NAME(`.
const ENV_SHELL_RE = /\$\{([A-Z][A-Z0-9_]{2,})\}|\$([A-Z][A-Z0-9_]{2,})(?![A-Za-z0-9_.(])/g;
const PATH_HOME_RE = /~\/[\w.@/-]{1,60}/g;
const PATH_SYSTEM_RE = /\/(?:etc|usr|opt|var|root|sbin|home)\/[\w.@/-]{1,60}/g;
const PATH_DOTFILE_RE = /\.(?:npmrc|netrc|gitconfig|git-credentials|bashrc|zshrc|bash_profile|zprofile|profile|ssh|aws|kube)(?:\/[\w./-]{0,40})?/g;

function trimPath(value) {
  return value.replace(/[.,;:'"`)\]}>]+$/, '').replace(/\/+$/, '');
}

function push(list, value, seen) {
  const item = trimPath(String(value || '').trim());
  if (!item || item.length < 2) return;
  const key = item.toLowerCase();
  if (seen.has(key)) return;
  seen.add(key);
  list.push(item);
}

function hostsIn(text, out, seen) {
  HOST_RE.lastIndex = 0;
  let match;
  while ((match = HOST_RE.exec(text)) !== null) {
    push(out, match[1].toLowerCase(), seen);
    if (out.length >= MAX_HOSTS) return;
  }
}

function envIn(text, out, seen) {
  for (const re of [ENV_DOT_RE, ENV_INDEX_RE, ENV_SHELL_RE]) {
    re.lastIndex = 0;
    let match;
    while ((match = re.exec(text)) !== null) {
      // $HOME, $PATH and friends show up in every shell script ever written;
      // they are still real reads, so they stay, but they sort last.
      push(out, match[1] || match[2], seen);
      if (out.length >= MAX_ENV) return;
    }
  }
}

// A short path inside a longer one adds nothing: keep the longest form.
function dropContained(paths) {
  const sorted = [...paths].sort((a, b) => b.length - a.length);
  const kept = [];
  for (const item of sorted) {
    if (kept.some((other) => other.toLowerCase().includes(item.toLowerCase()))) continue;
    kept.push(item);
  }
  return kept.reverse();
}

function pathsIn(text, out, seen) {
  for (const re of [PATH_HOME_RE, PATH_SYSTEM_RE, PATH_DOTFILE_RE]) {
    re.lastIndex = 0;
    let match;
    while ((match = re.exec(text)) !== null) {
      push(out, match[0], seen);
      if (out.length >= MAX_PATHS * 3) break;
    }
  }
  return dropContained(out).slice(0, MAX_PATHS);
}

function empty() {
  return { hosts: [], env: [], paths: [] };
}

// Returns what a chunk of text reaches for, in the order a reader cares about:
// where it sends data, what it reads, what it writes.
function touchesOf(text) {
  if (!text) return empty();
  const source = String(text);
  const hosts = [];
  const env = [];
  const paths = [];
  hostsIn(source, hosts, new Set());
  envIn(source, env, new Set());
  const kept = pathsIn(source, paths, new Set());
  return { hosts, env, paths: kept };
}

function mergeTouches(list) {
  const hosts = [];
  const env = [];
  const paths = [];
  const seenHosts = new Set();
  const seenEnv = new Set();
  const seenPaths = new Set();
  for (const item of list) {
    if (!item) continue;
    for (const host of item.hosts || []) push(hosts, host, seenHosts);
    for (const name of item.env || []) push(env, name, seenEnv);
    for (const p of item.paths || []) push(paths, p, seenPaths);
  }
  return {
    hosts: hosts.slice(0, MAX_HOSTS),
    env: env.slice(0, MAX_ENV),
    paths: dropContained(paths).slice(0, MAX_PATHS),
  };
}

function isEmptyTouches(touches) {
  return !touches || (!touches.hosts.length && !touches.env.length && !touches.paths.length);
}

function summarizeTouches(touches) {
  if (isEmptyTouches(touches)) return '';
  const parts = [];
  if (touches.hosts.length) parts.push(`${touches.hosts.length} host${touches.hosts.length === 1 ? '' : 's'}: ${touches.hosts.join(', ')}`);
  if (touches.env.length) parts.push(`${touches.env.length} env var${touches.env.length === 1 ? '' : 's'}: ${touches.env.join(', ')}`);
  if (touches.paths.length) parts.push(`${touches.paths.length} path${touches.paths.length === 1 ? '' : 's'}: ${touches.paths.join(', ')}`);
  return parts.join('; ');
}

module.exports = { touchesOf, mergeTouches, summarizeTouches, isEmptyTouches };
