'use strict';

const { lineOf, oneLine } = require('./util');

// Severity ladder used for both a single finding and a whole package.
const SEVERITY_ORDER = ['none', 'low', 'medium', 'high', 'critical'];

function rank(severity) {
  const i = SEVERITY_ORDER.indexOf(severity);
  return i === -1 ? 0 : i;
}

function maxSeverity(list) {
  let best = 'none';
  for (const s of list) if (rank(s) > rank(best)) best = s;
  return best;
}

// Every rule is a plain regex over comment-stripped script text. `tag` groups
// rules into capabilities; `severity` feeds the risk score; `label` is what a
// human reads.
const RULES = [
  {
    id: 'curl-pipe-shell',
    tag: 'remote-code',
    severity: 'critical',
    label: 'pipes a downloaded script into a shell',
    re: /\b(?:curl|wget)\b[^\n|;&]{0,200}\|\s*(?:sudo\s+)?(?:ba|z|da)?sh\b/g,
  },
  {
    id: 'curl-pipe-node',
    tag: 'remote-code',
    severity: 'critical',
    label: 'pipes a downloaded script into node',
    re: /\b(?:curl|wget)\b[^\n|;&]{0,200}\|\s*(?:node|python3?|perl)\b/g,
  },
  {
    id: 'curl-wget',
    tag: 'network',
    severity: 'high',
    label: 'uses curl or wget',
    re: /\b(?:curl|wget)\b/g,
  },
  {
    id: 'node-gyp',
    tag: 'native-build',
    severity: 'medium',
    label: 'compiles a native addon with node-gyp',
    re: /\bnode-gyp\b/g,
  },
  {
    id: 'prebuild-install',
    tag: 'download',
    severity: 'high',
    label: 'downloads a prebuilt binary with prebuild-install',
    re: /\bprebuild-install\b/g,
  },
  {
    id: 'node-pre-gyp',
    tag: 'download',
    severity: 'high',
    label: 'downloads or builds a binary with node-pre-gyp',
    re: /\bnode-pre-gyp\b/g,
  },
  {
    id: 'node-gyp-build',
    tag: 'native-build',
    severity: 'medium',
    label: 'loads or builds a binary with node-gyp-build',
    re: /\bnode-gyp-build\b/g,
  },
  {
    id: 'cmake-js',
    tag: 'native-build',
    severity: 'medium',
    label: 'builds with cmake-js',
    re: /\bcmake-js\b/g,
  },
  {
    id: 'cargo',
    tag: 'native-build',
    severity: 'medium',
    label: 'builds a Rust addon with cargo',
    re: /\bcargo\s+(?:build|install|run)\b/g,
  },
  {
    id: 'git-clone',
    tag: 'network',
    severity: 'high',
    label: 'clones a git repository',
    re: /\bgit\s+clone\b/g,
  },
  {
    id: 'npm-fetch',
    tag: 'network',
    severity: 'medium',
    label: 'runs npm to fetch more packages',
    re: /\bnpm\s+(?:i|install|ci|pack|exec)\b|\bnpx\s/g,
  },
  {
    id: 'url-literal',
    tag: 'network',
    severity: 'medium',
    label: 'contains a URL',
    re: /\bhttps?:\/\/[^\s'"`)\]]+/g,
  },
  {
    id: 'node-net-module',
    tag: 'network',
    severity: 'high',
    label: 'opens network connections',
    re: /\brequire\(\s*['"](?:node:)?(?:https?|net|dns|tls|dgram)['"]\s*\)|\bfrom\s+['"](?:node:)?(?:https?|net|tls|dns)['"]|\bfetch\(\s*['"`]https?:/g,
  },
  {
    id: 'fs-write',
    tag: 'filesystem',
    severity: 'medium',
    label: 'writes files',
    re: /\b(?:writeFileSync|writeFile|createWriteStream|appendFileSync|copyFileSync|mkdirSync|cpSync|renameSync)\b/g,
  },
  {
    id: 'home-path',
    tag: 'home',
    severity: 'high',
    label: 'reads or writes your home directory',
    re: /(?:~\/|\$HOME\b|process\.env\.HOME|os\.homedir\(\))/g,
  },
  {
    id: 'system-path',
    tag: 'filesystem',
    severity: 'high',
    label: 'touches a system path',
    re: /['"`]\/(?:etc|usr|opt|var|root|sbin)\/[^'"`\s]*/g,
  },
  {
    id: 'shell-rc',
    tag: 'filesystem',
    severity: 'high',
    label: 'touches a shell startup file',
    re: /\.(?:bashrc|zshrc|bash_profile|zprofile|profile)\b/g,
  },
  {
    id: 'ssh',
    tag: 'credentials',
    severity: 'critical',
    label: 'touches SSH keys or the SSH agent',
    re: /(?:\.ssh\b|id_rsa|id_ed25519|SSH_AUTH_SOCK|ssh-add|ssh-keygen)/g,
  },
  {
    id: 'npm-token',
    tag: 'credentials',
    severity: 'critical',
    label: 'reads npm auth tokens',
    re: /(?:\.npmrc\b|NODE_AUTH_TOKEN|NPM_TOKEN|_authToken)/g,
  },
  {
    id: 'git-token',
    tag: 'credentials',
    severity: 'critical',
    label: 'reads git or GitHub credentials',
    re: /(?:GITHUB_TOKEN|GH_TOKEN|\.git-credentials|GIT_ASKPASS|gh\s+auth\s+token)/g,
  },
  {
    id: 'cloud-creds',
    tag: 'credentials',
    severity: 'critical',
    label: 'reads cloud or cluster credentials',
    re: /(?:AWS_(?:ACCESS_KEY_ID|SECRET_ACCESS_KEY|SESSION_TOKEN)|GOOGLE_APPLICATION_CREDENTIALS|AZURE_[A-Z_]{3,}|VAULT_ADDR|VAULT_TOKEN|KUBECONFIG|\.kube\/config|169\.254\.169\.254)/g,
  },
  {
    id: 'keychain',
    tag: 'credentials',
    severity: 'critical',
    label: 'reads the system keychain',
    re: /(?:security\s+find-generic-password|keytar|keychain)/g,
  },
  {
    id: 'env-read',
    tag: 'env',
    severity: 'low',
    label: 'reads environment variables',
    re: /(?:process\.env\b|\bprintenv\b)/g,
  },
  {
    id: 'persistence',
    tag: 'persistence',
    severity: 'critical',
    label: 'installs persistence (cron, launchd, systemd)',
    re: /\b(?:crontab|launchctl|systemctl|schtasks)\b/g,
  },
  {
    id: 'privilege',
    tag: 'filesystem',
    severity: 'high',
    label: 'uses sudo, chmod or chown',
    re: /\b(?:sudo|chmod|chown)\b/g,
  },
  {
    id: 'rm',
    tag: 'filesystem',
    severity: 'high',
    label: 'deletes files',
    re: /\brm\s+-[rf]/g,
  },
  {
    id: 'git-hooks',
    tag: 'git-hooks',
    severity: 'low',
    label: 'installs git hooks',
    re: /\bhusky\b|\.git\/hooks/g,
  },
  {
    id: 'eval',
    tag: 'opaque',
    severity: 'high',
    label: 'evaluates code built at runtime (eval / new Function)',
    re: /\b(?:eval\s*\(|new\s+Function\s*\()/g,
  },
  {
    id: 'base64-payload',
    tag: 'opaque',
    severity: 'high',
    label: 'decodes an embedded base64 payload',
    re: /Buffer\.from\(\s*['"][A-Za-z0-9+/=]{40,}['"]\s*,\s*['"]base64['"]|atob\(\s*['"][A-Za-z0-9+/=]{40,}/g,
  },
  {
    id: 'child-process',
    tag: 'exec',
    severity: 'medium',
    label: 'spawns other programs',
    re: /\bchild_process\b|\bexecSync\b|\bspawnSync\b|\bexecFileSync\b/g,
  },
  {
    id: 'node-inline-program',
    tag: 'opaque',
    severity: 'high',
    label: 'runs an inline node program',
    re: /\bnode\s+(?:-e|--eval)\b|\bnode\s+-\s/g,
  },
  {
    id: 'hex-blob',
    tag: 'opaque',
    severity: 'medium',
    label: 'contains an encoded blob',
    re: /(?:\\x[0-9a-fA-F]{2}){12,}/g,
  },
];

// Whole script bodies that are known-cosmetic. Checked before rules run so that
// `node -e "try{require('./postinstall')}catch(e){}"` is not read as an opaque
// inline program.
const BENIGN_BODIES = [
  /^\s*(?:echo|printf)\b[^;&|]*$/,
  /^\s*husky(?:\s+install)?\s*$/,
  /^\s*node\s+-e\s+["']try\s*\{\s*require\(['"]\.\/postinstall['"]\)\s*\}catch\s*\(e\)\s*\{\s*\}["']\s*$/,
  /^\s*(?:node\s+)?\.?\/?node_modules\/\.bin\/opencollective\b/,
  /^\s*node\s+scripts\/banner\.js\s*$/,
];

function isBenignBody(body) {
  const trimmed = String(body || '').trim();
  return BENIGN_BODIES.some((re) => re.test(trimmed));
}

function scanText(text, opts = {}) {
  const findings = [];
  if (!text) return findings;
  for (const rule of RULES) {
    rule.re.lastIndex = 0;
    let match;
    while ((match = rule.re.exec(text)) !== null) {
      findings.push({
        rule: rule.id,
        tag: rule.tag,
        severity: rule.severity,
        label: rule.label,
        match: oneLine(match[0], 80),
        line: opts.trackLines === false ? null : lineOf(text, match.index),
        source: opts.source || 'script',
        file: opts.file || null,
      });
      if (match[0].length === 0) rule.re.lastIndex++;
    }
  }
  return findings;
}

function summarize(findings) {
  const tags = new Set();
  for (const f of findings) tags.add(f.tag);
  let risk = maxSeverity(findings.map((f) => f.severity));
  // Environment reads only matter when something else is going on.
  if (tags.has('env') && (tags.has('network') || tags.has('home') || tags.has('exec')) && rank(risk) < rank('high')) {
    risk = 'high';
  }
  if (tags.has('credentials') && tags.has('network')) risk = 'critical';
  return { tags: [...tags], risk };
}

module.exports = { RULES, SEVERITY_ORDER, rank, maxSeverity, scanText, summarize, isBenignBody };
