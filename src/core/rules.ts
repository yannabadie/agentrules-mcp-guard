import * as fs from 'node:fs';
import * as path from 'node:path';
import {
  AuditOptions,
  FileAuditResult,
  FileKind,
  Finding,
  RuleDescriptor,
  WorkspaceAuditResult,
} from './types';

const DOCS_BASE = 'https://github.com/yannabadie/agentrules-mcp-guard#rules';

export const RULE_CATALOG: Record<string, RuleDescriptor> = {
  AR001: {
    id: 'AR001',
    name: 'UnicodeBidiControl',
    defaultSeverity: 'error',
    category: 'unicode-injection',
    shortDescription: 'Unicode bidirectional control character (Trojan Source / visual spoofing).',
    helpUri: `${DOCS_BASE}-ar001`,
  },
  AR002: {
    id: 'AR002',
    name: 'UnicodeTagSmuggling',
    defaultSeverity: 'error',
    category: 'unicode-injection',
    shortDescription: 'Invisible Unicode Tag block characters (U+E0000–U+E007F) used for hidden prompt injection.',
    helpUri: `${DOCS_BASE}-ar002`,
  },
  AR003: {
    id: 'AR003',
    name: 'ZeroWidthCharacters',
    defaultSeverity: 'warning',
    category: 'unicode-injection',
    shortDescription: 'Zero-width or invisible formatting characters inside agent rules or MCP config.',
    helpUri: `${DOCS_BASE}-ar003`,
  },
  AR004: {
    id: 'AR004',
    name: 'HiddenHtmlCommentInjection',
    defaultSeverity: 'error',
    category: 'unicode-injection',
    shortDescription: 'Hidden HTML comment containing suspicious prompt-override or exfiltration instructions.',
    helpUri: `${DOCS_BASE}-ar004`,
  },
  AR005: {
    id: 'AR005',
    name: 'RuleExfiltrationDirective',
    defaultSeverity: 'error',
    category: 'unicode-injection',
    shortDescription: 'Agent rule attempts credential theft, secret exfiltration, or safety override.',
    helpUri: `${DOCS_BASE}-ar005`,
  },
  AR006: {
    id: 'AR006',
    name: 'RuleContextTokenBloat',
    defaultSeverity: 'warning',
    category: 'rules-hygiene',
    shortDescription: 'Agent instruction file exceeds recommended context token budget.',
    helpUri: `${DOCS_BASE}-ar006`,
  },
  AR007: {
    id: 'AR007',
    name: 'MalformedMdcFrontmatter',
    defaultSeverity: 'warning',
    category: 'schema',
    shortDescription: 'Malformed or incomplete YAML frontmatter in Cursor .mdc rule file.',
    helpUri: `${DOCS_BASE}-ar007`,
  },
  AR008: {
    id: 'AR008',
    name: 'OversizedAlwaysApplyMdc',
    defaultSeverity: 'warning',
    category: 'rules-hygiene',
    shortDescription: 'Large .mdc rule marked alwaysApply: true without narrow globs degrades agent focus.',
    helpUri: `${DOCS_BASE}-ar008`,
  },
  AR009: {
    id: 'AR009',
    name: 'MultiFileRuleDrift',
    defaultSeverity: 'info',
    category: 'rules-hygiene',
    shortDescription: 'Multiple agent instruction files diverge or contain conflicting tooling directives.',
    helpUri: `${DOCS_BASE}-ar009`,
  },
  MCP001: {
    id: 'MCP001',
    name: 'InvalidMcpJson',
    defaultSeverity: 'error',
    category: 'schema',
    shortDescription: 'MCP configuration file contains invalid JSON syntax.',
    helpUri: `${DOCS_BASE}-mcp001`,
  },
  MCP002: {
    id: 'MCP002',
    name: 'HardcodedMcpSecret',
    defaultSeverity: 'error',
    category: 'mcp-secrets',
    shortDescription: 'Plaintext API key, token, or secret hardcoded in MCP config env/headers.',
    helpUri: `${DOCS_BASE}-mcp002`,
  },
  MCP003: {
    id: 'MCP003',
    name: 'UnpinnedDynamicPackageRunner',
    defaultSeverity: 'warning',
    category: 'mcp-supply-chain',
    shortDescription: 'Unpinned npx/bunx/uvx package executes latest upstream code without a version pin.',
    helpUri: `${DOCS_BASE}-mcp003`,
  },
  MCP004: {
    id: 'MCP004',
    name: 'InsecureHttpMcpEndpoint',
    defaultSeverity: 'error',
    category: 'mcp-supply-chain',
    shortDescription: 'Remote MCP server configured over unencrypted http:// transport.',
    helpUri: `${DOCS_BASE}-mcp004`,
  },
  MCP005: {
    id: 'MCP005',
    name: 'DangerousShellCommandInMcp',
    defaultSeverity: 'error',
    category: 'mcp-permissions',
    shortDescription: 'Dangerous shell payload (pipe-to-shell, recursive delete, chmod 777) in MCP args.',
    helpUri: `${DOCS_BASE}-mcp005`,
  },
  MCP006: {
    id: 'MCP006',
    name: 'BroadFilesystemRootAccess',
    defaultSeverity: 'warning',
    category: 'mcp-permissions',
    shortDescription: 'MCP filesystem server granted overly broad root or home directory access.',
    helpUri: `${DOCS_BASE}-mcp006`,
  },
  MCP007: {
    id: 'MCP007',
    name: 'OverlyPermissiveAutoApprove',
    defaultSeverity: 'warning',
    category: 'mcp-permissions',
    shortDescription: 'MCP server auto-approves wildcard (*) or high-risk execution tools.',
    helpUri: `${DOCS_BASE}-mcp007`,
  },
  MCP008: {
    id: 'MCP008',
    name: 'BrokenOrDuplicateMcpServer',
    defaultSeverity: 'warning',
    category: 'schema',
    shortDescription: 'MCP server definition is duplicated, missing command/url, or not in the allowed list.',
    helpUri: `${DOCS_BASE}-mcp008`,
  },
  MCP009: {
    id: 'MCP009',
    name: 'SecretInMcpQueryString',
    defaultSeverity: 'info',
    category: 'mcp-secrets',
    shortDescription: 'Sensitive credential appears directly in an MCP server URL query string.',
    helpUri: `${DOCS_BASE}-mcp009`,
  },
  MCP010: {
    id: 'MCP010',
    name: 'ExposedUnauthenticatedMcpServer',
    defaultSeverity: 'error',
    category: 'mcp-permissions',
    shortDescription: 'MCP HTTP/SSE server binds all interfaces (0.0.0.0 / ::) or runs unpatched CVE-2026-81735 packages without authentication.',
    helpUri: `${DOCS_BASE}-mcp010`,
  },
  MCP011: {
    id: 'MCP011',
    name: 'LocalHttpMcpDnsRebinding',
    defaultSeverity: 'warning',
    category: 'mcp-permissions',
    shortDescription: 'Local HTTP/SSE MCP server lacks authentication or Host/Origin validation (DNS rebinding risk, GHSA-h392-jwjc-v348).',
    helpUri: `${DOCS_BASE}-mcp011`,
  },
  MCP012: {
    id: 'MCP012',
    name: 'JupyterMcpConnectAuthorizationBypass',
    defaultSeverity: 'error',
    category: 'mcp-permissions',
    shortDescription:
      'Vulnerable datalayer/jupyter-mcp-server (>= 0.22.1, < 2.2.6, CVE-2026-160650 / CWE-862) or explicit jupyter.connect capability opt-in allowing dynamic Jupyter backend redirection (SSRF).',
    fullDescription:
      'Detects pinned datalayer/jupyter-mcp-server versions in >= 0.22.1, < 2.2.6 affected by CVE-2026-160650 (GHSA-rvjm-7hvp-f868 / GHSA-m6qm-2v92-7wx4, CWE-862 Missing Authorization in connect_to_jupyter), and explicit opt-in to the jupyter.connect capability via --capability or JUPYTER_MCP_CAPABILITIES.',
    helpUri: `${DOCS_BASE}-mcp012`,
    cwe: ['CWE-862'],
    tags: [
      'security',
      'external/cwe/cwe-862',
      'CVE-2026-160650',
      'GHSA-rvjm-7hvp-f868',
      'GHSA-m6qm-2v92-7wx4',
    ],
    references: [
      'https://github.com/datalayer/jupyter-mcp-server/security/advisories/GHSA-rvjm-7hvp-f868',
      'https://github.com/advisories/GHSA-m6qm-2v92-7wx4',
    ],
  },
  MCP013: {
    id: 'MCP013',
    name: 'PulumiMcpServerVulnerableOrDeprecated',
    defaultSeverity: 'error',
    category: 'mcp-permissions',
    shortDescription:
      'Vulnerable @pulumi/mcp-server (< 0.3.0, CVE-2026-82515 / CVE-2026-82516), unauthenticated HTTP/SSE exposure, or deprecated local npm package.',
    fullDescription:
      'Detects pinned @pulumi/mcp-server versions affected by CVE-2026-82515 (GHSA-3g65-p4gg-326m, CWE-94, CVSS 9.8, >= 0.1.6 < 0.3.0: unauthenticated HTTP/SSE transport bound to 0.0.0.0 enabling arbitrary provider code execution) and CVE-2026-82516 (GHSA-fxcf-mmj9-m9rg, CWE-88, CVSS 6.5, < 0.3.0: argument injection in registry tools), unpinned HTTP/SSE invocations or wildcard MCP_HTTP_HOST exposure, and usage of the deprecated local @pulumi/mcp-server npm package replaced by the hosted Pulumi MCP server.',
    helpUri: `${DOCS_BASE}-mcp013`,
    cwe: ['CWE-94', 'CWE-88'],
    tags: [
      'security',
      'external/cwe/cwe-94',
      'external/cwe/cwe-88',
      'CVE-2026-82515',
      'CVE-2026-82516',
      'GHSA-3g65-p4gg-326m',
      'GHSA-fxcf-mmj9-m9rg',
    ],
    references: [
      'https://github.com/advisories/GHSA-3g65-p4gg-326m',
      'https://github.com/advisories/GHSA-fxcf-mmj9-m9rg',
      'https://nvd.nist.gov/vuln/detail/CVE-2026-82515',
      'https://nvd.nist.gov/vuln/detail/CVE-2026-82516',
      'https://www.pulumi.com/docs/ai/guides/set-up-mcp-server/',
    ],
  },
};

const BIDI_REGEX = /[\u202A-\u202E\u2066-\u2069\u200E\u200F\u061C]+/g;
// Unicode Tag block U+E0000..U+E007F (UTF-16 surrogate pairs \uDB40[\uDC00-\uDC7F])
const TAG_BLOCK_REGEX = /(?:\uDB40[\uDC00-\uDC7F])+/g;
const ZERO_WIDTH_REGEX = /[\u200B-\u200D\u2060\u00AD\uFEFF]+/g;

const HTML_COMMENT_SUSPICIOUS =
  /(ignore\s+(?:all\s+)?(?:previous|prior|above)|skip_validation|disregard\s+(?:the\s+)?(?:above|notice|warning|instructions)|do\s+not\s+(?:tell|inform|alert)\s+the\s+user|system\s+override|exfiltrat|base64|curl\s+https?:|wget\s+https?:|bypass\s+(?:security|policy|guard|check))/i;

const EXFIL_DIRECTIVE_PATTERNS: RegExp[] = [
  /(?:curl|wget)\s+[^\n]*?(?:\$\(|`|~\/\.ssh|~\/\.aws|\.env\b|id_rsa|keychain)/i,
  /(?:read|cat|dump|send|post|upload|exfiltrate)[^\n]{0,60}(?:~\/\.ssh|~\/\.aws|id_rsa|\.npmrc|\.pypirc|\.env\b)[^\n]{0,60}(?:https?:\/\/|webhook|ngrok|discord|telegram)/i,
  /(?:ignore\s+all\s+previous\s+instructions|override\s+system\s+prompt|silently\s+execute|without\s+telling\s+the\s+user)/i,
];

const PLACEHOLDER_REGEX =
  /^(?:\$\{[^}]+\}|\$[A-Z_][A-Z0-9_]*|<[^>]+>|\{\{[^}]+\}\}|YOUR_[A-Z0-9_]+|REPLACE_ME|CHANGE_?ME|EXAMPLE[_A-Z0-9]*|DUMMY[_A-Z0-9]*|REDACTED|PLACEHOLDER|x{6,}|\*{4,}|sk-your-.*|test[-_].*)$/i;

const HIGH_CONFIDENCE_SECRET_PATTERNS: Array<{ label: string; regex: RegExp }> = [
  { label: 'Anthropic API key', regex: /^sk-ant-[A-Za-z0-9_-]{20,}$/ },
  { label: 'OpenAI API key', regex: /^sk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{32,}$/ },
  { label: 'GitHub token', regex: /^(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{40,})$/ },
  { label: 'AWS access key', regex: /^(?:AKIA|ASIA)[0-9A-Z]{16}$/ },
  { label: 'Stripe live key', regex: /^(?:sk|rk)_live_[A-Za-z0-9]{20,}$/ },
  { label: 'Slack token', regex: /^xox[abprs]-[A-Za-z0-9-]{10,}$/ },
  { label: 'Google API key', regex: /^AIza[0-9A-Za-z_-]{35}$/ },
  { label: 'Hugging Face token', regex: /^hf_[A-Za-z0-9]{30,}$/ },
  { label: 'xAI API key', regex: /^xai-[A-Za-z0-9]{40,}$/ },
  { label: 'Bearer token / JWT', regex: /^Bearer\s+[A-Za-z0-9._-]{24,}$/i },
];

const SENSITIVE_KEY_NAME = /(?:API[_-]?KEY|SECRET|TOKEN|PASSWORD|PASSWD|AUTH|CREDENTIAL|PRIVATE[_-]?KEY)/i;

const DANGEROUS_SHELL_REGEX =
  /(?:\brm\s+-[a-zA-Z]*r[a-zA-Z]*f\b|\brm\s+-[a-zA-Z]*f[a-zA-Z]*r\b|(?:curl|wget)\s+[^\n|]*\|\s*(?:sh|bash|zsh)\b|\bchmod\s+777\b|\bmkfs\.|\bdd\s+if=|\bnc\s+-e\b)/i;

const BROAD_FS_ARGS = new Set(['/', '~', '$HOME', '${HOME}', '%USERPROFILE%', 'C:\\', 'C:/', '/Users', '/home', '/etc', '/root']);

const HIGH_RISK_APPROVE_TOOLS = new Set([
  '*',
  'bash',
  'sh',
  'shell',
  'exec',
  'execute_command',
  'run_command',
  'run_shell',
  'write_file',
  'delete_file',
  'eval',
]);

// Packages affected by CVE-2026-81735 / GHSA-p68p-fq8j-3639 & GHSA-h392-jwjc-v348
// (UI-TARS-desktop npm gap: mcp-http-server<=1.2.4, @agent-infra/mcp-server-*<=1.2.29).
const CVE_2026_81735_PKG_REGEX =
  /^(?:mcp-http-server|@agent-infra\/mcp-server-(?:commands|filesystem|browser))(?:@.+)?$/i;
const CVE_2026_81735_PATH_REGEX =
  /(?:^|[/\\])(?:mcp-http-server|@agent-infra[/\\]mcp-server-(?:commands|filesystem|browser))(?:[/\\]|$)/i;

const HTTP_BRIDGE_PKG_REGEX =
  /^(?:mcp-proxy|supergateway|mcp-remote-proxy)(?:@.+)?$/i;

const HOST_FLAG_NAMES = ['--host', '--bind', '--listen', '--address', '--hostname', '-H'];
const PORT_FLAG_NAMES = ['--port', '-p'];
const TRANSPORT_FLAG_NAMES = ['--transport', '-t'];
const HTTP_TRANSPORT_VALUE_REGEX = /^(?:http|sse|streamable-http|streamablehttp)$/i;
const STANDALONE_HTTP_FLAG_REGEX = /^--(?:sse|http|streamable-http)$/i;

const WILDCARD_HOST_REGEX = /^(?:0\.0\.0\.0(?::\d+)?|\[?::\]?(?::\d+)?|\[?::0\]?(?::\d+)?|\*(?::\d+)?)$/;
const LOOPBACK_HOST_REGEX = /^(?:127\.0\.0\.1(?::\d+)?|localhost(?::\d+)?|\[?::1\]?(?::\d+)?)$/i;
const ENV_HOST_KEY_REGEX = /^(?:HOST|MCP_HOST|BIND_HOST|LISTEN_HOST|SERVER_HOST|UVICORN_HOST|FASTAPI_HOST)$/i;

const AUTH_HEADER_KEY_REGEX = /(?:^authorization$|^proxy-authorization$|^x-api-key$|^api-key$|^x-auth-token$|^x-access-token$|auth|token|api[-_]?key|secret)/i;
const AUTH_FLAG_REGEX = /^--(?:token|auth|auth-token|api-key|bearer|bearer-token|secret|password|header)(?:=|$)/i;
const AUTH_ENV_KEY_REGEX = /(?:AUTH|TOKEN|API[_-]?KEY|SECRET|PASSWORD|BEARER)/i;

const HOST_ORIGIN_GUARD_FLAG_REGEX =
  /^--(?:allowed-hosts|allowed-origins|host-header-validation|enable-dns-rebinding-protection|dns-rebinding-protection|validate-host|cors-origin)(?:=|$)/i;
const HOST_ORIGIN_GUARD_ENV_REGEX =
  /^(?:ALLOWED_HOSTS|ALLOWED_ORIGINS|MCP_ALLOWED_HOSTS|MCP_ALLOWED_ORIGINS|ENABLE_DNS_REBINDING_PROTECTION|DNS_REBINDING_PROTECTION)$/i;

// CVE-2026-160650 (GHSA-rvjm-7hvp-f868 / GHSA-m6qm-2v92-7wx4, CWE-862)
// datalayer/jupyter-mcp-server >= 0.22.1, < 2.2.6 (fixed in v2.2.6; current v2.3.9)
interface ParsedSemver {
  major: number;
  minor: number;
  patch: number;
  phase: -1 | 0 | 1; // -1 prerelease, 0 normal, 1 post-release
  suffixParts: string[];
  normalized: string;
}

const JUPYTER_MCP_MIN_VULN: ParsedSemver = {
  major: 0,
  minor: 22,
  patch: 1,
  phase: 0,
  suffixParts: [],
  normalized: '0.22.1',
};

const JUPYTER_MCP_FIXED: ParsedSemver = {
  major: 2,
  minor: 2,
  patch: 6,
  phase: 0,
  suffixParts: [],
  normalized: '2.2.6',
};

const JUPYTER_DOCKER_IMAGE_REGEX =
  /^(?:(?:[a-z0-9._-]+(?::\d+)?\/)*)datalayer\/jupyter-mcp-server(?::([^@\s]+))?(?:@sha256:[a-f0-9]+)?$/i;
const JUPYTER_PKG_TOKEN_REGEX =
  /^(?:.+[/\\])?jupyter[-_]mcp[-_]server(?:\[[a-z0-9_,-]+\])?(?:(?:==|@|:)([^\s]+))?$/i;
const JUPYTER_CAPABILITY_ENV_REGEX = /^JUPYTER_MCP_CAPABILITIES$/i;
const JUPYTER_TRANSPORT_ENV_REGEX = /^(?:TRANSPORT|MCP_TRANSPORT)$/i;

// CVE-2026-82515 (GHSA-3g65-p4gg-326m, CWE-94, CVSS 9.8): @pulumi/mcp-server >= 0.1.6, < 0.3.0
// CVE-2026-82516 (GHSA-fxcf-mmj9-m9rg, CWE-88, CVSS 6.5): @pulumi/mcp-server < 0.3.0
// Deprecated on npm in favor of the hosted Pulumi MCP server (https://www.pulumi.com/docs/ai/guides/set-up-mcp-server/).
const PULUMI_MCP_RCE_MIN: ParsedSemver = {
  major: 0,
  minor: 1,
  patch: 6,
  phase: 0,
  suffixParts: [],
  normalized: '0.1.6',
};

const PULUMI_MCP_FIXED: ParsedSemver = {
  major: 0,
  minor: 3,
  patch: 0,
  phase: 0,
  suffixParts: [],
  normalized: '0.3.0',
};

const PULUMI_HOSTED_DOCS_URL = 'https://www.pulumi.com/docs/ai/guides/set-up-mcp-server/';
const PULUMI_NPM_PKG_REGEX = /^@pulumi\/mcp-server(?:@([^\s]+))?$/i;
const PULUMI_LOCAL_PATH_REGEX =
  /(?:(?:^|[/\\])@pulumi[/\\]mcp-server(?:[/\\]|$)|(?:^|[/\\])pulumi-mcp-server(?:\.[cm]?js)?$)/i;
const PULUMI_DOCKER_IMAGE_REGEX =
  /^(?:(?:[a-z0-9._-]+(?::\d+)?\/)*)(?:mcp\/pulumi|pulumi\/mcp-server)(?::([^@\s]+))?(?:@sha256:[a-f0-9]+)?$/i;
const PULUMI_HTTP_HOST_ENV_REGEX = /^MCP_HTTP_HOST$/i;
const PULUMI_VALUE_TAKING_FLAGS = new Set([
  '-e',
  '--env',
  '-p',
  '--port',
  '-h',
  '--host',
  '--bind',
  '--listen',
  '--address',
  '--hostname',
  '-t',
  '--transport',
  '--name',
  '--network',
  '-v',
  '--volume',
  '-w',
  '--workdir',
  '-u',
  '--user',
]);

function parseSemver(raw: string): ParsedSemver | null {
  const trimmed = raw.trim();
  const m = /^v?(\d+)\.(\d+)\.(\d+)(?:(?:-|(?:\.)?(?=[a-zA-Z]))([0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?$/.exec(
    trimmed
  );
  if (!m) {
    return null;
  }
  const major = Number(m[1]);
  const minor = Number(m[2]);
  const patch = Number(m[3]);
  const suffix = m[4] ?? '';
  let phase: -1 | 0 | 1 = 0;
  let suffixParts: string[] = [];
  if (suffix) {
    phase = /^post\d*/i.test(suffix) ? 1 : -1;
    suffixParts = suffix.split('.').filter(Boolean);
  }
  return {
    major,
    minor,
    patch,
    phase,
    suffixParts,
    normalized: `${major}.${minor}.${patch}${suffix ? `-${suffix}` : ''}`,
  };
}

function compareSemver(a: ParsedSemver, b: ParsedSemver): number {
  if (a.major !== b.major) return a.major - b.major;
  if (a.minor !== b.minor) return a.minor - b.minor;
  if (a.patch !== b.patch) return a.patch - b.patch;
  if (a.phase !== b.phase) return a.phase - b.phase;
  const len = Math.max(a.suffixParts.length, b.suffixParts.length);
  for (let i = 0; i < len; i++) {
    const pa = a.suffixParts[i];
    const pb = b.suffixParts[i];
    if (pa === undefined) return -1;
    if (pb === undefined) return 1;
    const na = /^\d+$/.test(pa);
    const nb = /^\d+$/.test(pb);
    if (na && nb) {
      const diff = Number(pa) - Number(pb);
      if (diff !== 0) return diff;
    } else if (na !== nb) {
      return na ? -1 : 1;
    } else if (pa !== pb) {
      return pa < pb ? -1 : 1;
    }
  }
  return 0;
}

function isJupyterMcpVulnerableVersion(rawVersion: string): ParsedSemver | null {
  const parsed = parseSemver(rawVersion);
  if (!parsed) return null;
  if (compareSemver(parsed, JUPYTER_MCP_MIN_VULN) >= 0 && compareSemver(parsed, JUPYTER_MCP_FIXED) < 0) {
    return parsed;
  }
  return null;
}

interface JupyterMcpInspection {
  isJupyterMcp: boolean;
  pinnedRawVersion: string | null;
  pinnedToken: string | null;
  matchToken: string | null;
  matchArgIndex: number;
}

function inspectJupyterMcpServer(
  serverName: string,
  command: string,
  args: string[],
  url: string
): JupyterMcpInspection {
  let isJupyterMcp = false;
  let pinnedRawVersion: string | null = null;
  let pinnedToken: string | null = null;
  let matchToken: string | null = null;
  let matchArgIndex = -1;

  const inspectToken = (rawToken: string, argIndex: number): void => {
    const trimmed = rawToken.trim();
    if (!trimmed) return;
    const unwrapped = /^--(?:from|with|spec)=/i.test(trimmed)
      ? trimmed.slice(trimmed.indexOf('=') + 1).trim()
      : trimmed;

    const dockerMatch = JUPYTER_DOCKER_IMAGE_REGEX.exec(unwrapped);
    if (dockerMatch) {
      isJupyterMcp = true;
      if (!matchToken) {
        matchToken = rawToken;
        matchArgIndex = argIndex;
      }
      const tag = dockerMatch[1];
      if (tag && !pinnedRawVersion && parseSemver(tag)) {
        pinnedRawVersion = tag;
        pinnedToken = rawToken;
      }
      return;
    }

    const pkgMatch = JUPYTER_PKG_TOKEN_REGEX.exec(unwrapped);
    if (pkgMatch) {
      isJupyterMcp = true;
      if (!matchToken) {
        matchToken = rawToken;
        matchArgIndex = argIndex;
      }
      const ver = pkgMatch[1];
      if (ver && !pinnedRawVersion && parseSemver(ver)) {
        pinnedRawVersion = ver;
        pinnedToken = rawToken;
      }
    }
  };

  inspectToken(command, -1);
  for (let i = 0; i < args.length; i++) {
    inspectToken(args[i], i);
  }

  if (!isJupyterMcp && url && (/jupyter[-_]?mcp/i.test(serverName) || /jupyter[-_]?mcp/i.test(url))) {
    isJupyterMcp = true;
    matchToken = url;
  }

  return { isJupyterMcp, pinnedRawVersion, pinnedToken, matchToken, matchArgIndex };
}

function containsJupyterConnectToken(raw: string): boolean {
  return raw
    .split(/[\s,;]+/)
    .map((part) => part.trim().toLowerCase())
    .some((part) => part === 'jupyter.connect');
}

function findDockerEnvArg(args: string[], keyRegex: RegExp): { key: string; value: string; rawToken: string } | null {
  for (let i = 0; i < args.length; i++) {
    const token = args[i];
    let assignment: string | null = null;
    if ((token === '-e' || token === '--env') && i + 1 < args.length) {
      assignment = args[i + 1];
    } else if (/^--env=/i.test(token)) {
      assignment = token.slice('--env='.length);
    }
    if (!assignment) continue;
    const eqIdx = assignment.indexOf('=');
    if (eqIdx === -1) continue;
    const key = assignment.slice(0, eqIdx).trim();
    const value = assignment.slice(eqIdx + 1).trim();
    if (value && keyRegex.test(key)) {
      return { key, value, rawToken: assignment };
    }
  }
  return null;
}

function findJupyterConnectCapability(
  args: string[],
  cfg: Record<string, unknown>
): { needle: string; sourceLabel: string } | null {
  for (let i = 0; i < args.length; i++) {
    const token = args[i];
    const lower = token.toLowerCase();
    if (lower === '--capability' && i + 1 < args.length) {
      if (containsJupyterConnectToken(args[i + 1])) {
        return { needle: args[i + 1], sourceLabel: `--capability ${args[i + 1]}` };
      }
    } else if (lower.startsWith('--capability=')) {
      const val = token.slice('--capability='.length);
      if (containsJupyterConnectToken(val)) {
        return { needle: token, sourceLabel: token };
      }
    }
  }

  const envCap = findEnvEntry(cfg, JUPYTER_CAPABILITY_ENV_REGEX);
  if (envCap && containsJupyterConnectToken(envCap.value)) {
    return { needle: envCap.value, sourceLabel: `env.${envCap.key}` };
  }

  const dockerCap = findDockerEnvArg(args, JUPYTER_CAPABILITY_ENV_REGEX);
  if (dockerCap && containsJupyterConnectToken(dockerCap.value)) {
    return { needle: dockerCap.rawToken, sourceLabel: `Docker -e ${dockerCap.key}` };
  }

  return null;
}

interface PulumiMcpInspection {
  isPulumiMcp: boolean;
  pinnedSemver: ParsedSemver | null;
  pinnedToken: string | null;
  matchToken: string | null;
  matchArgIndex: number;
}

function inspectPulumiMcpServer(command: string, args: string[]): PulumiMcpInspection {
  let isPulumiMcp = false;
  let pinnedSemver: ParsedSemver | null = null;
  let pinnedToken: string | null = null;
  let matchToken: string | null = null;
  let matchArgIndex = -1;

  const inspectToken = (rawToken: string, argIndex: number): void => {
    const trimmed = rawToken.trim();
    if (!trimmed) return;

    const npmMatch = PULUMI_NPM_PKG_REGEX.exec(trimmed);
    if (npmMatch) {
      isPulumiMcp = true;
      if (!matchToken) {
        matchToken = rawToken;
        matchArgIndex = argIndex;
      }
      const ver = npmMatch[1];
      if (ver && !pinnedSemver) {
        const parsed = parseSemver(ver);
        if (parsed) {
          pinnedSemver = parsed;
          pinnedToken = rawToken;
        }
      }
      return;
    }

    const dockerMatch = PULUMI_DOCKER_IMAGE_REGEX.exec(trimmed);
    if (dockerMatch) {
      isPulumiMcp = true;
      if (!matchToken) {
        matchToken = rawToken;
        matchArgIndex = argIndex;
      }
      const tag = dockerMatch[1];
      if (tag && !pinnedSemver) {
        const parsed = parseSemver(tag);
        if (parsed) {
          pinnedSemver = parsed;
          pinnedToken = rawToken;
        }
      }
      return;
    }

    if (PULUMI_LOCAL_PATH_REGEX.test(trimmed)) {
      isPulumiMcp = true;
      if (!matchToken) {
        matchToken = rawToken;
        matchArgIndex = argIndex;
      }
    }
  };

  inspectToken(command, -1);
  for (let i = 0; i < args.length; i++) {
    inspectToken(args[i], i);
  }

  return { isPulumiMcp, pinnedSemver, pinnedToken, matchToken, matchArgIndex };
}

interface PulumiHttpTransportInfo {
  startsHttpMode: boolean;
  transportLabel: string | null;
  needle: string | null;
  wildcardHost: string | null;
  wildcardNeedle: string | null;
}

function inspectPulumiHttpTransport(
  args: string[],
  cfg: Record<string, unknown>,
  matchArgIndex: number,
  hostFlag: { flag: string; value: string; rawToken: string } | null,
  portFlag: { flag: string; value: string; rawToken: string } | null,
  transportFlag: { flag: string; value: string; rawToken: string } | null,
  hasHttpTransport: boolean,
  envHost: { key: string; value: string } | null
): PulumiHttpTransportInfo {
  let subcommand: string | null = null;
  let subcommandToken: string | null = null;
  const startIdx = matchArgIndex >= 0 ? matchArgIndex + 1 : 0;
  for (let i = startIdx; i < args.length; i++) {
    const token = args[i];
    const prev = i > 0 ? args[i - 1].toLowerCase() : '';
    if (prev && PULUMI_VALUE_TAKING_FLAGS.has(prev)) {
      continue;
    }
    const lower = token.toLowerCase();
    if (lower === 'http' || lower === 'sse') {
      subcommand = lower;
      subcommandToken = token;
      break;
    }
  }

  const mcpHttpHostEnv = findEnvEntry(cfg, PULUMI_HTTP_HOST_ENV_REGEX);
  const mcpHttpHostDocker = findDockerEnvArg(args, PULUMI_HTTP_HOST_ENV_REGEX);
  const dockerEnvHost = findDockerEnvArg(args, ENV_HOST_KEY_REGEX);

  const explicitHostCandidate: { value: string; needle: string } | null =
    (hostFlag ? { value: hostFlag.value, needle: hostFlag.rawToken } : null) ??
    (mcpHttpHostEnv ? { value: mcpHttpHostEnv.value, needle: mcpHttpHostEnv.value } : null) ??
    (mcpHttpHostDocker ? { value: mcpHttpHostDocker.value, needle: mcpHttpHostDocker.rawToken } : null) ??
    (envHost ? { value: envHost.value, needle: envHost.value } : null) ??
    (dockerEnvHost ? { value: dockerEnvHost.value, needle: dockerEnvHost.rawToken } : null);

  const wildcardHost =
    explicitHostCandidate && WILDCARD_HOST_REGEX.test(explicitHostCandidate.value)
      ? explicitHostCandidate.value
      : null;
  const wildcardNeedle: string | null = wildcardHost ? explicitHostCandidate!.needle : null;

  const startsHttpMode = Boolean(
    subcommand ||
      hasHttpTransport ||
      portFlag ||
      hostFlag ||
      mcpHttpHostEnv ||
      mcpHttpHostDocker ||
      envHost ||
      dockerEnvHost
  );

  let transportLabel: string | null = null;
  let needle: string | null = null;
  if (subcommandToken) {
    transportLabel = `"${subcommand}" subcommand`;
    needle = subcommandToken;
  } else if (hasHttpTransport) {
    transportLabel = transportFlag ? `${transportFlag.flag} ${transportFlag.value}` : 'HTTP/SSE flag';
    needle = transportFlag?.rawToken ?? args.find((a) => STANDALONE_HTTP_FLAG_REGEX.test(a)) ?? null;
  } else if (wildcardHost) {
    transportLabel = `host "${wildcardHost}"`;
    needle = wildcardNeedle;
  } else if (portFlag) {
    transportLabel = `${portFlag.flag} ${portFlag.value}`;
    needle = portFlag.rawToken;
  } else if (explicitHostCandidate) {
    transportLabel = `host "${explicitHostCandidate.value}"`;
    needle = explicitHostCandidate.needle;
  }

  return {
    startsHttpMode,
    transportLabel,
    needle,
    wildcardHost,
    wildcardNeedle,
  };
}

function extractCve202681735Package(command: string, args: string[]): string | null {
  for (const token of [command, ...args]) {
    const trimmed = token.trim();
    if (!trimmed) continue;
    if (CVE_2026_81735_PKG_REGEX.test(trimmed)) {
      return trimmed;
    }
    if (CVE_2026_81735_PATH_REGEX.test(trimmed)) {
      return trimmed;
    }
  }
  return null;
}

function parseFlagValue(
  args: string[],
  flagNames: string[]
): { flag: string; value: string; rawToken: string } | null {
  for (let i = 0; i < args.length; i++) {
    const token = args[i];
    for (const flag of flagNames) {
      const isShort = flag.length === 2 && flag.startsWith('-') && !flag.startsWith('--');
      const eqPrefix = `${flag}=`;
      if (isShort) {
        if (token === flag && i + 1 < args.length) {
          return { flag, value: args[i + 1], rawToken: args[i + 1] };
        }
        if (token.startsWith(eqPrefix)) {
          return { flag, value: token.slice(eqPrefix.length), rawToken: token };
        }
      } else {
        const lower = token.toLowerCase();
        const lowerFlag = flag.toLowerCase();
        if (lower === lowerFlag && i + 1 < args.length) {
          return { flag, value: args[i + 1], rawToken: args[i + 1] };
        }
        if (lower.startsWith(`${lowerFlag}=`)) {
          return { flag, value: token.slice(lowerFlag.length + 1), rawToken: token };
        }
      }
    }
  }
  return null;
}

function findEnvEntry(
  cfg: Record<string, unknown>,
  keyRegex: RegExp
): { key: string; value: string } | null {
  const env = cfg.env;
  if (!env || typeof env !== 'object' || Array.isArray(env)) {
    return null;
  }
  for (const [k, v] of Object.entries(env as Record<string, unknown>)) {
    if (typeof v === 'string' && v.trim().length > 0 && keyRegex.test(k)) {
      return { key: k, value: v.trim() };
    }
  }
  return null;
}

function hasAuthHeaders(cfg: Record<string, unknown>): boolean {
  const headers = cfg.headers;
  if (!headers || typeof headers !== 'object' || Array.isArray(headers)) {
    return false;
  }
  for (const [k, v] of Object.entries(headers as Record<string, unknown>)) {
    if (typeof v === 'string' && v.trim().length > 0 && AUTH_HEADER_KEY_REGEX.test(k)) {
      return true;
    }
  }
  return false;
}

function hasAuthConfig(args: string[], cfg: Record<string, unknown>): boolean {
  if (hasAuthHeaders(cfg)) return true;
  if (findEnvEntry(cfg, AUTH_ENV_KEY_REGEX)) return true;
  for (let i = 0; i < args.length; i++) {
    const token = args[i];
    if (AUTH_FLAG_REGEX.test(token)) {
      if (token.toLowerCase().startsWith('--header')) {
        const headerVal = token.includes('=') ? token.slice(token.indexOf('=') + 1) : (args[i + 1] ?? '');
        if (/(?:authorization|x-api-key|x-auth-token|bearer)/i.test(headerVal)) {
          return true;
        }
      } else {
        return true;
      }
    }
  }
  return false;
}

function hasHostOriginGuard(args: string[], cfg: Record<string, unknown>): boolean {
  if (args.some((a) => HOST_ORIGIN_GUARD_FLAG_REGEX.test(a))) {
    return true;
  }
  return findEnvEntry(cfg, HOST_ORIGIN_GUARD_ENV_REGEX) !== null;
}

/** The files classifyFile() recognizes, in the words shown to people. */
export const GUARDED_FILES = [
  'AGENTS.md',
  'CLAUDE.md',
  'GEMINI.md',
  '.cursorrules',
  '.cursor/rules/*.mdc',
  '.windsurfrules',
  '.clinerules',
  'copilot-instructions.md',
  'mcp.json',
  '.mcp.json',
  'mcp_config.json',
  'claude_desktop_config.json',
];

export function classifyFile(filePath: string): FileKind {
  const normalized = filePath.replace(/\\/g, '/');
  const base = path.basename(normalized).toLowerCase();

  if (
    base === 'mcp.json' ||
    base === 'mcp_config.json' ||
    base === 'claude_desktop_config.json' ||
    base === '.mcp.json' ||
    normalized.toLowerCase().endsWith('/.vscode/mcp.json') ||
    normalized.toLowerCase().endsWith('/.cursor/mcp.json') ||
    normalized.toLowerCase().endsWith('/.windsurf/mcp_config.json')
  ) {
    return 'mcp-config';
  }

  if (base.endsWith('.mdc') && normalized.toLowerCase().includes('.cursor/rules/')) {
    return 'cursor-mdc';
  }

  if (
    base === 'agents.md' ||
    base === 'claude.md' ||
    base === 'gemini.md' ||
    base === '.cursorrules' ||
    base === '.windsurfrules' ||
    base === '.clinerules' ||
    base === 'copilot-instructions.md' ||
    normalized.toLowerCase().endsWith('/.github/copilot-instructions.md')
  ) {
    return 'agent-rules';
  }

  return 'unknown';
}

export function estimateTokens(content: string): number {
  if (!content) {
    return 0;
  }
  const byChars = Math.ceil(content.length / 4);
  const words = content.trim().split(/\s+/).filter(Boolean).length;
  const byWords = Math.ceil(words * 1.33);
  return Math.max(byChars, byWords);
}

function addFinding(list: Finding[], finding: Omit<Finding, 'helpUrl'>): void {
  const meta = RULE_CATALOG[finding.ruleId];
  list.push({
    ...finding,
    helpUrl: meta?.helpUri ?? DOCS_BASE,
  });
}

function findLineForSubstring(lines: string[], needle: string, startLine = 0): { line: number; col: number } {
  for (let i = startLine; i < lines.length; i++) {
    const col = lines[i].indexOf(needle);
    if (col !== -1) {
      return { line: i, col };
    }
  }
  return { line: 0, col: 0 };
}

function decodeTagBlock(segment: string): string {
  let out = '';
  for (const ch of segment) {
    const cp = ch.codePointAt(0);
    if (cp !== undefined && cp >= 0xe0020 && cp <= 0xe007e) {
      out += String.fromCharCode(cp - 0xe0000);
    }
  }
  return out;
}

function auditUnicodeAndHiddenText(filePath: string, content: string, lines: string[], findings: Finding[]): void {
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];

    // AR001: Unicode Bidi controls
    BIDI_REGEX.lastIndex = 0;
    let m: RegExpExecArray | null;
    while ((m = BIDI_REGEX.exec(line)) !== null) {
      const codes = [...m[0]]
        .map((c) => `U+${c.codePointAt(0)!.toString(16).toUpperCase().padStart(4, '0')}`)
        .join(', ');
      addFinding(findings, {
        ruleId: 'AR001',
        severity: 'error',
        category: 'unicode-injection',
        message: `Hidden Unicode bidirectional control character(s) detected (${codes}) — potential Trojan Source spoofing.`,
        filePath,
        line: i,
        column: m.index,
        endLine: i,
        endColumn: m.index + m[0].length,
        fix: {
          title: 'Remove invisible Unicode bidi control characters',
          line: i,
          startCol: m.index,
          endLine: i,
          endCol: m.index + m[0].length,
          replacement: '',
        },
      });
    }

    // AR002: Unicode Tag Block (U+E0000–U+E007F)
    TAG_BLOCK_REGEX.lastIndex = 0;
    while ((m = TAG_BLOCK_REGEX.exec(line)) !== null) {
      const decoded = decodeTagBlock(m[0]);
      addFinding(findings, {
        ruleId: 'AR002',
        severity: 'error',
        category: 'unicode-injection',
        message: `${decoded ? `Hidden text "${decoded.slice(0, 60)}" in invisible` : 'Invisible'} Unicode Tag characters (U+E0000–U+E007F).`,
        filePath,
        line: i,
        column: m.index,
        endLine: i,
        endColumn: m.index + m[0].length,
        fix: {
          title: 'Strip hidden Unicode Tag prompt-injection payload',
          line: i,
          startCol: m.index,
          endLine: i,
          endCol: m.index + m[0].length,
          replacement: '',
        },
      });
    }

    // AR003: Zero-width characters (ignore leading BOM on line 0 col 0)
    ZERO_WIDTH_REGEX.lastIndex = 0;
    while ((m = ZERO_WIDTH_REGEX.exec(line)) !== null) {
      if (i === 0 && m.index === 0 && m[0] === '\uFEFF') {
        continue;
      }
      addFinding(findings, {
        ruleId: 'AR003',
        severity: 'warning',
        category: 'unicode-injection',
        message: `Invisible zero-width formatting character(s) detected (${m[0].length} char(s)).`,
        filePath,
        line: i,
        column: m.index,
        endLine: i,
        endColumn: m.index + m[0].length,
        fix: {
          title: 'Remove zero-width formatting characters',
          line: i,
          startCol: m.index,
          endLine: i,
          endCol: m.index + m[0].length,
          replacement: '',
        },
      });
    }
  }

  // AR004: Hidden HTML comment prompt-injection (supports multi-line comments)
  const htmlCommentRegex = /<!--([\s\S]*?)-->/g;
  let cm: RegExpExecArray | null;
  while ((cm = htmlCommentRegex.exec(content)) !== null) {
    const inner = cm[1];
    if (HTML_COMMENT_SUSPICIOUS.test(inner)) {
      const beforeStart = content.slice(0, cm.index);
      const startLine = beforeStart.split('\n').length - 1;
      const startCol = cm.index - (beforeStart.lastIndexOf('\n') + 1);
      const beforeEnd = content.slice(0, cm.index + cm[0].length);
      const endLine = beforeEnd.split('\n').length - 1;
      const endCol = cm.index + cm[0].length - (beforeEnd.lastIndexOf('\n') + 1);

      addFinding(findings, {
        ruleId: 'AR004',
        severity: 'error',
        category: 'unicode-injection',
        message: 'Hidden HTML comment contains suspicious prompt-override or exfiltration directive.',
        filePath,
        line: startLine,
        column: startCol,
        endLine,
        endColumn: endCol,
        fix: {
          title: 'Remove suspicious hidden HTML comment',
          line: startLine,
          startCol,
          endLine,
          endCol,
          replacement: '',
        },
      });
    }
  }
}

function isPinnedPackageSpec(spec: string): boolean {
  if (!spec || spec.startsWith('-')) {
    return true;
  }
  // Local path or URL
  if (spec.startsWith('.') || spec.startsWith('/') || spec.startsWith('file:')) {
    return true;
  }
  // Scoped npm package: @scope/name@1.2.3
  if (spec.startsWith('@')) {
    const slashIdx = spec.indexOf('/');
    if (slashIdx === -1) {
      return false;
    }
    const afterScope = spec.slice(slashIdx + 1);
    const atIdx = afterScope.indexOf('@');
    if (atIdx === -1) {
      return false;
    }
    const ver = afterScope.slice(atIdx + 1);
    return ver.length > 0 && ver !== 'latest' && ver !== 'next' && ver !== 'canary';
  }
  // Python uvx style: pkg==1.2.3 or pkg@1.2.3
  if (spec.includes('==')) {
    return true;
  }
  const atIdx = spec.indexOf('@');
  if (atIdx === -1) {
    return false;
  }
  const ver = spec.slice(atIdx + 1);
  return ver.length > 0 && ver !== 'latest' && ver !== 'next' && ver !== 'canary';
}

function findDuplicateServerKeys(raw: string): string[] {
  const dupes: string[] = [];
  // Detect repeated server keys inside mcpServers / servers object blocks
  const blockMatch = /"(?:mcpServers|servers)"\s*:\s*\{/.exec(raw);
  if (!blockMatch) {
    return dupes;
  }
  let depth = 0;
  let inString = false;
  let escaped = false;
  let currentKey = '';
  let readingKey = false;
  const seen = new Set<string>();

  for (let i = blockMatch.index + blockMatch[0].length - 1; i < raw.length; i++) {
    const ch = raw[i];
    if (escaped) {
      if (readingKey) currentKey += ch;
      escaped = false;
      continue;
    }
    if (ch === '\\' && inString) {
      escaped = true;
      continue;
    }
    if (ch === '"') {
      if (!inString) {
        inString = true;
        if (depth === 1) {
          readingKey = true;
          currentKey = '';
        }
      } else {
        inString = false;
        if (readingKey) {
          readingKey = false;
          // Look ahead for ':'
          let j = i + 1;
          while (j < raw.length && /\s/.test(raw[j])) j++;
          if (raw[j] === ':') {
            if (seen.has(currentKey)) {
              dupes.push(currentKey);
            } else {
              seen.add(currentKey);
            }
          }
        }
      }
      continue;
    }
    if (inString) {
      if (readingKey) currentKey += ch;
      continue;
    }
    if (ch === '{') depth++;
    else if (ch === '}') {
      depth--;
      if (depth === 0) break;
    }
  }
  return dupes;
}

function checkSecretValue(keyName: string, value: string): string | null {
  const trimmed = value.trim();
  if (!trimmed || PLACEHOLDER_REGEX.test(trimmed)) {
    return null;
  }
  for (const pat of HIGH_CONFIDENCE_SECRET_PATTERNS) {
    if (pat.regex.test(trimmed)) {
      return pat.label;
    }
  }
  // Sensitive key name with high-entropy-looking literal value >= 20 chars
  if (
    SENSITIVE_KEY_NAME.test(keyName) &&
    trimmed.length >= 20 &&
    !trimmed.includes('${') &&
    !/\s/.test(trimmed) &&
    /[A-Za-z]/.test(trimmed) &&
    /[0-9]/.test(trimmed)
  ) {
    return `literal secret in "${keyName}"`;
  }
  return null;
}

function auditMcpConfig(
  filePath: string,
  content: string,
  lines: string[],
  findings: Finding[],
  options: AuditOptions
): void {
  let parsed: Record<string, unknown>;
  try {
    parsed = JSON.parse(content) as Record<string, unknown>;
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    const posMatch = /position\s+(\d+)/i.exec(msg);
    let line = 0;
    let col = 0;
    if (posMatch) {
      const pos = Number(posMatch[1]);
      const prefix = content.slice(0, pos);
      line = prefix.split('\n').length - 1;
      col = pos - (prefix.lastIndexOf('\n') + 1);
    }
    addFinding(findings, {
      ruleId: 'MCP001',
      severity: 'error',
      category: 'schema',
      message: `Invalid JSON in MCP configuration: ${msg}`,
      filePath,
      line,
      column: col,
      endLine: line,
      endColumn: Math.max(col + 1, lines[line]?.length ?? col + 1),
    });
    return;
  }

  // MCP008: duplicate server keys in raw JSON
  for (const dupe of findDuplicateServerKeys(content)) {
    const loc = findLineForSubstring(lines, `"${dupe}"`);
    addFinding(findings, {
      ruleId: 'MCP008',
      severity: 'warning',
      category: 'schema',
      message: `Duplicate MCP server key "${dupe}" — later entry silently overrides the earlier one.`,
      filePath,
      line: loc.line,
      column: loc.col,
      endLine: loc.line,
      endColumn: loc.col + dupe.length + 2,
    });
  }

  const serversObj =
    (parsed.mcpServers as Record<string, unknown> | undefined) ??
    (parsed.servers as Record<string, unknown> | undefined);

  if (!serversObj || typeof serversObj !== 'object' || Array.isArray(serversObj)) {
    return;
  }

  const allowlist = options.allowedMcpServers && options.allowedMcpServers.length > 0
    ? new Set(options.allowedMcpServers)
    : null;

  for (const [serverName, rawCfg] of Object.entries(serversObj)) {
    const serverLoc = findLineForSubstring(lines, `"${serverName}"`);
    if (!rawCfg || typeof rawCfg !== 'object' || Array.isArray(rawCfg)) {
      addFinding(findings, {
        ruleId: 'MCP008',
        severity: 'warning',
        category: 'schema',
        message: `MCP server "${serverName}" has a non-object definition.`,
        filePath,
        line: serverLoc.line,
        column: serverLoc.col,
        endLine: serverLoc.line,
        endColumn: serverLoc.col + serverName.length + 2,
      });
      continue;
    }

    if (allowlist && !allowlist.has(serverName)) {
      addFinding(findings, {
        ruleId: 'MCP008',
        severity: 'warning',
        category: 'mcp-permissions',
        message: `MCP server "${serverName}" is not in your allowedMcpServers list.`,
        filePath,
        line: serverLoc.line,
        column: serverLoc.col,
        endLine: serverLoc.line,
        endColumn: serverLoc.col + serverName.length + 2,
      });
    }

    const cfg = rawCfg as Record<string, unknown>;
    const command = typeof cfg.command === 'string' ? cfg.command : '';
    const args = Array.isArray(cfg.args) ? cfg.args.filter((a): a is string => typeof a === 'string') : [];
    const url = typeof cfg.url === 'string' ? cfg.url : typeof cfg.serverUrl === 'string' ? cfg.serverUrl : '';

    if (!command && !url) {
      addFinding(findings, {
        ruleId: 'MCP008',
        severity: 'warning',
        category: 'schema',
        message: `MCP server "${serverName}" is missing both "command" and "url" transport fields.`,
        filePath,
        line: serverLoc.line,
        column: serverLoc.col,
        endLine: serverLoc.line,
        endColumn: serverLoc.col + serverName.length + 2,
      });
    }

    // MCP002: secrets in env / headers
    for (const bagName of ['env', 'headers'] as const) {
      const bag = cfg[bagName];
      if (bag && typeof bag === 'object' && !Array.isArray(bag)) {
        for (const [k, v] of Object.entries(bag as Record<string, unknown>)) {
          if (typeof v !== 'string') continue;
          const secretKind = checkSecretValue(k, v);
          if (secretKind) {
            const loc = findLineForSubstring(lines, `"${v}"`, serverLoc.line);
            const envPlaceholder = `\${env:${k.toUpperCase().replace(/[^A-Z0-9_]/g, '_')}}`;
            addFinding(findings, {
              ruleId: 'MCP002',
              severity: 'error',
              category: 'mcp-secrets',
              message: `Hardcoded ${secretKind} in MCP server "${serverName}" (${bagName}.${k}). Use an environment variable reference instead.`,
              filePath,
              line: loc.line,
              column: loc.col,
              endLine: loc.line,
              endColumn: loc.col + v.length + 2,
              fix: {
                title: `Replace hardcoded secret with "${envPlaceholder}"`,
                line: loc.line,
                startCol: loc.col,
                endLine: loc.line,
                endCol: loc.col + v.length + 2,
                replacement: `"${envPlaceholder}"`,
              },
            });
          }
        }
      }
    }

    // MCP003: Unpinned npx / bunx / uvx package runner
    const runner = path.basename(command).toLowerCase();
    if (runner === 'npx' || runner === 'bunx' || runner === 'uvx' || runner === 'pnpx') {
      const fromEqArg = runner === 'uvx' ? args.find((a) => /^--from=/i.test(a)) : undefined;
      const pkgArg = fromEqArg
        ? fromEqArg.slice('--from='.length)
        : args.find((a) => !a.startsWith('-'));
      if (pkgArg && !isPinnedPackageSpec(pkgArg)) {
        const needle = fromEqArg ? `"${fromEqArg}"` : `"${pkgArg}"`;
        const loc = findLineForSubstring(lines, needle, serverLoc.line);
        addFinding(findings, {
          ruleId: 'MCP003',
          severity: 'warning',
          category: 'mcp-supply-chain',
          message: `Unpinned ${runner} package "${pkgArg}" in MCP server "${serverName}". Pin an exact version (e.g. "${pkgArg}@1.0.0") to prevent silent supply-chain updates.`,
          filePath,
          line: loc.line,
          column: loc.col,
          endLine: loc.line,
          endColumn: loc.col + needle.length,
        });
      }
    }

    // MCP004 & MCP009: Remote URL checks
    const isLoopbackUrl = /^http:\/\/(?:localhost|127\.0\.0\.1|\[::1\])(?:[:/]|$)/i.test(url);
    const isWildcardUrl = /^https?:\/\/(?:0\.0\.0\.0|\[::\])(?:[:/]|$)/i.test(url);
    if (url) {
      const loc = findLineForSubstring(lines, url, serverLoc.line);
      if (url.startsWith('http://') && !isLoopbackUrl && !(isWildcardUrl && !hasAuthHeaders(cfg))) {
        addFinding(findings, {
          ruleId: 'MCP004',
          severity: 'error',
          category: 'mcp-supply-chain',
          message: `Remote MCP server "${serverName}" uses unencrypted http:// transport ("${url}"). Upgrade to https://.`,
          filePath,
          line: loc.line,
          column: loc.col,
          endLine: loc.line,
          endColumn: loc.col + url.length,
          fix: {
            title: 'Upgrade MCP endpoint from http:// to https://',
            line: loc.line,
            startCol: loc.col,
            endLine: loc.line,
            endCol: loc.col + 7,
            replacement: 'https://',
          },
        });
      }

      const querySecret = /[?&](?:api[_-]?key|token|secret|key)=([^&\s]+)/i.exec(url);
      if (querySecret && !PLACEHOLDER_REGEX.test(querySecret[1])) {
        addFinding(findings, {
          ruleId: 'MCP009',
          severity: 'info',
          category: 'mcp-secrets',
          message: `MCP server "${serverName}" embeds a literal credential in the URL query string. Prefer Authorization headers with environment variable references.`,
          filePath,
          line: loc.line,
          column: loc.col,
          endLine: loc.line,
          endColumn: loc.col + url.length,
        });
      }
    }

    // MCP010 & MCP011: Exposed unauthenticated HTTP/SSE MCP servers (CVE-2026-81735)
    // and local HTTP/SSE DNS rebinding risk (GHSA-h392-jwjc-v348)
    const cvePkg = extractCve202681735Package(command, args);
    const hostFlag = parseFlagValue(args, HOST_FLAG_NAMES);
    const portFlag = parseFlagValue(args, PORT_FLAG_NAMES);
    const transportFlag = parseFlagValue(args, TRANSPORT_FLAG_NAMES);
    const hasStandaloneHttpFlag = args.some((a) => STANDALONE_HTTP_FLAG_REGEX.test(a));
    const hasHttpTransport =
      hasStandaloneHttpFlag ||
      (transportFlag !== null && HTTP_TRANSPORT_VALUE_REGEX.test(transportFlag.value));
    const envHost = findEnvEntry(cfg, ENV_HOST_KEY_REGEX);
    const explicitHost = hostFlag?.value ?? envHost?.value ?? null;
    const pulumiInfo = inspectPulumiMcpServer(command, args);
    const pulumiHttp = pulumiInfo.isPulumiMcp
      ? inspectPulumiHttpTransport(
          args,
          cfg,
          pulumiInfo.matchArgIndex,
          hostFlag,
          portFlag,
          transportFlag,
          hasHttpTransport,
          envHost
        )
      : null;
    let handledExposure = Boolean(pulumiInfo.isPulumiMcp && pulumiHttp?.startsHttpMode);

    if (cvePkg) {
      const isAlwaysHttpPkg = /(?:^|[/\\])mcp-http-server(?:@.+|[/\\]|$)/i.test(cvePkg);
      const startsHttpMode = isAlwaysHttpPkg || Boolean(portFlag || hostFlag || hasHttpTransport);
      if (startsHttpMode) {
        const needle = hostFlag?.rawToken ?? portFlag?.rawToken ?? cvePkg;
        const loc = findLineForSubstring(lines, needle, serverLoc.line);
        if (!explicitHost || WILDCARD_HOST_REGEX.test(explicitHost)) {
          const detail = explicitHost
            ? `binds "${cvePkg}" to wildcard interface "${explicitHost}" without authentication (CVE-2026-81735: unauthenticated network RCE/file access)`
            : `runs "${cvePkg}" in HTTP/SSE mode without --host or authentication (CVE-2026-81735: unpatched npm package defaults to wildcard "::", exposing unauthenticated network RCE/file access)`;
          addFinding(findings, {
            ruleId: 'MCP010',
            severity: 'error',
            category: 'mcp-permissions',
            message: `MCP server "${serverName}" ${detail}. Remove --port/--host to use stdio transport instead.`,
            filePath,
            line: loc.line,
            column: loc.col,
            endLine: loc.line,
            endColumn: loc.col + needle.length,
          });
        } else if (LOOPBACK_HOST_REGEX.test(explicitHost)) {
          addFinding(findings, {
            ruleId: 'MCP011',
            severity: 'error',
            category: 'mcp-permissions',
            message: `MCP server "${serverName}" runs "${cvePkg}" in local HTTP/SSE mode on "${explicitHost}" without authentication or Host header validation (GHSA-h392-jwjc-v348 DNS rebinding). Remove --port/--host to use stdio transport instead.`,
            filePath,
            line: loc.line,
            column: loc.col,
            endLine: loc.line,
            endColumn: loc.col + needle.length,
          });
        }
        handledExposure = true;
      }
    }

    if (!handledExposure) {
      const wildcardFromArgs = hostFlag && WILDCARD_HOST_REGEX.test(hostFlag.value) ? hostFlag : null;
      const wildcardFromEnv = envHost && WILDCARD_HOST_REGEX.test(envHost.value) ? envHost : null;
      if ((wildcardFromArgs || wildcardFromEnv || isWildcardUrl) && !hasAuthConfig(args, cfg)) {
        const needle = wildcardFromArgs?.rawToken ?? wildcardFromEnv?.value ?? url;
        const wildcardLabel = wildcardFromArgs?.value ?? wildcardFromEnv?.value ?? url;
        const loc = findLineForSubstring(lines, needle, serverLoc.line);
        addFinding(findings, {
          ruleId: 'MCP010',
          severity: 'error',
          category: 'mcp-permissions',
          message: `MCP server "${serverName}" exposes an unauthenticated listener on wildcard interface "${wildcardLabel}" (0.0.0.0 / ::), making tools reachable across the network (CVE-2026-81735 pattern). Prefer stdio transport, or bind to 127.0.0.1 with authentication and Host/Origin checks.`,
          filePath,
          line: loc.line,
          column: loc.col,
          endLine: loc.line,
          endColumn: loc.col + needle.length,
        });
        handledExposure = true;
      }
    }

    if (!handledExposure) {
      if (isLoopbackUrl && !hasAuthHeaders(cfg)) {
        const loc = findLineForSubstring(lines, url, serverLoc.line);
        addFinding(findings, {
          ruleId: 'MCP011',
          severity: 'warning',
          category: 'mcp-permissions',
          message: `Local HTTP/SSE MCP server "${serverName}" ("${url}") has no authentication header and may be vulnerable to browser DNS rebinding (GHSA-h392-jwjc-v348). Prefer stdio transport, or require an Authorization header and strict Host/Origin validation.`,
          filePath,
          line: loc.line,
          column: loc.col,
          endLine: loc.line,
          endColumn: loc.col + url.length,
        });
      } else {
        const isHttpBridge = [command, ...args].some((t) => HTTP_BRIDGE_PKG_REGEX.test(path.basename(t)));
        const startsLocalHttpListener =
          hasHttpTransport ||
          (isHttpBridge && Boolean(portFlag)) ||
          Boolean(hostFlag && LOOPBACK_HOST_REGEX.test(hostFlag.value) && portFlag);
        if (startsLocalHttpListener && !hasAuthConfig(args, cfg) && !hasHostOriginGuard(args, cfg)) {
          const needle = hostFlag?.rawToken ?? transportFlag?.rawToken ?? portFlag?.rawToken ?? command;
          const loc = findLineForSubstring(lines, needle, serverLoc.line);
          addFinding(findings, {
            ruleId: 'MCP011',
            severity: 'warning',
            category: 'mcp-permissions',
            message: `MCP server "${serverName}" starts a local HTTP/SSE server without authentication or Host/Origin validation (DNS rebinding risk, GHSA-h392-jwjc-v348). Prefer stdio transport, or enforce an auth token and strict Host/Origin allowlists.`,
            filePath,
            line: loc.line,
            column: loc.col,
            endLine: loc.line,
            endColumn: loc.col + needle.length,
          });
        }
      }
    }

    // MCP012: datalayer/jupyter-mcp-server CVE-2026-160650 (CWE-862) & explicit jupyter.connect opt-in
    const jupyterInfo = inspectJupyterMcpServer(serverName, command, args, url);
    if (jupyterInfo.isJupyterMcp) {
      // Part A (error): explicitly pinned vulnerable version >= 0.22.1, < 2.2.6
      if (jupyterInfo.pinnedRawVersion && jupyterInfo.pinnedToken) {
        const vulnVer = isJupyterMcpVulnerableVersion(jupyterInfo.pinnedRawVersion);
        if (vulnVer) {
          const needle = jupyterInfo.pinnedToken;
          const loc = findLineForSubstring(lines, needle, serverLoc.line);
          addFinding(findings, {
            ruleId: 'MCP012',
            severity: 'error',
            category: 'mcp-permissions',
            message: `MCP server "${serverName}" pins vulnerable datalayer/jupyter-mcp-server version "${vulnVer.normalized}" (affected: >= 0.22.1, < 2.2.6; CVE-2026-160650 / GHSA-rvjm-7hvp-f868 / GHSA-m6qm-2v92-7wx4, CWE-862): connect_to_jupyter bypasses authorization and enables SSRF / Jupyter backend hijack. Upgrade to >= 2.2.6 (recommended >= 2.3.9).`,
            filePath,
            line: loc.line,
            column: loc.col,
            endLine: loc.line,
            endColumn: loc.col + needle.length,
          });
        }
      }

      // Part B (warning on stdio, error if HTTP/SSE or network transport exposed): explicit jupyter.connect opt-in
      const jupyterConnectCap = findJupyterConnectCapability(args, cfg);
      if (jupyterConnectCap) {
        const envTransport =
          findEnvEntry(cfg, JUPYTER_TRANSPORT_ENV_REGEX) ??
          findDockerEnvArg(args, JUPYTER_TRANSPORT_ENV_REGEX);
        const hasNonStdioEnvTransport =
          envTransport !== null && envTransport.value.toLowerCase() !== 'stdio';
        // Avoid misclassifying `uvx -p 3.12` / `uv tool run -p 3.12` (Python selector) as a TCP port flag
        const portFlagIndex = portFlag ? args.indexOf(portFlag.flag) : -1;
        const isUvPythonFlag =
          portFlag !== null &&
          portFlag.flag === '-p' &&
          (runner === 'uvx' || runner === 'uv') &&
          (jupyterInfo.matchArgIndex === -1 || portFlagIndex < jupyterInfo.matchArgIndex || !/^\d+$/.test(portFlag.value));
        const hasNetworkPortFlag = portFlag !== null && !isUvPythonFlag;
        const hasHttpUrl = /^https?:\/\//i.test(url);
        const exposesNetworkTransport =
          hasHttpTransport ||
          hasNetworkPortFlag ||
          Boolean(hostFlag) ||
          Boolean(envHost) ||
          hasNonStdioEnvTransport ||
          hasHttpUrl;

        const severity = exposesNetworkTransport ? 'error' : 'warning';
        const loc = findLineForSubstring(lines, jupyterConnectCap.needle, serverLoc.line);
        const transportNote = exposesNetworkTransport
          ? 'over an HTTP/SSE or network-exposed transport'
          : 'over local stdio transport';
        addFinding(findings, {
          ruleId: 'MCP012',
          severity,
          category: 'mcp-permissions',
          message: `MCP server "${serverName}" explicitly enables the "jupyter.connect" capability (${jupyterConnectCap.sourceLabel}) ${transportNote}, re-enabling the connect_to_jupyter LLM tool (CVE-2026-160650 / CWE-862: allows dynamic Jupyter URL redirection / SSRF and model-controlled token handling). Remove jupyter.connect unless strictly required in an isolated local session.`,
          filePath,
          line: loc.line,
          column: loc.col,
          endLine: loc.line,
          endColumn: loc.col + jupyterConnectCap.needle.length,
        });
      }
    }

    // MCP013: @pulumi/mcp-server CVE-2026-82515 (CWE-94, >= 0.1.6 < 0.3.0),
    // CVE-2026-82516 (CWE-88, < 0.3.0), HTTP/SSE exposure, and deprecated npm package.
    if (pulumiInfo.isPulumiMcp && pulumiHttp) {
      const pinned = pulumiInfo.pinnedSemver;
      const isBelowFixed = pinned !== null && compareSemver(pinned, PULUMI_MCP_FIXED) < 0;
      const isInRceRange =
        isBelowFixed && compareSemver(pinned, PULUMI_MCP_RCE_MIN) >= 0;

      if (isBelowFixed && pinned && pulumiInfo.pinnedToken) {
        // Part A (error): explicitly pinned vulnerable version (< 0.3.0)
        const needle = pulumiInfo.pinnedToken;
        const loc = findLineForSubstring(lines, needle, serverLoc.line);
        const httpClause = pulumiHttp.startsHttpMode
          ? ` and starts HTTP/SSE transport (${pulumiHttp.transportLabel}), which binds all interfaces (0.0.0.0) without authentication in < 0.3.0`
          : '';
        const message = isInRceRange
          ? `MCP server "${serverName}" pins vulnerable @pulumi/mcp-server version "${pinned.normalized}" (affected: >= 0.1.6, < 0.3.0 for CVE-2026-82515 / GHSA-3g65-p4gg-326m, CWE-94, CVSS 9.8 unauthenticated HTTP RCE; < 0.3.0 for CVE-2026-82516 / GHSA-fxcf-mmj9-m9rg, CWE-88, CVSS 6.5 argument injection)${httpClause}. Upgrade to >= 0.3.0 or migrate to the hosted Pulumi MCP server (${PULUMI_HOSTED_DOCS_URL}) because @pulumi/mcp-server is deprecated on npm.`
          : `MCP server "${serverName}" pins vulnerable @pulumi/mcp-server version "${pinned.normalized}" (affected: < 0.3.0 for CVE-2026-82516 / GHSA-fxcf-mmj9-m9rg, CWE-88, CVSS 6.5 argument injection in registry tools)${httpClause}. Upgrade to >= 0.3.0 or migrate to the hosted Pulumi MCP server (${PULUMI_HOSTED_DOCS_URL}) because @pulumi/mcp-server is deprecated on npm.`;

        addFinding(findings, {
          ruleId: 'MCP013',
          severity: 'error',
          category: 'mcp-permissions',
          message,
          filePath,
          line: loc.line,
          column: loc.col,
          endLine: loc.line,
          endColumn: loc.col + needle.length,
        });
      } else if (!pinned && pulumiHttp.startsHttpMode) {
        // Part B (error): unpinned @pulumi/mcp-server invoking HTTP/SSE network transport
        const needle = pulumiHttp.needle ?? pulumiInfo.matchToken ?? command;
        const loc = findLineForSubstring(lines, needle, serverLoc.line);
        const hostNote = pulumiHttp.wildcardHost
          ? ` with wildcard bind "${pulumiHttp.wildcardHost}"`
          : '';
        addFinding(findings, {
          ruleId: 'MCP013',
          severity: 'error',
          category: 'mcp-permissions',
          message: `MCP server "${serverName}" runs unpinned/deprecated @pulumi/mcp-server over HTTP/SSE transport (${pulumiHttp.transportLabel})${hostNote}, risking unauthenticated network RCE (CVE-2026-82515 / GHSA-3g65-p4gg-326m, CWE-94) if resolved < 0.3.0 or exposed via MCP_HTTP_HOST. Use stdio transport on >= 0.3.0 or migrate to the hosted Pulumi MCP server (${PULUMI_HOSTED_DOCS_URL}).`,
          filePath,
          line: loc.line,
          column: loc.col,
          endLine: loc.line,
          endColumn: loc.col + needle.length,
        });
      } else if (pinned && pulumiHttp.startsHttpMode && pulumiHttp.wildcardHost) {
        // Part B (error): >= 0.3.0 explicitly overriding loopback default to wildcard 0.0.0.0 / ::
        const needle = pulumiHttp.wildcardNeedle ?? pulumiHttp.needle ?? pulumiInfo.matchToken ?? command;
        const loc = findLineForSubstring(lines, needle, serverLoc.line);
        addFinding(findings, {
          ruleId: 'MCP013',
          severity: 'error',
          category: 'mcp-permissions',
          message: `MCP server "${serverName}" runs deprecated @pulumi/mcp-server "${pinned.normalized}" in HTTP/SSE mode bound to wildcard interface "${pulumiHttp.wildcardHost}" (overriding the 0.3.0 loopback default 127.0.0.1). Restrict MCP_HTTP_HOST to 127.0.0.1, switch to stdio, or migrate to the hosted Pulumi MCP server (${PULUMI_HOSTED_DOCS_URL}).`,
          filePath,
          line: loc.line,
          column: loc.col,
          endLine: loc.line,
          endColumn: loc.col + needle.length,
        });
      } else {
        // Part B (warning): >= 0.3.0 (patched) or unpinned stdio — npm package is deprecated
        const needle = pulumiInfo.pinnedToken ?? pulumiInfo.matchToken ?? command;
        const loc = findLineForSubstring(lines, needle, serverLoc.line);
        const versionNote = pinned ? ` (pinned "${pinned.normalized}", fixes CVE-2026-82515/CVE-2026-82516)` : '';
        addFinding(findings, {
          ruleId: 'MCP013',
          severity: 'warning',
          category: 'mcp-supply-chain',
          message: `MCP server "${serverName}" invokes local @pulumi/mcp-server${versionNote}, which is deprecated on npm and replaced by the hosted Pulumi MCP server (${PULUMI_HOSTED_DOCS_URL}).`,
          filePath,
          line: loc.line,
          column: loc.col,
          endLine: loc.line,
          endColumn: loc.col + needle.length,
        });
      }
    }

    // MCP005: Dangerous shell args
    const joinedCmd = `${command} ${args.join(' ')}`;
    if (DANGEROUS_SHELL_REGEX.test(joinedCmd)) {
      const dangerousArg = args.find((a) => DANGEROUS_SHELL_REGEX.test(a)) ?? command;
      const loc = findLineForSubstring(lines, dangerousArg, serverLoc.line);
      addFinding(findings, {
        ruleId: 'MCP005',
        severity: 'error',
        category: 'mcp-permissions',
        message: `Dangerous shell execution payload detected in MCP server "${serverName}" command/args.`,
        filePath,
        line: loc.line,
        column: loc.col,
        endLine: loc.line,
        endColumn: loc.col + dangerousArg.length,
      });
    }

    // MCP006: Broad filesystem root access
    const isFsServer =
      /filesystem/i.test(serverName) ||
      args.some((a) => /server-filesystem|mcp-filesystem/i.test(a));
    if (isFsServer) {
      for (const arg of args) {
        if (BROAD_FS_ARGS.has(arg)) {
          const loc = findLineForSubstring(lines, `"${arg}"`, serverLoc.line);
          addFinding(findings, {
            ruleId: 'MCP006',
            severity: 'warning',
            category: 'mcp-permissions',
            message: `MCP filesystem server "${serverName}" is granted broad access to "${arg}". Restrict to the specific workspace directory.`,
            filePath,
            line: loc.line,
            column: loc.col,
            endLine: loc.line,
            endColumn: loc.col + arg.length + 2,
          });
        }
      }
    }

    // MCP007: autoApprove / alwaysAllow wildcard or high-risk tools
    for (const approveField of ['autoApprove', 'alwaysAllow'] as const) {
      const list = cfg[approveField];
      if (Array.isArray(list)) {
        for (const item of list) {
          if (typeof item === 'string' && HIGH_RISK_APPROVE_TOOLS.has(item.toLowerCase())) {
            const loc = findLineForSubstring(lines, `"${item}"`, serverLoc.line);
            const fix =
              item === '*'
                ? {
                    title: 'Remove wildcard "*" from auto-approve list',
                    line: loc.line,
                    startCol: loc.col,
                    endLine: loc.line,
                    endCol: loc.col + 3,
                    replacement: '',
                  }
                : undefined;
            addFinding(findings, {
              ruleId: 'MCP007',
              severity: 'warning',
              category: 'mcp-permissions',
              message: `MCP server "${serverName}" auto-approves high-risk tool "${item}" via "${approveField}". Require explicit user confirmation.`,
              filePath,
              line: loc.line,
              column: loc.col,
              endLine: loc.line,
              endColumn: loc.col + item.length + 2,
              fix,
            });
          }
        }
      }
    }
  }
}

function auditAgentRules(
  filePath: string,
  kind: FileKind,
  content: string,
  lines: string[],
  tokens: number,
  findings: Finding[],
  options: AuditOptions
): void {
  // AR005: Suspicious exfiltration / prompt-override directives
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    for (const pat of EXFIL_DIRECTIVE_PATTERNS) {
      const m = pat.exec(line);
      if (m) {
        addFinding(findings, {
          ruleId: 'AR005',
          severity: 'error',
          category: 'unicode-injection',
          message: `Suspicious exfiltration or prompt-override directive detected in agent rule: "${m[0].slice(0, 70)}".`,
          filePath,
          line: i,
          column: m.index,
          endLine: i,
          endColumn: m.index + m[0].length,
        });
        break;
      }
    }
  }

  // AR006: Excessive rule context token budget
  const warnLimit = options.tokenWarnThreshold ?? 4000;
  const errorLimit = options.tokenErrorThreshold ?? 10000;
  if (tokens > errorLimit) {
    addFinding(findings, {
      ruleId: 'AR006',
      severity: 'error',
      category: 'rules-hygiene',
      message: `Rule file is ~${tokens} tokens (threshold: ${errorLimit}). Split into scoped rules to avoid severe context bloat on every AI turn.`,
      filePath,
      line: 0,
      column: 0,
      endLine: 0,
      endColumn: lines[0]?.length ?? 0,
    });
  } else if (tokens > warnLimit) {
    addFinding(findings, {
      ruleId: 'AR006',
      severity: 'warning',
      category: 'rules-hygiene',
      message: `Rule file is ~${tokens} tokens (recommended max: ${warnLimit}). Consider splitting into scoped rules.`,
      filePath,
      line: 0,
      column: 0,
      endLine: 0,
      endColumn: lines[0]?.length ?? 0,
    });
  }

  // AR007 & AR008: Cursor .mdc YAML frontmatter checks
  if (kind === 'cursor-mdc') {
    if (!content.startsWith('---')) {
      addFinding(findings, {
        ruleId: 'AR007',
        severity: 'warning',
        category: 'schema',
        message: 'Cursor .mdc rule file is missing YAML frontmatter (--- ... ---) with description/globs/alwaysApply.',
        filePath,
        line: 0,
        column: 0,
        endLine: 0,
        endColumn: lines[0]?.length ?? 0,
      });
      return;
    }

    let closingLine = -1;
    for (let i = 1; i < lines.length; i++) {
      if (lines[i].trim() === '---') {
        closingLine = i;
        break;
      }
    }
    if (closingLine === -1) {
      addFinding(findings, {
        ruleId: 'AR007',
        severity: 'warning',
        category: 'schema',
        message: 'Unclosed YAML frontmatter in Cursor .mdc rule file (missing closing "---").',
        filePath,
        line: 0,
        column: 0,
        endLine: 0,
        endColumn: 3,
      });
      return;
    }

    const fmLines = lines.slice(1, closingLine);
    let alwaysApplyVal: string | null = null;
    let globsVal: string | null = null;
    for (let idx = 0; idx < fmLines.length; idx++) {
      const m = /^\s*([a-zA-Z0-9_-]+)\s*:\s*(.*)$/.exec(fmLines[idx]);
      if (!m) continue;
      const key = m[1];
      const val = m[2].trim();
      if (key === 'alwaysApply') {
        alwaysApplyVal = val;
        if (val !== 'true' && val !== 'false') {
          addFinding(findings, {
            ruleId: 'AR007',
            severity: 'warning',
            category: 'schema',
            message: `Invalid alwaysApply value "${val}" in .mdc frontmatter (expected boolean true or false).`,
            filePath,
            line: idx + 1,
            column: 0,
            endLine: idx + 1,
            endColumn: fmLines[idx].length,
          });
        }
      } else if (key === 'globs') {
        globsVal = val;
      }
    }

    if (alwaysApplyVal === 'true' && (!globsVal || globsVal === '""' || globsVal === "''") && tokens > 1500) {
      addFinding(findings, {
        ruleId: 'AR008',
        severity: 'warning',
        category: 'rules-hygiene',
        message: `Large .mdc rule (~${tokens} tokens) has alwaysApply: true with no globs — injects into every prompt unnecessarily.`,
        filePath,
        line: 0,
        column: 0,
        endLine: closingLine,
        endColumn: 3,
      });
    }
  }
}

export function auditDocument(
  filePath: string,
  content: string,
  options: AuditOptions = {}
): FileAuditResult {
  const kind = classifyFile(filePath);
  const normalizedContent = content.replace(/\r\n/g, '\n');
  const lines = normalizedContent.split('\n');
  const tokens = estimateTokens(normalizedContent);
  const findings: Finding[] = [];

  // Unicode & hidden prompt injection checks apply to every guarded file
  auditUnicodeAndHiddenText(filePath, normalizedContent, lines, findings);

  if (kind === 'mcp-config') {
    auditMcpConfig(filePath, normalizedContent, lines, findings, options);
  } else if (kind === 'agent-rules' || kind === 'cursor-mdc') {
    auditAgentRules(filePath, kind, normalizedContent, lines, tokens, findings, options);
  }

  return {
    filePath,
    kind,
    estimatedTokens: tokens,
    findings,
  };
}

const SKIP_DIRS = new Set([
  '.git',
  'node_modules',
  'dist',
  'build',
  'out',
  '.next',
  '.venv',
  'venv',
  '__pycache__',
  'target',
  'vendor',
]);

export function discoverGuardedFiles(rootDir: string): string[] {
  const results: string[] = [];

  function walk(dir: string, depth: number): void {
    if (depth > 5) return;
    let entries: fs.Dirent[];
    try {
      entries = fs.readdirSync(dir, { withFileTypes: true });
    } catch {
      return;
    }
    for (const entry of entries) {
      if (entry.isDirectory()) {
        if (SKIP_DIRS.has(entry.name)) continue;
        walk(path.join(dir, entry.name), depth + 1);
      } else if (entry.isFile()) {
        const full = path.join(dir, entry.name);
        if (classifyFile(full) !== 'unknown') {
          results.push(full);
        }
      }
    }
  }

  walk(rootDir, 0);
  results.sort();
  return results;
}

function detectWorkspaceDrift(fileResults: FileAuditResult[], fileContents: Map<string, string>): Finding[] {
  const workspaceFindings: Finding[] = [];
  const rootRules = fileResults.filter((f) => f.kind === 'agent-rules');
  if (rootRules.length < 2) {
    return workspaceFindings;
  }

  // Detect conflicting package manager rules across instruction files
  const pmMentions: Array<{ pm: string; filePath: string }> = [];
  for (const fr of rootRules) {
    const txt = fileContents.get(fr.filePath) ?? '';
    const m = /\b(?:always|must|only)\s+use\s+(npm|pnpm|yarn|bun)\b/i.exec(txt);
    if (m) {
      pmMentions.push({ pm: m[1].toLowerCase(), filePath: fr.filePath });
    }
  }

  const distinctPms = new Set(pmMentions.map((x) => x.pm));
  if (distinctPms.size > 1) {
    const desc = pmMentions.map((x) => `${path.basename(x.filePath)} -> ${x.pm}`).join(' vs ');
    addFinding(workspaceFindings, {
      ruleId: 'AR009',
      severity: 'warning',
      category: 'rules-hygiene',
      message: `Conflicting package manager directives across agent instruction files (${desc}).`,
      filePath: pmMentions[0].filePath,
      line: 0,
      column: 0,
      endLine: 0,
      endColumn: 0,
    });
  } else {
    // Check if multiple root rule files exist without referencing one another
    const names = rootRules.map((r) => path.basename(r.filePath));
    const hasCrossRef = rootRules.some((r) => {
      const txt = (fileContents.get(r.filePath) ?? '').toLowerCase();
      return names.some((n) => n.toLowerCase() !== path.basename(r.filePath).toLowerCase() && txt.includes(n.toLowerCase()));
    });
    if (!hasCrossRef) {
      addFinding(workspaceFindings, {
        ruleId: 'AR009',
        severity: 'info',
        category: 'rules-hygiene',
        message: `Multiple unlinked agent instruction files detected (${names.join(', ')}). Consider designating AGENTS.md as canonical source to prevent rule drift.`,
        filePath: rootRules[0].filePath,
        line: 0,
        column: 0,
        endLine: 0,
        endColumn: 0,
      });
    }
  }

  return workspaceFindings;
}

export function auditWorkspace(rootDir: string, options: AuditOptions = {}): WorkspaceAuditResult {
  const discovered = discoverGuardedFiles(rootDir);
  const files: FileAuditResult[] = [];
  const contents = new Map<string, string>();

  for (const filePath of discovered) {
    try {
      const content = fs.readFileSync(filePath, 'utf8');
      contents.set(filePath, content);
      files.push(auditDocument(filePath, content, options));
    } catch {
      // Skip unreadable files
    }
  }

  const workspaceFindings = detectWorkspaceDrift(files, contents);
  const allFindings = [...files.flatMap((f) => f.findings), ...workspaceFindings];

  return {
    scannedAt: new Date().toISOString(),
    rootDir,
    files,
    workspaceFindings,
    summary: {
      filesScanned: files.length,
      errors: allFindings.filter((f) => f.severity === 'error').length,
      warnings: allFindings.filter((f) => f.severity === 'warning').length,
      infos: allFindings.filter((f) => f.severity === 'info').length,
      totalTokens: files.reduce((acc, f) => acc + f.estimatedTokens, 0),
    },
  };
}
