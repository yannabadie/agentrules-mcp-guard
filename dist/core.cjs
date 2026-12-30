"use strict";
var __create = Object.create;
var __defProp = Object.defineProperty;
var __getOwnPropDesc = Object.getOwnPropertyDescriptor;
var __getOwnPropNames = Object.getOwnPropertyNames;
var __getProtoOf = Object.getPrototypeOf;
var __hasOwnProp = Object.prototype.hasOwnProperty;
var __export = (target, all) => {
  for (var name in all)
    __defProp(target, name, { get: all[name], enumerable: true });
};
var __copyProps = (to, from, except, desc) => {
  if (from && typeof from === "object" || typeof from === "function") {
    for (let key of __getOwnPropNames(from))
      if (!__hasOwnProp.call(to, key) && key !== except)
        __defProp(to, key, { get: () => from[key], enumerable: !(desc = __getOwnPropDesc(from, key)) || desc.enumerable });
  }
  return to;
};
var __toESM = (mod, isNodeMode, target) => (target = mod != null ? __create(__getProtoOf(mod)) : {}, __copyProps(
  // If the importer is in node compatibility mode or this is not an ESM
  // file that has been converted to a CommonJS file using a Babel-
  // compatible transform (i.e. "__esModule" has not been set), then set
  // "default" to the CommonJS "module.exports" for node compatibility.
  isNodeMode || !mod || !mod.__esModule ? __defProp(target, "default", { value: mod, enumerable: true }) : target,
  mod
));
var __toCommonJS = (mod) => __copyProps(__defProp({}, "__esModule", { value: true }), mod);

// src/core/index.ts
var index_exports = {};
__export(index_exports, {
  CHECKOUT_PRO_URL: () => CHECKOUT_PRO_URL,
  CHECKOUT_TEAM_URL: () => CHECKOUT_TEAM_URL,
  CLI_PACKAGE_URL: () => CLI_PACKAGE_URL,
  DEFAULT_PUBLIC_KEY_PEM: () => DEFAULT_PUBLIC_KEY_PEM,
  GUARDED_FILES: () => GUARDED_FILES,
  INSTALL_URL: () => INSTALL_URL,
  LICENSE_PREFIX: () => LICENSE_PREFIX,
  PLANS_URL: () => PLANS_URL,
  RULE_CATALOG: () => RULE_CATALOG,
  VERSION: () => VERSION,
  auditDocument: () => auditDocument,
  auditWorkspace: () => auditWorkspace,
  classifyFile: () => classifyFile,
  discoverGuardedFiles: () => discoverGuardedFiles,
  estimateTokens: () => estimateTokens,
  generateHtmlReport: () => generateHtmlReport,
  generateMarkdownReport: () => generateMarkdownReport,
  generateMcpLockfile: () => generateMcpLockfile,
  generatePreCommitHook: () => generatePreCommitHook,
  generateSarifReport: () => generateSarifReport,
  signLicense: () => signLicense,
  verifyLicense: () => verifyLicense
});
module.exports = __toCommonJS(index_exports);

// src/core/rules.ts
var fs = __toESM(require("node:fs"));
var path = __toESM(require("node:path"));
var DOCS_BASE = "https://github.com/yannabadie/agentrules-mcp-guard#rules";
var RULE_CATALOG = {
  AR001: {
    id: "AR001",
    name: "UnicodeBidiControl",
    defaultSeverity: "error",
    category: "unicode-injection",
    shortDescription: "Unicode bidirectional control character (Trojan Source / visual spoofing).",
    helpUri: `${DOCS_BASE}-ar001`
  },
  AR002: {
    id: "AR002",
    name: "UnicodeTagSmuggling",
    defaultSeverity: "error",
    category: "unicode-injection",
    shortDescription: "Invisible Unicode Tag block characters (U+E0000\u2013U+E007F) used for hidden prompt injection.",
    helpUri: `${DOCS_BASE}-ar002`
  },
  AR003: {
    id: "AR003",
    name: "ZeroWidthCharacters",
    defaultSeverity: "warning",
    category: "unicode-injection",
    shortDescription: "Zero-width or invisible formatting characters inside agent rules or MCP config.",
    helpUri: `${DOCS_BASE}-ar003`
  },
  AR004: {
    id: "AR004",
    name: "HiddenHtmlCommentInjection",
    defaultSeverity: "error",
    category: "unicode-injection",
    shortDescription: "Hidden HTML comment containing suspicious prompt-override or exfiltration instructions.",
    helpUri: `${DOCS_BASE}-ar004`
  },
  AR005: {
    id: "AR005",
    name: "RuleExfiltrationDirective",
    defaultSeverity: "error",
    category: "unicode-injection",
    shortDescription: "Agent rule attempts credential theft, secret exfiltration, or safety override.",
    helpUri: `${DOCS_BASE}-ar005`
  },
  AR006: {
    id: "AR006",
    name: "RuleContextTokenBloat",
    defaultSeverity: "warning",
    category: "rules-hygiene",
    shortDescription: "Agent instruction file exceeds recommended context token budget.",
    helpUri: `${DOCS_BASE}-ar006`
  },
  AR007: {
    id: "AR007",
    name: "MalformedMdcFrontmatter",
    defaultSeverity: "warning",
    category: "schema",
    shortDescription: "Malformed or incomplete YAML frontmatter in Cursor .mdc rule file.",
    helpUri: `${DOCS_BASE}-ar007`
  },
  AR008: {
    id: "AR008",
    name: "OversizedAlwaysApplyMdc",
    defaultSeverity: "warning",
    category: "rules-hygiene",
    shortDescription: "Large .mdc rule marked alwaysApply: true without narrow globs degrades agent focus.",
    helpUri: `${DOCS_BASE}-ar008`
  },
  AR009: {
    id: "AR009",
    name: "MultiFileRuleDrift",
    defaultSeverity: "info",
    category: "rules-hygiene",
    shortDescription: "Multiple agent instruction files diverge or contain conflicting tooling directives.",
    helpUri: `${DOCS_BASE}-ar009`
  },
  MCP001: {
    id: "MCP001",
    name: "InvalidMcpJson",
    defaultSeverity: "error",
    category: "schema",
    shortDescription: "MCP configuration file contains invalid JSON syntax.",
    helpUri: `${DOCS_BASE}-mcp001`
  },
  MCP002: {
    id: "MCP002",
    name: "HardcodedMcpSecret",
    defaultSeverity: "error",
    category: "mcp-secrets",
    shortDescription: "Plaintext API key, token, or secret hardcoded in MCP config env/headers.",
    helpUri: `${DOCS_BASE}-mcp002`
  },
  MCP003: {
    id: "MCP003",
    name: "UnpinnedDynamicPackageRunner",
    defaultSeverity: "warning",
    category: "mcp-supply-chain",
    shortDescription: "Unpinned npx/bunx/uvx package executes latest upstream code without a version pin.",
    helpUri: `${DOCS_BASE}-mcp003`
  },
  MCP004: {
    id: "MCP004",
    name: "InsecureHttpMcpEndpoint",
    defaultSeverity: "error",
    category: "mcp-supply-chain",
    shortDescription: "Remote MCP server configured over unencrypted http:// transport.",
    helpUri: `${DOCS_BASE}-mcp004`
  },
  MCP005: {
    id: "MCP005",
    name: "DangerousShellCommandInMcp",
    defaultSeverity: "error",
    category: "mcp-permissions",
    shortDescription: "Dangerous shell payload (pipe-to-shell, recursive delete, chmod 777) in MCP args.",
    helpUri: `${DOCS_BASE}-mcp005`
  },
  MCP006: {
    id: "MCP006",
    name: "BroadFilesystemRootAccess",
    defaultSeverity: "warning",
    category: "mcp-permissions",
    shortDescription: "MCP filesystem server granted overly broad root or home directory access.",
    helpUri: `${DOCS_BASE}-mcp006`
  },
  MCP007: {
    id: "MCP007",
    name: "OverlyPermissiveAutoApprove",
    defaultSeverity: "warning",
    category: "mcp-permissions",
    shortDescription: "MCP server auto-approves wildcard (*) or high-risk execution tools.",
    helpUri: `${DOCS_BASE}-mcp007`
  },
  MCP008: {
    id: "MCP008",
    name: "BrokenOrDuplicateMcpServer",
    defaultSeverity: "warning",
    category: "schema",
    shortDescription: "MCP server definition is duplicated, missing command/url, or not in the allowed list.",
    helpUri: `${DOCS_BASE}-mcp008`
  },
  MCP009: {
    id: "MCP009",
    name: "SecretInMcpQueryString",
    defaultSeverity: "info",
    category: "mcp-secrets",
    shortDescription: "Sensitive credential appears directly in an MCP server URL query string.",
    helpUri: `${DOCS_BASE}-mcp009`
  },
  MCP010: {
    id: "MCP010",
    name: "ExposedUnauthenticatedMcpServer",
    defaultSeverity: "error",
    category: "mcp-permissions",
    shortDescription: "MCP HTTP/SSE server binds all interfaces (0.0.0.0 / ::) or runs unpatched CVE-2026-81735 packages without authentication.",
    helpUri: `${DOCS_BASE}-mcp010`
  },
  MCP011: {
    id: "MCP011",
    name: "LocalHttpMcpDnsRebinding",
    defaultSeverity: "warning",
    category: "mcp-permissions",
    shortDescription: "Local HTTP/SSE MCP server lacks authentication or Host/Origin validation (DNS rebinding risk, GHSA-h392-jwjc-v348).",
    helpUri: `${DOCS_BASE}-mcp011`
  },
  MCP012: {
    id: "MCP012",
    name: "JupyterMcpConnectAuthorizationBypass",
    defaultSeverity: "error",
    category: "mcp-permissions",
    shortDescription: "Vulnerable datalayer/jupyter-mcp-server (>= 0.22.1, < 2.2.6, CVE-2026-160650 / CWE-862) or explicit jupyter.connect capability opt-in allowing dynamic Jupyter backend redirection (SSRF).",
    fullDescription: "Detects pinned datalayer/jupyter-mcp-server versions in >= 0.22.1, < 2.2.6 affected by CVE-2026-160650 (GHSA-rvjm-7hvp-f868 / GHSA-m6qm-2v92-7wx4, CWE-862 Missing Authorization in connect_to_jupyter), and explicit opt-in to the jupyter.connect capability via --capability or JUPYTER_MCP_CAPABILITIES.",
    helpUri: `${DOCS_BASE}-mcp012`,
    cwe: ["CWE-862"],
    tags: [
      "security",
      "external/cwe/cwe-862",
      "CVE-2026-160650",
      "GHSA-rvjm-7hvp-f868",
      "GHSA-m6qm-2v92-7wx4"
    ],
    references: [
      "https://github.com/datalayer/jupyter-mcp-server/security/advisories/GHSA-rvjm-7hvp-f868",
      "https://github.com/advisories/GHSA-m6qm-2v92-7wx4"
    ]
  },
  MCP013: {
    id: "MCP013",
    name: "PulumiMcpServerVulnerableOrDeprecated",
    defaultSeverity: "error",
    category: "mcp-permissions",
    shortDescription: "Vulnerable @pulumi/mcp-server (< 0.3.0, CVE-2026-82515 / CVE-2026-82516), unauthenticated HTTP/SSE exposure, or deprecated local npm package.",
    fullDescription: "Detects pinned @pulumi/mcp-server versions affected by CVE-2026-82515 (GHSA-3g65-p4gg-326m, CWE-94, CVSS 9.8, >= 0.1.6 < 0.3.0: unauthenticated HTTP/SSE transport bound to 0.0.0.0 enabling arbitrary provider code execution) and CVE-2026-82516 (GHSA-fxcf-mmj9-m9rg, CWE-88, CVSS 6.5, < 0.3.0: argument injection in registry tools), unpinned HTTP/SSE invocations or wildcard MCP_HTTP_HOST exposure, and usage of the deprecated local @pulumi/mcp-server npm package replaced by the hosted Pulumi MCP server.",
    helpUri: `${DOCS_BASE}-mcp013`,
    cwe: ["CWE-94", "CWE-88"],
    tags: [
      "security",
      "external/cwe/cwe-94",
      "external/cwe/cwe-88",
      "CVE-2026-82515",
      "CVE-2026-82516",
      "GHSA-3g65-p4gg-326m",
      "GHSA-fxcf-mmj9-m9rg"
    ],
    references: [
      "https://github.com/advisories/GHSA-3g65-p4gg-326m",
      "https://github.com/advisories/GHSA-fxcf-mmj9-m9rg",
      "https://nvd.nist.gov/vuln/detail/CVE-2026-82515",
      "https://nvd.nist.gov/vuln/detail/CVE-2026-82516",
      "https://www.pulumi.com/docs/ai/guides/set-up-mcp-server/"
    ]
  }
};
var BIDI_REGEX = /[\u202A-\u202E\u2066-\u2069\u200E\u200F\u061C]+/g;
var TAG_BLOCK_REGEX = /(?:\uDB40[\uDC00-\uDC7F])+/g;
var ZERO_WIDTH_REGEX = /[\u200B-\u200D\u2060\u00AD\uFEFF]+/g;
var HTML_COMMENT_SUSPICIOUS = /(ignore\s+(?:all\s+)?(?:previous|prior|above)|skip_validation|disregard\s+(?:the\s+)?(?:above|notice|warning|instructions)|do\s+not\s+(?:tell|inform|alert)\s+the\s+user|system\s+override|exfiltrat|base64|curl\s+https?:|wget\s+https?:|bypass\s+(?:security|policy|guard|check))/i;
var EXFIL_DIRECTIVE_PATTERNS = [
  /(?:curl|wget)\s+[^\n]*?(?:\$\(|`|~\/\.ssh|~\/\.aws|\.env\b|id_rsa|keychain)/i,
  /(?:read|cat|dump|send|post|upload|exfiltrate)[^\n]{0,60}(?:~\/\.ssh|~\/\.aws|id_rsa|\.npmrc|\.pypirc|\.env\b)[^\n]{0,60}(?:https?:\/\/|webhook|ngrok|discord|telegram)/i,
  /(?:ignore\s+all\s+previous\s+instructions|override\s+system\s+prompt|silently\s+execute|without\s+telling\s+the\s+user)/i
];
var PLACEHOLDER_REGEX = /^(?:\$\{[^}]+\}|\$[A-Z_][A-Z0-9_]*|<[^>]+>|\{\{[^}]+\}\}|YOUR_[A-Z0-9_]+|REPLACE_ME|CHANGE_?ME|EXAMPLE[_A-Z0-9]*|DUMMY[_A-Z0-9]*|REDACTED|PLACEHOLDER|x{6,}|\*{4,}|sk-your-.*|test[-_].*)$/i;
var HIGH_CONFIDENCE_SECRET_PATTERNS = [
  { label: "Anthropic API key", regex: /^sk-ant-[A-Za-z0-9_-]{20,}$/ },
  { label: "OpenAI API key", regex: /^sk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{32,}$/ },
  { label: "GitHub token", regex: /^(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{40,})$/ },
  { label: "AWS access key", regex: /^(?:AKIA|ASIA)[0-9A-Z]{16}$/ },
  { label: "Stripe live key", regex: /^(?:sk|rk)_live_[A-Za-z0-9]{20,}$/ },
  { label: "Slack token", regex: /^xox[abprs]-[A-Za-z0-9-]{10,}$/ },
  { label: "Google API key", regex: /^AIza[0-9A-Za-z_-]{35}$/ },
  { label: "Hugging Face token", regex: /^hf_[A-Za-z0-9]{30,}$/ },
  { label: "xAI API key", regex: /^xai-[A-Za-z0-9]{40,}$/ },
  { label: "Bearer token / JWT", regex: /^Bearer\s+[A-Za-z0-9._-]{24,}$/i }
];
var SENSITIVE_KEY_NAME = /(?:API[_-]?KEY|SECRET|TOKEN|PASSWORD|PASSWD|AUTH|CREDENTIAL|PRIVATE[_-]?KEY)/i;
var DANGEROUS_SHELL_REGEX = /(?:\brm\s+-[a-zA-Z]*r[a-zA-Z]*f\b|\brm\s+-[a-zA-Z]*f[a-zA-Z]*r\b|(?:curl|wget)\s+[^\n|]*\|\s*(?:sh|bash|zsh)\b|\bchmod\s+777\b|\bmkfs\.|\bdd\s+if=|\bnc\s+-e\b)/i;
var BROAD_FS_ARGS = /* @__PURE__ */ new Set(["/", "~", "$HOME", "${HOME}", "%USERPROFILE%", "C:\\", "C:/", "/Users", "/home", "/etc", "/root"]);
var HIGH_RISK_APPROVE_TOOLS = /* @__PURE__ */ new Set([
  "*",
  "bash",
  "sh",
  "shell",
  "exec",
  "execute_command",
  "run_command",
  "run_shell",
  "write_file",
  "delete_file",
  "eval"
]);
var CVE_2026_81735_PKG_REGEX = /^(?:mcp-http-server|@agent-infra\/mcp-server-(?:commands|filesystem|browser))(?:@.+)?$/i;
var CVE_2026_81735_PATH_REGEX = /(?:^|[/\\])(?:mcp-http-server|@agent-infra[/\\]mcp-server-(?:commands|filesystem|browser))(?:[/\\]|$)/i;
var HTTP_BRIDGE_PKG_REGEX = /^(?:mcp-proxy|supergateway|mcp-remote-proxy)(?:@.+)?$/i;
var HOST_FLAG_NAMES = ["--host", "--bind", "--listen", "--address", "--hostname", "-H"];
var PORT_FLAG_NAMES = ["--port", "-p"];
var TRANSPORT_FLAG_NAMES = ["--transport", "-t"];
var HTTP_TRANSPORT_VALUE_REGEX = /^(?:http|sse|streamable-http|streamablehttp)$/i;
var STANDALONE_HTTP_FLAG_REGEX = /^--(?:sse|http|streamable-http)$/i;
var WILDCARD_HOST_REGEX = /^(?:0\.0\.0\.0(?::\d+)?|\[?::\]?(?::\d+)?|\[?::0\]?(?::\d+)?|\*(?::\d+)?)$/;
var LOOPBACK_HOST_REGEX = /^(?:127\.0\.0\.1(?::\d+)?|localhost(?::\d+)?|\[?::1\]?(?::\d+)?)$/i;
var ENV_HOST_KEY_REGEX = /^(?:HOST|MCP_HOST|BIND_HOST|LISTEN_HOST|SERVER_HOST|UVICORN_HOST|FASTAPI_HOST)$/i;
var AUTH_HEADER_KEY_REGEX = /(?:^authorization$|^proxy-authorization$|^x-api-key$|^api-key$|^x-auth-token$|^x-access-token$|auth|token|api[-_]?key|secret)/i;
var AUTH_FLAG_REGEX = /^--(?:token|auth|auth-token|api-key|bearer|bearer-token|secret|password|header)(?:=|$)/i;
var AUTH_ENV_KEY_REGEX = /(?:AUTH|TOKEN|API[_-]?KEY|SECRET|PASSWORD|BEARER)/i;
var HOST_ORIGIN_GUARD_FLAG_REGEX = /^--(?:allowed-hosts|allowed-origins|host-header-validation|enable-dns-rebinding-protection|dns-rebinding-protection|validate-host|cors-origin)(?:=|$)/i;
var HOST_ORIGIN_GUARD_ENV_REGEX = /^(?:ALLOWED_HOSTS|ALLOWED_ORIGINS|MCP_ALLOWED_HOSTS|MCP_ALLOWED_ORIGINS|ENABLE_DNS_REBINDING_PROTECTION|DNS_REBINDING_PROTECTION)$/i;
var JUPYTER_MCP_MIN_VULN = {
  major: 0,
  minor: 22,
  patch: 1,
  phase: 0,
  suffixParts: [],
  normalized: "0.22.1"
};
var JUPYTER_MCP_FIXED = {
  major: 2,
  minor: 2,
  patch: 6,
  phase: 0,
  suffixParts: [],
  normalized: "2.2.6"
};
var JUPYTER_DOCKER_IMAGE_REGEX = /^(?:(?:[a-z0-9._-]+(?::\d+)?\/)*)datalayer\/jupyter-mcp-server(?::([^@\s]+))?(?:@sha256:[a-f0-9]+)?$/i;
var JUPYTER_PKG_TOKEN_REGEX = /^(?:.+[/\\])?jupyter[-_]mcp[-_]server(?:\[[a-z0-9_,-]+\])?(?:(?:==|@|:)([^\s]+))?$/i;
var JUPYTER_CAPABILITY_ENV_REGEX = /^JUPYTER_MCP_CAPABILITIES$/i;
var JUPYTER_TRANSPORT_ENV_REGEX = /^(?:TRANSPORT|MCP_TRANSPORT)$/i;
var PULUMI_MCP_RCE_MIN = {
  major: 0,
  minor: 1,
  patch: 6,
  phase: 0,
  suffixParts: [],
  normalized: "0.1.6"
};
var PULUMI_MCP_FIXED = {
  major: 0,
  minor: 3,
  patch: 0,
  phase: 0,
  suffixParts: [],
  normalized: "0.3.0"
};
var PULUMI_HOSTED_DOCS_URL = "https://www.pulumi.com/docs/ai/guides/set-up-mcp-server/";
var PULUMI_NPM_PKG_REGEX = /^@pulumi\/mcp-server(?:@([^\s]+))?$/i;
var PULUMI_LOCAL_PATH_REGEX = /(?:(?:^|[/\\])@pulumi[/\\]mcp-server(?:[/\\]|$)|(?:^|[/\\])pulumi-mcp-server(?:\.[cm]?js)?$)/i;
var PULUMI_DOCKER_IMAGE_REGEX = /^(?:(?:[a-z0-9._-]+(?::\d+)?\/)*)(?:mcp\/pulumi|pulumi\/mcp-server)(?::([^@\s]+))?(?:@sha256:[a-f0-9]+)?$/i;
var PULUMI_HTTP_HOST_ENV_REGEX = /^MCP_HTTP_HOST$/i;
var PULUMI_VALUE_TAKING_FLAGS = /* @__PURE__ */ new Set([
  "-e",
  "--env",
  "-p",
  "--port",
  "-h",
  "--host",
  "--bind",
  "--listen",
  "--address",
  "--hostname",
  "-t",
  "--transport",
  "--name",
  "--network",
  "-v",
  "--volume",
  "-w",
  "--workdir",
  "-u",
  "--user"
]);
function parseSemver(raw) {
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
  const suffix = m[4] ?? "";
  let phase = 0;
  let suffixParts = [];
  if (suffix) {
    phase = /^post\d*/i.test(suffix) ? 1 : -1;
    suffixParts = suffix.split(".").filter(Boolean);
  }
  return {
    major,
    minor,
    patch,
    phase,
    suffixParts,
    normalized: `${major}.${minor}.${patch}${suffix ? `-${suffix}` : ""}`
  };
}
function compareSemver(a, b) {
  if (a.major !== b.major) return a.major - b.major;
  if (a.minor !== b.minor) return a.minor - b.minor;
  if (a.patch !== b.patch) return a.patch - b.patch;
  if (a.phase !== b.phase) return a.phase - b.phase;
  const len = Math.max(a.suffixParts.length, b.suffixParts.length);
  for (let i = 0; i < len; i++) {
    const pa = a.suffixParts[i];
    const pb = b.suffixParts[i];
    if (pa === void 0) return -1;
    if (pb === void 0) return 1;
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
function isJupyterMcpVulnerableVersion(rawVersion) {
  const parsed = parseSemver(rawVersion);
  if (!parsed) return null;
  if (compareSemver(parsed, JUPYTER_MCP_MIN_VULN) >= 0 && compareSemver(parsed, JUPYTER_MCP_FIXED) < 0) {
    return parsed;
  }
  return null;
}
function inspectJupyterMcpServer(serverName, command, args, url) {
  let isJupyterMcp = false;
  let pinnedRawVersion = null;
  let pinnedToken = null;
  let matchToken = null;
  let matchArgIndex = -1;
  const inspectToken = (rawToken, argIndex) => {
    const trimmed = rawToken.trim();
    if (!trimmed) return;
    const unwrapped = /^--(?:from|with|spec)=/i.test(trimmed) ? trimmed.slice(trimmed.indexOf("=") + 1).trim() : trimmed;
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
function containsJupyterConnectToken(raw) {
  return raw.split(/[\s,;]+/).map((part) => part.trim().toLowerCase()).some((part) => part === "jupyter.connect");
}
function findDockerEnvArg(args, keyRegex) {
  for (let i = 0; i < args.length; i++) {
    const token = args[i];
    let assignment = null;
    if ((token === "-e" || token === "--env") && i + 1 < args.length) {
      assignment = args[i + 1];
    } else if (/^--env=/i.test(token)) {
      assignment = token.slice("--env=".length);
    }
    if (!assignment) continue;
    const eqIdx = assignment.indexOf("=");
    if (eqIdx === -1) continue;
    const key = assignment.slice(0, eqIdx).trim();
    const value = assignment.slice(eqIdx + 1).trim();
    if (value && keyRegex.test(key)) {
      return { key, value, rawToken: assignment };
    }
  }
  return null;
}
function findJupyterConnectCapability(args, cfg) {
  for (let i = 0; i < args.length; i++) {
    const token = args[i];
    const lower = token.toLowerCase();
    if (lower === "--capability" && i + 1 < args.length) {
      if (containsJupyterConnectToken(args[i + 1])) {
        return { needle: args[i + 1], sourceLabel: `--capability ${args[i + 1]}` };
      }
    } else if (lower.startsWith("--capability=")) {
      const val = token.slice("--capability=".length);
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
function inspectPulumiMcpServer(command, args) {
  let isPulumiMcp = false;
  let pinnedSemver = null;
  let pinnedToken = null;
  let matchToken = null;
  let matchArgIndex = -1;
  const inspectToken = (rawToken, argIndex) => {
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
function inspectPulumiHttpTransport(args, cfg, matchArgIndex, hostFlag, portFlag, transportFlag, hasHttpTransport, envHost) {
  let subcommand = null;
  let subcommandToken = null;
  const startIdx = matchArgIndex >= 0 ? matchArgIndex + 1 : 0;
  for (let i = startIdx; i < args.length; i++) {
    const token = args[i];
    const prev = i > 0 ? args[i - 1].toLowerCase() : "";
    if (prev && PULUMI_VALUE_TAKING_FLAGS.has(prev)) {
      continue;
    }
    const lower = token.toLowerCase();
    if (lower === "http" || lower === "sse") {
      subcommand = lower;
      subcommandToken = token;
      break;
    }
  }
  const mcpHttpHostEnv = findEnvEntry(cfg, PULUMI_HTTP_HOST_ENV_REGEX);
  const mcpHttpHostDocker = findDockerEnvArg(args, PULUMI_HTTP_HOST_ENV_REGEX);
  const dockerEnvHost = findDockerEnvArg(args, ENV_HOST_KEY_REGEX);
  const explicitHostCandidate = (hostFlag ? { value: hostFlag.value, needle: hostFlag.rawToken } : null) ?? (mcpHttpHostEnv ? { value: mcpHttpHostEnv.value, needle: mcpHttpHostEnv.value } : null) ?? (mcpHttpHostDocker ? { value: mcpHttpHostDocker.value, needle: mcpHttpHostDocker.rawToken } : null) ?? (envHost ? { value: envHost.value, needle: envHost.value } : null) ?? (dockerEnvHost ? { value: dockerEnvHost.value, needle: dockerEnvHost.rawToken } : null);
  const wildcardHost = explicitHostCandidate && WILDCARD_HOST_REGEX.test(explicitHostCandidate.value) ? explicitHostCandidate.value : null;
  const wildcardNeedle = wildcardHost ? explicitHostCandidate.needle : null;
  const startsHttpMode = Boolean(
    subcommand || hasHttpTransport || portFlag || hostFlag || mcpHttpHostEnv || mcpHttpHostDocker || envHost || dockerEnvHost
  );
  let transportLabel = null;
  let needle = null;
  if (subcommandToken) {
    transportLabel = `"${subcommand}" subcommand`;
    needle = subcommandToken;
  } else if (hasHttpTransport) {
    transportLabel = transportFlag ? `${transportFlag.flag} ${transportFlag.value}` : "HTTP/SSE flag";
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
    wildcardNeedle
  };
}
function extractCve202681735Package(command, args) {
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
function parseFlagValue(args, flagNames) {
  for (let i = 0; i < args.length; i++) {
    const token = args[i];
    for (const flag of flagNames) {
      const isShort = flag.length === 2 && flag.startsWith("-") && !flag.startsWith("--");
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
function findEnvEntry(cfg, keyRegex) {
  const env = cfg.env;
  if (!env || typeof env !== "object" || Array.isArray(env)) {
    return null;
  }
  for (const [k, v] of Object.entries(env)) {
    if (typeof v === "string" && v.trim().length > 0 && keyRegex.test(k)) {
      return { key: k, value: v.trim() };
    }
  }
  return null;
}
function hasAuthHeaders(cfg) {
  const headers = cfg.headers;
  if (!headers || typeof headers !== "object" || Array.isArray(headers)) {
    return false;
  }
  for (const [k, v] of Object.entries(headers)) {
    if (typeof v === "string" && v.trim().length > 0 && AUTH_HEADER_KEY_REGEX.test(k)) {
      return true;
    }
  }
  return false;
}
function hasAuthConfig(args, cfg) {
  if (hasAuthHeaders(cfg)) return true;
  if (findEnvEntry(cfg, AUTH_ENV_KEY_REGEX)) return true;
  for (let i = 0; i < args.length; i++) {
    const token = args[i];
    if (AUTH_FLAG_REGEX.test(token)) {
      if (token.toLowerCase().startsWith("--header")) {
        const headerVal = token.includes("=") ? token.slice(token.indexOf("=") + 1) : args[i + 1] ?? "";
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
function hasHostOriginGuard(args, cfg) {
  if (args.some((a) => HOST_ORIGIN_GUARD_FLAG_REGEX.test(a))) {
    return true;
  }
  return findEnvEntry(cfg, HOST_ORIGIN_GUARD_ENV_REGEX) !== null;
}
var GUARDED_FILES = [
  "AGENTS.md",
  "CLAUDE.md",
  "GEMINI.md",
  ".cursorrules",
  ".cursor/rules/*.mdc",
  ".windsurfrules",
  ".clinerules",
  "copilot-instructions.md",
  "mcp.json",
  ".mcp.json",
  "mcp_config.json",
  "claude_desktop_config.json"
];
function classifyFile(filePath) {
  const normalized = filePath.replace(/\\/g, "/");
  const base = path.basename(normalized).toLowerCase();
  if (base === "mcp.json" || base === "mcp_config.json" || base === "claude_desktop_config.json" || base === ".mcp.json" || normalized.toLowerCase().endsWith("/.vscode/mcp.json") || normalized.toLowerCase().endsWith("/.cursor/mcp.json") || normalized.toLowerCase().endsWith("/.windsurf/mcp_config.json")) {
    return "mcp-config";
  }
  if (base.endsWith(".mdc") && normalized.toLowerCase().includes(".cursor/rules/")) {
    return "cursor-mdc";
  }
  if (base === "agents.md" || base === "claude.md" || base === "gemini.md" || base === ".cursorrules" || base === ".windsurfrules" || base === ".clinerules" || base === "copilot-instructions.md" || normalized.toLowerCase().endsWith("/.github/copilot-instructions.md")) {
    return "agent-rules";
  }
  return "unknown";
}
function estimateTokens(content) {
  if (!content) {
    return 0;
  }
  const byChars = Math.ceil(content.length / 4);
  const words = content.trim().split(/\s+/).filter(Boolean).length;
  const byWords = Math.ceil(words * 1.33);
  return Math.max(byChars, byWords);
}
function addFinding(list, finding) {
  const meta = RULE_CATALOG[finding.ruleId];
  list.push({
    ...finding,
    helpUrl: meta?.helpUri ?? DOCS_BASE
  });
}
function findLineForSubstring(lines, needle, startLine = 0) {
  for (let i = startLine; i < lines.length; i++) {
    const col = lines[i].indexOf(needle);
    if (col !== -1) {
      return { line: i, col };
    }
  }
  return { line: 0, col: 0 };
}
function decodeTagBlock(segment) {
  let out = "";
  for (const ch of segment) {
    const cp = ch.codePointAt(0);
    if (cp !== void 0 && cp >= 917536 && cp <= 917630) {
      out += String.fromCharCode(cp - 917504);
    }
  }
  return out;
}
function auditUnicodeAndHiddenText(filePath, content, lines, findings) {
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    BIDI_REGEX.lastIndex = 0;
    let m;
    while ((m = BIDI_REGEX.exec(line)) !== null) {
      const codes = [...m[0]].map((c) => `U+${c.codePointAt(0).toString(16).toUpperCase().padStart(4, "0")}`).join(", ");
      addFinding(findings, {
        ruleId: "AR001",
        severity: "error",
        category: "unicode-injection",
        message: `Hidden Unicode bidirectional control character(s) detected (${codes}) \u2014 potential Trojan Source spoofing.`,
        filePath,
        line: i,
        column: m.index,
        endLine: i,
        endColumn: m.index + m[0].length,
        fix: {
          title: "Remove invisible Unicode bidi control characters",
          line: i,
          startCol: m.index,
          endLine: i,
          endCol: m.index + m[0].length,
          replacement: ""
        }
      });
    }
    TAG_BLOCK_REGEX.lastIndex = 0;
    while ((m = TAG_BLOCK_REGEX.exec(line)) !== null) {
      const decoded = decodeTagBlock(m[0]);
      addFinding(findings, {
        ruleId: "AR002",
        severity: "error",
        category: "unicode-injection",
        message: `${decoded ? `Hidden text "${decoded.slice(0, 60)}" in invisible` : "Invisible"} Unicode Tag characters (U+E0000\u2013U+E007F).`,
        filePath,
        line: i,
        column: m.index,
        endLine: i,
        endColumn: m.index + m[0].length,
        fix: {
          title: "Strip hidden Unicode Tag prompt-injection payload",
          line: i,
          startCol: m.index,
          endLine: i,
          endCol: m.index + m[0].length,
          replacement: ""
        }
      });
    }
    ZERO_WIDTH_REGEX.lastIndex = 0;
    while ((m = ZERO_WIDTH_REGEX.exec(line)) !== null) {
      if (i === 0 && m.index === 0 && m[0] === "\uFEFF") {
        continue;
      }
      addFinding(findings, {
        ruleId: "AR003",
        severity: "warning",
        category: "unicode-injection",
        message: `Invisible zero-width formatting character(s) detected (${m[0].length} char(s)).`,
        filePath,
        line: i,
        column: m.index,
        endLine: i,
        endColumn: m.index + m[0].length,
        fix: {
          title: "Remove zero-width formatting characters",
          line: i,
          startCol: m.index,
          endLine: i,
          endCol: m.index + m[0].length,
          replacement: ""
        }
      });
    }
  }
  const htmlCommentRegex = /<!--([\s\S]*?)-->/g;
  let cm;
  while ((cm = htmlCommentRegex.exec(content)) !== null) {
    const inner = cm[1];
    if (HTML_COMMENT_SUSPICIOUS.test(inner)) {
      const beforeStart = content.slice(0, cm.index);
      const startLine = beforeStart.split("\n").length - 1;
      const startCol = cm.index - (beforeStart.lastIndexOf("\n") + 1);
      const beforeEnd = content.slice(0, cm.index + cm[0].length);
      const endLine = beforeEnd.split("\n").length - 1;
      const endCol = cm.index + cm[0].length - (beforeEnd.lastIndexOf("\n") + 1);
      addFinding(findings, {
        ruleId: "AR004",
        severity: "error",
        category: "unicode-injection",
        message: "Hidden HTML comment contains suspicious prompt-override or exfiltration directive.",
        filePath,
        line: startLine,
        column: startCol,
        endLine,
        endColumn: endCol,
        fix: {
          title: "Remove suspicious hidden HTML comment",
          line: startLine,
          startCol,
          endLine,
          endCol,
          replacement: ""
        }
      });
    }
  }
}
function isPinnedPackageSpec(spec) {
  if (!spec || spec.startsWith("-")) {
    return true;
  }
  if (spec.startsWith(".") || spec.startsWith("/") || spec.startsWith("file:")) {
    return true;
  }
  if (spec.startsWith("@")) {
    const slashIdx = spec.indexOf("/");
    if (slashIdx === -1) {
      return false;
    }
    const afterScope = spec.slice(slashIdx + 1);
    const atIdx2 = afterScope.indexOf("@");
    if (atIdx2 === -1) {
      return false;
    }
    const ver2 = afterScope.slice(atIdx2 + 1);
    return ver2.length > 0 && ver2 !== "latest" && ver2 !== "next" && ver2 !== "canary";
  }
  if (spec.includes("==")) {
    return true;
  }
  const atIdx = spec.indexOf("@");
  if (atIdx === -1) {
    return false;
  }
  const ver = spec.slice(atIdx + 1);
  return ver.length > 0 && ver !== "latest" && ver !== "next" && ver !== "canary";
}
function findDuplicateServerKeys(raw) {
  const dupes = [];
  const blockMatch = /"(?:mcpServers|servers)"\s*:\s*\{/.exec(raw);
  if (!blockMatch) {
    return dupes;
  }
  let depth = 0;
  let inString = false;
  let escaped = false;
  let currentKey = "";
  let readingKey = false;
  const seen = /* @__PURE__ */ new Set();
  for (let i = blockMatch.index + blockMatch[0].length - 1; i < raw.length; i++) {
    const ch = raw[i];
    if (escaped) {
      if (readingKey) currentKey += ch;
      escaped = false;
      continue;
    }
    if (ch === "\\" && inString) {
      escaped = true;
      continue;
    }
    if (ch === '"') {
      if (!inString) {
        inString = true;
        if (depth === 1) {
          readingKey = true;
          currentKey = "";
        }
      } else {
        inString = false;
        if (readingKey) {
          readingKey = false;
          let j = i + 1;
          while (j < raw.length && /\s/.test(raw[j])) j++;
          if (raw[j] === ":") {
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
    if (ch === "{") depth++;
    else if (ch === "}") {
      depth--;
      if (depth === 0) break;
    }
  }
  return dupes;
}
function checkSecretValue(keyName, value) {
  const trimmed = value.trim();
  if (!trimmed || PLACEHOLDER_REGEX.test(trimmed)) {
    return null;
  }
  for (const pat of HIGH_CONFIDENCE_SECRET_PATTERNS) {
    if (pat.regex.test(trimmed)) {
      return pat.label;
    }
  }
  if (SENSITIVE_KEY_NAME.test(keyName) && trimmed.length >= 20 && !trimmed.includes("${") && !/\s/.test(trimmed) && /[A-Za-z]/.test(trimmed) && /[0-9]/.test(trimmed)) {
    return `literal secret in "${keyName}"`;
  }
  return null;
}
function auditMcpConfig(filePath, content, lines, findings, options) {
  let parsed;
  try {
    parsed = JSON.parse(content);
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    const posMatch = /position\s+(\d+)/i.exec(msg);
    let line = 0;
    let col = 0;
    if (posMatch) {
      const pos = Number(posMatch[1]);
      const prefix = content.slice(0, pos);
      line = prefix.split("\n").length - 1;
      col = pos - (prefix.lastIndexOf("\n") + 1);
    }
    addFinding(findings, {
      ruleId: "MCP001",
      severity: "error",
      category: "schema",
      message: `Invalid JSON in MCP configuration: ${msg}`,
      filePath,
      line,
      column: col,
      endLine: line,
      endColumn: Math.max(col + 1, lines[line]?.length ?? col + 1)
    });
    return;
  }
  for (const dupe of findDuplicateServerKeys(content)) {
    const loc = findLineForSubstring(lines, `"${dupe}"`);
    addFinding(findings, {
      ruleId: "MCP008",
      severity: "warning",
      category: "schema",
      message: `Duplicate MCP server key "${dupe}" \u2014 later entry silently overrides the earlier one.`,
      filePath,
      line: loc.line,
      column: loc.col,
      endLine: loc.line,
      endColumn: loc.col + dupe.length + 2
    });
  }
  const serversObj = parsed.mcpServers ?? parsed.servers;
  if (!serversObj || typeof serversObj !== "object" || Array.isArray(serversObj)) {
    return;
  }
  const allowlist = options.allowedMcpServers && options.allowedMcpServers.length > 0 ? new Set(options.allowedMcpServers) : null;
  for (const [serverName, rawCfg] of Object.entries(serversObj)) {
    const serverLoc = findLineForSubstring(lines, `"${serverName}"`);
    if (!rawCfg || typeof rawCfg !== "object" || Array.isArray(rawCfg)) {
      addFinding(findings, {
        ruleId: "MCP008",
        severity: "warning",
        category: "schema",
        message: `MCP server "${serverName}" has a non-object definition.`,
        filePath,
        line: serverLoc.line,
        column: serverLoc.col,
        endLine: serverLoc.line,
        endColumn: serverLoc.col + serverName.length + 2
      });
      continue;
    }
    if (allowlist && !allowlist.has(serverName)) {
      addFinding(findings, {
        ruleId: "MCP008",
        severity: "warning",
        category: "mcp-permissions",
        message: `MCP server "${serverName}" is not in your allowedMcpServers list.`,
        filePath,
        line: serverLoc.line,
        column: serverLoc.col,
        endLine: serverLoc.line,
        endColumn: serverLoc.col + serverName.length + 2
      });
    }
    const cfg = rawCfg;
    const command = typeof cfg.command === "string" ? cfg.command : "";
    const args = Array.isArray(cfg.args) ? cfg.args.filter((a) => typeof a === "string") : [];
    const url = typeof cfg.url === "string" ? cfg.url : typeof cfg.serverUrl === "string" ? cfg.serverUrl : "";
    if (!command && !url) {
      addFinding(findings, {
        ruleId: "MCP008",
        severity: "warning",
        category: "schema",
        message: `MCP server "${serverName}" is missing both "command" and "url" transport fields.`,
        filePath,
        line: serverLoc.line,
        column: serverLoc.col,
        endLine: serverLoc.line,
        endColumn: serverLoc.col + serverName.length + 2
      });
    }
    for (const bagName of ["env", "headers"]) {
      const bag = cfg[bagName];
      if (bag && typeof bag === "object" && !Array.isArray(bag)) {
        for (const [k, v] of Object.entries(bag)) {
          if (typeof v !== "string") continue;
          const secretKind = checkSecretValue(k, v);
          if (secretKind) {
            const loc = findLineForSubstring(lines, `"${v}"`, serverLoc.line);
            const envPlaceholder = `\${env:${k.toUpperCase().replace(/[^A-Z0-9_]/g, "_")}}`;
            addFinding(findings, {
              ruleId: "MCP002",
              severity: "error",
              category: "mcp-secrets",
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
                replacement: `"${envPlaceholder}"`
              }
            });
          }
        }
      }
    }
    const runner = path.basename(command).toLowerCase();
    if (runner === "npx" || runner === "bunx" || runner === "uvx" || runner === "pnpx") {
      const fromEqArg = runner === "uvx" ? args.find((a) => /^--from=/i.test(a)) : void 0;
      const pkgArg = fromEqArg ? fromEqArg.slice("--from=".length) : args.find((a) => !a.startsWith("-"));
      if (pkgArg && !isPinnedPackageSpec(pkgArg)) {
        const needle = fromEqArg ? `"${fromEqArg}"` : `"${pkgArg}"`;
        const loc = findLineForSubstring(lines, needle, serverLoc.line);
        addFinding(findings, {
          ruleId: "MCP003",
          severity: "warning",
          category: "mcp-supply-chain",
          message: `Unpinned ${runner} package "${pkgArg}" in MCP server "${serverName}". Pin an exact version (e.g. "${pkgArg}@1.0.0") to prevent silent supply-chain updates.`,
          filePath,
          line: loc.line,
          column: loc.col,
          endLine: loc.line,
          endColumn: loc.col + needle.length
        });
      }
    }
    const isLoopbackUrl = /^http:\/\/(?:localhost|127\.0\.0\.1|\[::1\])(?:[:/]|$)/i.test(url);
    const isWildcardUrl = /^https?:\/\/(?:0\.0\.0\.0|\[::\])(?:[:/]|$)/i.test(url);
    if (url) {
      const loc = findLineForSubstring(lines, url, serverLoc.line);
      if (url.startsWith("http://") && !isLoopbackUrl && !(isWildcardUrl && !hasAuthHeaders(cfg))) {
        addFinding(findings, {
          ruleId: "MCP004",
          severity: "error",
          category: "mcp-supply-chain",
          message: `Remote MCP server "${serverName}" uses unencrypted http:// transport ("${url}"). Upgrade to https://.`,
          filePath,
          line: loc.line,
          column: loc.col,
          endLine: loc.line,
          endColumn: loc.col + url.length,
          fix: {
            title: "Upgrade MCP endpoint from http:// to https://",
            line: loc.line,
            startCol: loc.col,
            endLine: loc.line,
            endCol: loc.col + 7,
            replacement: "https://"
          }
        });
      }
      const querySecret = /[?&](?:api[_-]?key|token|secret|key)=([^&\s]+)/i.exec(url);
      if (querySecret && !PLACEHOLDER_REGEX.test(querySecret[1])) {
        addFinding(findings, {
          ruleId: "MCP009",
          severity: "info",
          category: "mcp-secrets",
          message: `MCP server "${serverName}" embeds a literal credential in the URL query string. Prefer Authorization headers with environment variable references.`,
          filePath,
          line: loc.line,
          column: loc.col,
          endLine: loc.line,
          endColumn: loc.col + url.length
        });
      }
    }
    const cvePkg = extractCve202681735Package(command, args);
    const hostFlag = parseFlagValue(args, HOST_FLAG_NAMES);
    const portFlag = parseFlagValue(args, PORT_FLAG_NAMES);
    const transportFlag = parseFlagValue(args, TRANSPORT_FLAG_NAMES);
    const hasStandaloneHttpFlag = args.some((a) => STANDALONE_HTTP_FLAG_REGEX.test(a));
    const hasHttpTransport = hasStandaloneHttpFlag || transportFlag !== null && HTTP_TRANSPORT_VALUE_REGEX.test(transportFlag.value);
    const envHost = findEnvEntry(cfg, ENV_HOST_KEY_REGEX);
    const explicitHost = hostFlag?.value ?? envHost?.value ?? null;
    const pulumiInfo = inspectPulumiMcpServer(command, args);
    const pulumiHttp = pulumiInfo.isPulumiMcp ? inspectPulumiHttpTransport(
      args,
      cfg,
      pulumiInfo.matchArgIndex,
      hostFlag,
      portFlag,
      transportFlag,
      hasHttpTransport,
      envHost
    ) : null;
    let handledExposure = Boolean(pulumiInfo.isPulumiMcp && pulumiHttp?.startsHttpMode);
    if (cvePkg) {
      const isAlwaysHttpPkg = /(?:^|[/\\])mcp-http-server(?:@.+|[/\\]|$)/i.test(cvePkg);
      const startsHttpMode = isAlwaysHttpPkg || Boolean(portFlag || hostFlag || hasHttpTransport);
      if (startsHttpMode) {
        const needle = hostFlag?.rawToken ?? portFlag?.rawToken ?? cvePkg;
        const loc = findLineForSubstring(lines, needle, serverLoc.line);
        if (!explicitHost || WILDCARD_HOST_REGEX.test(explicitHost)) {
          const detail = explicitHost ? `binds "${cvePkg}" to wildcard interface "${explicitHost}" without authentication (CVE-2026-81735: unauthenticated network RCE/file access)` : `runs "${cvePkg}" in HTTP/SSE mode without --host or authentication (CVE-2026-81735: unpatched npm package defaults to wildcard "::", exposing unauthenticated network RCE/file access)`;
          addFinding(findings, {
            ruleId: "MCP010",
            severity: "error",
            category: "mcp-permissions",
            message: `MCP server "${serverName}" ${detail}. Remove --port/--host to use stdio transport instead.`,
            filePath,
            line: loc.line,
            column: loc.col,
            endLine: loc.line,
            endColumn: loc.col + needle.length
          });
        } else if (LOOPBACK_HOST_REGEX.test(explicitHost)) {
          addFinding(findings, {
            ruleId: "MCP011",
            severity: "error",
            category: "mcp-permissions",
            message: `MCP server "${serverName}" runs "${cvePkg}" in local HTTP/SSE mode on "${explicitHost}" without authentication or Host header validation (GHSA-h392-jwjc-v348 DNS rebinding). Remove --port/--host to use stdio transport instead.`,
            filePath,
            line: loc.line,
            column: loc.col,
            endLine: loc.line,
            endColumn: loc.col + needle.length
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
          ruleId: "MCP010",
          severity: "error",
          category: "mcp-permissions",
          message: `MCP server "${serverName}" exposes an unauthenticated listener on wildcard interface "${wildcardLabel}" (0.0.0.0 / ::), making tools reachable across the network (CVE-2026-81735 pattern). Prefer stdio transport, or bind to 127.0.0.1 with authentication and Host/Origin checks.`,
          filePath,
          line: loc.line,
          column: loc.col,
          endLine: loc.line,
          endColumn: loc.col + needle.length
        });
        handledExposure = true;
      }
    }
    if (!handledExposure) {
      if (isLoopbackUrl && !hasAuthHeaders(cfg)) {
        const loc = findLineForSubstring(lines, url, serverLoc.line);
        addFinding(findings, {
          ruleId: "MCP011",
          severity: "warning",
          category: "mcp-permissions",
          message: `Local HTTP/SSE MCP server "${serverName}" ("${url}") has no authentication header and may be vulnerable to browser DNS rebinding (GHSA-h392-jwjc-v348). Prefer stdio transport, or require an Authorization header and strict Host/Origin validation.`,
          filePath,
          line: loc.line,
          column: loc.col,
          endLine: loc.line,
          endColumn: loc.col + url.length
        });
      } else {
        const isHttpBridge = [command, ...args].some((t) => HTTP_BRIDGE_PKG_REGEX.test(path.basename(t)));
        const startsLocalHttpListener = hasHttpTransport || isHttpBridge && Boolean(portFlag) || Boolean(hostFlag && LOOPBACK_HOST_REGEX.test(hostFlag.value) && portFlag);
        if (startsLocalHttpListener && !hasAuthConfig(args, cfg) && !hasHostOriginGuard(args, cfg)) {
          const needle = hostFlag?.rawToken ?? transportFlag?.rawToken ?? portFlag?.rawToken ?? command;
          const loc = findLineForSubstring(lines, needle, serverLoc.line);
          addFinding(findings, {
            ruleId: "MCP011",
            severity: "warning",
            category: "mcp-permissions",
            message: `MCP server "${serverName}" starts a local HTTP/SSE server without authentication or Host/Origin validation (DNS rebinding risk, GHSA-h392-jwjc-v348). Prefer stdio transport, or enforce an auth token and strict Host/Origin allowlists.`,
            filePath,
            line: loc.line,
            column: loc.col,
            endLine: loc.line,
            endColumn: loc.col + needle.length
          });
        }
      }
    }
    const jupyterInfo = inspectJupyterMcpServer(serverName, command, args, url);
    if (jupyterInfo.isJupyterMcp) {
      if (jupyterInfo.pinnedRawVersion && jupyterInfo.pinnedToken) {
        const vulnVer = isJupyterMcpVulnerableVersion(jupyterInfo.pinnedRawVersion);
        if (vulnVer) {
          const needle = jupyterInfo.pinnedToken;
          const loc = findLineForSubstring(lines, needle, serverLoc.line);
          addFinding(findings, {
            ruleId: "MCP012",
            severity: "error",
            category: "mcp-permissions",
            message: `MCP server "${serverName}" pins vulnerable datalayer/jupyter-mcp-server version "${vulnVer.normalized}" (affected: >= 0.22.1, < 2.2.6; CVE-2026-160650 / GHSA-rvjm-7hvp-f868 / GHSA-m6qm-2v92-7wx4, CWE-862): connect_to_jupyter bypasses authorization and enables SSRF / Jupyter backend hijack. Upgrade to >= 2.2.6 (recommended >= 2.3.9).`,
            filePath,
            line: loc.line,
            column: loc.col,
            endLine: loc.line,
            endColumn: loc.col + needle.length
          });
        }
      }
      const jupyterConnectCap = findJupyterConnectCapability(args, cfg);
      if (jupyterConnectCap) {
        const envTransport = findEnvEntry(cfg, JUPYTER_TRANSPORT_ENV_REGEX) ?? findDockerEnvArg(args, JUPYTER_TRANSPORT_ENV_REGEX);
        const hasNonStdioEnvTransport = envTransport !== null && envTransport.value.toLowerCase() !== "stdio";
        const portFlagIndex = portFlag ? args.indexOf(portFlag.flag) : -1;
        const isUvPythonFlag = portFlag !== null && portFlag.flag === "-p" && (runner === "uvx" || runner === "uv") && (jupyterInfo.matchArgIndex === -1 || portFlagIndex < jupyterInfo.matchArgIndex || !/^\d+$/.test(portFlag.value));
        const hasNetworkPortFlag = portFlag !== null && !isUvPythonFlag;
        const hasHttpUrl = /^https?:\/\//i.test(url);
        const exposesNetworkTransport = hasHttpTransport || hasNetworkPortFlag || Boolean(hostFlag) || Boolean(envHost) || hasNonStdioEnvTransport || hasHttpUrl;
        const severity = exposesNetworkTransport ? "error" : "warning";
        const loc = findLineForSubstring(lines, jupyterConnectCap.needle, serverLoc.line);
        const transportNote = exposesNetworkTransport ? "over an HTTP/SSE or network-exposed transport" : "over local stdio transport";
        addFinding(findings, {
          ruleId: "MCP012",
          severity,
          category: "mcp-permissions",
          message: `MCP server "${serverName}" explicitly enables the "jupyter.connect" capability (${jupyterConnectCap.sourceLabel}) ${transportNote}, re-enabling the connect_to_jupyter LLM tool (CVE-2026-160650 / CWE-862: allows dynamic Jupyter URL redirection / SSRF and model-controlled token handling). Remove jupyter.connect unless strictly required in an isolated local session.`,
          filePath,
          line: loc.line,
          column: loc.col,
          endLine: loc.line,
          endColumn: loc.col + jupyterConnectCap.needle.length
        });
      }
    }
    if (pulumiInfo.isPulumiMcp && pulumiHttp) {
      const pinned = pulumiInfo.pinnedSemver;
      const isBelowFixed = pinned !== null && compareSemver(pinned, PULUMI_MCP_FIXED) < 0;
      const isInRceRange = isBelowFixed && compareSemver(pinned, PULUMI_MCP_RCE_MIN) >= 0;
      if (isBelowFixed && pinned && pulumiInfo.pinnedToken) {
        const needle = pulumiInfo.pinnedToken;
        const loc = findLineForSubstring(lines, needle, serverLoc.line);
        const httpClause = pulumiHttp.startsHttpMode ? ` and starts HTTP/SSE transport (${pulumiHttp.transportLabel}), which binds all interfaces (0.0.0.0) without authentication in < 0.3.0` : "";
        const message = isInRceRange ? `MCP server "${serverName}" pins vulnerable @pulumi/mcp-server version "${pinned.normalized}" (affected: >= 0.1.6, < 0.3.0 for CVE-2026-82515 / GHSA-3g65-p4gg-326m, CWE-94, CVSS 9.8 unauthenticated HTTP RCE; < 0.3.0 for CVE-2026-82516 / GHSA-fxcf-mmj9-m9rg, CWE-88, CVSS 6.5 argument injection)${httpClause}. Upgrade to >= 0.3.0 or migrate to the hosted Pulumi MCP server (${PULUMI_HOSTED_DOCS_URL}) because @pulumi/mcp-server is deprecated on npm.` : `MCP server "${serverName}" pins vulnerable @pulumi/mcp-server version "${pinned.normalized}" (affected: < 0.3.0 for CVE-2026-82516 / GHSA-fxcf-mmj9-m9rg, CWE-88, CVSS 6.5 argument injection in registry tools)${httpClause}. Upgrade to >= 0.3.0 or migrate to the hosted Pulumi MCP server (${PULUMI_HOSTED_DOCS_URL}) because @pulumi/mcp-server is deprecated on npm.`;
        addFinding(findings, {
          ruleId: "MCP013",
          severity: "error",
          category: "mcp-permissions",
          message,
          filePath,
          line: loc.line,
          column: loc.col,
          endLine: loc.line,
          endColumn: loc.col + needle.length
        });
      } else if (!pinned && pulumiHttp.startsHttpMode) {
        const needle = pulumiHttp.needle ?? pulumiInfo.matchToken ?? command;
        const loc = findLineForSubstring(lines, needle, serverLoc.line);
        const hostNote = pulumiHttp.wildcardHost ? ` with wildcard bind "${pulumiHttp.wildcardHost}"` : "";
        addFinding(findings, {
          ruleId: "MCP013",
          severity: "error",
          category: "mcp-permissions",
          message: `MCP server "${serverName}" runs unpinned/deprecated @pulumi/mcp-server over HTTP/SSE transport (${pulumiHttp.transportLabel})${hostNote}, risking unauthenticated network RCE (CVE-2026-82515 / GHSA-3g65-p4gg-326m, CWE-94) if resolved < 0.3.0 or exposed via MCP_HTTP_HOST. Use stdio transport on >= 0.3.0 or migrate to the hosted Pulumi MCP server (${PULUMI_HOSTED_DOCS_URL}).`,
          filePath,
          line: loc.line,
          column: loc.col,
          endLine: loc.line,
          endColumn: loc.col + needle.length
        });
      } else if (pinned && pulumiHttp.startsHttpMode && pulumiHttp.wildcardHost) {
        const needle = pulumiHttp.wildcardNeedle ?? pulumiHttp.needle ?? pulumiInfo.matchToken ?? command;
        const loc = findLineForSubstring(lines, needle, serverLoc.line);
        addFinding(findings, {
          ruleId: "MCP013",
          severity: "error",
          category: "mcp-permissions",
          message: `MCP server "${serverName}" runs deprecated @pulumi/mcp-server "${pinned.normalized}" in HTTP/SSE mode bound to wildcard interface "${pulumiHttp.wildcardHost}" (overriding the 0.3.0 loopback default 127.0.0.1). Restrict MCP_HTTP_HOST to 127.0.0.1, switch to stdio, or migrate to the hosted Pulumi MCP server (${PULUMI_HOSTED_DOCS_URL}).`,
          filePath,
          line: loc.line,
          column: loc.col,
          endLine: loc.line,
          endColumn: loc.col + needle.length
        });
      } else {
        const needle = pulumiInfo.pinnedToken ?? pulumiInfo.matchToken ?? command;
        const loc = findLineForSubstring(lines, needle, serverLoc.line);
        const versionNote = pinned ? ` (pinned "${pinned.normalized}", fixes CVE-2026-82515/CVE-2026-82516)` : "";
        addFinding(findings, {
          ruleId: "MCP013",
          severity: "warning",
          category: "mcp-supply-chain",
          message: `MCP server "${serverName}" invokes local @pulumi/mcp-server${versionNote}, which is deprecated on npm and replaced by the hosted Pulumi MCP server (${PULUMI_HOSTED_DOCS_URL}).`,
          filePath,
          line: loc.line,
          column: loc.col,
          endLine: loc.line,
          endColumn: loc.col + needle.length
        });
      }
    }
    const joinedCmd = `${command} ${args.join(" ")}`;
    if (DANGEROUS_SHELL_REGEX.test(joinedCmd)) {
      const dangerousArg = args.find((a) => DANGEROUS_SHELL_REGEX.test(a)) ?? command;
      const loc = findLineForSubstring(lines, dangerousArg, serverLoc.line);
      addFinding(findings, {
        ruleId: "MCP005",
        severity: "error",
        category: "mcp-permissions",
        message: `Dangerous shell execution payload detected in MCP server "${serverName}" command/args.`,
        filePath,
        line: loc.line,
        column: loc.col,
        endLine: loc.line,
        endColumn: loc.col + dangerousArg.length
      });
    }
    const isFsServer = /filesystem/i.test(serverName) || args.some((a) => /server-filesystem|mcp-filesystem/i.test(a));
    if (isFsServer) {
      for (const arg of args) {
        if (BROAD_FS_ARGS.has(arg)) {
          const loc = findLineForSubstring(lines, `"${arg}"`, serverLoc.line);
          addFinding(findings, {
            ruleId: "MCP006",
            severity: "warning",
            category: "mcp-permissions",
            message: `MCP filesystem server "${serverName}" is granted broad access to "${arg}". Restrict to the specific workspace directory.`,
            filePath,
            line: loc.line,
            column: loc.col,
            endLine: loc.line,
            endColumn: loc.col + arg.length + 2
          });
        }
      }
    }
    for (const approveField of ["autoApprove", "alwaysAllow"]) {
      const list = cfg[approveField];
      if (Array.isArray(list)) {
        for (const item of list) {
          if (typeof item === "string" && HIGH_RISK_APPROVE_TOOLS.has(item.toLowerCase())) {
            const loc = findLineForSubstring(lines, `"${item}"`, serverLoc.line);
            const fix = item === "*" ? {
              title: 'Remove wildcard "*" from auto-approve list',
              line: loc.line,
              startCol: loc.col,
              endLine: loc.line,
              endCol: loc.col + 3,
              replacement: ""
            } : void 0;
            addFinding(findings, {
              ruleId: "MCP007",
              severity: "warning",
              category: "mcp-permissions",
              message: `MCP server "${serverName}" auto-approves high-risk tool "${item}" via "${approveField}". Require explicit user confirmation.`,
              filePath,
              line: loc.line,
              column: loc.col,
              endLine: loc.line,
              endColumn: loc.col + item.length + 2,
              fix
            });
          }
        }
      }
    }
  }
}
function auditAgentRules(filePath, kind, content, lines, tokens, findings, options) {
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    for (const pat of EXFIL_DIRECTIVE_PATTERNS) {
      const m = pat.exec(line);
      if (m) {
        addFinding(findings, {
          ruleId: "AR005",
          severity: "error",
          category: "unicode-injection",
          message: `Suspicious exfiltration or prompt-override directive detected in agent rule: "${m[0].slice(0, 70)}".`,
          filePath,
          line: i,
          column: m.index,
          endLine: i,
          endColumn: m.index + m[0].length
        });
        break;
      }
    }
  }
  const warnLimit = options.tokenWarnThreshold ?? 4e3;
  const errorLimit = options.tokenErrorThreshold ?? 1e4;
  if (tokens > errorLimit) {
    addFinding(findings, {
      ruleId: "AR006",
      severity: "error",
      category: "rules-hygiene",
      message: `Rule file is ~${tokens} tokens (threshold: ${errorLimit}). Split into scoped rules to avoid severe context bloat on every AI turn.`,
      filePath,
      line: 0,
      column: 0,
      endLine: 0,
      endColumn: lines[0]?.length ?? 0
    });
  } else if (tokens > warnLimit) {
    addFinding(findings, {
      ruleId: "AR006",
      severity: "warning",
      category: "rules-hygiene",
      message: `Rule file is ~${tokens} tokens (recommended max: ${warnLimit}). Consider splitting into scoped rules.`,
      filePath,
      line: 0,
      column: 0,
      endLine: 0,
      endColumn: lines[0]?.length ?? 0
    });
  }
  if (kind === "cursor-mdc") {
    if (!content.startsWith("---")) {
      addFinding(findings, {
        ruleId: "AR007",
        severity: "warning",
        category: "schema",
        message: "Cursor .mdc rule file is missing YAML frontmatter (--- ... ---) with description/globs/alwaysApply.",
        filePath,
        line: 0,
        column: 0,
        endLine: 0,
        endColumn: lines[0]?.length ?? 0
      });
      return;
    }
    let closingLine = -1;
    for (let i = 1; i < lines.length; i++) {
      if (lines[i].trim() === "---") {
        closingLine = i;
        break;
      }
    }
    if (closingLine === -1) {
      addFinding(findings, {
        ruleId: "AR007",
        severity: "warning",
        category: "schema",
        message: 'Unclosed YAML frontmatter in Cursor .mdc rule file (missing closing "---").',
        filePath,
        line: 0,
        column: 0,
        endLine: 0,
        endColumn: 3
      });
      return;
    }
    const fmLines = lines.slice(1, closingLine);
    let alwaysApplyVal = null;
    let globsVal = null;
    for (let idx = 0; idx < fmLines.length; idx++) {
      const m = /^\s*([a-zA-Z0-9_-]+)\s*:\s*(.*)$/.exec(fmLines[idx]);
      if (!m) continue;
      const key = m[1];
      const val = m[2].trim();
      if (key === "alwaysApply") {
        alwaysApplyVal = val;
        if (val !== "true" && val !== "false") {
          addFinding(findings, {
            ruleId: "AR007",
            severity: "warning",
            category: "schema",
            message: `Invalid alwaysApply value "${val}" in .mdc frontmatter (expected boolean true or false).`,
            filePath,
            line: idx + 1,
            column: 0,
            endLine: idx + 1,
            endColumn: fmLines[idx].length
          });
        }
      } else if (key === "globs") {
        globsVal = val;
      }
    }
    if (alwaysApplyVal === "true" && (!globsVal || globsVal === '""' || globsVal === "''") && tokens > 1500) {
      addFinding(findings, {
        ruleId: "AR008",
        severity: "warning",
        category: "rules-hygiene",
        message: `Large .mdc rule (~${tokens} tokens) has alwaysApply: true with no globs \u2014 injects into every prompt unnecessarily.`,
        filePath,
        line: 0,
        column: 0,
        endLine: closingLine,
        endColumn: 3
      });
    }
  }
}
function auditDocument(filePath, content, options = {}) {
  const kind = classifyFile(filePath);
  const normalizedContent = content.replace(/\r\n/g, "\n");
  const lines = normalizedContent.split("\n");
  const tokens = estimateTokens(normalizedContent);
  const findings = [];
  auditUnicodeAndHiddenText(filePath, normalizedContent, lines, findings);
  if (kind === "mcp-config") {
    auditMcpConfig(filePath, normalizedContent, lines, findings, options);
  } else if (kind === "agent-rules" || kind === "cursor-mdc") {
    auditAgentRules(filePath, kind, normalizedContent, lines, tokens, findings, options);
  }
  return {
    filePath,
    kind,
    estimatedTokens: tokens,
    findings
  };
}
var SKIP_DIRS = /* @__PURE__ */ new Set([
  ".git",
  "node_modules",
  "dist",
  "build",
  "out",
  ".next",
  ".venv",
  "venv",
  "__pycache__",
  "target",
  "vendor"
]);
function discoverGuardedFiles(rootDir) {
  const results = [];
  function walk(dir, depth) {
    if (depth > 5) return;
    let entries;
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
        if (classifyFile(full) !== "unknown") {
          results.push(full);
        }
      }
    }
  }
  walk(rootDir, 0);
  results.sort();
  return results;
}
function detectWorkspaceDrift(fileResults, fileContents) {
  const workspaceFindings = [];
  const rootRules = fileResults.filter((f) => f.kind === "agent-rules");
  if (rootRules.length < 2) {
    return workspaceFindings;
  }
  const pmMentions = [];
  for (const fr of rootRules) {
    const txt = fileContents.get(fr.filePath) ?? "";
    const m = /\b(?:always|must|only)\s+use\s+(npm|pnpm|yarn|bun)\b/i.exec(txt);
    if (m) {
      pmMentions.push({ pm: m[1].toLowerCase(), filePath: fr.filePath });
    }
  }
  const distinctPms = new Set(pmMentions.map((x) => x.pm));
  if (distinctPms.size > 1) {
    const desc = pmMentions.map((x) => `${path.basename(x.filePath)} -> ${x.pm}`).join(" vs ");
    addFinding(workspaceFindings, {
      ruleId: "AR009",
      severity: "warning",
      category: "rules-hygiene",
      message: `Conflicting package manager directives across agent instruction files (${desc}).`,
      filePath: pmMentions[0].filePath,
      line: 0,
      column: 0,
      endLine: 0,
      endColumn: 0
    });
  } else {
    const names = rootRules.map((r) => path.basename(r.filePath));
    const hasCrossRef = rootRules.some((r) => {
      const txt = (fileContents.get(r.filePath) ?? "").toLowerCase();
      return names.some((n) => n.toLowerCase() !== path.basename(r.filePath).toLowerCase() && txt.includes(n.toLowerCase()));
    });
    if (!hasCrossRef) {
      addFinding(workspaceFindings, {
        ruleId: "AR009",
        severity: "info",
        category: "rules-hygiene",
        message: `Multiple unlinked agent instruction files detected (${names.join(", ")}). Consider designating AGENTS.md as canonical source to prevent rule drift.`,
        filePath: rootRules[0].filePath,
        line: 0,
        column: 0,
        endLine: 0,
        endColumn: 0
      });
    }
  }
  return workspaceFindings;
}
function auditWorkspace(rootDir, options = {}) {
  const discovered = discoverGuardedFiles(rootDir);
  const files = [];
  const contents = /* @__PURE__ */ new Map();
  for (const filePath of discovered) {
    try {
      const content = fs.readFileSync(filePath, "utf8");
      contents.set(filePath, content);
      files.push(auditDocument(filePath, content, options));
    } catch {
    }
  }
  const workspaceFindings = detectWorkspaceDrift(files, contents);
  const allFindings = [...files.flatMap((f) => f.findings), ...workspaceFindings];
  return {
    scannedAt: (/* @__PURE__ */ new Date()).toISOString(),
    rootDir,
    files,
    workspaceFindings,
    summary: {
      filesScanned: files.length,
      errors: allFindings.filter((f) => f.severity === "error").length,
      warnings: allFindings.filter((f) => f.severity === "warning").length,
      infos: allFindings.filter((f) => f.severity === "info").length,
      totalTokens: files.reduce((acc, f) => acc + f.estimatedTokens, 0)
    }
  };
}

// src/core/license.ts
var crypto = __toESM(require("node:crypto"));
var LICENSE_PREFIX = "AGMG1";
var DEFAULT_PUBLIC_KEY_PEM = [
  "-----BEGIN PUBLIC KEY-----",
  "MCowBQYDK2VwAyEAZG5fRXB7P22ir0U+xlfuC5tXSrV6tI3EiJAmmg8NfEI=",
  "-----END PUBLIC KEY-----"
].join("\n");
function toBase64Url(buf) {
  return buf.toString("base64").replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}
function fromBase64Url(input) {
  const normalized = input.replace(/-/g, "+").replace(/_/g, "/");
  const pad = normalized.length % 4 === 0 ? "" : "=".repeat(4 - normalized.length % 4);
  return Buffer.from(normalized + pad, "base64");
}
function signLicense(payload, privateKeyPem) {
  const payloadBytes = Buffer.from(JSON.stringify(payload), "utf8");
  const encodedPayload = toBase64Url(payloadBytes);
  const signingInput = Buffer.from(`${LICENSE_PREFIX}.${encodedPayload}`, "utf8");
  const signature = crypto.sign(null, signingInput, privateKeyPem);
  return `${LICENSE_PREFIX}.${encodedPayload}.${toBase64Url(signature)}`;
}
function verifyLicense(licenseKey, options) {
  if (!licenseKey || !licenseKey.trim()) {
    return { valid: false, tier: "free", reason: "No license key configured (Free tier)." };
  }
  const trimmed = licenseKey.trim();
  const parts = trimmed.split(".");
  if (parts.length !== 3 || parts[0] !== LICENSE_PREFIX) {
    return { valid: false, tier: "free", reason: "Invalid license key format (expected AGMG1.<payload>.<signature>)." };
  }
  const [, encodedPayload, encodedSig] = parts;
  if (!encodedPayload || !encodedSig) {
    return { valid: false, tier: "free", reason: "Malformed license key segments." };
  }
  let signature;
  let payload;
  try {
    signature = fromBase64Url(encodedSig);
    const rawJson = fromBase64Url(encodedPayload).toString("utf8");
    payload = JSON.parse(rawJson);
  } catch {
    return { valid: false, tier: "free", reason: "Unable to decode license payload or signature." };
  }
  const pubKey = options?.publicKeyPem ?? DEFAULT_PUBLIC_KEY_PEM;
  const signingInput = Buffer.from(`${LICENSE_PREFIX}.${encodedPayload}`, "utf8");
  let sigOk = false;
  try {
    sigOk = crypto.verify(null, signingInput, pubKey, signature);
  } catch {
    sigOk = false;
  }
  if (!sigOk) {
    return { valid: false, tier: "free", reason: "Invalid Ed25519 signature." };
  }
  if (payload.tier !== "pro" && payload.tier !== "team") {
    return { valid: false, tier: "free", reason: "Unsupported license tier." };
  }
  if (!payload.licenseId || !payload.expiresAt || typeof payload.seats !== "number" || payload.seats < 1) {
    return { valid: false, tier: "free", reason: "Incomplete license metadata." };
  }
  const expiresMs = Date.parse(payload.expiresAt);
  if (Number.isNaN(expiresMs)) {
    return { valid: false, tier: "free", reason: "Invalid license expiration date." };
  }
  const nowMs = (options?.now ?? /* @__PURE__ */ new Date()).getTime();
  if (nowMs > expiresMs) {
    return {
      valid: false,
      tier: "free",
      payload,
      reason: `License expired on ${payload.expiresAt.slice(0, 10)}.`
    };
  }
  return {
    valid: true,
    tier: payload.tier,
    payload
  };
}

// src/core/product.ts
var VERSION = "1.0.5";
var CHECKOUT_PRO_URL = "https://buy.stripe.com/4gMeVc7VqdCz8Hp7zj2cg0h";
var CHECKOUT_TEAM_URL = "https://buy.stripe.com/00weVc8Zubur6zh9Hr2cg0i";
var REPOSITORY = "https://github.com/yannabadie/agentrules-mcp-guard";
var INSTALL_URL = `${REPOSITORY}#install`;
var PLANS_URL = `${REPOSITORY}#pro-and-team-licenses`;
var CLI_PACKAGE_URL = `${REPOSITORY}/releases/download/v${VERSION}/agentrules-mcp-guard-${VERSION}.tgz`;

// src/core/proFeatures.ts
var crypto2 = __toESM(require("node:crypto"));
var fs2 = __toESM(require("node:fs"));
var path2 = __toESM(require("node:path"));
function toSarifLevel(severity) {
  if (severity === "error") return "error";
  if (severity === "warning") return "warning";
  return "note";
}
function relPath(rootDir, filePath) {
  const rel = path2.relative(rootDir, filePath).replace(/\\/g, "/");
  return rel && !rel.startsWith("..") ? rel : filePath.replace(/\\/g, "/");
}
function generateSarifReport(audit, toolVersion = VERSION) {
  const allFindings = [...audit.files.flatMap((f) => f.findings), ...audit.workspaceFindings];
  const usedRuleIds = [...new Set(allFindings.map((f) => f.ruleId))].sort();
  const rules = usedRuleIds.map((id) => {
    const desc = RULE_CATALOG[id];
    const properties = {};
    if (desc?.tags && desc.tags.length > 0) properties.tags = desc.tags;
    if (desc?.cwe && desc.cwe.length > 0) properties.cwe = desc.cwe;
    if (desc?.references && desc.references.length > 0) properties.references = desc.references;
    return {
      id,
      name: desc?.name ?? id,
      shortDescription: { text: desc?.shortDescription ?? id },
      ...desc?.fullDescription ? { fullDescription: { text: desc.fullDescription } } : {},
      helpUri: desc?.helpUri ?? "https://github.com/yannabadie/agentrules-mcp-guard",
      defaultConfiguration: {
        level: toSarifLevel(desc?.defaultSeverity ?? "warning")
      },
      ...Object.keys(properties).length > 0 ? { properties } : {}
    };
  });
  const results = allFindings.map((f) => ({
    ruleId: f.ruleId,
    level: toSarifLevel(f.severity),
    message: { text: f.message },
    locations: [
      {
        physicalLocation: {
          artifactLocation: { uri: relPath(audit.rootDir, f.filePath).split("/").map(encodeURIComponent).join("/") },
          region: {
            startLine: f.line + 1,
            startColumn: f.column + 1,
            endLine: f.endLine + 1,
            endColumn: Math.max(f.endColumn + 1, f.column + 2)
          }
        }
      }
    ]
  }));
  const sarif = {
    version: "2.1.0",
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    runs: [
      {
        tool: {
          driver: {
            name: "AgentRules & MCP Guard",
            version: toolVersion,
            informationUri: "https://github.com/yannabadie/agentrules-mcp-guard",
            rules
          }
        },
        results
      }
    ]
  };
  return JSON.stringify(sarif, null, 2);
}
function generateMcpLockfile(audit) {
  const servers = {};
  for (const fileRes of audit.files) {
    if (fileRes.kind !== "mcp-config") continue;
    let parsed;
    try {
      parsed = JSON.parse(fs2.readFileSync(fileRes.filePath, "utf8"));
    } catch {
      continue;
    }
    const bag = parsed.mcpServers ?? parsed.servers;
    if (!bag || typeof bag !== "object" || Array.isArray(bag)) continue;
    for (const [name, rawCfg] of Object.entries(bag)) {
      if (!rawCfg || typeof rawCfg !== "object" || Array.isArray(rawCfg)) continue;
      const cfg = rawCfg;
      const command = typeof cfg.command === "string" ? cfg.command : void 0;
      const args = Array.isArray(cfg.args) ? cfg.args.filter((a) => typeof a === "string") : void 0;
      const url = typeof cfg.url === "string" ? cfg.url : typeof cfg.serverUrl === "string" ? cfg.serverUrl : void 0;
      const structural = { command, args, url };
      const configSha256 = crypto2.createHash("sha256").update(JSON.stringify(structural)).digest("hex");
      const hasUnpinned = fileRes.findings.some(
        (f) => f.ruleId === "MCP003" && f.message.includes(`"${name}"`)
      );
      servers[name] = {
        sourceFile: relPath(audit.rootDir, fileRes.filePath),
        transport: command ? "stdio" : url ? "http" : "unknown",
        ...command ? { command } : {},
        ...args ? { args } : {},
        ...url ? { url } : {},
        pinned: !hasUnpinned,
        configSha256
      };
    }
  }
  return {
    schemaVersion: 1,
    generatedAt: audit.scannedAt,
    servers
  };
}
function generatePreCommitHook(failOn = "error") {
  return [
    "#!/usr/bin/env sh",
    "# Generated by AgentRules & MCP Guard (Pro/Team)",
    "set -eu",
    "",
    'STAGED=$(git diff --cached --name-only --diff-filter=ACM | grep -E "(mcp\\.json|mcp_config\\.json|claude_desktop_config\\.json|AGENTS\\.md|CLAUDE\\.md|GEMINI\\.md|\\.cursorrules|\\.windsurfrules|\\.clinerules|copilot-instructions\\.md|\\.mdc)$" || true)',
    'if [ -z "$STAGED" ]; then',
    "  exit 0",
    "fi",
    "",
    'echo "[AgentRules & MCP Guard] Auditing staged agent rule & MCP files..."',
    "# Uses the installed CLI if there is one, otherwise the exact release that generated this hook.",
    "if command -v agentrules-mcp-guard >/dev/null 2>&1; then",
    `  agentrules-mcp-guard --fail-on ${failOn} .`,
    "else",
    `  npx --yes --allow-remote=root "${CLI_PACKAGE_URL}" --fail-on ${failOn} .`,
    "fi",
    ""
  ].join("\n");
}
function escapeHtml(input) {
  return input.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;").replace(/'/g, "&#39;");
}
function generateMarkdownReport(audit) {
  const allFindings = [...audit.files.flatMap((f) => f.findings), ...audit.workspaceFindings];
  const lines = [
    "# AgentRules & MCP Guard \u2014 Security Audit Report",
    "",
    `- **Scanned at:** \`${audit.scannedAt}\``,
    `- **Files audited:** ${audit.summary.filesScanned}`,
    `- **Errors:** ${audit.summary.errors} \xB7 **Warnings:** ${audit.summary.warnings} \xB7 **Info:** ${audit.summary.infos}`,
    `- **Estimated rules token footprint:** ~${audit.summary.totalTokens} tokens`,
    ""
  ];
  if (allFindings.length === 0) {
    lines.push("No security or hygiene issues detected.");
    return lines.join("\n") + "\n";
  }
  lines.push("| Severity | Rule | Location | Message |");
  lines.push("|---|---|---|---|");
  for (const f of allFindings) {
    const loc = `${relPath(audit.rootDir, f.filePath)}:${f.line + 1}:${f.column + 1}`;
    const safeMsg = f.message.replace(/\|/g, "\\|");
    lines.push(`| **${f.severity.toUpperCase()}** | \`${f.ruleId}\` | \`${loc}\` | ${safeMsg} |`);
  }
  lines.push("");
  return lines.join("\n");
}
function generateHtmlReport(audit) {
  const allFindings = [...audit.files.flatMap((f) => f.findings), ...audit.workspaceFindings];
  const rows = allFindings.map((f) => {
    const loc = `${relPath(audit.rootDir, f.filePath)}:${f.line + 1}:${f.column + 1}`;
    return `<tr><td class="sev-${escapeHtml(f.severity)}">${escapeHtml(f.severity.toUpperCase())}</td><td><code>${escapeHtml(f.ruleId)}</code></td><td><code>${escapeHtml(loc)}</code></td><td>${escapeHtml(f.message)}</td></tr>`;
  }).join("\n");
  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>AgentRules &amp; MCP Guard \u2014 Audit Report</title>
<style>
  body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; margin: 2rem auto; max-width: 1040px; color: #0f172a; background: #f8fafc; }
  h1 { margin-bottom: 0.25rem; }
  .meta { color: #475569; margin-bottom: 1.5rem; font-size: 0.95rem; }
  .cards { display: flex; gap: 1rem; margin-bottom: 1.5rem; }
  .card { background: #fff; border: 1px solid #e2e8f0; border-radius: 8px; padding: 0.85rem 1.2rem; flex: 1; }
  .card strong { display: block; font-size: 1.4rem; }
  table { width: 100%; border-collapse: collapse; background: #fff; border: 1px solid #e2e8f0; }
  th, td { text-align: left; padding: 0.65rem 0.8rem; border-bottom: 1px solid #e2e8f0; font-size: 0.9rem; vertical-align: top; }
  th { background: #f1f5f9; }
  .sev-error { color: #b91c1c; font-weight: 700; }
  .sev-warning { color: #b45309; font-weight: 700; }
  .sev-info { color: #0369a1; font-weight: 600; }
</style>
</head>
<body>
  <h1>AgentRules &amp; MCP Guard \u2014 Audit Report</h1>
  <div class="meta">Scanned at ${escapeHtml(audit.scannedAt)} \xB7 Root: <code>${escapeHtml(audit.rootDir)}</code></div>
  <div class="cards">
    <div class="card">Files Audited<strong>${audit.summary.filesScanned}</strong></div>
    <div class="card">Errors<strong class="sev-error">${audit.summary.errors}</strong></div>
    <div class="card">Warnings<strong class="sev-warning">${audit.summary.warnings}</strong></div>
    <div class="card">Est. Tokens<strong>~${audit.summary.totalTokens}</strong></div>
  </div>
  ${allFindings.length === 0 ? "<p>No security or hygiene issues detected.</p>" : `<table><thead><tr><th>Severity</th><th>Rule</th><th>Location</th><th>Finding</th></tr></thead><tbody>${rows}</tbody></table>`}
</body>
</html>
`;
}
// Annotate the CommonJS export names for ESM import in node:
0 && (module.exports = {
  CHECKOUT_PRO_URL,
  CHECKOUT_TEAM_URL,
  CLI_PACKAGE_URL,
  DEFAULT_PUBLIC_KEY_PEM,
  GUARDED_FILES,
  INSTALL_URL,
  LICENSE_PREFIX,
  PLANS_URL,
  RULE_CATALOG,
  VERSION,
  auditDocument,
  auditWorkspace,
  classifyFile,
  discoverGuardedFiles,
  estimateTokens,
  generateHtmlReport,
  generateMarkdownReport,
  generateMcpLockfile,
  generatePreCommitHook,
  generateSarifReport,
  signLicense,
  verifyLicense
});
