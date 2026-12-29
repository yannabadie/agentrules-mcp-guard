export type Severity = 'error' | 'warning' | 'info';

export type RuleCategory =
  | 'unicode-injection'
  | 'mcp-secrets'
  | 'mcp-supply-chain'
  | 'mcp-permissions'
  | 'rules-hygiene'
  | 'schema';

export type FileKind = 'mcp-config' | 'agent-rules' | 'cursor-mdc' | 'unknown';

export interface TextEdit {
  title: string;
  line: number; // 0-indexed
  startCol: number; // 0-indexed
  endLine: number; // 0-indexed
  endCol: number; // 0-indexed
  replacement: string;
}

export interface Finding {
  ruleId: string;
  severity: Severity;
  category: RuleCategory;
  message: string;
  filePath: string;
  line: number; // 0-indexed
  column: number; // 0-indexed
  endLine: number; // 0-indexed
  endColumn: number; // 0-indexed
  fix?: TextEdit;
  helpUrl?: string;
}

export interface FileAuditResult {
  filePath: string;
  kind: FileKind;
  estimatedTokens: number;
  findings: Finding[];
}

export interface WorkspaceAuditResult {
  scannedAt: string;
  rootDir: string;
  files: FileAuditResult[];
  workspaceFindings: Finding[];
  summary: {
    filesScanned: number;
    errors: number;
    warnings: number;
    infos: number;
    totalTokens: number;
  };
}

export interface AuditOptions {
  tokenWarnThreshold?: number;
  tokenErrorThreshold?: number;
  allowedMcpServers?: string[];
}

export interface RuleDescriptor {
  id: string;
  name: string;
  defaultSeverity: Severity;
  category: RuleCategory;
  shortDescription: string;
  fullDescription?: string;
  helpUri: string;
  cwe?: string[];
  tags?: string[];
  references?: string[];
}

export type LicenseTier = 'free' | 'pro' | 'team';

export interface LicensePayload {
  tier: 'pro' | 'team';
  seats: number;
  licenseId: string;
  issuedAt: string;
  expiresAt: string;
  holder?: string;
}

export interface LicenseVerificationResult {
  valid: boolean;
  tier: LicenseTier;
  payload?: LicensePayload;
  reason?: string;
}
