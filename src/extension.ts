import * as fs from 'node:fs';
import * as path from 'node:path';
import * as vscode from 'vscode';
import {
  AuditOptions,
  CHECKOUT_PRO_URL,
  CHECKOUT_TEAM_URL,
  Finding,
  auditDocument,
  auditWorkspace,
  classifyFile,
  generateHtmlReport,
  generateMarkdownReport,
  generateMcpLockfile,
  generatePreCommitHook,
  generateSarifReport,
  verifyLicense,
} from './core';

const LICENSE_STORAGE_ID = 'agentrulesGuard.license';
const DIAGNOSTIC_SOURCE = 'AgentRules & MCP Guard';

function toVsSeverity(sev: Finding['severity']): vscode.DiagnosticSeverity {
  if (sev === 'error') return vscode.DiagnosticSeverity.Error;
  if (sev === 'warning') return vscode.DiagnosticSeverity.Warning;
  return vscode.DiagnosticSeverity.Information;
}

function getAuditOptions(): AuditOptions {
  const cfg = vscode.workspace.getConfiguration('agentrulesGuard');
  return {
    tokenWarnThreshold: cfg.get<number>('tokenWarnThreshold', 4000),
    tokenErrorThreshold: cfg.get<number>('tokenErrorThreshold', 10000),
    allowedMcpServers: cfg.get<string[]>('allowedMcpServers', []),
  };
}

class GuardQuickFixProvider implements vscode.CodeActionProvider {
  public static readonly providedCodeActionKinds = [vscode.CodeActionKind.QuickFix];

  constructor(private readonly findingsByUri: Map<string, Finding[]>) {}

  provideCodeActions(
    document: vscode.TextDocument,
    range: vscode.Range | vscode.Selection
  ): vscode.CodeAction[] {
    const findings = this.findingsByUri.get(document.uri.toString()) ?? [];
    const actions: vscode.CodeAction[] = [];

    for (const f of findings) {
      if (!f.fix) continue;
      const findingRange = new vscode.Range(f.line, f.column, f.endLine, Math.max(f.endColumn, f.column + 1));
      if (!findingRange.intersection(range)) continue;

      const action = new vscode.CodeAction(f.fix.title, vscode.CodeActionKind.QuickFix);
      const edit = new vscode.WorkspaceEdit();
      edit.replace(
        document.uri,
        new vscode.Range(f.fix.line, f.fix.startCol, f.fix.endLine, f.fix.endCol),
        f.fix.replacement
      );
      action.edit = edit;
      action.isPreferred = true;
      actions.push(action);
    }

    return actions;
  }
}

export function activate(context: vscode.ExtensionContext): void {
  const diagnostics = vscode.languages.createDiagnosticCollection(DIAGNOSTIC_SOURCE);
  const findingsByUri = new Map<string, Finding[]>();
  const statusBar = vscode.window.createStatusBarItem(vscode.StatusBarAlignment.Right, 100);
  statusBar.command = 'agentrulesGuard.auditWorkspace';

  const updateDocument = (doc: vscode.TextDocument): void => {
    if (doc.uri.scheme !== 'file') return;
    const kind = classifyFile(doc.uri.fsPath);
    if (kind === 'unknown') {
      diagnostics.delete(doc.uri);
      findingsByUri.delete(doc.uri.toString());
      return;
    }

    const res = auditDocument(doc.uri.fsPath, doc.getText(), getAuditOptions());
    findingsByUri.set(doc.uri.toString(), res.findings);

    const vsDiags = res.findings.map((f) => {
      const range = new vscode.Range(f.line, f.column, f.endLine, Math.max(f.endColumn, f.column + 1));
      const diag = new vscode.Diagnostic(range, `[${f.ruleId}] ${f.message}`, toVsSeverity(f.severity));
      diag.source = DIAGNOSTIC_SOURCE;
      diag.code = f.helpUrl
        ? { value: f.ruleId, target: vscode.Uri.parse(f.helpUrl) }
        : f.ruleId;
      return diag;
    });
    diagnostics.set(doc.uri, vsDiags);

    if (vscode.window.activeTextEditor?.document.uri.toString() === doc.uri.toString()) {
      const errs = res.findings.filter((f) => f.severity === 'error').length;
      const warns = res.findings.filter((f) => f.severity === 'warning').length;
      const icon = errs > 0 ? '$(error)' : warns > 0 ? '$(warning)' : '$(shield)';
      statusBar.text = `${icon} AgentRules: ${errs}E/${warns}W (~${res.estimatedTokens} tok)`;
      statusBar.tooltip = 'AgentRules & MCP Guard — click to audit entire workspace';
      statusBar.show();
    }
  };

  const refreshActiveStatusBar = (): void => {
    const editor = vscode.window.activeTextEditor;
    if (!editor || classifyFile(editor.document.uri.fsPath) === 'unknown') {
      statusBar.hide();
      return;
    }
    updateDocument(editor.document);
  };

  /** Says what a license costs and how the key arrives, after a sentence about what it is needed for. */
  const offerLicense = async (reason: string): Promise<void> => {
    const cfg = vscode.workspace.getConfiguration('agentrulesGuard');
    const pick = await vscode.window.showInformationMessage(
      `${reason} One payment, valid 1 year, no subscription: 29 EUR for 1 person, 99 EUR for up to 10 people. ` +
        'Stripe shows the key right after the payment.',
      'Activate License Key',
      'Get Pro (29 EUR)',
      'Get Team (99 EUR)'
    );
    if (pick === 'Activate License Key') {
      await vscode.commands.executeCommand('agentrulesGuard.activateLicense');
    } else if (pick === 'Get Pro (29 EUR)') {
      await vscode.env.openExternal(vscode.Uri.parse(cfg.get<string>('checkoutProUrl', CHECKOUT_PRO_URL)));
    } else if (pick === 'Get Team (99 EUR)') {
      await vscode.env.openExternal(vscode.Uri.parse(cfg.get<string>('checkoutTeamUrl', CHECKOUT_TEAM_URL)));
    }
  };

  const requireLicense = async (feature: string): Promise<boolean> => {
    const key = await context.secrets.get(LICENSE_STORAGE_ID);
    const check = verifyLicense(key);
    if (check.valid) return true;
    const refused = key ? ` This key was refused: ${check.reason}` : '';
    await offerLicense(`${feature} needs a Pro or Team license key.${refused}`);
    return false;
  };

  const getRootDir = (): string | undefined => vscode.workspace.workspaceFolders?.[0]?.uri.fsPath;

  context.subscriptions.push(
    diagnostics,
    statusBar,
    vscode.languages.registerCodeActionsProvider(
      [{ scheme: 'file' }],
      new GuardQuickFixProvider(findingsByUri),
      { providedCodeActionKinds: GuardQuickFixProvider.providedCodeActionKinds }
    ),
    vscode.workspace.onDidOpenTextDocument(updateDocument),
    vscode.workspace.onDidChangeTextDocument((e) => updateDocument(e.document)),
    vscode.workspace.onDidSaveTextDocument(updateDocument),
    vscode.window.onDidChangeActiveTextEditor(refreshActiveStatusBar),

    vscode.commands.registerCommand('agentrulesGuard.auditWorkspace', async () => {
      const rootDir = getRootDir();
      if (!rootDir) {
        vscode.window.showWarningMessage('AgentRules & MCP Guard: Open a workspace folder first.');
        return;
      }
      const res = auditWorkspace(rootDir, getAuditOptions());
      diagnostics.clear();
      findingsByUri.clear();

      for (const fileRes of res.files) {
        const uri = vscode.Uri.file(fileRes.filePath);
        const combined = [
          ...fileRes.findings,
          ...res.workspaceFindings.filter((w) => w.filePath === fileRes.filePath),
        ];
        findingsByUri.set(uri.toString(), combined);
        diagnostics.set(
          uri,
          combined.map((f) => {
            const range = new vscode.Range(f.line, f.column, f.endLine, Math.max(f.endColumn, f.column + 1));
            const diag = new vscode.Diagnostic(range, `[${f.ruleId}] ${f.message}`, toVsSeverity(f.severity));
            diag.source = DIAGNOSTIC_SOURCE;
            diag.code = f.ruleId;
            return diag;
          })
        );
      }

      vscode.window.showInformationMessage(
        `AgentRules & MCP Guard: audited ${res.summary.filesScanned} file(s) — ${res.summary.errors} error(s), ${res.summary.warnings} warning(s), ~${res.summary.totalTokens} tokens.`
      );
    }),

    vscode.commands.registerCommand('agentrulesGuard.activateLicense', async () => {
      const input = await vscode.window.showInputBox({
        prompt: 'Paste your offline Ed25519 AgentRules & MCP Guard license key (AGMG1....)',
        password: true,
        ignoreFocusOut: true,
      });
      if (!input) return;

      const check = verifyLicense(input);
      if (!check.valid) {
        vscode.window.showErrorMessage(`Invalid license key: ${check.reason}`);
        return;
      }
      await context.secrets.store(LICENSE_STORAGE_ID, input.trim());
      vscode.window.showInformationMessage(
        `License activated: ${check.tier.toUpperCase()} (${check.payload?.seats} seat(s), valid until ${check.payload?.expiresAt.slice(0, 10)}).`
      );
    }),

    vscode.commands.registerCommand('agentrulesGuard.licenseStatus', async () => {
      const key = await context.secrets.get(LICENSE_STORAGE_ID);
      const check = verifyLicense(key);
      if (check.valid && check.payload) {
        vscode.window.showInformationMessage(
          `AgentRules & MCP Guard: ${check.tier.toUpperCase()} license active (ID: ${check.payload.licenseId}, ${check.payload.seats} seat(s), expires ${check.payload.expiresAt.slice(0, 10)}).`
        );
      } else {
        const status = key ? `Your license key was refused: ${check.reason}` : 'No license key yet.';
        await offerLicense(
          `${status} A key adds SARIF export, the pinned MCP lockfile, the pre-commit hook and audit reports.`
        );
      }
    }),

    vscode.commands.registerCommand('agentrulesGuard.exportSarif', async () => {
      if (!(await requireLicense('SARIF export'))) return;
      const rootDir = getRootDir();
      if (!rootDir) return;
      const res = auditWorkspace(rootDir, getAuditOptions());
      const outPath = path.join(rootDir, 'agentrules-mcp-guard.sarif');
      fs.writeFileSync(outPath, generateSarifReport(res), 'utf8');
      vscode.window.showInformationMessage(`Exported SARIF 2.1.0 report to ${outPath}`);
    }),

    vscode.commands.registerCommand('agentrulesGuard.generateLockfile', async () => {
      if (!(await requireLicense('The MCP lockfile'))) return;
      const rootDir = getRootDir();
      if (!rootDir) return;
      const res = auditWorkspace(rootDir, getAuditOptions());
      const lock = generateMcpLockfile(res);
      const outPath = path.join(rootDir, 'mcp-guard.lock.json');
      fs.writeFileSync(outPath, JSON.stringify(lock, null, 2) + '\n', 'utf8');
      vscode.window.showInformationMessage(
        `Generated mcp-guard.lock.json (${Object.keys(lock.servers).length} MCP server(s) recorded).`
      );
    }),

    vscode.commands.registerCommand('agentrulesGuard.generatePreCommit', async () => {
      if (!(await requireLicense('The pre-commit hook'))) return;
      const rootDir = getRootDir();
      if (!rootDir) return;
      const hookDir = path.join(rootDir, '.git', 'hooks');
      const target = fs.existsSync(hookDir)
        ? path.join(hookDir, 'pre-commit')
        : path.join(rootDir, 'agentrules-pre-commit.sh');
      fs.writeFileSync(target, generatePreCommitHook('error'), { mode: 0o755 });
      vscode.window.showInformationMessage(`Generated pre-commit hook at ${target}`);
    }),

    vscode.commands.registerCommand('agentrulesGuard.exportReport', async () => {
      if (!(await requireLicense('The audit report'))) return;
      const rootDir = getRootDir();
      if (!rootDir) return;
      const fmt = await vscode.window.showQuickPick(['HTML (.html)', 'Markdown (.md)'], {
        placeHolder: 'Choose audit report format',
      });
      if (!fmt) return;
      const res = auditWorkspace(rootDir, getAuditOptions());
      const isHtml = fmt.startsWith('HTML');
      const outPath = path.join(
        rootDir,
        isHtml ? 'agentrules-audit-report.html' : 'agentrules-audit-report.md'
      );
      fs.writeFileSync(outPath, isHtml ? generateHtmlReport(res) : generateMarkdownReport(res), 'utf8');
      vscode.window.showInformationMessage(`Audit report written to ${outPath}`);
    })
  );

  // Audit already-open documents immediately
  for (const doc of vscode.workspace.textDocuments) {
    updateDocument(doc);
  }
  refreshActiveStatusBar();
}

export function deactivate(): void {
  // No background timers or network handles to tear down
}
