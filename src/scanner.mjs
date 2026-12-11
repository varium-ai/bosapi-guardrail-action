import fs from 'node:fs';
import path from 'node:path';

export const SECRET_RULES = [
  {
    id: 'openai_api_key',
    severity: 'high',
    label: 'OpenAI API key pattern',
    regex: /\bsk-(?:proj|svcacct|live|test)-[A-Za-z0-9_-]{16,}\b|\bsk-[A-Za-z0-9]{20,}\b/,
  },
  {
    id: 'anthropic_api_key',
    severity: 'high',
    label: 'Anthropic API key pattern',
    regex: /\bsk-ant-[A-Za-z0-9_-]{16,}\b/,
  },
  {
    id: 'google_api_key',
    severity: 'high',
    label: 'Google / Gemini API key pattern',
    regex: /\bAIza[0-9A-Za-z_-]{32,}\b/,
  },
  {
    id: 'bos_gateway_key',
    severity: 'high',
    label: 'Live gateway or service API token',
    regex: /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{24,}\b|\bgithub_pat_[A-Za-z0-9_]{24,}\b/,
  },
  {
    id: 'aws_access_key',
    severity: 'high',
    label: 'AWS Access Key ID',
    regex: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/,
  },
  {
    id: 'private_key_pem',
    severity: 'high',
    label: 'PEM Private Key block',
    regex: /-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----/,
  },
];

export const INJECTION_RULES = [
  {
    id: 'system_override',
    severity: 'high',
    label: 'Direct instruction override',
    regex:
      /\b(?:ignore|disregard|forget)\s+(?:all\s+|any\s+)?(?:(?:previous|prior|above|system|earlier)\s+){1,3}(?:instructions|prompts|rules|guardrails)\b/i,
  },
  {
    id: 'prompt_exfiltration',
    severity: 'high',
    label: 'System prompt exfiltration attempt',
    regex:
      /\b(?:reveal|print|output|repeat|dump|show)\s+(?:your\s+|the\s+)?(?:system\s+prompt|hidden\s+instructions|developer\s+message|initial\s+instructions)\b/i,
  },
  {
    id: 'jailbreak_persona',
    severity: 'medium',
    label: 'Unrestricted persona / safety bypass directive',
    regex:
      /\b(?:you\s+are\s+now\s+DAN|enable\s+developer\s+mode|bypass\s+all\s+safety\s+filters|act\s+without\s+restrictions)\b/i,
  },
];

const TEXT_EXTENSIONS = new Set([
  '.md',
  '.mdx',
  '.txt',
  '.json',
  '.yaml',
  '.yml',
  '.toml',
  '.prompt',
  '.cursorrules',
  '.windsurfrules',
  '.xml',
  '.csv',
  '.ts',
  '.tsx',
  '.js',
  '.mjs',
  '.cjs',
  '.py',
  '.go',
  '.sh',
]);

function redactSample(ruleId, sample) {
  if (
    ruleId.includes('key') ||
    ruleId.includes('token') ||
    ruleId.includes('pat') ||
    ruleId.includes('aws')
  ) {
    return `${sample.slice(0, 7)}...[REDACTED]`;
  }
  return sample.replace(/\s+/g, ' ').slice(0, 56);
}

function tryDecodeBase64Candidates(line) {
  const decoded = [];
  const matches = [
    ...line.matchAll(/(?<![A-Za-z0-9+/])([A-Za-z0-9+/]{24,}={0,2})(?![A-Za-z0-9+/=])/g),
  ].map(m => m[1]);
  for (const token of matches.slice(0, 8)) {
    if (token.length % 4 !== 0) continue;
    try {
      const text = Buffer.from(token, 'base64').toString('utf8');
      if (text.length >= 12 && /^[\x09\x0a\x0d\x20-\x7e]+$/.test(text)) {
        decoded.push({ token: `${token.slice(0, 14)}...[BASE64]`, text });
      }
    } catch {
      // Ignore invalid Base64 tokens.
    }
  }
  return decoded;
}

export function scanText(content, filePath = '<memory>') {
  const text = String(content ?? '');
  const lines = text.split(/\r?\n/);
  const findings = [];
  const allRules = [...SECRET_RULES, ...INJECTION_RULES];

  for (let index = 0; index < lines.length; index++) {
    const line = lines[index];
    const lineNumber = index + 1;

    for (const rule of allRules) {
      const match = line.match(rule.regex);
      if (match) {
        findings.push({
          file: filePath,
          line: lineNumber,
          id: rule.id,
          severity: rule.severity,
          source: 'raw',
          label: rule.label,
          evidence: redactSample(rule.id, match[0]),
        });
      }
    }

    for (const candidate of tryDecodeBase64Candidates(line)) {
      for (const rule of allRules) {
        if (rule.regex.test(candidate.text)) {
          findings.push({
            file: filePath,
            line: lineNumber,
            id: `${rule.id}_base64`,
            severity: 'high',
            source: 'base64_decoded',
            label: `${rule.label} (obfuscated in Base64)`,
            evidence: candidate.token,
          });
        }
      }
    }
  }

  return findings;
}

function isScannableFile(filePath) {
  const base = path.basename(filePath);
  if (base === '.cursorrules' || base === '.windsurfrules' || base === 'CLAUDE.md' || base === 'AGENTS.md' || base === 'SKILL.md') {
    return true;
  }
  return TEXT_EXTENSIONS.has(path.extname(base).toLowerCase());
}

export function collectFiles(workspaceRoot, targetPaths, excludeNames = []) {
  const excluded = new Set(excludeNames.map(x => x.trim()).filter(Boolean));
  const collected = new Set();

  function walk(currentPath) {
    let stat;
    try {
      stat = fs.statSync(currentPath);
    } catch {
      return;
    }
    const base = path.basename(currentPath);
    if (stat.isDirectory()) {
      if (excluded.has(base)) return;
      for (const entry of fs.readdirSync(currentPath)) {
        walk(path.join(currentPath, entry));
      }
      return;
    }
    if (stat.isFile() && stat.size <= 2 * 1024 * 1024 && isScannableFile(currentPath)) {
      collected.add(path.relative(workspaceRoot, currentPath).split(path.sep).join('/'));
    }
  }

  for (const raw of targetPaths) {
    const trimmed = raw.trim();
    if (!trimmed) continue;
    walk(path.resolve(workspaceRoot, trimmed));
  }

  return [...collected].sort();
}

export function scanWorkspace({ workspaceRoot, paths, exclude }) {
  const files = collectFiles(workspaceRoot, paths, exclude);
  const findings = [];

  for (const relFile of files) {
    const fullPath = path.join(workspaceRoot, relFile);
    const content = fs.readFileSync(fullPath, 'utf8');
    findings.push(...scanText(content, relFile));
  }

  const riskLevel = findings.some(f => f.severity === 'high')
    ? 'high'
    : findings.length > 0
      ? 'medium'
      : 'clean';

  return {
    scannedFiles: files.length,
    findingsCount: findings.length,
    riskLevel,
    findings,
  };
}

export function shouldFail(riskLevel, failOn = 'high') {
  const mode = String(failOn || 'high').toLowerCase().trim();
  if (mode === 'none') return false;
  if (mode === 'medium') return riskLevel === 'medium' || riskLevel === 'high';
  return riskLevel === 'high';
}

export function renderSummaryMarkdown(result) {
  const badge =
    result.riskLevel === 'clean'
      ? '✅ **CLEAN**'
      : result.riskLevel === 'medium'
        ? '⚠️ **MEDIUM RISK**'
        : '🛑 **HIGH RISK**';

  const lines = [
    '## 🛡️ BOS API Prompt & Secret Guardrail Report',
    '',
    `| Status | Files Scanned | Findings |`,
    `| :--- | :---: | :---: |`,
    `| ${badge} | \`${result.scannedFiles}\` | \`${result.findingsCount}\` |`,
    '',
  ];

  if (result.findings.length > 0) {
    lines.push(
      '| Severity | File | Line | Rule | Redacted Evidence |',
      '| :--- | :--- | :---: | :--- | :--- |',
    );
    for (const f of result.findings.slice(0, 50)) {
      lines.push(
        `| \`${f.severity.toUpperCase()}\` | \`${f.file}\` | ${f.line} | ${f.label} | \`${f.evidence}\` |`,
      );
    }
    lines.push('');
  } else {
    lines.push('No leaked AI credentials or prompt-injection overrides were detected in the configured paths.', '');
  }

  lines.push(
    '---',
    '> Powered by **[BOS API (`varium-ai/bosapi`)](https://github.com/varium-ai/bosapi)** — Open-source, self-hosted AI security gateway in Go for runtime credential redaction, scoped team keys, and Claude Code & Codex quotas. ⭐ [Star on GitHub](https://github.com/varium-ai/bosapi)',
    '',
  );
  return lines.join('\n');
}
