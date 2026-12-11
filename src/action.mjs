import fs from 'node:fs';
import { scanWorkspace, shouldFail, renderSummaryMarkdown } from './scanner.mjs';

function getInput(name, fallback = '') {
  const envKey = `INPUT_${name.replace(/ /g, '_').toUpperCase()}`;
  const hyphenKey = `INPUT_${name.replace(/[- ]/g, '_').toUpperCase()}`;
  return (process.env[envKey] ?? process.env[hyphenKey] ?? fallback).trim();
}

function setOutput(name, value) {
  const outputPath = process.env.GITHUB_OUTPUT;
  if (outputPath) {
    fs.appendFileSync(outputPath, `${name}=${String(value)}\n`, 'utf8');
  }
}

function escapeAnnotation(value) {
  return String(value)
    .replace(/%/g, '%25')
    .replace(/\r/g, '%0D')
    .replace(/\n/g, '%0A');
}

const workspaceRoot = process.env.GITHUB_WORKSPACE || process.cwd();
const rawPaths = getInput(
  'paths',
  '.claude,.cursor,.cursorrules,.windsurfrules,CLAUDE.md,AGENTS.md,prompts,skills',
);
const failOn = getInput('fail-on', 'high');
const rawExclude = getInput(
  'exclude',
  '.git,node_modules,dist,build,vendor,coverage,__pycache__',
);

const targetPaths = rawPaths.split(/[\n,]+/).map(s => s.trim()).filter(Boolean);
const exclude = rawExclude.split(/[\n,]+/).map(s => s.trim()).filter(Boolean);

const result = scanWorkspace({
  workspaceRoot,
  paths: targetPaths,
  exclude,
});

for (const finding of result.findings) {
  const level = finding.severity === 'high' ? 'error' : 'warning';
  const msg = `[BOS API Guardrail] ${finding.label} (${finding.id}) — matched ${finding.evidence}`;
  process.stdout.write(
    `::${level} file=${finding.file},line=${finding.line}::${escapeAnnotation(msg)}\n`,
  );
}

setOutput('scanned-files', result.scannedFiles);
setOutput('findings-count', result.findingsCount);
setOutput('risk-level', result.riskLevel);

const summary = renderSummaryMarkdown(result);
if (process.env.GITHUB_STEP_SUMMARY) {
  fs.appendFileSync(process.env.GITHUB_STEP_SUMMARY, `${summary}\n`, 'utf8');
}

process.stdout.write(
  `BOS API Guardrail scanned ${result.scannedFiles} file(s): risk=${result.riskLevel}, findings=${result.findingsCount}\n`,
);

if (shouldFail(result.riskLevel, failOn)) {
  process.stderr.write(
    `::error::BOS API Guardrail failed because detected risk level (${result.riskLevel}) meets fail-on threshold (${failOn}).\n`,
  );
  process.exitCode = 1;
}
