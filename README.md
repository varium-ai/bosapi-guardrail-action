<p align="center">
  <a href="https://github.com/varium-ai/bosapi">
    <img src="https://raw.githubusercontent.com/varium-ai/bosapi/main/assets/readme/banner.png" alt="BOS API — Enterprise AI Gateway, Self-Hosted" width="100%">
  </a>
</p>

<h1 align="center">BOS API Prompt &amp; Secret Guardrail — GitHub Action</h1>

<p align="center">
  <strong>Zero-dependency offline CI scanner for prompt injection, Base64-obfuscated overrides, and leaked AI API keys across prompts, skills, and coding-agent configs.</strong>
</p>

<p align="center">
  <a href="https://github.com/varium-ai/bosapi-guardrail-action/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/varium-ai/bosapi-guardrail-action/ci.yml?branch=main&style=flat-square&label=CI" alt="CI"></a>
  <a href="https://github.com/varium-ai/bosapi"><img src="https://img.shields.io/github/stars/varium-ai/bosapi?style=flat-square&logo=github&label=Core%20Gateway%20Stars&color=111827" alt="BOS API Core Stars"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-2563eb?style=flat-square" alt="MIT License"></a>
</p>

> **Looking for runtime protection, Claude Code & Codex team quotas, and OAuth subscription pooling?**
> Check out and ⭐ **Star the core open-source Go gateway**: **[`varium-ai/bosapi`](https://github.com/varium-ai/bosapi)** (`docker compose up -d` in 60s, 0% token markup).

---

## Why Use This Action?

Modern repositories check in **AI agent instructions and prompt assets** (`CLAUDE.md`, `AGENTS.md`, `.cursorrules`, `.claude/`, `skills/`, `prompts/`). A single accidental paste of a live OpenAI / Anthropic / Gemini key—or a hidden Base64 prompt-injection payload in a contributed skill—compromises developer machines and CI agents.

`varium-ai/bosapi-guardrail-action` runs **100% offline inside your runner** (zero external network calls, `<200ms` execution):

- **Secret Leak Detection (Auto-Redacted)**: Catches OpenAI (`sk-proj-...`), Anthropic (`sk-ant-...`), Google Gemini (`AIza...`), GitHub PATs, AWS Access Keys, and PEM private keys—redacting matched values before printing PR annotations.
- **Prompt Injection & Base64 Obfuscation Checks**: Flags direct system-prompt overrides, prompt exfiltration directives, and Base64-encoded injection payloads.
- **Native PR Line Annotations & Markdown Job Summary**: Emits inline `::error` / `::warning` annotations on changed lines plus a clean audit table in `GITHUB_STEP_SUMMARY`.

---

## Quick Start

Add `.github/workflows/ai-guardrail.yml` to your repository:

```yaml
name: AI Prompt & Secret Guardrail

on:
  pull_request:
  push:
    branches: [main]

permissions:
  contents: read

jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v6

      - name: Scan prompts & coding-agent configs
        uses: varium-ai/bosapi-guardrail-action@v1
        with:
          paths: '.claude,.cursor,.cursorrules,CLAUDE.md,AGENTS.md,prompts,skills'
          fail-on: 'high'
```

---

## Inputs & Outputs

### Inputs

| Input | Default | Description |
| :--- | :--- | :--- |
| `paths` | `.claude,.cursor,.cursorrules,.windsurfrules,CLAUDE.md,AGENTS.md,prompts,skills` | Comma- or newline-separated files or directories to scan. Pass `.` to scan the entire repository. |
| `fail-on` | `high` | Minimum severity that fails the workflow (`high`, `medium`, or `none`). |
| `exclude` | `.git,node_modules,dist,build,vendor,coverage,__pycache__` | Comma-separated directory names to skip. |

### Outputs

| Output | Description |
| :--- | :--- |
| `scanned-files` | Number of files inspected. |
| `findings-count` | Total number of credential or prompt-injection matches. |
| `risk-level` | Highest detected risk level (`clean`, `medium`, or `high`). |

---

## End-to-End AI Security: CI + Runtime Gateway

| Layer | Open-Source Tool | Protection Scope |
| :--- | :--- | :--- |
| **CI / Static Repo Guardrail** | [`varium-ai/bosapi-guardrail-action`](https://github.com/varium-ai/bosapi-guardrail-action) | Blocks leaked keys & prompt-injection files in Pull Requests |
| **Runtime AI Security Gateway** | ⭐ **[`varium-ai/bosapi`](https://github.com/varium-ai/bosapi)** | Self-hosted Go gateway: vaults master keys & OAuth off dev laptops, enforces team quotas for Claude Code / Codex / Cursor, and scrubs secrets in memory (`<50ms`) |
| **Browser Developer Tools** | [bosapi.net/tools](https://bosapi.net/tools/) | Free client-side Prompt Security Scanner, LLM Cost Calculator & Request Builder |

---

## License

MIT © [Varium AI](https://bosapi.net)
