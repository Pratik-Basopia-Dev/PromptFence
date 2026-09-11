# PromptFence VS Code Extension

Pre-send security checks for AI prompts in VS Code and Cursor.

## Features

- **Check Selection**: Validate selected text against security policies before sending to AI
- **Check Clipboard**: Validate clipboard content before pasting into AI chat

## Requirements

A running PromptFence `checksvc` backend (default: `http://127.0.0.1:8788`)

## Extension Settings

- `promptfence.endpoint`: checksvc endpoint URL (default: `http://127.0.0.1:8788`)
- `promptfence.target`: Target AI provider - `auto`, `openai`, or `anthropic` (default: `auto`)
- `promptfence.timeoutMs`: Request timeout in milliseconds (default: `3000`)

## Usage

1. Select text in the editor
2. Run command: **PromptFence: Check Selection**
3. Review the verdict:
   - **Allow**: Safe to send
   - **Warn**: Proceed with caution (warning shown)
   - **Redact**: Sensitive content detected (option to copy redacted version)
   - **Block**: Blocked due to security policy

## Security

- Fail-closed: network errors result in blocked verdicts
- Prompts are never logged, only verdict metadata
- All communication is local (loopback only)

## Development

```bash
npm install
npm run compile
npm test
npm run test:coverage
```
