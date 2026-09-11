/**
 * extension.ts - VS Code extension entry point (only file importing 'vscode')
 */

import * as vscode from "vscode";
import { check, CheckOptions } from "./client.js";
import { renderVerdict } from "./verdict.js";

let outputChannel: vscode.OutputChannel;

export function activate(context: vscode.ExtensionContext) {
  outputChannel = vscode.window.createOutputChannel("PromptFence");

  // Register checkSelection command
  const checkSelectionCmd = vscode.commands.registerCommand(
    "promptfence.checkSelection",
    async () => {
      await handleCheckSelection();
    }
  );

  // Register checkClipboard command
  const checkClipboardCmd = vscode.commands.registerCommand(
    "promptfence.checkClipboard",
    async () => {
      await handleCheckClipboard();
    }
  );

  context.subscriptions.push(checkSelectionCmd, checkClipboardCmd);
}

export function deactivate() {
  if (outputChannel) {
    outputChannel.dispose();
  }
}

async function handleCheckSelection() {
  const editor = vscode.window.activeTextEditor;
  if (!editor) {
    vscode.window.showErrorMessage("No active editor");
    return;
  }

  const selection = editor.selection;
  const text = editor.document.getText(selection);

  if (!text) {
    vscode.window.showInformationMessage("No text selected");
    return;
  }

  await checkAndRender(text);
}

async function handleCheckClipboard() {
  const text = await vscode.env.clipboard.readText();

  if (!text) {
    vscode.window.showInformationMessage("Clipboard is empty");
    return;
  }

  await checkAndRender(text);
}

async function checkAndRender(text: string) {
  const config = vscode.workspace.getConfiguration("promptfence");
  const opts: CheckOptions = {
    endpoint: config.get("endpoint", "http://127.0.0.1:8788"),
    target: config.get("target", "auto") as "auto" | "openai" | "anthropic",
    timeoutMs: config.get("timeoutMs", 3000),
  };

  // Show progress while checking
  const verdict = await vscode.window.withProgress(
    {
      location: vscode.ProgressLocation.Notification,
      title: "Checking prompt with PromptFence...",
      cancellable: false,
    },
    async () => {
      return await check(text, opts);
    }
  );

  // Log action and reason (NEVER log the prompt text)
  outputChannel.appendLine(
    `[${new Date().toISOString()}] Action: ${verdict.action}, Reason: ${verdict.reason || verdict.notice}`
  );

  // Render UX
  const ux = renderVerdict(verdict, text);

  switch (ux.severity) {
    case "ok":
      // Subtle status bar message
      vscode.window.setStatusBarMessage(`PromptFence: ${ux.message}`, 5000);
      break;

    case "warn":
      vscode.window.showWarningMessage(`PromptFence: ${ux.message}`);
      break;

    case "info":
      // For redact: offer to copy redacted text
      if (ux.redactedText) {
        const action = await vscode.window.showInformationMessage(
          `PromptFence: ${ux.message}`,
          "Copy Redacted"
        );
        if (action === "Copy Redacted") {
          await vscode.env.clipboard.writeText(ux.redactedText);
          vscode.window.showInformationMessage("Redacted text copied to clipboard");
        }
      } else {
        vscode.window.showInformationMessage(`PromptFence: ${ux.message}`);
      }
      break;

    case "error":
      vscode.window.showErrorMessage(`PromptFence: ${ux.message}`, {
        modal: true,
      });
      break;
  }
}
