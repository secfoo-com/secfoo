"use strict";

const vscode = require("vscode");
const path = require("node:path");

function activate(context) {
  if (vscode.lm && typeof vscode.lm.registerMcpServerDefinitionProvider === "function") {
    const provider = {
      provideMcpServerDefinitions() {
        const roots = (vscode.workspace.workspaceFolders || []).map((f) => f.uri.fsPath);
        const args = ["secfoo", "mcp", "serve"];
        for (const r of roots) {
          args.push("--root", path.resolve(r));
        }
        if (typeof vscode.McpStdioServerDefinition === "function") {
          return [new vscode.McpStdioServerDefinition("secfoo", "uvx", args)];
        }
        return [{ label: "secfoo", command: "uvx", args }];
      },
    };
    context.subscriptions.push(vscode.lm.registerMcpServerDefinitionProvider("secfoo.mcp", provider));
  }

  context.subscriptions.push(
    vscode.commands.registerCommand("secfoo.openDashboard", () => {
      vscode.env.openExternal(vscode.Uri.parse("http://127.0.0.1:8787"));
    })
  );
}

function deactivate() {}

module.exports = { activate, deactivate };
