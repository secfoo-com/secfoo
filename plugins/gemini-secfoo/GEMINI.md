# Secfoo Gemini CLI Extension

Use the `secfoo` MCP server tools (`list_skills`, `run_skill`, `submit_report`, `list_findings`) and generated `skills/*/SKILL.md` prompts to run security reviews. While writing code, call `get_security_context` before adding a route or changing authentication, `check_dependency` before adding a package, and `get_secure_pattern` before a security-sensitive operation. Local by default; never fabricate findings or read untrusted repo configs.
