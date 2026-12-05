# Secfoo Threat Model

Generate a Secfoo STRIDE / entry-point threat model for the current workspace:

1. Invoke the `threat-modeling` Secfoo skill / prompt.
2. Trace trust boundaries, assets, actors, entry points, and realistic attack paths grounded in repository code.
3. Persist the completed Markdown report via `submit_report(skill="threat-modeling", target="<workspace-root>", report=...)`.
4. Summarize the highest-priority threats and concrete mitigations.
