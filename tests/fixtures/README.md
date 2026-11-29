# SARIF schema fixture

`sarif-schema-2.1.0.json` is the complete SARIF 2.1.0 JSON Schema,
retrieved from https://docs.oasis-open.org/sarif/sarif/v2.1.0/os/schemas/sarif-schema-2.1.0.json
on 2026-11-08. Only line endings were normalized from CRLF to LF. It is the normative schema published by OASIS, not a reduced test schema.
Keeping it here allows format validation without network access during tests.

Copyright © OASIS Open 2020. All Rights Reserved. The OASIS copyright,
copying permissions and disclaimers are reproduced in `SARIF-NOTICES.txt`.

SARIF specification: https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html

## Agent CLI transcripts (issue #116)

`agents/<id>/<cli-version>/<scenario>.json` are real stdout/stderr/exit-code
recordings made with `scripts/record_agent.py`, not canned test data. The
recorder redacts credential shapes and opaque provider IDs, truncates bulky
non-report text, and refuses to save if a key pattern survives. The final
answer and every JSONL event are preserved so adapter parsing can be replayed
by `tests/test_agents/test_copilot_recordings.py`.
