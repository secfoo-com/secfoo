# Secure pattern catalogue

A pattern shows one tested way to do a sensitive operation in one language, and names the CWEs it
prevents. Agents write safer code when they are shown the exact code for their stack than when they
are told to "validate input".

Patterns live in `src/secfoo/patterns/<language>/<topic>.md`. `secfoo.patterns` loads them:
`patterns_for_stack()` returns those for a detected stack, and `find_patterns()` those for a CWE or topic.
Agents get them from the MCP tool [`get_secure_pattern`](PLUGINS.md#tools-for-writing-code).

| Topic | Python |
|---|---|
| Authorization on a route | FastAPI |
| Validating a request body | FastAPI |
| Parameterized SQL queries | any framework |
| Password hashing | any framework |
| Random tokens | any framework |
| Saving an uploaded file | any framework |

## Add a pattern

1. Create `src/secfoo/patterns/<language>/<topic>.md`:

   | Front matter | Value |
   |---|---|
   | `name` | a short title |
   | `cwe` | the CWEs it prevents, such as `CWE-89, CWE-564` |
   | `language` | a language name from `stack.py`, the same as the folder |
   | `frameworks` | framework names from `stack.py`, or `any` |
   | `min_versions` | the oldest versions the code supports |
   | `source` | the OWASP Cheat Sheet section or framework page it follows |

   Then one or two sentences on why, an `## Unsafe` section and a `## Safe` section. Each starts with a
   code block, and both blocks define the same functions. Limits and alternatives go after the safe
   block. Keep the file under 80 lines, since an agent reads all of it.

2. Add a check to `tests/patterns/test_python_patterns.py`. It runs the code from the file, and has to
   pass on the safe block and fail on the unsafe one with an `AssertionError`. A pattern without a check
   fails the tests.

3. Add it to the table above.

Write the code yourself, or take it from a source whose licence is compatible with MIT and credit it in
the file. Link to the guidance you followed rather than copying its text.
