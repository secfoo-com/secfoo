# SAST Report

## 1. Executive Summary

One high-severity SQL injection finding detected in the fixture target.

## 3. Findings Register

| ID | Finding | Severity | CWE | Location |
|---|---|---|---|---|
| F1 | Unparameterized SQL query | High | CWE-89 | `app.py:12` |

## 4. Findings

### [High] F1: Unparameterized SQL query
- **Severity:** High
- **CWE:** CWE-89
- **Location:** `app.py:12`
- **Description:** User input is concatenated into a SQL query string.
- **Recommendation:** Use parameterized queries.
