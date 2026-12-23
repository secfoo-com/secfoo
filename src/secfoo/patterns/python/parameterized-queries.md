---
name: Parameterized SQL queries
cwe: CWE-89
language: python
frameworks: any
min_versions: Python 3.10
source: https://cheatsheetseries.owasp.org/cheatsheets/Query_Parameterization_Cheat_Sheet.html
---
Pass values to the driver as parameters. A parameter can't stand in for a column name or a
sort order, so look those up in a fixed table of allowed names.

## Unsafe

```python
def find_users(conn, name, sort="name"):
    return conn.execute(f"SELECT id, name FROM users WHERE name = '{name}' ORDER BY {sort}").fetchall()
```

## Safe

```python
SORT_COLUMNS = {"name": "name", "newest": "id DESC"}


def find_users(conn, name, sort="name"):
    order = SORT_COLUMNS[sort]  # KeyError for anything not listed
    return conn.execute(f"SELECT id, name FROM users WHERE name = ? ORDER BY {order}", (name,)).fetchall()
```

The placeholder depends on the driver: `?` for sqlite3, `%s` for psycopg and mysqlclient. Pass the
values as a separate argument; never build the string with `%` or an f-string.
