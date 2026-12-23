---
name: Authorization on a route
cwe: CWE-639, CWE-862
language: python
frameworks: fastapi
min_versions: Python 3.10, FastAPI 0.162
source: https://cheatsheetseries.owasp.org/cheatsheets/Authorization_Cheat_Sheet.html
---
Check who is calling and whether this record is theirs, on every route. Put the ownership test in the
lookup itself, so a route can't return the record without it.

## Unsafe

```python
from fastapi import FastAPI, HTTPException


def create_app(users_by_token, invoices):
    app = FastAPI()

    @app.get("/invoices/{invoice_id}")
    def read_invoice(invoice_id: int):
        if invoice_id not in invoices:
            raise HTTPException(404)
        return invoices[invoice_id]

    return app
```

## Safe

```python
from typing import Annotated

from fastapi import Depends, FastAPI, HTTPException
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

bearer = HTTPBearer(auto_error=False)


def create_app(users_by_token, invoices):
    app = FastAPI()

    def current_user(credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(bearer)]) -> str:
        user = users_by_token.get(credentials.credentials) if credentials else None
        if user is None:
            raise HTTPException(401, headers={"WWW-Authenticate": "Bearer"})
        return user

    @app.get("/invoices/{invoice_id}")
    def read_invoice(invoice_id: int, user: Annotated[str, Depends(current_user)]):
        invoice = invoices.get(invoice_id)
        if invoice is None or invoice["owner"] != user:
            raise HTTPException(404)  # the same answer, so ids can't be probed
        return invoice

    return app
```

`users_by_token` stands in for your session or token check. With a database, filter by owner in the
query: `WHERE id = ? AND owner = ?`.
