---
name: Validating a request body
cwe: CWE-20, CWE-915
language: python
frameworks: fastapi
min_versions: Python 3.10, FastAPI 0.162, Pydantic 2
source: https://cheatsheetseries.owasp.org/cheatsheets/Mass_Assignment_Cheat_Sheet.html
---
Declare exactly the fields a caller may set, with limits, and reject the rest. Don't reuse the stored
model as the request model: its internal fields become writable.

## Unsafe

```python
from fastapi import FastAPI


def create_app(user):
    app = FastAPI()

    @app.patch("/me")
    def update_me(changes: dict):
        user.update(changes)
        return user

    return app
```

## Safe

```python
from typing import Annotated

from fastapi import FastAPI
from pydantic import BaseModel, ConfigDict, Field


class ProfileUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: Annotated[str, Field(min_length=1, max_length=80)]


def create_app(user):
    app = FastAPI()

    @app.patch("/me")
    def update_me(changes: ProfileUpdate):
        user.update(changes.model_dump())
        return user

    return app
```

Validation limits what comes in. It doesn't replace parameterized queries or output encoding.
