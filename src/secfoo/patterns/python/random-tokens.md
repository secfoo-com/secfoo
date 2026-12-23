---
name: Random tokens
cwe: CWE-330, CWE-338
language: python
frameworks: any
min_versions: Python 3.10
source: https://docs.python.org/3/library/secrets.html
---
Session ids, reset links and API keys must come from `secrets`. The `random` module is predictable:
someone who sees enough of its output can work out the rest.

## Unsafe

```python
import random
import string


def new_reset_token():
    return "".join(random.choices(string.ascii_letters + string.digits, k=43))
```

## Safe

```python
import secrets


def new_reset_token():
    return secrets.token_urlsafe(32)  # 256 bits
```

Store only a hash of the token, give it an expiry, and compare it with `hmac.compare_digest`.
