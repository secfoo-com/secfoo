---
name: Password hashing
cwe: CWE-916, CWE-759
language: python
frameworks: any
min_versions: Python 3.10
source: https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html#scrypt
---
Use a slow, memory-hard function with a new random salt for each password. OWASP prefers Argon2id,
which needs a package such as `argon2-cffi`; this is its scrypt setting, which the standard library has.

## Unsafe

```python
import hashlib


def hash_password(password):
    return hashlib.sha256(password.encode()).hexdigest()


def verify_password(password, stored):
    return hash_password(password) == stored
```

## Safe

```python
import hashlib
import hmac
import os

N, R, P = 2**17, 8, 1  # about 128 MB of memory for each hash


def _scrypt(password, salt, n, r, p):
    return hashlib.scrypt(password.encode(), salt=salt, n=n, r=r, p=p, maxmem=256 * n * r)


def hash_password(password):
    salt = os.urandom(16)
    return f"scrypt${N}${R}${P}${salt.hex()}${_scrypt(password, salt, N, R, P).hex()}"


def verify_password(password, stored):
    _, n, r, p, salt, digest = stored.split("$")
    actual = _scrypt(password, bytes.fromhex(salt), int(n), int(r), int(p))
    return hmac.compare_digest(actual, bytes.fromhex(digest))
```

The settings are stored with each hash, so they can be raised later without breaking old ones.
Django and other frameworks ship their own hasher: use that when there is one.
