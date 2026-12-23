---
name: Saving an uploaded file
cwe: CWE-22, CWE-434
language: python
frameworks: any
min_versions: Python 3.10
source: https://cheatsheetseries.owasp.org/cheatsheets/File_Upload_Cheat_Sheet.html
---
Never build a path from the name the client sent. Choose the name yourself, allow only the
extensions you need, and stop reading at a size limit.

## Unsafe

```python
def save_upload(folder, filename, stream):
    path = folder / filename
    path.write_bytes(stream.read())
    return path
```

## Safe

```python
import uuid
from pathlib import PurePath

ALLOWED = {".png", ".jpg", ".pdf"}
MAX_BYTES = 5 * 1024 * 1024


def save_upload(folder, filename, stream):
    suffix = PurePath(filename).suffix.lower()
    if suffix not in ALLOWED:
        raise ValueError("file type not allowed")
    data = stream.read(MAX_BYTES + 1)
    if len(data) > MAX_BYTES:
        raise ValueError("file too large")
    path = folder / f"{uuid.uuid4().hex}{suffix}"
    path.write_bytes(data)
    return path
```

Keep the folder outside the web root. An extension doesn't prove what a file holds, so serve uploads
with `Content-Disposition: attachment` and `X-Content-Type-Options: nosniff`.
