"""`python -m secfoo`: the same CLI as the `secfoo` console script.

The hook engine (automations/engine.py) launches its scans as
`python -m secfoo run ...`, so this module has to exist (#341).
"""

from secfoo.cli import main

if __name__ == "__main__":
    main()
