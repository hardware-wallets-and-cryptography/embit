# Archive: notes of sessions 1 to 4

Historical only. Each file was the continuation note at the end of one
session; each was replaced by the next, and everything in them that still
matters is in [`../README.md`](../README.md) and
[`../HARDENING_PROMPT.md`](../HARDENING_PROMPT.md). Paths in these files
(`~/.copilot/session-state/...`, `/tmp/...`) refer to folders that no longer
exist; don't follow them.

They also name interpreters that are no longer allowed: Python 3.13 and 3.15,
MicroPython v1.29.0 and `mpy-cross` from PyPI. Since session 9 only Python 3.10
and the custom MicroPython 1.12 build may run ("Interpreters" in
[`../README.md`](../README.md)); these files only record what earlier sessions
ran.

| File | Content |
| --- | --- |
| `session-1-handoff.md` | End of session 1 (2026-11-25): T0 baseline, the first 25 commits, fuzz harness design. |
| `session-2-handoff.md`, `session-2-notes.md` | End of session 2: 9 commits, the first T6 vector checks. |
| `session-2-metrics.txt`, `session-2-mypy.txt` | Session 2's metric and mypy output (renamed from `.log`, which `.gitignore` ignores). |
| `session-3-handoff.md` | End of session 3 (BIP370/371/341 fixes). |
| `session-4-handoff.md` | End of session 4 (all T6 vector sets stored, descriptor checksums). |

Session 5's notes became `../README.md`. Commit messages are in the git log.
