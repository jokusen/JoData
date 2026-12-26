# JoData issue 22 — synthetic regression proposal

Test-only candidate. This marker is documentation, not execution authority.
Add direct unittest methods only in tests/test_duplicate_pages.py.
Verify a partially processed final short sweep page resumes at the remaining
group rather than restarting or marking the sweep complete.
Verify invalid processed counts below zero or above the page size are rejected.
Use the existing in-memory SQLite fixture. Preserve all six existing tests.
If a product defect is found, report it; no application-code change.
No real files, disks, catalogs, deletion, hardware, provider dispatch or deployment.
