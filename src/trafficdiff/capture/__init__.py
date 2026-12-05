"""v1.1 browser capture (`trafficdiff capture`, optional extra `trafficdiff[browser]`).

Deterministic Playwright exploration: the analyst only logs in by hand; Python code
explores in-scope pages, records a clean HAR, imports it and deletes the temp files.

Only `pw_driver` imports Playwright, and only when a capture actually runs, so the
core package and its tests never need the extra.
"""
