"""Optional persistence layer for scan runs."""
from .dao import (
    delete_scan,
    latest_scan_id,
    list_scans,
    load_findings,
    load_scan,
    save_scan,
)
from .db import SCHEMA_VERSION, connect, init_db, schema_version
from .diff import compare, issue_key, summary_line

__all__ = [
    "SCHEMA_VERSION",
    "compare",
    "connect",
    "delete_scan",
    "init_db",
    "issue_key",
    "latest_scan_id",
    "list_scans",
    "load_findings",
    "load_scan",
    "save_scan",
    "schema_version",
    "summary_line",
]
