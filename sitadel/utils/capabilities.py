"""External tool capabilities.

Two plugins shell out to ``openssl``. On a machine without it they raised, the
plugin swallowed the exception and printed "Error occured / Aborting this
attack..." — which reads like the scan broke, when in fact nothing was tested.

The distinction matters for a security tool: "we could not run this check" and
"this check found nothing" must never look the same. This module records the
former explicitly so the report can list it.
"""
from __future__ import annotations

import shutil

# Fallback used by plugins invoked without a scan context (tests, direct use).
_LAZY = None


class Capabilities:
    """Probe for external binaries and remember what had to be skipped."""

    def __init__(self):
        self._skipped: list[dict] = []

    @staticmethod
    def has(binary):
        """Whether ``binary`` is resolvable on PATH."""
        return shutil.which(binary) is not None

    def require(self, binary, plugin):
        """Return True when ``binary`` is available, else record the skip."""
        if self.has(binary):
            return True
        self.skip(plugin, "外部命令 %r 不在 PATH 中，该检查未执行" % binary)
        return False

    def skip(self, plugin, reason):
        entry = {"plugin": plugin, "reason": reason}
        if entry not in self._skipped:
            self._skipped.append(entry)

    def skipped(self):
        return [dict(item) for item in self._skipped]

    def summary(self):
        skipped = self.skipped()
        if not skipped:
            return ""
        return "未执行的检查 %d 项：%s" % (
            len(skipped), "; ".join("%s（%s）" % (s["plugin"], s["reason"]) for s in skipped)
        )


def current():
    """The shared collector when a scan registered one, else a fallback instance."""
    global _LAZY
    try:
        from sitadel.utils.container import Services

        return Services.get("capabilities")
    except NameError:
        if _LAZY is None:
            _LAZY = Capabilities()
        return _LAZY
