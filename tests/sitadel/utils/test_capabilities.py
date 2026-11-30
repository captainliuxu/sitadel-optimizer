"""Capability probing: a missing tool is reported, not disguised as a failure."""
import logging

from sitadel.report import Findings
from sitadel.utils import capabilities as caps_module
from sitadel.utils.capabilities import Capabilities
from sitadel.utils.container import Services
from sitadel.utils.output import Output


def test_has_detects_a_real_binary():
    # ``shutil.which`` is the same mechanism the shell uses.
    if not Capabilities.has("shutil") and not Capabilities.has("cmd") \
            and not Capabilities.has("python"):
        raise AssertionError("at least one ubiquitous binary should resolve")


def test_missing_binary_is_recorded_and_returns_false():
    collector = Capabilities()
    if collector.require("definitely-not-a-real-binary-xyz", "Demo"):
        raise AssertionError("a missing binary must return False")
    skipped = collector.skipped()
    if len(skipped) != 1 or skipped[0]["plugin"] != "Demo":
        raise AssertionError("the skip must be recorded against the plugin")
    if "definitely-not-a-real-binary-xyz" not in skipped[0]["reason"]:
        raise AssertionError("the reason must name the binary")


def test_present_binary_records_nothing():
    collector = Capabilities()
    collector.has = staticmethod(lambda name: True)
    if not collector.require("openssl", "Demo"):
        raise AssertionError("an available binary must return True")
    if collector.skipped():
        raise AssertionError("nothing should be recorded when the tool exists")


def test_duplicate_skips_are_collapsed():
    collector = Capabilities()
    collector.skip("Demo", "same reason")
    collector.skip("Demo", "same reason")
    if len(collector.skipped()) != 1:
        raise AssertionError("identical skips must not pile up")


def test_summary_is_empty_when_nothing_was_skipped():
    if Capabilities().summary():
        raise AssertionError("no skips means no summary line")


def test_summary_names_every_skipped_check():
    collector = Capabilities()
    collector.skip("anonymous", "openssl missing")
    collector.skip("crime", "openssl missing")
    line = collector.summary()
    if "anonymous" not in line or "crime" not in line:
        raise AssertionError("the summary must name each skipped check: %r" % line)


def test_current_uses_the_registered_collector():
    shared = Capabilities()
    Services.register("capabilities", shared)
    try:
        if caps_module.current() is not shared:
            raise AssertionError("plugins must write to the shared collector")
    finally:
        Services.services.pop("capabilities", None)


def test_plugin_skips_instead_of_erroring_when_openssl_is_absent(monkeypatch):
    """The whole point: no openssl should mean "not tested", not a crash."""
    Services.register("output", Output(quiet=True))
    Services.register("logger", logging.getLogger("caps"))
    Services.register("findings", Findings())
    Services.register("capabilities", Capabilities())
    monkeypatch.setattr(caps_module.Capabilities, "has", staticmethod(lambda n: False))

    from sitadel.modules.attacks.vulns.anonymous import Anonymous

    try:
        result = Anonymous().process("http://127.0.0.1:1", [])
        if result is not None:
            raise AssertionError("a skipped plugin reports no result")
        skipped = Services.get("capabilities").skipped()
        if not skipped:
            raise AssertionError("the skip must be recorded for the report")
    finally:
        for key in ("output", "logger", "findings", "capabilities"):
            Services.services.pop(key, None)
