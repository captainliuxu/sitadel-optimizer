"""Configuration validation.

The original loader merged YAML straight into a class-level dict. A typo like
``concurrency: "abc"`` or ``max_depth: -1`` loaded fine and only blew up
somewhere deep in the crawl, far from the line that caused it.

This module checks the values that are actually present (partial configs are
normal, the shipped file only sets a subset) and reports every problem at once
with the dotted path, so one run tells you everything that is wrong.

Deliberately dependency-free: a scanner should not need pydantic to read its own
config file.
"""
from __future__ import annotations

INT = "int"
NUM = "number"
STR = "string"
LIST = "list"
DICT = "dict"

_TYPE_CHECKS = {
    INT: lambda v: isinstance(v, int) and not isinstance(v, bool),
    NUM: lambda v: isinstance(v, (int, float)) and not isinstance(v, bool),
    STR: lambda v: isinstance(v, str),
    LIST: lambda v: isinstance(v, list),
    DICT: lambda v: isinstance(v, dict),
}

_TYPE_NAMES = {INT: "an integer", NUM: "a number", STR: "a string",
               LIST: "a list", DICT: "a mapping"}

# Top-level keys the scanner understands. Unknown keys are a warning, not an
# error: plugins may add their own sections, and refusing to start over an
# unrecognised key would be hostile.
SCHEMA = {
    "risk": {"type": INT, "choices": [0, 1, 2]},
    "dns_resolver": {"type": STR},
    "datastore": {"type": STR},
    "fingerprint_plugins": {"type": LIST, "item_type": STR},
    "attack_plugins": {"type": LIST, "item_type": STR},
    "http": {
        "type": DICT,
        "fields": {
            "rate_limit": {"type": NUM, "min": 0},
            "scope_hosts": {"type": LIST, "item_type": STR},
        },
    },
    "crawler": {
        "type": DICT,
        "fields": {
            "max_depth": {"type": INT, "min": 0, "max": 10},
            "max_pages": {"type": INT, "min": 1, "max": 100000},
            "concurrency": {"type": INT, "min": 1, "max": 200},
            "timeout": {"type": NUM, "min": 1, "max": 600},
            "ignore_params": {"type": LIST, "item_type": STR},
        },
    },
}


class ConfigError(ValueError):
    """Raised when the configuration file contains invalid values."""

    def __init__(self, errors):
        self.errors = list(errors)
        super().__init__(
            "配置校验失败，共 %d 处问题：\n%s"
            % (len(self.errors), "\n".join("  - " + e for e in self.errors))
        )


def _check_value(path, value, spec, errors):
    expected = spec.get("type")
    if expected and not _TYPE_CHECKS[expected](value):
        errors.append("%s: expected %s, got %r" % (path, _TYPE_NAMES[expected], value))
        return

    choices = spec.get("choices")
    if choices is not None and value not in choices:
        errors.append("%s: must be one of %r, got %r" % (path, choices, value))

    low, high = spec.get("min"), spec.get("max")
    if low is not None and isinstance(value, (int, float)) and value < low:
        errors.append("%s: must be >= %s, got %r" % (path, low, value))
    if high is not None and isinstance(value, (int, float)) and value > high:
        errors.append("%s: must be <= %s, got %r" % (path, high, value))

    item_type = spec.get("item_type")
    if item_type and isinstance(value, list):
        bad = [item for item in value if not _TYPE_CHECKS[item_type](item)]
        if bad:
            errors.append("%s: every item must be %s, got %r"
                          % (path, _TYPE_NAMES[item_type], bad[:3]))

    for field, sub in (spec.get("fields") or {}).items():
        if isinstance(value, dict) and field in value:
            _check_value("%s.%s" % (path, field), value[field], sub, errors)


def validate(config):
    """Return a list of human-readable problems; empty means valid."""
    errors = []
    if not isinstance(config, dict):
        return ["top level: expected a mapping, got %r" % (config,)]

    for key, value in config.items():
        spec = SCHEMA.get(key)
        if spec is None:
            continue  # unknown keys are tolerated on purpose
        _check_value(key, value, spec, errors)
    return errors


def validate_or_raise(config):
    """Validate and raise :class:`ConfigError` listing every problem found."""
    errors = validate(config)
    if errors:
        raise ConfigError(errors)
    return config


def unknown_keys(config):
    """Top-level keys this version does not recognise (informational)."""
    return sorted(k for k in config if k not in SCHEMA)
