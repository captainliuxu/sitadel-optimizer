"""Config validation: catch bad values with a path, accept partial configs."""
import pytest

from sitadel.config.validators import ConfigError, unknown_keys, validate, validate_or_raise


def test_valid_partial_config_passes():
    # A config file only needs the keys it wants to override.
    errors = validate({"risk": 1, "attack_plugins": ["vulns"]})
    if errors:
        raise AssertionError("partial config must be accepted: %r" % errors)


def test_wrong_type_is_reported_with_its_path():
    errors = validate({"crawler": {"concurrency": "abc"}})
    if not errors or "crawler.concurrency" not in errors[0]:
        raise AssertionError("error must name the offending key: %r" % errors)


def test_out_of_range_values_are_reported():
    errors = validate({"risk": 5, "crawler": {"max_depth": -1}})
    joined = " ".join(errors)
    if "risk" not in joined or "max_depth" not in joined:
        raise AssertionError("both range problems must be listed")


def test_booleans_are_not_accepted_as_integers():
    # ``True`` is an int in Python; a risk level of True is a mistake.
    errors = validate({"risk": True})
    if not errors:
        raise AssertionError("bool must not silently pass as an int")


def test_all_problems_are_reported_at_once():
    errors = validate({"risk": 9, "crawler": {"concurrency": 0, "timeout": "x"}})
    if len(errors) < 3:
        raise AssertionError("every problem must be reported in one pass: %r" % errors)


def test_unknown_keys_are_tolerated_but_listed():
    config = {"risk": 1, "my_custom_section": {"a": 1}}
    if validate(config):
        raise AssertionError("unknown keys must not fail validation")
    if unknown_keys(config) != ["my_custom_section"]:
        raise AssertionError("unknown keys must still be surfaced")


def test_validate_or_raise_carries_every_error():
    with pytest.raises(ConfigError) as excinfo:
        validate_or_raise({"risk": 7})
    if not excinfo.value.errors:
        raise AssertionError("the exception must carry the error list")


def test_shipped_config_files_are_valid():
    import yaml

    for path in ("config/config.yml",
                 "tests/sitadel/config/test_attack_config.yml"):
        with open(path, encoding="utf-8") as fh:
            config = yaml.safe_load(fh) or {}
        errors = validate(config)
        if errors:
            raise AssertionError("%s must be valid: %r" % (path, errors))
