"""Public smoke tests for S4U delegation ticket validation."""

from __future__ import annotations

import pytest

from kerbs4u import parse_principal, validate_s4u2proxy, validate_s4u2self

REALM = "REALM"
SERVICE = "HTTP/app@REALM"
TARGET = "HTTP/svc@REALM"
USER = "alice@REALM"


def policy(**overrides):
    value = {
        "now": 1000,
        "realm": REALM,
        "service_principal": SERVICE,
        "allowed_targets": [TARGET],
    }
    value.update(overrides)
    return value


def ticket(**overrides):
    value = {
        "service": SERVICE,
        "client": USER,
        "start_time": 900,
        "end_time": 1100,
        "flags": ["forwardable"],
        "transited": [],
        "pac": {"logon_name": USER, "groups": ["users"]},
    }
    value.update(overrides)
    return value


def proxy(**overrides):
    value = {
        "service": TARGET,
        "client": USER,
        "start_time": 900,
        "end_time": 1100,
        "flags": ["forwardable"],
    }
    value.update(overrides)
    return value


def test_realm_must_be_canonical_uppercase():
    with pytest.raises(ValueError):
        parse_principal("alice@realm")


def test_service_principal_is_matched_exactly():
    result = validate_s4u2self(ticket(service=SERVICE + "/X"), policy())

    assert result["ok"] is False
    assert result["reason"] == "service"


def test_start_time_boundary_is_inclusive():
    result = validate_s4u2self(ticket(start_time=1001), policy())

    assert result["ok"] is False
    assert result["reason"] == "not-yet-valid"


def test_forwardable_flag_is_required():
    result = validate_s4u2self(ticket(flags=[]), policy())

    assert result["ok"] is False
    assert result["reason"] == "forwardable"


def test_proxy_target_must_be_on_the_allow_list():
    result = validate_s4u2proxy(
        proxy(service=TARGET + ".EVIL"), ticket(), policy()
    )

    assert result["ok"] is False
    assert result["reason"] == "target"