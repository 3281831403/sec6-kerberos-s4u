"""Kerberos S4U2Self and S4U2Proxy delegation ticket validation.

A service that wants to act on behalf of a user first obtains an S4U2Self
ticket for that user, then asks the KDC for an S4U2Proxy ticket to a back-end
service. Both tickets must be constrained: the impersonated identity has to
match the PAC, the delegation flags have to be present and the back-end
service has to be on the configured allow-list.

Rejection reasons, in priority order: malformed, service, realm,
not-yet-valid, expired, forwardable, forwarded, transited, pac, evidence,
proxy, target. On success the impersonated user's principal name is returned.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence


def _fail(reason):
    return {"ok": False, "reason": reason, "principal": None}


def parse_principal(value):
    """Parse a Kerberos principal of the form name@REALM.

    The principal must contain exactly one ``@`` with non-empty name and
    realm segments, and the realm must be written in canonical upper case;
    a lower- or mixed-case realm is rejected.
    """
    if not isinstance(value, str) or not value:
        raise ValueError("principal must be a non-empty string")
    if value.count("@") != 1:
        raise ValueError("principal must contain exactly one realm separator")
    name, realm = value.split("@")
    if not name or not realm:
        raise ValueError("principal name and realm must be non-empty")
    if realm != realm.upper():
        raise ValueError("principal realm must be canonical upper case")
    return {"name": name, "realm": realm, "text": value}


def _check_window(ticket, now):
    """Return not-yet-valid/expired when ``now`` is outside the validity window."""
    start = ticket.get("start_time")
    end = ticket.get("end_time")
    if (
        isinstance(start, bool)
        or isinstance(end, bool)
        or not isinstance(start, int)
        or not isinstance(end, int)
    ):
        raise ValueError("ticket must carry integer validity bounds")
    if now < start:
        return "not-yet-valid"
    if now >= end:
        return "expired"
    return None


def _flags(ticket):
    flags = ticket.get("flags")
    if not isinstance(flags, (list, tuple, set)) or any(
        not isinstance(item, str) for item in flags
    ):
        raise ValueError("ticket flags must be a sequence of strings")
    return set(flags)


def _transited(ticket):
    transited = ticket.get("transited")
    if not isinstance(transited, (list, tuple)):
        raise ValueError("ticket transited field must be a sequence")
    return list(transited)


def _policy_inputs(policy):
    now = policy.get("now")
    if isinstance(now, bool) or not isinstance(now, int):
        raise ValueError("policy must carry an integer now")
    realm = policy.get("realm")
    if not isinstance(realm, str) or not realm:
        raise ValueError("policy must carry a realm")
    service = parse_principal(policy.get("service_principal"))
    return now, realm, service


def validate_s4u2self(ticket, policy):
    """Validate an S4U2Self ticket for the impersonated user."""
    if not isinstance(ticket, Mapping) or not isinstance(policy, Mapping):
        raise ValueError("ticket and policy must be mappings")
    now, realm, service_policy = _policy_inputs(policy)
    try:
        service = parse_principal(ticket.get("service"))
        client = parse_principal(ticket.get("client"))
    except ValueError:
        return _fail("malformed")

    # Service principal must match the policy character-for-character: no
    # prefix matching and no path-extension tolerance.
    if service["text"] != service_policy["text"]:
        return _fail("service")

    # The impersonated user's realm must equal the policy realm exactly.
    if client["realm"] != realm:
        return _fail("realm")

    reason = _check_window(ticket, now)
    if reason is not None:
        return _fail(reason)

    flags = _flags(ticket)
    if "forwardable" not in flags:
        return _fail("forwardable")
    if "forwarded" in flags:
        return _fail("forwarded")

    # S4U2Self tickets must not have crossed any realms.
    if _transited(ticket):
        return _fail("transited")

    # A PAC is mandatory and its logon name must be the exact impersonated
    # principal; any mismatch is an identity mismatch.
    pac = ticket.get("pac")
    if not isinstance(pac, Mapping):
        return _fail("pac")
    try:
        logon = parse_principal(pac.get("logon_name"))
    except ValueError:
        return _fail("pac")
    if logon["text"] != client["text"]:
        return _fail("pac")

    return {"ok": True, "reason": None, "principal": client["text"]}


def validate_s4u2proxy(proxy, evidence, policy):
    """Validate an S4U2Proxy ticket and the S4U2Self evidence behind it."""
    if not isinstance(proxy, Mapping) or not isinstance(evidence, Mapping):
        raise ValueError("proxy and evidence must be mappings")
    if not isinstance(policy, Mapping):
        raise ValueError("policy must be a mapping")
    now, _realm, _service = _policy_inputs(policy)
    targets = policy.get("allowed_targets")
    if not isinstance(targets, Sequence) or isinstance(targets, (str, bytes)):
        raise ValueError("policy must carry allowed targets")

    # The evidence ticket must pass the same S4U2Self checks first.
    evidence_state = validate_s4u2self(evidence, policy)
    if not evidence_state["ok"]:
        return _fail("evidence")

    try:
        proxy_client = parse_principal(proxy.get("client"))
        proxy_service = parse_principal(proxy.get("service"))
    except ValueError:
        return _fail("malformed")

    # The proxy ticket must impersonate the same user the evidence does.
    if proxy_client["text"] != evidence_state["principal"]:
        return _fail("proxy")

    # The back-end service must be on the allow-list exactly: prefix
    # matching would widen constrained delegation to arbitrary services.
    if proxy_service["text"] not in targets:
        return _fail("target")

    reason = _check_window(proxy, now)
    if reason is not None:
        return _fail(reason)

    flags = _flags(proxy)
    if "forwardable" not in flags:
        return _fail("forwardable")
    if "forwarded" in flags:
        return _fail("forwarded")

    return {"ok": True, "reason": None, "principal": proxy_client["text"]}
