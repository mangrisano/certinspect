"""Loading and validating the --config TOML file.

A config file supplies default option values that an explicit command-line
flag still overrides. Its keys, types, choices and mutually exclusive groups
are checked against the live parser so typos or invalid values are caught
rather than silently ignored or crashing at runtime.
"""

import argparse
import math
import tomllib
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from certinspect.fetch import STARTTLS_PORTS

# Default location for --config, checked only when the flag is not given.
DEFAULT_CONFIG_PATH = Path.home() / ".config" / "certinspect" / "config.toml"


# Mutually exclusive pairs enforced in _validate_args rather than argparse.
_EXTRA_EXCLUSIVE_GROUPS: tuple[tuple[str, ...], ...] = (("proxy", "no_proxy"),)


def exclusive_groups(parser: argparse.ArgumentParser) -> list[tuple[str, ...]]:
    """Return mutually exclusive destination groups derived from ``parser``."""
    groups: list[tuple[str, ...]] = []
    for group in parser._mutually_exclusive_groups:
        dests = tuple(dict.fromkeys(action.dest for action in group._group_actions))
        if len(dests) > 1:
            groups.append(dests)
    groups.extend(_EXTRA_EXCLUSIVE_GROUPS)
    return groups


def _validate_value(
    path: str, key: str, value: object, action: argparse.Action
) -> None:
    """Validate that ``value`` matches the expected type and choices of ``action``."""
    if isinstance(action, (argparse._StoreTrueAction, argparse._StoreFalseAction)):
        if not isinstance(value, bool):
            raise ValueError(
                f"config file {path} sets {key!r} to {type(value).__name__}, "
                "expected bool"
            )
        return

    if isinstance(action, argparse._AppendAction):
        if not isinstance(value, list) or not all(
            isinstance(item, str) for item in value
        ):
            raise ValueError(
                f"config file {path} sets {key!r} to invalid value, "
                "expected list of strings"
            )
        return

    if action.type is int:
        if isinstance(value, bool) or not isinstance(value, int):
            raise ValueError(
                f"config file {path} sets {key!r} to {type(value).__name__}, "
                "expected int"
            )
    elif action.type is float:
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            raise ValueError(
                f"config file {path} sets {key!r} to {type(value).__name__}, "
                "expected number"
            )
    elif action.type is None:
        if not isinstance(value, str):
            raise ValueError(
                f"config file {path} sets {key!r} to {type(value).__name__}, "
                "expected string"
            )

    if action.choices is not None and value not in action.choices:
        allowed = ", ".join(repr(c) for c in action.choices)
        raise ValueError(
            f"config file {path} sets invalid value for {key!r}: {value!r} "
            f"(choose from {allowed})"
        )


def load_config(path: str, parser: argparse.ArgumentParser) -> dict:
    """Load a --config TOML file and return it as a dest -> value mapping.

    Every key must be a known argparse destination (checked against ``parser``
    so a typo is caught instead of silently ignored), every value must match
    its option's type and choices, and no key may collide with another inside
    the same mutually exclusive group. Raises ValueError on any I/O, parse or
    validation failure; the caller turns that into a normal ``parser.error``.
    """
    try:
        with open(path, "rb") as f:
            data = tomllib.load(f)
    except OSError as err:
        raise ValueError(f"could not read config file {path}: {err}") from err
    except tomllib.TOMLDecodeError as err:
        raise ValueError(f"could not parse config file {path}: {err}") from err
    if not isinstance(data, dict):
        raise ValueError(f"config file {path} must be a table of key = value pairs")

    # `_actions` is argparse's own private registry of every added argument;
    # there is no public way to enumerate destinations.
    actions_by_dest = {
        action.dest: action
        for action in parser._actions
        if action.dest
        not in ("help", "version", "target", "config", "print_completion")
    }
    unknown = sorted(set(data) - set(actions_by_dest))
    if unknown:
        raise ValueError(
            f"config file {path} sets unknown option(s): {', '.join(unknown)}"
        )
    for key, value in data.items():
        _validate_value(path, key, value, actions_by_dest[key])
    for group in exclusive_groups(parser):
        present = [name for name in group if name in data]
        if len(present) > 1:
            raise ValueError(
                f"config file {path} sets mutually exclusive options: "
                f"{', '.join(present)}"
            )
    return data


_INVENTORY_STR_KEYS = frozenset(
    {
        "starttls",
        "servername",
        "cafile",
        "capath",
        "pin",
        "client_cert",
        "client_key",
        "proxy",
        "min_tls_version",
    }
)
_INVENTORY_BOOL_KEYS = frozenset(
    {
        "verify",
        "no_proxy",
        "ipv4",
        "ipv6",
        "fail_weak",
        "require_sct",
        "require_must_staple",
        "require_revocation_check",
        "check_legacy_tls",
        "cab_forum",
    }
)
_INVENTORY_INT_KEYS = frozenset(
    {"days", "critical_days", "retries", "min_key_size", "not_after_max"}
)
_INVENTORY_FLOAT_KEYS = frozenset({"timeout", "connect_timeout", "read_timeout"})
_INVENTORY_LIST_KEYS = frozenset({"expect_san", "crl_file"})
_INVENTORY_ALLOWED_KEYS = (
    {"target", "label", "port", "alpn"}
    | _INVENTORY_STR_KEYS
    | _INVENTORY_BOOL_KEYS
    | _INVENTORY_INT_KEYS
    | _INVENTORY_FLOAT_KEYS
    | _INVENTORY_LIST_KEYS
)
_TLS_VERSIONS = frozenset({"TLSv1", "TLSv1.1", "TLSv1.2", "TLSv1.3"})


@dataclass(frozen=True)
class InventoryTarget:
    """One host target entry from a ``--inventory`` TOML file."""

    target: str
    port: int | None = None
    label: str | None = None
    overrides: dict[str, Any] = None  # type: ignore[assignment]

    def __post_init__(self) -> None:
        if self.overrides is None:
            object.__setattr__(self, "overrides", {})


def load_inventory(path: str) -> list[InventoryTarget]:
    """Read and validate a ``--inventory`` TOML file (``[[targets]]`` entries)."""
    try:
        with open(path, "rb") as f:
            data = tomllib.load(f)
    except OSError as err:
        raise ValueError(f"could not read inventory file {path}: {err}") from err
    except tomllib.TOMLDecodeError as err:
        raise ValueError(f"could not parse inventory file {path}: {err}") from err

    raw_targets = data.get("targets") if isinstance(data, dict) else None
    if not isinstance(raw_targets, list):
        raise ValueError(
            f"inventory file {path} must define a [[targets]] array of tables"
        )

    entries: list[InventoryTarget] = []
    for idx, item in enumerate(raw_targets):
        ctx = f"inventory {path} targets[{idx}]"
        if not isinstance(item, dict):
            raise ValueError(f"{ctx} must be a table")
        unknown = sorted(set(item) - _INVENTORY_ALLOWED_KEYS)
        if unknown:
            raise ValueError(f"{ctx} sets unknown key(s): {', '.join(unknown)}")
        target = item.get("target")
        if not isinstance(target, str) or not target.strip():
            raise ValueError(f"{ctx} must set a non-empty 'target' string")
        label = item.get("label")
        if label is not None and (not isinstance(label, str) or not label.strip()):
            raise ValueError(f"{ctx} 'label' must be a non-empty string")
        port = item.get("port")
        if port is not None:
            if (
                isinstance(port, bool)
                or not isinstance(port, int)
                or not (1 <= port <= 65535)
            ):
                raise ValueError(f"{ctx} 'port' must be an integer between 1 and 65535")

        overrides: dict[str, Any] = {}
        for key, value in item.items():
            if key in ("target", "label", "port"):
                continue
            if key == "alpn":
                if isinstance(value, str):
                    parts = [p.strip() for p in value.split(",")]
                elif isinstance(value, list) and all(isinstance(p, str) for p in value):
                    parts = [p.strip() for p in value]
                else:
                    raise ValueError(
                        f"{ctx} 'alpn' must be a string or list of strings"
                    )
                if not parts or any(not p for p in parts):
                    raise ValueError(
                        f"{ctx} 'alpn' must contain non-empty protocol names"
                    )
                overrides["alpn"] = tuple(parts)
                continue
            if key in _INVENTORY_STR_KEYS:
                if not isinstance(value, str):
                    raise ValueError(f"{ctx} {key!r} must be a string")
                if key == "starttls" and value not in STARTTLS_PORTS:
                    raise ValueError(
                        f"{ctx} 'starttls' must be one of: {', '.join(STARTTLS_PORTS)}"
                    )
                if key == "min_tls_version" and value not in _TLS_VERSIONS:
                    raise ValueError(
                        f"{ctx} 'min_tls_version' must be one of: "
                        f"{', '.join(sorted(_TLS_VERSIONS))}"
                    )
                overrides[key] = value
            elif key in _INVENTORY_BOOL_KEYS:
                if not isinstance(value, bool):
                    raise ValueError(f"{ctx} {key!r} must be a bool")
                overrides[key] = value
            elif key in _INVENTORY_INT_KEYS:
                if isinstance(value, bool) or not isinstance(value, int):
                    raise ValueError(f"{ctx} {key!r} must be an integer")
                overrides[key] = value
            elif key in _INVENTORY_FLOAT_KEYS:
                if (
                    isinstance(value, bool)
                    or not isinstance(value, (int, float))
                    or not math.isfinite(value)
                    or value <= 0
                ):
                    raise ValueError(f"{ctx} {key!r} must be a positive finite number")
                overrides[key] = float(value)
            elif key in _INVENTORY_LIST_KEYS:
                if not isinstance(value, list) or not all(
                    isinstance(x, str) for x in value
                ):
                    raise ValueError(f"{ctx} {key!r} must be a list of strings")
                overrides[key] = list(value)

        entries.append(
            InventoryTarget(
                target=target.strip(),
                port=port,
                label=label.strip() if isinstance(label, str) else None,
                overrides=overrides,
            )
        )
    return entries
