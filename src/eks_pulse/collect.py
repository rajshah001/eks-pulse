"""Read-only Kubernetes manifest, EC2 inventory, and EKS Pod Identity collectors.

This module is the sole code path in eks-pulse that may contact a live cluster.
``collect_live`` runs only read-only ``kubectl get ... -o json`` commands via
``subprocess.run`` with an explicit argument list and ``shell=False``.
"""

from __future__ import annotations

import json
import re
import subprocess
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

# Read-only kubectl commands executed by collect_live().
LIVE_COMMANDS: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("pods.json", ("kubectl", "get", "pods", "-A", "-o", "json")),
    ("nodes.json", ("kubectl", "get", "nodes", "-o", "json")),
    ("namespaces.json", ("kubectl", "get", "namespaces", "-o", "json")),
    (
        "clusterrolebindings.json",
        ("kubectl", "get", "clusterrolebindings", "-o", "json"),
    ),
)

EC2_FILENAME = "ec2_instances.json"
POD_IDENTITY_FILENAME = "pod_identity_associations.json"

_VALID_CONTEXT_RE = re.compile(r"^[A-Za-z0-9._:/@-]+$")


@dataclass(frozen=True)
class ClusterSnapshot:
    """Parsed Kubernetes manifests plus optional EC2 and EKS Pod Identity inventories."""

    pods: list[dict[str, Any]]
    nodes: list[dict[str, Any]]
    namespaces: list[dict[str, Any]]
    cluster_role_bindings: list[dict[str, Any]]
    ec2_instances: list[dict[str, Any]] | None = None
    pod_identity_associations: list[dict[str, Any]] | None = None


def _parse_k8s_list(data: Any, source: Path) -> list[dict[str, Any]]:
    """Extract Kubernetes resource items from a List object or JSON array."""
    if isinstance(data, dict):
        items = data.get("items")
        if items is None:
            raise ValueError(f"{source}: expected a JSON list or object with an 'items' key")
        if not isinstance(items, list):
            raise ValueError(f"{source}: 'items' must be a JSON array")
    elif isinstance(data, list):
        items = data
    else:
        raise ValueError(f"{source}: expected a JSON object or array")

    for idx, item in enumerate(items):
        if not isinstance(item, dict):
            raise ValueError(f"{source}: item at index {idx} must be a JSON object")
    return items


def _parse_ec2_instances(data: Any, source: Path) -> list[dict[str, Any]]:
    """Extract EC2 instance dicts from aws ec2 describe-instances JSON output."""
    if isinstance(data, list):
        instances = data
    elif isinstance(data, dict):
        if "Reservations" in data:
            reservations = data["Reservations"]
            if not isinstance(reservations, list):
                raise ValueError(f"{source}: 'Reservations' must be a JSON array")
            instances = []
            for res_idx, reservation in enumerate(reservations):
                if not isinstance(reservation, dict):
                    raise ValueError(f"{source}: reservation {res_idx} must be a JSON object")
                res_instances = reservation.get("Instances", [])
                if not isinstance(res_instances, list):
                    raise ValueError(
                        f"{source}: reservation {res_idx} 'Instances' must be a JSON array"
                    )
                instances.extend(res_instances)
        elif "Instances" in data:
            raw_instances = data["Instances"]
            if not isinstance(raw_instances, list):
                raise ValueError(f"{source}: 'Instances' must be a JSON array")
            instances = raw_instances
        else:
            raise ValueError(
                f"{source}: expected AWS describe-instances JSON with 'Reservations' or 'Instances'"
            )
    else:
        raise ValueError(f"{source}: expected a JSON object or array")

    for idx, inst in enumerate(instances):
        if not isinstance(inst, dict):
            raise ValueError(f"{source}: EC2 instance at index {idx} must be a JSON object")
    return instances


def _is_list_of(value: Any, item_type: type) -> bool:
    """Return True when ``value`` is a list whose items are all ``item_type`` instances."""
    return isinstance(value, list) and all(isinstance(item, item_type) for item in value)


# Optional IAM detail fields and the JSON shape each must have when present.
_POD_IDENTITY_IAM_FIELD_RULES: tuple[tuple[str, str, Callable[[Any], bool]], ...] = (
    ("assumeRolePolicyDocument", "a JSON object", lambda value: isinstance(value, dict)),
    ("attachedPolicyArns", "a JSON array of strings", lambda value: _is_list_of(value, str)),
    ("inlinePolicyStatements", "a JSON array of objects", lambda value: _is_list_of(value, dict)),
)


def _parse_pod_identity_associations(data: Any, source: Path) -> list[dict[str, Any]]:
    """Extract EKS Pod Identity association dicts from a saved snapshot file."""
    if isinstance(data, list):
        associations = data
    elif isinstance(data, dict) and isinstance(data.get("associations"), list):
        associations = data["associations"]
    else:
        raise ValueError(
            f"{source}: expected a JSON array or an object with an 'associations' array"
        )

    for idx, association in enumerate(associations):
        if not isinstance(association, dict):
            raise ValueError(
                f"{source}: pod identity association at index {idx} must be a JSON object"
            )
        for field, expected, is_valid in _POD_IDENTITY_IAM_FIELD_RULES:
            value = association.get(field)
            if value is not None and not is_valid(value):
                raise ValueError(
                    f"{source}: pod identity association {idx} '{field}' must be {expected}"
                )
    return associations


def _load_json_file(file_path: Path) -> Any:
    """Read and decode a UTF-8 JSON file with contextual error reporting."""
    try:
        raw = file_path.read_text(encoding="utf-8")
    except OSError as exc:
        raise FileNotFoundError(f"Unable to read {file_path}: {exc}") from exc

    try:
        return json.loads(raw)
    except json.JSONDecodeError as exc:
        raise ValueError(f"Invalid JSON in {file_path}: {exc}") from exc


def collect_dir(path: str | Path) -> ClusterSnapshot:
    """Load saved Kubernetes manifests (and optional EC2 and Pod Identity JSON) from a directory."""
    directory = Path(path)
    if not directory.exists():
        raise FileNotFoundError(f"Input directory does not exist: {directory}")
    if not directory.is_dir():
        raise NotADirectoryError(f"Input path is not a directory: {directory}")

    manifests: dict[str, list[dict[str, Any]]] = {}
    for filename, _ in LIVE_COMMANDS:
        file_path = directory / filename
        if not file_path.is_file():
            raise FileNotFoundError(f"Missing required manifest file: {file_path}")
        data = _load_json_file(file_path)
        manifests[filename] = _parse_k8s_list(data, file_path)

    ec2_path = directory / EC2_FILENAME
    ec2_instances: list[dict[str, Any]] | None = None
    if ec2_path.is_file():
        ec2_data = _load_json_file(ec2_path)
        ec2_instances = _parse_ec2_instances(ec2_data, ec2_path)

    pod_identity_path = directory / POD_IDENTITY_FILENAME
    pod_identity_associations: list[dict[str, Any]] | None = None
    if pod_identity_path.is_file():
        pod_identity_associations = _parse_pod_identity_associations(
            _load_json_file(pod_identity_path), pod_identity_path
        )

    return ClusterSnapshot(
        pods=manifests["pods.json"],
        nodes=manifests["nodes.json"],
        namespaces=manifests["namespaces.json"],
        cluster_role_bindings=manifests["clusterrolebindings.json"],
        ec2_instances=ec2_instances,
        pod_identity_associations=pod_identity_associations,
    )


def _validate_context(context: str) -> str:
    """Validate an optional kubeconfig context name before passing to kubectl."""
    if not context or context.startswith("-") or not _VALID_CONTEXT_RE.fullmatch(context):
        raise ValueError(
            "Invalid kubectl context name: must be non-empty, not start with '-', "
            "and contain only alphanumeric or . _ : / @ - characters."
        )
    return context


def collect_live(
    output_dir: str | Path,
    *,
    context: str | None = None,
    timeout: int = 60,
) -> ClusterSnapshot:
    """Run read-only kubectl get commands, save raw JSON files, and load the snapshot.

    Never creates, patches, applies, or deletes any Kubernetes resource.
    """
    if context is not None:
        _validate_context(context)

    destination = Path(output_dir)
    destination.mkdir(parents=True, exist_ok=True)

    for filename, base_argv in LIVE_COMMANDS:
        argv = list(base_argv)
        if context is not None:
            argv.extend(["--context", context])

        try:
            completed = subprocess.run(
                argv,
                capture_output=True,
                text=True,
                check=True,
                shell=False,
                timeout=timeout,
            )
        except FileNotFoundError as exc:
            raise RuntimeError("kubectl executable not found on PATH") from exc
        except subprocess.CalledProcessError as exc:
            stderr = (exc.stderr or "").strip()
            raise RuntimeError(
                f"Command {' '.join(argv)} failed (exit {exc.returncode}): {stderr}"
            ) from exc
        except subprocess.TimeoutExpired as exc:
            raise RuntimeError(f"Command {' '.join(argv)} timed out after {timeout}s") from exc

        try:
            json.loads(completed.stdout)
        except json.JSONDecodeError as exc:
            raise ValueError(f"Command {' '.join(argv)} did not return valid JSON: {exc}") from exc

        (destination / filename).write_text(completed.stdout, encoding="utf-8")

    return collect_dir(destination)
