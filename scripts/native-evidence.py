#!/usr/bin/env python3
"""Emit closed, reviewable native evidence only after all lane checks pass."""

import json
import os
import re
import stat
import sys
from pathlib import Path

from native_source_accounting import outer_snapshot_cost
from native_logging_proof import (
    CONTRACT as LOGGING_CONTRACT, FILENAME as LOGGING_FILENAME, read_logging_proof,
)
from native_capabilities_proof import (
    CONTRACT as CAPABILITIES_PROOF_CONTRACT, FILENAME as CAPABILITIES_FILENAME, read_capabilities_proof,
)
from native_memory_proof import (
    CONTRACT as MEMORY_CONTRACT, FILENAME as MEMORY_FILENAME, read_memory_proof,
)
from native_device_mapping_proof import (
    CONTRACT as DEVICE_MAPPING_CONTRACT, REFUSAL_CONTRACT as DEVICE_MAPPING_REFUSAL_CONTRACT,
    FILENAME as DEVICE_MAPPING_FILENAME, permits_refusal as permits_device_mapping_refusal,
    read_device_mapping_proof,
)
from native_pids_proof import CONTRACT as PIDS_CONTRACT, FILENAME as PIDS_FILENAME, read_pids_proof
from native_shm_size_proof import (
    CONTRACT as SHM_SIZE_CONTRACT, FILENAME as SHM_SIZE_FILENAME,
    SCOPE as SHM_SIZE_SCOPE, read_shm_size_proof,
)
from native_supplementary_groups_proof import (
    CONTRACT as SUPPLEMENTARY_GROUPS_CONTRACT, FILENAME as SUPPLEMENTARY_GROUPS_FILENAME,
    SCOPE as SUPPLEMENTARY_GROUPS_SCOPE, read_supplementary_groups_proof,
)
from native_kernel_settings_proof import (
    CASES as KERNEL_SETTINGS_CASES, CONTRACT as KERNEL_SETTINGS_CONTRACT, FILENAME as KERNEL_SETTINGS_FILENAME,
    SCOPE as KERNEL_SETTINGS_SCOPE, read_kernel_settings_proof,
)
from native_nofile_proof import (
    CONTRACT as NOFILE_CONTRACT, FILENAME as NOFILE_FILENAME, read_nofile_proof,
)
from native_identity_proof import CASES as IDENTITY_CASES, CONTRACT as IDENTITY_CONTRACT, validate_identity_v2
from native_health_metadata_proof import CONTRACT as HEALTH_METADATA_CONTRACT, read_health_metadata_proof
from native_stop_signal_proof import (
    CONTRACT as STOP_SIGNAL_CONTRACT, FILENAME as STOP_SIGNAL_FILENAME, read_stop_signal_proof,
)
from native_lifecycle_proof import (
    CONTRACT as LIFECYCLE_CONTRACT, FILENAME as LIFECYCLE_FILENAME, read_lifecycle_proof,
)
from native_lifecycle_default_effect_proof import (
    CONTRACT as LIFECYCLE_DEFAULT_EFFECT_CONTRACT, FILENAME as LIFECYCLE_DEFAULT_EFFECT_FILENAME,
    read_lifecycle_default_effect_proof,
)
from native_hostname_proof import (
    CONTRACT as HOSTNAME_CONTRACT, FILENAME as HOSTNAME_FILENAME, read_resolver_source_shapes,
)
from native_command_clear_proof import (
    CONTRACT as COMMAND_CLEAR_CONTRACT, FILENAME as COMMAND_CLEAR_FILENAME,
    read_command_clear_inherited_cmd_proof, read_command_clear_proof,
)
from native_command_clear_projection import (
    HEALTH_DISABLED_PROJECTION_CONTRACT, PROJECTION_CONTRACT as COMMAND_CLEAR_PROJECTION_CONTRACT,
    validate_command_clear_projection,
)
from native_runtime_filesystem_proof import (
    CONTRACT as RUNTIME_FILESYSTEM_CONTRACT, FILENAME as RUNTIME_FILESYSTEM_FILENAME,
    read_runtime_filesystem_proof,
)
from native_tmpfs_effect_proof import (
    CONTRACT as TMPFS_EFFECT_CONTRACT, COVERAGE as TMPFS_EFFECT_COVERAGE,
    FILENAME as TMPFS_EFFECT_FILENAME,
    read_proof as read_tmpfs_effect_proof, validate as validate_tmpfs_effect_proof,
)
from native_health_start_interval_boundary_proof import (
    CONTRACT as HEALTH_START_INTERVAL_BOUNDARY_CONTRACT,
    FILENAME as HEALTH_START_INTERVAL_BOUNDARY_FILENAME,
    read_health_start_interval_boundary_proof,
)
from native_network_attachment_proof import CONTRACT as NETWORK_ATTACHMENT_CONTRACT, read_network_attachment_proof
from native_network_rich_proof import FILENAME as NETWORK_RICH_FILENAME, read_rich_bridge
from native_bind_relabel_proof import CONTRACT as BIND_RELABEL_CONTRACT, read_bind_relabel_proof
from native_external_network_proof import (
    CONTRACT as EXTERNAL_NETWORK_CONTRACT, FILENAME as EXTERNAL_NETWORK_FILENAME,
    read_external_network_proof,
)


# ADR 0062's public outcome is independent of the private proof version.
CAPABILITIES_RAW_CONTRACT = "named-capabilities-v1"

CAPABILITIES = (
    "StandaloneContainer", "NamedVolume", "BridgeNetwork", "PortPublish",
    "BindMount", "EnvironmentAssignment", "Command", "Entrypoint",
    "Healthcheck", "RestartPolicy",
)
LIFECYCLE_SOURCE_SHAPES = {
    "StopTimeout": ("StopTimeoutZero", "StopTimeoutPositive"),
    "ContainerInit": ("ContainerInitTrue", "ContainerInitFalse"),
    "ReadOnlyRootfs": ("ReadOnlyRootfsTrue", "ReadOnlyRootfsFalse"),
    "TmpfsMount": ("TmpfsMountReadWrite", "TmpfsMountReadOnly", "TmpfsMountOptions"),
}
HEALTH_INTERVAL_SOURCE_SHAPES = ("HealthStartIntervalZero", "HealthStartIntervalPositive")
LIFECYCLE_PROJECTION_CONTRACT = "lifecycle-native-source-v1"
LIFECYCLE_SOURCE_STATUS = {"admission": "raw_source_only", "catalogue_admission": "unadmitted"}
SHM_SIZE_SUPPLEMENTARY_GROUPS_PROJECTION_CONTRACT = "shm-size-supplementary-groups-native-source-v2"
REQUIRED_SHAPES = {
    "StandaloneContainer": ("StandaloneCreate",),
    "NamedVolume": ("NamedVolumeCreate", "NamedVolumeMountReadWrite", "NamedVolumeMountReadOnly"),
    "BridgeNetwork": ("BridgeNetworkCreate", "BridgeNetworkAttach"),
    "PortPublish": ("FixedTcpPort", "FixedUdpPort"),
    "BindMount": ("BindMountReadWrite", "BindMountReadOnly"),
    "EnvironmentAssignment": ("EnvironmentValue", "EnvironmentEmptyValue"),
    "Command": ("ExecCommand",),
    "Entrypoint": ("ExecEntrypoint",),
    "Healthcheck": ("ExecHealthcheck",),
    "RestartPolicy": ("RestartNo", "RestartAlways", "RestartUnlessStopped",
                      "RestartOnFailureUnlimited", "RestartOnFailureLimited"),
}
OUTER_IMAGE_NAMES = {
    "debian11-rootful": ("docker-debian-11-rootful",),
    "debian11-rootless": ("docker-debian-11-conformance-rootless", "docker-debian-11-rootless"),
    "upstream-rootful": ("docker-29-rootful",),
    "upstream-rootless": ("docker-29-8-1-conformance-rootless", "docker-29-rootless"),
}
SOURCE_PROBES = (
    "DiscoveryMetadata", "ExactContainerId", "ExactContainerName",
    "LiteralNamePrefix", "ExactLabel", "ExplicitAllContainers",
    "ExactNetworkRoot", "ExactVolumeRoot", "UnrelatedInspectExcluded",
    "IdentityFieldsOracle", "PortBindingsOracle",
    "MultipleHostIpBindingsOracle", "MountEnvironmentOracle",
    "HealthRestartOracle", "SelectedFieldOrigins",
    "DaemonResourceSupportOracle",
    "NetworkActiveMembership", "NetworkStoppedMembershipBoundary",
    "ContainerInspectIdOracle",
)
NETWORK_PROBES = (
    "ExternalNetworkReference", "InternalBridgeNetworkCreate",
    "Ipv6BridgeNetworkCreate", "NetworkIpamV4", "NetworkIpamV6",
    "NetworkIpamGateway", "NetworkIpamRange", "NetworkIpamAuxiliary",
    "NetworkIpamDefaultDriver", "NetworkBridgeMtu", "NetworkBridgeIcc",
    "NetworkBridgeMasquerade", "NetworkBridgeHostBindingIp",
    "NetworkCreateLabels", "NetworkPrimaryAliases", "NetworkSecondaryAliases",
    "NetworkStaticIpv4", "NetworkStaticIpv6", "NetworkSecondaryConnect",
    "NetworkBridgeIccDisabled", "NetworkBridgeMasqueradeEnabled",
    "NetworkCreateLabelsValueDomain",
)
INTERNAL_PROOF = {"InternalBridgeNetworkCreate": "passed"}
VOLUME_PROBES = (
    "ExistingVolumePrerequisite", "ExistingVolumeTargetIdentity",
    "ExistingVolumeReadOnlyData", "ExistingVolumeReadWriteData",
    "ExistingVolumePersistence", "MissingVolumePrecheck",
)
VOLUME_LABEL_PROBES = (
    "VolumeCreateLabels", "VolumeLabelInspect",
    "VolumeLabelPersistence", "VolumeLabelOwnershipCleanup",
)
IDENTITY_PROBES = (
    "ContainerUser", "ContainerWorkdir", "ContainerNumericUidGid",
    "ContainerProcessWorkingDirectory", "ContainerIdentityOwnershipCleanup",
)
PORT_SHAPES = (
    "FixedIpv4HostPort", "EphemeralIpv4HostPort", "FixedIpv6HostPort",
    "EphemeralIpv6HostPort", "MultipleFixedPortBindings",
    "MultipleEphemeralPortBindings", "ExposedOnlyPort", "EphemeralHostPort",
)
IPV6_PORT_SHAPES = frozenset(("FixedIpv6HostPort", "EphemeralIpv6HostPort"))
PORT_NEGATIVE_REASONS = frozenset((
    "nested_default_bridge_ipv6_unavailable",
    "nested_default_bridge_ipv6_runtime_binding_absent",
))
PORT_CAPABILITY_SHAPES = {
    "PortHostIpv4": ("FixedIpv4HostPort", "EphemeralIpv4HostPort"),
    "PortHostIpv6": ("FixedIpv6HostPort", "EphemeralIpv6HostPort"),
    "PortMultipleBindings": ("MultipleFixedPortBindings", "MultipleEphemeralPortBindings"),
    "PortExposeOnly": ("ExposedOnlyPort",),
    "PortEphemeral": ("EphemeralHostPort",),
}


def identity_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate identity proof key")
        result[key] = value
    return result


def read_identity_proof(path: Path, lane: str, mode: str, api: str,
                        candidate: str, run_id: str) -> tuple[list[str], bool]:
    # Trusted harness provenance, not an attestation against a privileged writer.
    descriptor = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
    with os.fdopen(descriptor, "rb") as source:
        before = os.fstat(source.fileno())
        if (not stat.S_ISREG(before.st_mode) or not 0 < before.st_size <= 16384
                or before.st_uid != os.geteuid() or before.st_mode & 0o077
                or before.st_nlink != 1):
            raise ValueError("invalid private identity proof")
        payload = source.read(16385)
        after = os.fstat(source.fileno())
    if (len(payload) != before.st_size
            or (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns,
                before.st_ctime_ns, before.st_mode, before.st_uid, before.st_nlink)
            != (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns,
                after.st_ctime_ns, after.st_mode, after.st_uid, after.st_nlink)):
        raise ValueError("identity proof changed")
    proof = json.loads(payload, object_pairs_hook=identity_object)
    if isinstance(proof, dict) and type(proof.get("schema_version")) is int and proof["schema_version"] == 2:
        if stat.S_IMODE(before.st_mode) != 0o600:
            raise ValueError("invalid v2 identity proof mode")
        validate_identity_v2(proof, lane, mode, api, candidate, run_id, IDENTITY_PROBES)
        return list(IDENTITY_PROBES), True
    if (not isinstance(proof, dict) or set(proof) != {
            "schema_version", "candidate_sha", "lane", "mode", "rendering_api",
            "run_id", "probes", "containers"}
            or len(payload) > 4096
            or type(proof["schema_version"]) is not int or proof["schema_version"] != 1
            or proof["candidate_sha"] != candidate or proof["lane"] != lane
            or proof["mode"] != mode or proof["rendering_api"] != api
            or proof["run_id"] != run_id or proof["probes"] != list(IDENTITY_PROBES)):
        raise ValueError("identity proof binding or completion mismatch")
    containers = proof["containers"]
    checks = ("configured_user", "configured_workdir", "runtime_uid", "runtime_gid", "runtime_workdir")
    if not isinstance(containers, list) or len(containers) != 2:
        raise ValueError("incomplete identity pair")
    ids = []
    for role, record in zip(("oracle", "rendered"), containers):
        if (not isinstance(record, dict) or set(record) != {"role", "id", "name", "owner", "cleanup", *checks}
                or record["role"] != role or not isinstance(record["id"], str)
                or not re.fullmatch(r"[0-9a-f]{64}", record["id"])
                or record["name"] != f"dl-identity-{run_id}-{role}"
                or record["owner"] != run_id or record["cleanup"] != "absent"
                or any(record[check] != "passed" for check in checks)):
            raise ValueError("invalid identity ownership or check")
        ids.append(record["id"])
    if len(set(ids)) != 2:
        raise ValueError("identity containers must be distinct")
    return list(IDENTITY_PROBES), False


def read_volume_probes(path: Path) -> list[str]:
    # This is a test-owned private file. No symlinks, devices, directories or
    # unbounded reads may reach the sanitized lane manifest.
    descriptor = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
    with os.fdopen(descriptor, "rb") as source:
        metadata = os.fstat(source.fileno())
        if not stat.S_ISREG(metadata.st_mode) or not 0 < metadata.st_size <= 4096:
            raise ValueError("invalid native volume probe file")
        payload = source.read(4097)
    if len(payload) != metadata.st_size:
        raise ValueError("native volume probe file changed")
    probes = json.loads(payload)
    if (not isinstance(probes, list) or len(probes) != len(VOLUME_PROBES)
            or any(not isinstance(probe, str) for probe in probes)
            or set(probes) != set(VOLUME_PROBES)):
        raise ValueError("native volume probe set is incomplete")
    return list(VOLUME_PROBES)


def read_volume_label_probes(path: Path) -> list[str]:
    # The ignored native test owns this private file. Bound and validate it
    # before allowing any of its contents into the sanitized manifest.
    descriptor = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
    with os.fdopen(descriptor, "rb") as source:
        metadata = os.fstat(source.fileno())
        if not stat.S_ISREG(metadata.st_mode) or not 0 < metadata.st_size <= 4096:
            raise ValueError("invalid native volume label probe file")
        payload = source.read(4097)
    if len(payload) != metadata.st_size:
        raise ValueError("native volume label probe file changed")
    probes = json.loads(payload)
    if (not isinstance(probes, list) or len(probes) != len(VOLUME_LABEL_PROBES)
            or any(not isinstance(probe, str) for probe in probes)
            or set(probes) != set(VOLUME_LABEL_PROBES)):
        raise ValueError("native volume label probe set is incomplete")
    return list(VOLUME_LABEL_PROBES)


def unique_proof_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate native proof field")
        result[key] = value
    return result


def read_network_proof(path: Path) -> list[str]:
    descriptor = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
    with os.fdopen(descriptor, "rb") as source:
        metadata = os.fstat(source.fileno())
        if not stat.S_ISREG(metadata.st_mode) or not 0 < metadata.st_size <= 4096:
            raise ValueError("invalid native network proof file")
        payload = source.read(4097)
    if len(payload) != metadata.st_size:
        raise ValueError("native network proof file changed")
    proof = json.loads(payload, object_pairs_hook=unique_proof_object)
    if not isinstance(proof, dict) or set(proof) != {"probes", "internal_shape"}:
        raise ValueError("native network proof is incomplete")
    probes = proof["probes"]
    if (not isinstance(probes, list) or len(probes) != len(NETWORK_PROBES)
            or any(not isinstance(probe, str) for probe in probes)
            or set(probes) != set(NETWORK_PROBES)
            or proof["internal_shape"] != INTERNAL_PROOF):
        raise ValueError("native internal network proof is incomplete")
    return list(NETWORK_PROBES)


def read_port_proof(path: Path, capture_dir: Path, lane: str, engine: str,
                    api: str, mode: str, candidate: str, run_id: str) -> list[dict[str, str]]:
    # The proof is private harness input. Hold the capture directory and read
    # its one exact child through openat so path replacement cannot redirect it.
    capture_abs = Path(os.path.abspath(capture_dir))
    capture_real = capture_abs.resolve(strict=True)
    if capture_abs != capture_real or path.name != "port-probes.json":
        raise ValueError("invalid native port proof location")
    parent_info = os.lstat(capture_abs)
    if not stat.S_ISDIR(parent_info.st_mode) or stat.S_ISLNK(parent_info.st_mode):
        raise ValueError("invalid native port proof directory")
    ancestor_fd = os.open(capture_abs.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        directory_fd = os.open(capture_abs, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    except OSError:
        os.close(ancestor_fd)
        raise
    try:
        directory_before = os.fstat(directory_fd)
        if (not stat.S_ISDIR(directory_before.st_mode)
                or directory_before.st_uid != os.geteuid()
                or directory_before.st_mode & 0o077
                or (directory_before.st_dev, directory_before.st_ino) !=
                   (parent_info.st_dev, parent_info.st_ino)):
            raise ValueError("invalid private native port proof directory")
        ancestor_before = os.fstat(ancestor_fd)
        named_parent_before = os.stat(capture_abs.name, dir_fd=ancestor_fd,
                                      follow_symlinks=False)
        if ((directory_before.st_dev, directory_before.st_ino) !=
                (named_parent_before.st_dev, named_parent_before.st_ino)
                or not stat.S_ISDIR(named_parent_before.st_mode)):
            raise ValueError("native port capture directory changed")
        expected_path = capture_abs / "port-probes.json"
        if path != expected_path and Path(os.path.abspath(path)) != expected_path:
            raise ValueError("native port proof is not a direct capture child")
        descriptor = os.open("port-probes.json", os.O_RDONLY | os.O_NONBLOCK |
                             os.O_NOFOLLOW, dir_fd=directory_fd)
        with os.fdopen(descriptor, "rb") as source:
            before = os.fstat(source.fileno())
            if (not stat.S_ISREG(before.st_mode) or not 0 < before.st_size <= 4096
                    or before.st_uid != os.geteuid() or stat.S_IMODE(before.st_mode) != 0o600
                    or before.st_nlink != 1):
                raise ValueError("invalid private native port proof")
            payload = source.read(4097)
            source.seek(0)
            repeated_payload = source.read(4097)
            after = os.fstat(source.fileno())
        current_parent = os.fstat(directory_fd)
        current_ancestor = os.fstat(ancestor_fd)
        current_path_parent = os.lstat(capture_abs)
        current_named_parent = os.stat(capture_abs.name, dir_fd=ancestor_fd,
                                       follow_symlinks=False)
        current_leaf = os.stat("port-probes.json", dir_fd=directory_fd,
                               follow_symlinks=False)
        if ((before.st_dev, before.st_ino, before.st_mode, before.st_uid,
             before.st_nlink, before.st_size, before.st_mtime_ns, before.st_ctime_ns) !=
            (after.st_dev, after.st_ino, after.st_mode, after.st_uid,
             after.st_nlink, after.st_size, after.st_mtime_ns, after.st_ctime_ns)
                or len(payload) != before.st_size
                or repeated_payload != payload
                or (before.st_dev, before.st_ino) !=
                   (current_leaf.st_dev, current_leaf.st_ino)
                or not stat.S_ISREG(current_leaf.st_mode)
                or (before.st_dev, before.st_ino, before.st_mode, before.st_uid,
                    before.st_nlink, before.st_size, before.st_mtime_ns, before.st_ctime_ns) !=
                   (current_leaf.st_dev, current_leaf.st_ino, current_leaf.st_mode,
                    current_leaf.st_uid, current_leaf.st_nlink, current_leaf.st_size,
                    current_leaf.st_mtime_ns, current_leaf.st_ctime_ns)
                or (directory_before.st_dev, directory_before.st_ino) !=
                   (current_parent.st_dev, current_parent.st_ino)
                or (directory_before.st_dev, directory_before.st_ino,
                    directory_before.st_mode, directory_before.st_uid,
                    directory_before.st_nlink, directory_before.st_mtime_ns,
                    directory_before.st_ctime_ns) !=
                   (current_parent.st_dev, current_parent.st_ino,
                    current_parent.st_mode, current_parent.st_uid,
                    current_parent.st_nlink, current_parent.st_mtime_ns,
                    current_parent.st_ctime_ns)
                or current_parent.st_uid != os.geteuid()
                or current_parent.st_mode & 0o077
                or (directory_before.st_dev, directory_before.st_ino) !=
                   (current_named_parent.st_dev, current_named_parent.st_ino)
                or not stat.S_ISDIR(current_named_parent.st_mode)
                or (directory_before.st_dev, directory_before.st_ino) !=
                   (current_path_parent.st_dev, current_path_parent.st_ino)
                or not stat.S_ISDIR(current_path_parent.st_mode)
                or current_path_parent.st_uid != os.geteuid()
                or current_path_parent.st_mode & 0o077
                or capture_abs.resolve(strict=True) != capture_abs
                or (ancestor_before.st_dev, ancestor_before.st_ino) !=
                   (current_ancestor.st_dev, current_ancestor.st_ino)):
            raise ValueError("native port proof changed")
    finally:
        os.close(directory_fd)
        os.close(ancestor_fd)

    proof = json.loads(payload, object_pairs_hook=unique_proof_object)
    if (not isinstance(proof, dict) or set(proof) != {
            "schema_version", "kind", "candidate_sha", "lane", "engine_release",
            "rendering_api", "daemon_mode", "run_id", "cleanup", "probes"}
            or type(proof["schema_version"]) is not int or proof["schema_version"] != 1
            or proof["kind"] != "dockerlens-native-port-probes"
            or proof["candidate_sha"] != candidate or proof["lane"] != lane
            or proof["engine_release"] != engine or proof["rendering_api"] != api
            or proof["daemon_mode"] != mode or proof["run_id"] != run_id
            or proof["cleanup"] != "absent"):
        raise ValueError("native port proof binding mismatch")
    probes = proof["probes"]
    if (not isinstance(probes, dict) or set(probes) !=
            {"schema_version", "positive", "expected_negative"}
            or type(probes["schema_version"]) is not int or probes["schema_version"] != 1):
        raise ValueError("native port probe schema mismatch")
    positive = probes["positive"]
    negative = probes["expected_negative"]
    if not isinstance(positive, list) or not isinstance(negative, list):
        raise ValueError("native port outcomes are incomplete")
    positive_set = set()
    for shape in positive:
        if not isinstance(shape, str) or shape not in PORT_SHAPES or shape in positive_set:
            raise ValueError("invalid native positive port outcome")
        positive_set.add(shape)
    negative_by_shape = {}
    for outcome in negative:
        if not isinstance(outcome, dict) or set(outcome) != {"shape", "reason"}:
            raise ValueError("invalid native negative port outcome")
        shape, reason = outcome["shape"], outcome["reason"]
        if (not isinstance(shape, str) or shape not in PORT_SHAPES
                or shape in negative_by_shape or shape in positive_set
                or not isinstance(reason, str) or reason not in PORT_NEGATIVE_REASONS
                or not lane.startswith("debian11-") or shape not in IPV6_PORT_SHAPES):
            raise ValueError("unsupported native negative port outcome")
        negative_by_shape[shape] = reason
    if positive_set | set(negative_by_shape) != set(PORT_SHAPES) or \
            positive_set & set(negative_by_shape):
        raise ValueError("native port outcome coverage is incomplete")
    if positive != [shape for shape in PORT_SHAPES if shape in positive_set] or \
            [entry["shape"] for entry in negative] != [
                shape for shape in PORT_SHAPES if shape in negative_by_shape]:
        raise ValueError("native port outcomes are not canonical")
    return [
        ({"shape": shape, "outcome": "observed"} if shape in positive_set else
         {"shape": shape, "outcome": "expected_negative", "reason": negative_by_shape[shape]})
        for shape in PORT_SHAPES
    ]


def require_nonadmitting_resource_result(result, contract, *extra_fields):
    if (type(result) is not dict
            or set(result) != {"contract", "capability_admission", "catalogue_admission", *extra_fields}
            or type(result["contract"]) is not str or result["contract"] != contract
            or type(result["capability_admission"]) is not list or result["capability_admission"] != []
            or result["catalogue_admission"] is not False):
        raise ValueError("invalid private resource reader result")


def nofile_source_outcomes(result):
    require_nonadmitting_resource_result(result, NOFILE_CONTRACT, "schema_version", "unlimited_outcomes")
    if type(result["schema_version"]) is not int or result["schema_version"] != 2:
        raise ValueError("invalid private nofile schema version")
    unlimited = result["unlimited_outcomes"]
    if type(unlimited) is not dict or set(unlimited) != {"soft64_hard_unlimited", "both_unlimited"}:
        raise ValueError("invalid private nofile dispositions")
    common = ("finite_kernel_normalization", "specific_nofile_start_refusal")
    soft64 = unlimited["soft64_hard_unlimited"]
    both = unlimited["both_unlimited"]
    if (type(soft64) is not str or soft64 not in (*common, "exact_hard_unlimited_finite_soft_emfile")
            or type(both) is not str or both not in (*common, "exact_both_unlimited_bounded_success")):
        raise ValueError("invalid private nofile dispositions")
    return {
        "contract": NOFILE_CONTRACT,
        "private_schema_version": result["schema_version"],
        "soft64_hard128": "exact_finite_emfile",
        "soft128_hard128": "exact_finite_emfile",
        "soft64_hard_unlimited": soft64,
        "both_unlimited": both,
    }


def device_mapping_source(result, context):
    refused = (type(result) is dict and result.get("contract") == DEVICE_MAPPING_REFUSAL_CONTRACT
               and permits_device_mapping_refusal(context))
    contract = DEVICE_MAPPING_REFUSAL_CONTRACT if refused else DEVICE_MAPPING_CONTRACT
    require_nonadmitting_resource_result(result, contract)
    return {
        "contract": contract,
        "source_admission": "raw_source_only",
        "catalogue_admission": "unadmitted",
        "scope": "owned_dev_null_read_mapping_only",
        "outcome": ("paired_renamed_device_bind_enoent" if refused
                    else "configured_read_permission_and_held_character_fd_eof"),
    }


def emit(version_path: Path, shapes_path: Path, source_path: Path, network_path: Path, volume_path: Path, volume_label_path: Path, identity_path: Path, port_path: Path, health_metadata_path: Path, network_attachment_path: Path, bind_relabel_path: Path, capture_dir: Path, destination: Path, lane: str, image: str,
         mode: str, package: str, candidate_sha: str, run_id: str) -> None:
    if lane not in OUTER_IMAGE_NAMES or mode != lane.rsplit("-", 1)[1]:
        raise ValueError("invalid native lane or mode")
    if not re.fullmatch(r"[0-9a-f]{40}", candidate_sha):
        raise ValueError("invalid candidate SHA")
    if not re.fullmatch(r"[a-zA-Z0-9]{8}", run_id):
        raise ValueError("invalid identity run token")
    image_match = re.fullmatch(
        r"ghcr\.io/strukturpiloten/([a-z0-9-]+):v[0-9]+\.[0-9]+\.[0-9]+@sha256:[0-9a-f]{64}",
        image,
    )
    if image_match is None or image_match[1] not in OUTER_IMAGE_NAMES[lane]:
        raise ValueError("invalid native image identity")
    if lane.startswith("debian11-"):
        if package != "20.10.5+dfsg1-1+deb11u2":
            raise ValueError("invalid Debian package revision")
    elif package:
        raise ValueError("upstream image has no Debian Engine package")

    version = json.loads(version_path.read_text(encoding="utf-8"))
    engine = version.get("Version")
    maximum = version.get("ApiVersion")
    minimum = version.get("MinAPIVersion")
    expected_engines = ("20.10.5", "20.10.5+dfsg1") if lane.startswith("debian11-") else ("29.8.1",)
    if engine not in expected_engines:
        raise ValueError("unexpected Engine release")
    if not all(isinstance(value, str) and re.fullmatch(r"1\.[0-9]{1,3}", value)
               for value in (maximum, minimum)):
        raise ValueError("invalid Engine API bounds")
    selected = min(int(maximum.split(".")[1]), 49)
    if selected < 41 or int(minimum.split(".")[1]) > selected:
        raise ValueError("Engine API cannot be acquired")

    components = version.get("Components", [])
    if not isinstance(components, list):
        raise ValueError("invalid runtime components")
    runtime_components = {}
    for name in ("containerd", "runc"):
        matches = [item.get("Version") for item in components
                   if isinstance(item, dict) and item.get("Name") == name]
        if len(matches) > 1:
            raise ValueError("duplicate runtime component")
        value = matches[0] if matches else None
        if value is not None and (not isinstance(value, str) or
                                  not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.+:~_-]{0,79}", value)):
            raise ValueError("invalid runtime component version")
        runtime_components[name] = value

    if shapes_path.stat().st_size > 4096:
        raise ValueError("native shape evidence exceeds closed limit")
    shapes = json.loads(shapes_path.read_text(encoding="utf-8"))
    if not isinstance(shapes, dict) or set(shapes) != set(CAPABILITIES):
        raise ValueError("native capability shape set is incomplete")
    for name, expected in REQUIRED_SHAPES.items():
        actual = shapes[name]
        if (not isinstance(actual, list) or len(actual) != len(expected)
                or any(not isinstance(item, str) for item in actual)
                or set(actual) != set(expected)):
            raise ValueError("native capability shape is incomplete")

    if source_path.stat().st_size > 4096:
        raise ValueError("native source evidence exceeds closed limit")
    source_probes = json.loads(source_path.read_text(encoding="utf-8"))
    if (not isinstance(source_probes, list) or len(source_probes) != len(SOURCE_PROBES)
            or any(not isinstance(probe, str) for probe in source_probes)
            or set(source_probes) != set(SOURCE_PROBES)):
        raise ValueError("native source probe set is incomplete")
    volume_probes = read_volume_probes(volume_path)
    volume_label_probes = read_volume_label_probes(volume_label_path)
    identity_probes, parameterized_identity = read_identity_proof(
        identity_path, lane, mode, maximum, candidate_sha, run_id)
    port_probes = read_port_proof(port_path, capture_dir, lane, engine,
                                  maximum, mode, candidate_sha, run_id)
    health_metadata_probes = read_health_metadata_proof(
        health_metadata_path, capture_dir, lane, engine, maximum, mode,
        candidate_sha, run_id, os.environ.get("NATIVE_FIXTURE_IMAGE", ""))

    network_probes = read_network_proof(network_path)
    # Context is independently derived from admitted canonical harness facts,
    # never read back from the private proof and then used as its own oracle.
    network_context = {
        "candidate_sha": candidate_sha, "run_id": run_id, "lane": lane,
        "engine_release": engine, "rendering_api": maximum,
        "acquisition_api": f"1.{selected}", "mode": mode,
        "docker_package": package, "fixture_image": os.environ.get("NATIVE_FIXTURE_IMAGE", ""),
        "outer": {
            "id": os.environ.get("NATIVE_OUTER_CONTAINER_ID", ""),
            "name": f"dl-native-{run_id}", "owner": run_id, "image": image,
            "data_volume": f"dl-native-data-{run_id}", "socket_source": str(capture_dir / "socket"),
            "privileged": True, "memory_bytes": 4294967296, "cpu_quota": 200000,
            "cpu_period": 100000, "pids_limit": 512,
        },
    }
    network_attachment_probes = list(read_network_attachment_proof(
        network_attachment_path, capture_dir, network_context))
    network_rich_bridge = read_rich_bridge(capture_dir / NETWORK_RICH_FILENAME, capture_dir, network_context)
    daemon_uid = os.environ.get("NATIVE_BIND_RELABEL_DAEMON_UID", "")
    if re.fullmatch(r"0|[1-9][0-9]{0,9}", daemon_uid) is None:
        raise ValueError("invalid independently observed daemon UID")
    storage = "/home/docker/.local/share/docker" if mode == "rootless" else "/var/lib/docker"
    bind_context = {**network_context, "source_boundary": {
        "kind": "owned_data_volume", "volume": f"dl-native-data-{run_id}",
        "storage_root": storage, "root": f"{storage}/dl-bind-relabel-{run_id}",
        "owner": run_id, "owner_uid": int(daemon_uid), "mode": "0700",
    }}
    bind_relabel_probes = list(read_bind_relabel_proof(bind_relabel_path, capture_dir, bind_context))
    # The proof's own context is never its oracle. Keep the positional protocol;
    # require the fixed direct child and the already independently observed UID.
    external_context = {**network_context, "daemon_uid": int(daemon_uid)}
    external_network_probes = list(read_external_network_proof(
        capture_dir / EXTERNAL_NETWORK_FILENAME, capture_dir, external_context))
    stop_signal_probes = list(read_stop_signal_proof(
        capture_dir / STOP_SIGNAL_FILENAME, capture_dir, external_context))
    lifecycle_outcomes = list(read_lifecycle_proof(
        capture_dir / LIFECYCLE_FILENAME, capture_dir, external_context))
    # Both exact producers are mandatory, including when no new capability is
    # admitted. Context remains independently constructed from harness facts.
    outer_backend = os.environ.get("NATIVE_OUTER_ENGINE")
    outer_snapshot_cost(outer_backend)
    runtime_filesystem = read_runtime_filesystem_proof(
        capture_dir / RUNTIME_FILESYSTEM_FILENAME, capture_dir, external_context,
        outer_backend=outer_backend)
    tmpfs_effect = validate_tmpfs_effect_proof(
        read_tmpfs_effect_proof(capture_dir / TMPFS_EFFECT_FILENAME), external_context)
    health_boundary = read_health_start_interval_boundary_proof(
        capture_dir / HEALTH_START_INTERVAL_BOUNDARY_FILENAME, capture_dir, external_context)
    lifecycle_default_effect_outcomes = list(read_lifecycle_default_effect_proof(
        capture_dir / LIFECYCLE_DEFAULT_EFFECT_FILENAME, capture_dir, external_context))
    resolver_shapes = read_resolver_source_shapes(
        capture_dir / HOSTNAME_FILENAME, capture_dir, external_context)
    if read_command_clear_proof(
            capture_dir / COMMAND_CLEAR_FILENAME, capture_dir, external_context) != ("ClearCommand", "ClearEntrypoint"):
        raise ValueError("invalid private command clear proof")
    inherited_cmd_outcome = read_command_clear_inherited_cmd_proof(capture_dir, external_context)

    # Separately bound canonical selection, never inferred from private proof data.
    pids_context = {
        "candidate_sha": candidate_sha, "run_id": run_id, "lane": lane,
        "engine_release": engine, "api_version": maximum, "mode": mode,
        "outer_backend": outer_backend, "outer_id": network_context["outer"]["id"],
        "fixture_image": network_context["fixture_image"], "outer": network_context["outer"],
    }
    # Repeat private custody and actual prebuild/raw/source binding before publication.
    pids = read_pids_proof(capture_dir / PIDS_FILENAME, capture_dir, pids_context)
    require_nonadmitting_resource_result(pids, PIDS_CONTRACT)
    shm_size = read_shm_size_proof(
        capture_dir / SHM_SIZE_FILENAME, capture_dir, external_context, outer_backend=outer_backend)
    supplementary_groups = read_supplementary_groups_proof(
        capture_dir / SUPPLEMENTARY_GROUPS_FILENAME, capture_dir, external_context, outer_backend=outer_backend)
    for result, contract in ((shm_size, SHM_SIZE_CONTRACT), (supplementary_groups, SUPPLEMENTARY_GROUPS_CONTRACT)):
        if (type(result) is not dict or set(result) != {"contract", "capability_admission", "catalogue_admission"}
                or type(result["contract"]) is not str or result["contract"] != contract
                or type(result["capability_admission"]) is not list or result["capability_admission"] != []
                or result["catalogue_admission"] is not False):
            raise ValueError("invalid private shm size or supplementary groups reader result")
    kernel_settings = read_kernel_settings_proof(
        capture_dir / KERNEL_SETTINGS_FILENAME, capture_dir, external_context, outer_backend=outer_backend)
    require_nonadmitting_resource_result(kernel_settings, KERNEL_SETTINGS_CONTRACT)
    nofile = nofile_source_outcomes(read_nofile_proof(
        capture_dir / NOFILE_FILENAME, capture_dir, external_context, outer_backend=outer_backend,
        include_unlimited_outcomes=True))

    device = device_mapping_source(read_device_mapping_proof(
        capture_dir / DEVICE_MAPPING_FILENAME, capture_dir, external_context, outer_backend=outer_backend),
        external_context)
    memory = read_memory_proof(
        capture_dir / MEMORY_FILENAME, capture_dir, external_context, outer_backend=outer_backend)
    require_nonadmitting_resource_result(memory, MEMORY_CONTRACT)
    capabilities = read_capabilities_proof(
        capture_dir / CAPABILITIES_FILENAME, capture_dir, external_context, outer_backend=outer_backend)
    require_nonadmitting_resource_result(capabilities, CAPABILITIES_PROOF_CONTRACT)

    logging = read_logging_proof(
        capture_dir / LOGGING_FILENAME, capture_dir, external_context, outer_backend=outer_backend)
    require_nonadmitting_resource_result(logging, LOGGING_CONTRACT)
    # Only these closed mappings follow the complete, validated native proof
    # files above. They extend raw lane evidence, never the reviewed catalogue.
    # Other network probes and source daemon reports grant no capability here.
    proof_shapes = {
        "NetworkInternal": ["InternalBridgeNetworkCreate"],
        "VolumeExternalReference": ["ExternalVolumeReference"],
        "VolumeLabels": ["VolumeCreateLabels"],
        "NetworkExternalReference": ["ExternalNetworkReference"],
    }
    if parameterized_identity:
        proof_shapes.update({"ContainerUser": ["ContainerUser"],
                             "ContainerWorkdir": ["ContainerWorkdir"]})
    # read_port_proof has already required all eight ordered, bound outcomes.
    # Map only complete positive groups, matching NativeCapabilityShape::required_for.
    # A prescribed Debian IPv6 boundary withholds that whole group, not the others.
    observed_port_shapes = {entry["shape"] for entry in port_probes
                            if entry["outcome"] == "observed"}
    for capability, required in PORT_CAPABILITY_SHAPES.items():
        if all(shape in observed_port_shapes for shape in required):
            proof_shapes[capability] = list(required)
    # The private reader requires every context-bound case/effect/cleanup.
    # The versioned private proof covers explicit NONE on both roles. The
    # inherited shell case supplies a positive sentinel control.
    proof_shapes.update({
        "ContainerLabels": ["ContainerCreateLabels"],
        "HealthShell": ["ShellHealthcheck"],
        "HealthStartPeriod": ["HealthStartPeriodZero", "HealthStartPeriodPositive"],
        "HealthDisabled": ["DisabledHealthcheck"],
    })
    # Only the complete four-shape context/effect/cleanup protocol grants these
    # future raw groups. The historical 22 network markers grant no new group.
    proof_shapes.update({
        "NetworkLabels": ["NetworkCreateLabels"],
        "NetworkAliases": ["NetworkPrimaryAliases", "NetworkSecondaryAliases"],
        "NetworkMultipleAttachment": ["NetworkSecondaryConnect"],
    })
    proof_shapes.update({
        "BindRelabelShared": ["BindMountSharedRelabelReadWrite", "BindMountSharedRelabelReadOnly"],
        "BindRelabelPrivate": ["BindMountPrivateRelabelReadWrite", "BindMountPrivateRelabelReadOnly"],
    })
    proof_shapes["NetworkExternalInternalExpectation"] = external_network_probes
    proof_shapes["StopSignal"] = stop_signal_probes
    # The full ordered reader tuple above covers all four controls, not two grants.
    # Only the explicit-Exec-guarded complete CommandClear singleton is projected.
    proof_shapes["CommandClear"] = ["ClearCommand"]

    # All five strict readers above are mandatory. Positive effects, zero
    # representation, and default scheduling are complementary proofs.
    debian = lane.startswith("debian11-")
    if (
        lifecycle_outcomes != [
            "stop_timeout_effective",
            "health_start_interval_not_effective_on_selected_api"
            if debian else "health_start_interval_effective",
        ]
        or lifecycle_default_effect_outcomes != [
            "stop_timeout_omitted_graceful_zero_forced",
            "health_start_interval_unsupported_legacy_field"
            if debian else "health_start_interval_default_equivalent",
        ]
        or health_boundary != {
            "contract": HEALTH_START_INTERVAL_BOUNDARY_CONTRACT,
            "admission": "unadmitted",
            "outcomes": [
                "omission_configured_absent", "literal_zero_configured_absent",
                "cli_zero_client_unknown_flag" if debian else "cli_zero_configured_absent",
            ],
        }
        or runtime_filesystem != {
            "contract": RUNTIME_FILESYSTEM_CONTRACT,
            "capability_admission": [],
            "catalogue_admission": False,
        }
        or runtime_filesystem["catalogue_admission"] is not False
        or tmpfs_effect != {
            "contract": TMPFS_EFFECT_CONTRACT,
            "admission": "unadmitted",
            "coverage": TMPFS_EFFECT_COVERAGE,
        }
    ):
        raise ValueError("incomplete lifecycle source group")

    record = {
        "schema_version": 1,
        "lane": lane,
        "candidate_sha": candidate_sha,
        "outer_image": image,
        "expected_mode": mode,
        "engine_version": engine,
        "engine_api_max": maximum,
        "engine_api_min": minimum,
        "acquisition_api": f"1.{selected}",
        "rendering_api": maximum,
        "debian_docker_package": package or None,
        "runtime_components": runtime_components,
        "capability_version": maximum,
        "capability_outcome": {**{name: "available" for name in CAPABILITIES},
                               **{name: "available" for name in proof_shapes}},
        "admitted_shapes": {**{name: list(REQUIRED_SHAPES[name]) for name in CAPABILITIES},
                            **proof_shapes},
        "source_probes": list(SOURCE_PROBES),
        "network_probes": list(NETWORK_PROBES),
        "volume_probes": volume_probes,
        "volume_label_probes": volume_label_probes,
        "identity_probes": identity_probes,
        "port_probes": port_probes,
        "health_metadata_contract": HEALTH_METADATA_CONTRACT,
        "health_metadata_probes": health_metadata_probes,
        "health_disabled_projection_contract": HEALTH_DISABLED_PROJECTION_CONTRACT,
        "health_disabled_outcomes": {
            "source_admission": "raw_source_only", "catalogue_admission": "unadmitted",
            "capability": "HealthDisabled", "shapes": ["DisabledHealthcheck"],
            "outcome": "explicit_none_without_health_state_or_sentinel",
        },
        "network_attachment_contract": NETWORK_ATTACHMENT_CONTRACT,
        "network_attachment_probes": network_attachment_probes,
        "network_rich_bridge": network_rich_bridge,
        "bind_relabel_contract": BIND_RELABEL_CONTRACT,
        "bind_relabel_probes": bind_relabel_probes,
        "bind_relabel_selinux_effect": "unverified",
        "external_network_contract": EXTERNAL_NETWORK_CONTRACT,
        "external_network_probes": external_network_probes,
        "stop_signal_contract": STOP_SIGNAL_CONTRACT,
        "stop_signal_probes": stop_signal_probes,
        # The raw source projection never changes the reviewed catalogue.
        "lifecycle_source_projection_contract": LIFECYCLE_PROJECTION_CONTRACT,
        "lifecycle_contract": LIFECYCLE_CONTRACT,
        "lifecycle_outcomes": {**LIFECYCLE_SOURCE_STATUS, "probes": lifecycle_outcomes},
        "lifecycle_default_effect_contract": LIFECYCLE_DEFAULT_EFFECT_CONTRACT,
        "lifecycle_default_effect_outcomes": {
            **LIFECYCLE_SOURCE_STATUS, "probes": lifecycle_default_effect_outcomes,
        },
        "hostname_contract": HOSTNAME_CONTRACT,
        "hostname_outcomes": {
            "admission": "unadmitted", "outcome": "omitted_and_explicit_verified",
        },
        "command_clear_contract": COMMAND_CLEAR_CONTRACT,
        "command_clear_projection_contract": COMMAND_CLEAR_PROJECTION_CONTRACT,
        "command_clear_outcomes": {
            "source_admission": "raw_source_only", "catalogue_admission": "unadmitted",
            "capability": "CommandClear", "shapes": ["ClearCommand"],
            "scope": "explicit_exec_entrypoint_required", "outcome": "all_four_process_controls_verified",
        },
        "entrypoint_clear_inherited_cmd": inherited_cmd_outcome,
        "pids_contract": PIDS_CONTRACT,
        "pids_outcomes": {
            "admission": "unadmitted", "scope": "controlled_live_leaf_enforcement_only",
            "outcome": "leaf_enforcement_with_higher_capacity_controls",
            "qualification": "requires_complete_lane_exit_and_fresh_aggregate",
        },
        # These fixture dispositions do not establish complete planning groups.
        "resource_logging_source": {
            "contract": "resource-logging-native-source-v2",
            "source_admission": "raw_source_only",
            "catalogue_admission": "unadmitted",
            "memory": {
                "contract": MEMORY_CONTRACT,
                "omitted": "no_leaf_cap_and_write_completed",
                "finite_64mib": "leaf_oom_child_and_engine_oom_verified",
                "explicit_zero": "no_leaf_cap_and_write_completed",
            },
            "pids": {
                "contract": PIDS_CONTRACT,
                "finite_16": "leaf_limit_attributed_eagain_and_reuse",
                "finite_64": "higher_capacity_and_reuse",
                "explicit_unlimited_create": "observed_null_higher_capacity_and_reuse",
            },
            "nofile": nofile,
            "logging": {
                "contract": LOGGING_CONTRACT,
                "json_file_omitted": "default_configured_and_canary_read",
                "json_file_empty": "configured_and_canary_read",
                "json_file_max_size_64k": "configured_and_canary_read",
                "json_file_max_size_1g": "configured_and_canary_read",
                "json_file_max_size_1m": "configured_and_canary_read",
                "local": "configured_and_canary_read",
                "none": "configured_and_read_refused",
            },
        },
        "device_mapping_source": device,
        "shm_size_supplementary_groups_projection_contract": SHM_SIZE_SUPPLEMENTARY_GROUPS_PROJECTION_CONTRACT,
        "shm_size_contract": SHM_SIZE_CONTRACT,
        "shm_size_outcomes": {
            "source_admission": "raw_source_only", "catalogue_admission": "unadmitted", "scope": SHM_SIZE_SCOPE,
            "outcome": "tmpfs_effect_and_ipc_isolation_verified",
        },
        "supplementary_groups_contract": SUPPLEMENTARY_GROUPS_CONTRACT,
        "supplementary_groups_outcomes": {
            "source_admission": "raw_source_only", "catalogue_admission": "unadmitted", "scope": SUPPLEMENTARY_GROUPS_SCOPE,
            "outcome": "kernel_groups_and_dac_verified",
        },
        "kernel_settings_contract": KERNEL_SETTINGS_CONTRACT,
        "kernel_settings_outcomes": {
            "admission": "unadmitted", "scope": KERNEL_SETTINGS_SCOPE,
            "outcome": "pid1_and_bound_child_kernel_effects_verified",
        },
        "finite_identity_security_source": {
            "contract": "finite-identity-security-native-source-v2",
            "source_admission": "raw_source_only",
            "catalogue_admission": "unadmitted",
            "hostname": {
                "omitted": "short_id_matches_configuration_and_process",
                "explicit": "authored_value_matches_configuration_and_process",
            },
            "named_capabilities": {
                "contract": CAPABILITIES_RAW_CONTRACT,
                "add": "NET_BIND_SERVICE", "drop": "SYS_ADMIN",
                "rendered_cases": ["add_only", "drop_only", "add_and_drop"],
                "outcome": "configured_retention_namespace_local_pid1_matches_default",
                "causal_comparison": "independent_cli_only_controls",
            },
            "kernel_settings": {
                "omitted": "observed_unconfigured_baseline",
                "authored_cells": [
                    {"no_new_privileges": nnp, "net.ipv4.ip_forward": None if forwarding is None else str(forwarding)}
                    for _, nnp, forwarding in KERNEL_SETTINGS_CASES[1:]
                ],
                "outcome": "pid1_and_bound_exec_child_nnp_and_owned_namespace_forwarding",
            },
        },
        "runtime_filesystem_contract": RUNTIME_FILESYSTEM_CONTRACT,
        "runtime_filesystem_outcomes": {
            **LIFECYCLE_SOURCE_STATUS, "init_effect_scope": "pid1_indirection_only",
            "rootfs_effect_scope": "independent_omitted_false_true_matrix",
            "controls": ["omitted", "false", "true"],
        },
        "tmpfs_effect_contract": TMPFS_EFFECT_CONTRACT,
        "tmpfs_effect_outcomes": {
            **LIFECYCLE_SOURCE_STATUS, "coverage": tmpfs_effect["coverage"],
        },
        "health_start_interval_boundary_contract": HEALTH_START_INTERVAL_BOUNDARY_CONTRACT,
        "health_start_interval_boundary_outcomes": {
            **LIFECYCLE_SOURCE_STATUS, "scope": "created_configuration_only",
            "probes": health_boundary["outcomes"],
        },
    }
    if parameterized_identity:
        record["identity_contract"] = IDENTITY_CONTRACT
        record["identity_cases"] = list(IDENTITY_CASES)
    validate_command_clear_projection(
        record, expected_lane=lane, identity_version=2 if parameterized_identity else 1,
        port_outcomes=port_probes, expected_projection_contract=COMMAND_CLEAR_PROJECTION_CONTRACT,
        expected_health_disabled_contract=HEALTH_DISABLED_PROJECTION_CONTRACT)
    # The preceding validator checks every entry in the base raw maps before
    # the separately validated source groups extend them.
    lifecycle_shapes = {name: list(shapes) for name, shapes in LIFECYCLE_SOURCE_SHAPES.items()}
    if not debian:
        lifecycle_shapes["HealthStartInterval"] = list(HEALTH_INTERVAL_SOURCE_SHAPES)
    record["capability_outcome"].update(dict.fromkeys(lifecycle_shapes, "available"))
    record["admitted_shapes"].update(lifecycle_shapes)
    # The complete private receipt contributes only closed shape names to the raw maps.
    record["capability_outcome"].update(dict.fromkeys(resolver_shapes, "available"))
    record["admitted_shapes"].update(resolver_shapes)
    # Complete groups from the strict readers above retain finite case scope.
    finite_shapes = {
        "ShmSize": ["ShmSize"],
        "SupplementaryGroups": ["SupplementaryGroups"],
        "ContainerHostname": ["ContainerHostname"],
        "LinuxCapabilities": ["LinuxCapAdd", "LinuxCapDrop"],
        "CapAddNetBindService": ["CapAddNetBindService"],
        "CapDropSysAdmin": ["CapDropSysAdmin"],
        "SecurityOptions": ["NoNewPrivilegesEnabled", "NoNewPrivilegesDisabled"],
        "Sysctls": ["Sysctls"],
        "SysctlIpv4Forward": ["SysctlIpv4Forward"],
    }
    record["capability_outcome"].update(dict.fromkeys(finite_shapes, "available"))
    record["admitted_shapes"].update(finite_shapes)
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_text(json.dumps(record, sort_keys=True, indent=2) + "\n", encoding="utf-8")


USAGE = ("usage: native-evidence.py VERSION_JSON SHAPES_JSON SOURCE_JSON NETWORK_JSON VOLUME_JSON VOLUME_LABEL_JSON "
         "IDENTITY_JSON PORT_JSON HEALTH_METADATA_JSON NETWORK_ATTACHMENT_JSON BIND_RELABEL_JSON CAPTURE_DIR "
         "DESTINATION LANE IMAGE MODE PACKAGE SHA RUN_ID")


def main(argv: list[str]) -> int:
    if len(argv) != 19:
        print(USAGE, file=sys.stderr)
        return 1
    try:
        emit(*(Path(value) for value in argv[:13]), *argv[13:])
    except (ValueError, OSError, json.JSONDecodeError, RecursionError):
        print("native evidence rejected", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
