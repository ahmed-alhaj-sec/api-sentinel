"""Explicit plugin interface with fail-closed OS sandbox execution for third parties.

Built-in plugins run in-process. External entry points are inspected as metadata only and,
when explicitly selected, execute in a separate process under bubblewrap (Linux) or the
macOS Seatbelt sandbox. No unsandboxed fallback exists.
"""
from __future__ import annotations

import importlib.metadata
import json
import os
import platform
import re
import shutil
import signal
import site
import subprocess
import sysconfig
import sys
import tempfile
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Mapping, Optional

PLUGIN_API_VERSION = "1.0"
ENTRY_POINT_GROUP = "api_sentinel.plugins"
MAX_PLUGIN_INPUT_BYTES = 4 * 1024 * 1024
MAX_PLUGIN_OUTPUT_BYTES = 1024 * 1024
PLUGIN_TIMEOUT_SECONDS = 8
PLUGIN_CPU_SECONDS = 5
PLUGIN_MEMORY_BYTES = 768 * 1024 * 1024
PLUGIN_FILE_BYTES = 2 * 1024 * 1024
PLUGIN_TMPFS_BYTES = 64 * 1024 * 1024
_NAME_RE = re.compile(r"^[a-z][a-z0-9_-]{1,63}$")


class PluginError(ValueError):
    """Invalid plugin, input, execution environment, or plugin output."""


@dataclass(frozen=True)
class PluginManifest:
    name: str
    version: str
    api_version: str
    description: str

    def validate(self) -> "PluginManifest":
        if not isinstance(self.name, str) or not _NAME_RE.fullmatch(self.name):
            raise PluginError("plugin manifest name must be 2-64 lowercase letters, digits, '_' or '-' and start with a letter")
        if not isinstance(self.version, str) or not self.version.strip() or len(self.version) > 64:
            raise PluginError("plugin manifest version must be a non-empty string of at most 64 characters")
        if self.api_version != PLUGIN_API_VERSION:
            raise PluginError(f"plugin {self.name!r} requires API {self.api_version!r}; supported API is {PLUGIN_API_VERSION!r}")
        if not isinstance(self.description, str) or len(self.description) > 500:
            raise PluginError("plugin manifest description must be a string of at most 500 characters")
        return self


class SentinelPlugin:
    """Base class for built-in and third-party plugins."""
    manifest: PluginManifest

    def analyze(self, payload: Mapping[str, Any]) -> Mapping[str, Any]:  # pragma: no cover - interface
        raise NotImplementedError


class ReportOverviewPlugin(SentinelPlugin):
    manifest = PluginManifest(
        name="report-overview", version="1.0.0", api_version=PLUGIN_API_VERSION,
        description="Summarize an API Sentinel JSON report without copying evidence or target identifiers.",
    )

    def analyze(self, payload: Mapping[str, Any]) -> Mapping[str, Any]:
        if not isinstance(payload, Mapping):
            raise PluginError("report-overview input must be a JSON object")
        summary = payload.get("summary", {})
        if not isinstance(summary, dict):
            raise PluginError("report summary must be an object")
        findings = payload.get("findings", [])
        if not isinstance(findings, list):
            raise PluginError("report findings must be an array")
        categories: dict[str, int] = {}
        severities: dict[str, int] = {}
        statuses: dict[str, int] = {}
        for finding in findings:
            if not isinstance(finding, dict):
                continue
            for field, bucket in (("category", categories), ("severity", severities), ("status", statuses)):
                value = finding.get(field)
                if isinstance(value, str) and len(value) <= 80:
                    bucket[value] = bucket.get(value, 0) + 1
        return {
            "report_version": payload.get("version") if isinstance(payload.get("version"), str) else "unknown",
            "schema_version": payload.get("schema_version") if type(payload.get("schema_version")) is int else None,
            "status": payload.get("status") if isinstance(payload.get("status"), str) else "unknown",
            "summary": {
                key: summary.get(key, 0)
                for key in ("confirmed", "undetermined", "incomplete", "residue")
                if type(summary.get(key, 0)) in (int, float)
            },
            "finding_categories": dict(sorted(categories.items())),
            "finding_severities": dict(sorted(severities.items())),
            "finding_statuses": dict(sorted(statuses.items())),
            "note": "Aggregate only; endpoint identifiers and evidence are intentionally omitted.",
        }


# Runs inside the OS sandbox. Third-party stdout/stderr are discarded. The parent passes
# one dedicated output descriptor; the worker writes exactly one bounded JSON document to it.
_PLUGIN_WORKER = r'''
import importlib
import json, os, sys
from collections.abc import Mapping

name = sys.argv[1]
api_root = sys.argv[2]
out_fd = int(sys.argv[3])
plugin_root = sys.argv[4] if len(sys.argv) > 4 else ""
module_name = sys.argv[5] if len(sys.argv) > 5 else ""
attribute_path = sys.argv[6] if len(sys.argv) > 6 else ""
if api_root not in sys.path:
    sys.path.insert(0, api_root)
if plugin_root and plugin_root not in sys.path:
    sys.path.insert(0, plugin_root)
MAX_IN = 4 * 1024 * 1024
MAX_OUT = 1024 * 1024

def fail(message):
    raise SystemExit(message)

def reject_duplicate_keys(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON key")
        result[key] = value
    return result

def install_linux_seccomp():
    """Deny network sockets, new processes and high-risk kernel interfaces."""
    import ctypes
    import errno
    import platform

    machine = platform.machine().lower()
    if machine in ("x86_64", "amd64"):
        audit_arch = 0xC000003E  # AUDIT_ARCH_X86_64
        calls = {
            "socket": 41, "connect": 42, "accept": 43, "sendto": 44,
            "recvfrom": 45, "sendmsg": 46, "recvmsg": 47, "shutdown": 48,
            "bind": 49, "listen": 50, "getsockname": 51, "getpeername": 52,
            "socketpair": 53, "setsockopt": 54, "getsockopt": 55,
            "clone": 56, "fork": 57, "vfork": 58, "execve": 59,
            "accept4": 288, "recvmmsg": 299, "sendmmsg": 307,
            "unshare": 272, "setns": 308,
            "ptrace": 101, "pivot_root": 155, "mount": 165, "umount2": 166,
            "reboot": 169, "init_module": 175, "delete_module": 176,
            "add_key": 248, "request_key": 249, "keyctl": 250,
            "kexec_load": 246, "perf_event_open": 298,
            "name_to_handle_at": 303, "open_by_handle_at": 304,
            "process_vm_readv": 310, "process_vm_writev": 311, "kcmp": 312,
            "finit_module": 313, "bpf": 321, "execveat": 322,
            "userfaultfd": 323, "pidfd_open": 434, "pidfd_getfd": 438,
            "io_uring_setup": 425, "io_uring_enter": 426, "io_uring_register": 427,
            "open_tree": 428, "move_mount": 429, "fsopen": 430,
            "fsconfig": 431, "fsmount": 432, "mount_setattr": 442,
        }
        clone3_nr = 435
    elif machine in ("aarch64", "arm64"):
        audit_arch = 0xC00000B7  # AUDIT_ARCH_AARCH64
        calls = {
            "socket": 198, "socketpair": 199, "bind": 200, "listen": 201,
            "accept": 202, "connect": 203, "getsockname": 204, "getpeername": 205,
            "sendto": 206, "recvfrom": 207, "setsockopt": 208, "getsockopt": 209,
            "shutdown": 210, "sendmsg": 211, "recvmsg": 212,
            "accept4": 242, "recvmmsg": 243, "sendmmsg": 269,
            "unshare": 97, "setns": 268,
            "clone": 220, "execve": 221, "ptrace": 117, "pivot_root": 41,
            "mount": 40, "umount2": 39, "reboot": 142, "init_module": 105,
            "delete_module": 106, "add_key": 217, "request_key": 218,
            "keyctl": 219, "kexec_load": 104, "perf_event_open": 241,
            "name_to_handle_at": 264, "open_by_handle_at": 265,
            "process_vm_readv": 270, "process_vm_writev": 271, "kcmp": 272,
            "finit_module": 273, "bpf": 280, "execveat": 281,
            "userfaultfd": 282, "pidfd_open": 434, "pidfd_getfd": 438,
            "io_uring_setup": 425, "io_uring_enter": 426, "io_uring_register": 427,
            "open_tree": 428, "move_mount": 429, "fsopen": 430,
            "fsconfig": 431, "fsmount": 432, "mount_setattr": 442,
        }
        clone3_nr = 435
    else:
        fail("external plugins are unsupported on this Linux CPU architecture")

    class SockFilter(ctypes.Structure):
        _fields_ = [("code", ctypes.c_ushort), ("jt", ctypes.c_ubyte),
                    ("jf", ctypes.c_ubyte), ("k", ctypes.c_uint)]

    class SockFprog(ctypes.Structure):
        _fields_ = [("len", ctypes.c_ushort),
                    ("filter", ctypes.POINTER(SockFilter))]

    BPF_LD_W_ABS = 0x20
    BPF_JMP_JEQ_K = 0x15
    BPF_JMP_JSET_K = 0x45
    BPF_RET_K = 0x06
    SECCOMP_RET_KILL_PROCESS = 0x80000000
    SECCOMP_RET_ERRNO = 0x00050000
    SECCOMP_RET_ALLOW = 0x7FFF0000
    CLONE_THREAD = 0x00010000
    instructions = [
        SockFilter(BPF_LD_W_ABS, 0, 0, 4),
        SockFilter(BPF_JMP_JEQ_K, 1, 0, audit_arch),
        SockFilter(BPF_RET_K, 0, 0, SECCOMP_RET_KILL_PROCESS),
        SockFilter(BPF_LD_W_ABS, 0, 0, 0),
    ]
    clone_nr = calls["clone"]
    for number in sorted(set(calls.values()) - {clone_nr}):
        instructions.append(SockFilter(BPF_JMP_JEQ_K, 0, 1, number))
        instructions.append(SockFilter(BPF_RET_K, 0, 0, SECCOMP_RET_ERRNO | errno.EPERM))
    instructions.extend([
        # Non-thread clone() calls are blocked; CLONE_THREAD remains available.
        SockFilter(BPF_JMP_JEQ_K, 0, 5, clone_nr),
        SockFilter(BPF_LD_W_ABS, 0, 0, 16),  # seccomp_data.args[0]
        SockFilter(BPF_JMP_JSET_K, 1, 0, CLONE_THREAD),
        SockFilter(BPF_RET_K, 0, 0, SECCOMP_RET_ERRNO | errno.EPERM),
        # ENOSYS lets libc fall back to clone(CLONE_THREAD) for thread creation.
        SockFilter(BPF_JMP_JEQ_K, 0, 1, clone3_nr),
        SockFilter(BPF_RET_K, 0, 0, SECCOMP_RET_ERRNO | errno.ENOSYS),
        SockFilter(BPF_RET_K, 0, 0, SECCOMP_RET_ALLOW),
    ])
    array_type = SockFilter * len(instructions)
    filter_array = array_type(*instructions)
    program = SockFprog(len(instructions), ctypes.cast(filter_array, ctypes.POINTER(SockFilter)))
    libc = ctypes.CDLL(None, use_errno=True)
    libc.prctl.restype = ctypes.c_int
    libc.prctl.argtypes = [ctypes.c_int, ctypes.c_ulong, ctypes.c_void_p,
                           ctypes.c_ulong, ctypes.c_ulong]
    if libc.prctl(38, 1, None, 0, 0) != 0:  # PR_SET_NO_NEW_PRIVS
        raise OSError(ctypes.get_errno(), "could not set no_new_privs")
    if libc.prctl(22, 2, ctypes.cast(ctypes.pointer(program), ctypes.c_void_p), 0, 0) != 0:
        raise OSError(ctypes.get_errno(), "could not install plugin syscall filter")

try:
    raw = sys.stdin.buffer.read(MAX_IN + 1)
    if len(raw) > MAX_IN:
        fail("input exceeds limit")
    payload = json.loads(raw.decode("utf-8"), object_pairs_hook=reject_duplicate_keys,
                         parse_constant=lambda value: (_ for _ in ()).throw(ValueError("invalid number")))
    if not isinstance(payload, dict):
        fail("input root must be an object")

    # Linux installs a second, in-process syscall filter only after Python has started.
    # This prevents plugins from creating processes or sockets without blocking the worker's exec.
    if sys.platform.startswith("linux"):
        install_linux_seccomp()

    # The parent resolves entry-point metadata without importing plugin code. The
    # sandbox receives only the selected module/attribute descriptor; it never
    # scans every installed distribution or re-selects an entry point itself.
    if not module_name or not all(part.isidentifier() for part in module_name.split(".")):
        fail("invalid plugin module descriptor")
    target = importlib.import_module(module_name)
    if attribute_path:
        for part in attribute_path.split("."):
            if not part.isidentifier():
                fail("invalid plugin attribute descriptor")
            target = getattr(target, part)
    plugin = target() if isinstance(target, type) else target
    manifest_obj = getattr(plugin, "manifest", None)
    fields = ("name", "version", "api_version", "description")
    manifest = {field: getattr(manifest_obj, field, None) for field in fields}
    if (manifest["name"] != name or not isinstance(manifest["version"], str)
            or not manifest["version"].strip() or len(manifest["version"]) > 64
            or manifest["api_version"] != "1.0" or not isinstance(manifest["description"], str)
            or len(manifest["description"]) > 500):
        fail("invalid plugin manifest")
    analyze = getattr(plugin, "analyze", None)
    if not callable(analyze):
        fail("plugin does not implement analyze(payload)")
    result = analyze(payload)
    if not isinstance(result, Mapping):
        fail("plugin output root must be an object")
    encoded = json.dumps({"manifest": manifest, "result": result}, ensure_ascii=False,
                         allow_nan=False, separators=(",", ":")).encode("utf-8")
    if len(encoded) > MAX_OUT:
        fail("plugin output exceeds limit")
    view = memoryview(encoded)
    while view:
        written = os.write(out_fd, view)
        if written <= 0:
            fail("could not write plugin result")
        view = view[written:]
except BaseException as exc:
    if isinstance(exc, SystemExit):
        raise
    # Exception strings can contain tokens and evidence; never send them to the parent.
    fail("plugin execution failed: " + type(exc).__name__)

'''


class PluginManager:
    """Registry for built-ins and explicitly selected, sandboxed external entry points."""

    def __init__(self) -> None:
        builtin = ReportOverviewPlugin()
        self._builtins: dict[str, SentinelPlugin] = {builtin.manifest.name: builtin}

    @staticmethod
    def _entry_points() -> list[Any]:
        discovered = importlib.metadata.entry_points()
        if hasattr(discovered, "select"):
            return list(discovered.select(group=ENTRY_POINT_GROUP))
        return list(discovered.get(ENTRY_POINT_GROUP, ()))  # Python 3.9 compatibility

    def list_plugins(self) -> list[dict[str, Any]]:
        rows = [{**asdict(plugin.manifest), "source": "built-in", "loaded": False}
                for plugin in self._builtins.values()]
        for entry in sorted(self._entry_points(), key=lambda item: item.name.casefold()):
            # Entry point names and distribution versions are metadata; .load() is never called here.
            if not isinstance(entry.name, str) or not _NAME_RE.fullmatch(entry.name):
                continue
            if entry.name in self._builtins:
                continue
            distribution = getattr(entry, "dist", None)
            version = getattr(distribution, "version", "unknown") if distribution else "unknown"
            rows.append({"name": entry.name, "version": str(version), "api_version": "checked in sandbox",
                         "description": "Installed external plugin; code runs only in an OS sandbox after explicit opt-in.",
                         "source": "external", "loaded": False})
        return rows

    @staticmethod
    def _sandbox_backend() -> tuple[str, str]:
        system = platform.system()
        if system == "Linux":
            executable = shutil.which("bwrap")
            if executable:
                return "bubblewrap", executable
        elif system == "Darwin":
            executable = shutil.which("sandbox-exec")
            if executable:
                return "seatbelt", executable
        raise PluginError(
            "no supported OS sandbox is available; external plugins were not executed. "
            "Install bubblewrap on Linux or use a macOS host with sandbox-exec. "
            "Windows and unsupported environments fail closed"
        )

    @staticmethod
    def _entry_point_target(entry: Any) -> tuple[str, str]:
        """Return a validated import target without loading third-party code."""
        module = getattr(entry, "module", None)
        attribute = getattr(entry, "attr", None)
        if not isinstance(module, str) or not module:
            value = getattr(entry, "value", None)
            if isinstance(value, str):
                target = value.split("[", 1)[0].strip()
                module, separator, attribute_text = target.partition(":")
                attribute = attribute_text.strip() if separator else None
        if not isinstance(module, str) or not module or not all(
                part.isidentifier() for part in module.split(".")):
            return "", ""
        if attribute is None:
            attribute = ""
        if not isinstance(attribute, str) or (attribute and not all(
                part.isidentifier() for part in attribute.split("."))):
            return "", ""
        return module, attribute

    @staticmethod
    def _distribution_roots(entry: Any) -> list[Path]:
        roots: list[Path] = []
        distribution = getattr(entry, "dist", None)
        if distribution is not None:
            try:
                root = Path(distribution.locate_file("")).resolve()
                if root.is_dir():
                    roots.append(root)
            except (OSError, TypeError, ValueError):
                pass
        return roots

    @classmethod
    def _plugin_root(cls, entry: Any) -> str:
        roots = cls._distribution_roots(entry)
        if not roots or roots[0] == Path("/"):
            return ""
        return str(roots[0])

    @staticmethod
    def _add_bwrap_dir(args: list[str], path: Path) -> None:
        """Create mountpoint parents in the sandbox, without exposing host parent contents."""
        absolute = Path(os.path.abspath(str(path)))
        parents = list(reversed(absolute.parents))
        for parent in parents:
            if str(parent) != "/":
                args.extend(["--dir", str(parent)])
        args.extend(["--dir", str(absolute)])

    @staticmethod
    def _site_package_roots() -> set[Path]:
        roots: set[Path] = set()
        try:
            roots.update(Path(value).resolve() for value in site.getsitepackages())
        except (AttributeError, OSError, TypeError):
            pass
        for key in ("purelib", "platlib"):
            value = sysconfig.get_path(key)
            if isinstance(value, str) and value:
                roots.add(Path(value).resolve())
        return {root for root in roots if root != Path("/")}

    @classmethod
    def _validate_isolated_plugin_root(cls, entry: Any) -> str:
        """Reject shared interpreter package roots that expose unrelated installed code.

        A normal pip installation usually reports the shared site-packages directory as
        ``Distribution.locate_file("")``. Mounting that directory read-only still leaks
        every other installed distribution, so it is not an acceptable plugin boundary.
        A dedicated plugin environment/root is required.
        """
        root_value = cls._plugin_root(entry)
        if not root_value:
            raise PluginError("external plugin distribution root is unavailable; refusing unsafe execution")
        root = Path(root_value).resolve()
        shared_roots = cls._site_package_roots()
        prefixes = {Path(sys.prefix).resolve(), Path(sys.base_prefix).resolve()}
        if root in prefixes or any(
                root == shared or root in shared.parents or shared in root.parents
                for shared in shared_roots):
            raise PluginError(
                "external plugin is installed in a shared Python environment; install it in a "
                "dedicated isolated plugin environment before execution"
            )
        if any(shared in root.parents for shared in shared_roots):
            # A package-specific directory below site-packages can be isolated, but only
            # if the metadata root actually points to that subdirectory.
            return str(root)
        return str(root)

    @staticmethod
    def _stage_plugin_distribution(entry: Any, destination: Path) -> Path:
        """Copy only the selected plugin distribution and declared dependencies.

        The source interpreter's site-packages is never mounted into the worker.
        Files are copied into a private tree that becomes the worker's only third-party
        import root. Missing, ambiguous, oversized, or unsafe distributions fail closed.
        """
        from importlib import metadata

        try:
            from packaging.requirements import Requirement
            from packaging.version import Version
        except ImportError as exc:
            raise PluginError("packaging is required to stage external plugin dependencies") from exc

        selected = getattr(entry, "dist", None)
        if selected is None:
            raise PluginError("external plugin distribution metadata is unavailable")

        selected_files = selected.files
        if selected_files is None:
            raise PluginError("plugin distribution has no file inventory; refusing unsafe staging")
        try:
            listed_files = {Path(str(item)) for item in selected_files}
        except (TypeError, ValueError):
            raise PluginError("plugin distribution has an invalid file inventory") from None
        # Reject traversal and absolute inventory entries before checking ownership so
        # malformed RECORD paths receive the same explicit fail-closed treatment.
        if any(relative.is_absolute() or not relative.parts
               or any(part in ("..", "") for part in relative.parts)
               for relative in listed_files):
            raise PluginError("plugin distribution contains an unsafe file path")

        # An entry point is metadata supplied by an installed distribution. Do not
        # allow it to name a module that happens to come from the stdlib or one of
        # its dependencies: the selected distribution must own the import target.
        module_name, _attribute_path = PluginManager._entry_point_target(entry)
        if not module_name:
            raise PluginError("external plugin entry point has an invalid import target")
        module_path = Path(*module_name.split("."))
        allowed_module_paths = {module_path.with_suffix(".py"), module_path / "__init__.py"}
        try:
            from importlib.machinery import EXTENSION_SUFFIXES
            for suffix in EXTENSION_SUFFIXES:
                allowed_module_paths.add(Path(str(module_path) + suffix))
                allowed_module_paths.add(module_path / ("__init__" + suffix))
        except ImportError:  # pragma: no cover - importlib.machinery is part of Python
            pass
        if not listed_files.intersection(allowed_module_paths):
            raise PluginError(
                "external plugin entry point module is not owned by the selected distribution"
            )

        def normalized(value: str) -> str:
            return re.sub(r"[-_.]+", "-", value).lower()

        available: dict[str, list[Any]] = {}
        for dist in metadata.distributions():
            dist_name = dist.metadata.get("Name")
            if isinstance(dist_name, str) and dist_name:
                key = normalized(dist_name)
                available.setdefault(key, []).append(dist)

        queue = [selected]
        staged_names: set[str] = set()
        copied: dict[str, bytes] = {}
        total_bytes = 0
        max_files = 20000
        max_bytes = 256 * 1024 * 1024
        destination.mkdir(mode=0o700, parents=True, exist_ok=True)

        while queue:
            dist = queue.pop(0)
            dist_name = dist.metadata.get("Name")
            if not isinstance(dist_name, str) or not dist_name:
                raise PluginError("plugin dependency has invalid distribution metadata")
            dist_key = normalized(dist_name)
            if dist_key in staged_names:
                continue
            staged_names.add(dist_key)

            matches = available.get(dist_key, [])
            if len(matches) > 1:
                raise PluginError("ambiguous installed distribution metadata; refusing plugin staging")

            files = dist.files
            if files is None:
                raise PluginError(f"distribution {dist_name!r} has no file inventory; refusing unsafe staging")
            source_root = Path(dist.locate_file("")).resolve()
            if source_root == Path("/") or not source_root.is_dir():
                raise PluginError("plugin distribution has an unsafe package root")
            for item in files:
                relative = Path(str(item))
                if relative.is_absolute() or not relative.parts or any(part in ("..", "") for part in relative.parts):
                    raise PluginError(f"distribution {dist_name!r} contains an unsafe file path")
                source = Path(dist.locate_file(item))
                try:
                    resolved = source.resolve(strict=True)
                    resolved.relative_to(source_root)
                except (OSError, ValueError):
                    raise PluginError(f"distribution {dist_name!r} contains a file outside its package root") from None
                if not resolved.is_file():
                    continue
                size = resolved.stat().st_size
                total_bytes += size
                if total_bytes > max_bytes or len(copied) >= max_files:
                    raise PluginError("plugin and dependency bundle exceeds staging limits")
                key = relative.as_posix()
                data = resolved.read_bytes()
                previous = copied.get(key)
                if previous is not None and previous != data:
                    raise PluginError("plugin dependencies contain conflicting files")
                if previous is None:
                    copied[key] = data
                    target = destination.joinpath(*relative.parts)
                    target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
                    target.write_bytes(data)
                    target.chmod(0o500 if target.suffix in (".so", ".dylib", ".dll", ".pyd") else 0o400)

            requirements = dist.requires or []
            for raw_requirement in requirements:
                try:
                    requirement = Requirement(raw_requirement)
                    if requirement.marker is not None and not requirement.marker.evaluate():
                        continue
                except Exception:
                    raise PluginError(f"distribution {dist_name!r} has invalid dependency metadata") from None
                matches = available.get(normalized(requirement.name), [])
                if not matches:
                    raise PluginError(f"required plugin dependency {requirement.name!r} is not installed")
                if len(matches) > 1:
                    raise PluginError("ambiguous installed distribution metadata; refusing plugin staging")
                dependency = matches[0]
                installed_version = dependency.version
                try:
                    if requirement.specifier and not requirement.specifier.contains(Version(installed_version), prereleases=True):
                        raise PluginError(f"installed dependency {requirement.name!r} does not satisfy its version constraint")
                except PluginError:
                    raise
                except Exception:
                    raise PluginError(f"cannot validate dependency version for {requirement.name!r}") from None
                queue.append(dependency)

        return destination

    def _linux_command(self, executable: str, name: str, entry: Any,
                       api_root_dir: Path, plugin_root_override: Optional[Path] = None) -> list[str]:
        python = Path(sys.executable).resolve()
        base_roots = [Path("/usr"), Path("/bin"), Path("/sbin"), Path("/lib"), Path("/lib64")]
        args = [executable, "--die-with-parent", "--new-session", "--unshare-all",
                "--unshare-user", "--disable-userns", "--cap-drop", "ALL", "--as-pid-1"]
        mounted: list[Path] = []
        for root in base_roots:
            if not root.exists():
                continue
            if root.is_symlink():
                target = os.readlink(str(root))
                if not target.startswith("/"):
                    target = str((root.parent / target).resolve())
                args.extend(["--symlink", target, str(root)])
            elif root.is_dir():
                self._add_bwrap_dir(args, root)
                args.extend(["--ro-bind", str(root), str(root)])
                mounted.append(root.resolve())

        runtime_roots = [Path(sys.prefix).resolve(), Path(sys.base_prefix).resolve()]
        for key in ("stdlib", "platstdlib"):
            value = sysconfig.get_path(key)
            if isinstance(value, str) and value:
                runtime_roots.append(Path(value).resolve())
        for root in runtime_roots:
            if not root.is_dir() or root == Path("/"):
                continue
            if any(root == parent or parent in root.parents for parent in mounted):
                continue
            if any(parent == root or root in parent.parents for parent in mounted):
                continue
            self._add_bwrap_dir(args, root)
            args.extend(["--ro-bind", str(root), str(root)])
            mounted.append(root)

        # Hide the host interpreter's shared site-packages even when it lives beneath
        # sys.prefix or /usr. -S below also prevents automatic site initialization.
        for site_root in sorted(self._site_package_roots(), key=lambda item: len(str(item))):
            if site_root.exists():
                args.extend(["--tmpfs", str(site_root)])

        # Bind only the selected plugin distribution after shared package roots are hidden.
        # site-packages is nested under sys.prefix: the parent mount must not cause
        # the explicit plugin mount to be silently skipped.
        plugin_root_value = (str(plugin_root_override.resolve()) if plugin_root_override is not None
                             else (self._validate_isolated_plugin_root(entry)
                                   if entry is not None and self._plugin_root(entry) else ""))
        plugin_target = Path("/opt/api-sentinel-plugin")
        if plugin_root_value:
            plugin_root = Path(plugin_root_value)
            if not plugin_root.is_dir():
                raise PluginError("isolated plugin distribution root is not a directory")
            self._add_bwrap_dir(args, plugin_target)
            args.extend(["--ro-bind", str(plugin_root), str(plugin_target)])

        # Mount only the public API shim; caller project directories and home files stay hidden.
        api_target = Path("/opt/api-sentinel")
        self._add_bwrap_dir(args, api_target)
        args.extend(["--ro-bind", str(api_root_dir), str(api_target)])
        certs = Path("/etc/ssl/certs")
        if certs.is_dir():
            self._add_bwrap_dir(args, certs)
            args.extend(["--ro-bind", str(certs), str(certs)])
        args.extend([
            "--dev", "/dev", "--proc", "/proc",
            "--size", str(PLUGIN_TMPFS_BYTES), "--tmpfs", "/tmp",
            "--clearenv", "--setenv", "PATH", "/usr/bin:/bin",
            "--setenv", "HOME", "/tmp", "--setenv", "TMPDIR", "/tmp",
            "--setenv", "LANG", "C.UTF-8", "--chdir", "/tmp",
            "--preserve-fds", "1", str(python), "-I", "-S", "-c", _PLUGIN_WORKER,
            name, str(api_target), "3", str(plugin_target) if plugin_root_value else "",
            *self._entry_point_target(entry),
        ])
        return args

    @staticmethod
    def _sbpl_literal(value: str) -> str:
        if any(ord(char) < 32 or ord(char) == 127 for char in value):
            raise PluginError("sandbox path contains unsupported control characters")
        return '"' + value.replace("\\", "\\\\").replace('"', '\\"') + '"'

    def _macos_command(self, sandbox_executable: str, name: str, entry: Any,
                       work_dir: Path, api_root_dir: Path,
                       plugin_root_override: Optional[Path] = None) -> list[str]:
        python = Path(sys.executable).resolve()
        readable = {
            api_root_dir.resolve(), python, Path("/System/Library"),
            Path("/usr/lib"), Path("/usr/bin"),
        }
        pyvenv_config = Path(sys.prefix).resolve() / "pyvenv.cfg"
        if pyvenv_config.is_file():
            readable.add(pyvenv_config)
        for key in ("stdlib", "platstdlib"):
            value = sysconfig.get_path(key)
            if isinstance(value, str) and value:
                readable.add(Path(value).resolve())
        for value in (sysconfig.get_config_var("LIBDIR"), sysconfig.get_config_var("LIBPL")):
            if isinstance(value, str) and value:
                readable.add(Path(value).resolve())
        plugin_root_value = (str(plugin_root_override.resolve()) if plugin_root_override is not None
                             else (self._validate_isolated_plugin_root(entry)
                                   if entry is not None and self._plugin_root(entry) else ""))
        if plugin_root_value:
            readable.add(Path(plugin_root_value).resolve())
        # Never grant read access to the entire filesystem (e.g. sys.prefix == '/').
        readable = {path for path in readable if path != Path("/") and path.exists()}

        api_literal = self._sbpl_literal(str(api_root_dir.resolve()))
        work_literal = self._sbpl_literal(str(work_dir.resolve()))
        python_literal = self._sbpl_literal(str(python))
        clauses = [
            "(version 1)",
            "(deny default)",
            "(deny network*)",
            "(deny process-fork*)",
            "(deny process-exec*)",
            "(allow sysctl-read)",
            '(allow file-read* (literal "/dev/null"))',
            '(allow file-write* (literal "/dev/null"))',
            '(allow file-read* (literal "/dev/random"))',
            '(allow file-read* (literal "/dev/urandom"))',
            f"(allow file-write* (subpath {work_literal}))",
            # Keep the API shim read-only even though the sibling workspace is writable.
            f"(deny file-write* (subpath {api_literal}))",
            f"(allow process-exec (literal {python_literal}))",
        ]
        for path in sorted(readable, key=lambda item: len(str(item))):
            clauses.append(f"(allow file-read* (subpath {self._sbpl_literal(str(path))}))")
        # stdlib may share a parent directory with site-packages; explicitly deny those
        # subtrees so the broader stdlib read grant cannot expose unrelated distributions.
        for site_root in sorted(self._site_package_roots(), key=lambda item: len(str(item))):
            if site_root.exists():
                clauses.append(f"(deny file-read* (subpath {self._sbpl_literal(str(site_root))}))")
        profile = "\n".join(clauses)
        # Use the staged, private distribution tree when supplied. Passing the original
        # installation root here would bypass staging and conflict with the sandbox's
        # explicit denial of shared site-packages on macOS.
        worker_plugin_root = (str(plugin_root_override.resolve())
                              if plugin_root_override is not None else self._plugin_root(entry))
        return [sandbox_executable, "-p", profile, str(python), "-I", "-S", "-c", _PLUGIN_WORKER,
                name, str(api_root_dir.resolve()), "3", worker_plugin_root,
                *self._entry_point_target(entry)]

    @staticmethod
    def _apply_resource_limits() -> None:
        """Apply inherited hard limits before the OS sandbox starts."""
        try:
            import resource
        except ImportError as exc:
            raise OSError("resource limits are unavailable") from exc

        limits = [
            (resource.RLIMIT_CORE, 0, 0),
            (resource.RLIMIT_CPU, PLUGIN_CPU_SECONDS, PLUGIN_CPU_SECONDS + 1),
            (resource.RLIMIT_FSIZE, PLUGIN_FILE_BYTES, PLUGIN_FILE_BYTES),
            (resource.RLIMIT_NOFILE, 32, 32),
        ]
        memory_limit = getattr(resource, "RLIMIT_AS", None)
        if memory_limit is None:
            raise OSError("address-space memory limits are unavailable; refusing unbounded plugin execution")
        limits.append((memory_limit, PLUGIN_MEMORY_BYTES, PLUGIN_MEMORY_BYTES))

        for resource_id, requested_soft, requested_hard in limits:
            _current_soft, current_hard = resource.getrlimit(resource_id)
            hard_cap = requested_hard if current_hard == resource.RLIM_INFINITY else min(requested_hard, current_hard)
            soft_cap = requested_soft if current_hard == resource.RLIM_INFINITY else min(requested_soft, current_hard)
            resource.setrlimit(resource_id, (min(soft_cap, hard_cap), hard_cap))

    @staticmethod
    def _prepare_sandbox_child(output_fd: int) -> None:
        # Bubblewrap preserves fd 3 only; pin the result channel there to avoid fd gaps/leaks.
        if output_fd != 3:
            os.dup2(output_fd, 3, inheritable=True)
            os.close(output_fd)
        PluginManager._apply_resource_limits()

    @staticmethod
    def _terminate_sandbox(process: subprocess.Popen[Any]) -> None:
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except (OSError, ProcessLookupError):
            try:
                process.kill()
            except OSError:
                pass
        if process.stdin is not None and not process.stdin.closed:
            try:
                process.stdin.close()
            except OSError:
                pass
        try:
            process.wait(timeout=1.5)
        except subprocess.TimeoutExpired:
            try:
                process.kill()
            except OSError:
                pass
            process.wait(timeout=1.5)

    def _run_external_sandboxed(self, name: str, payload: Mapping[str, Any], entry: Any) -> dict[str, Any]:
        backend, sandbox_executable = self._sandbox_backend()
        module_name, attribute_path = self._entry_point_target(entry)
        if not module_name:
            raise PluginError("external plugin entry point has an invalid import target")
        try:
            encoded_input = json.dumps(payload, ensure_ascii=False, allow_nan=False,
                                       separators=(",", ":")).encode("utf-8")
        except (TypeError, ValueError, RecursionError):
            raise PluginError("plugin input must contain finite JSON-compatible values") from None
        if len(encoded_input) > MAX_PLUGIN_INPUT_BYTES:
            raise PluginError(f"plugin input exceeds {MAX_PLUGIN_INPUT_BYTES} bytes")

        with tempfile.TemporaryDirectory(prefix="api-sentinel-plugin-") as temp_dir:
            root_dir = Path(temp_dir)
            api_root_dir = root_dir / "api"
            work_dir = root_dir / "work"
            api_root_dir.mkdir(mode=0o700)
            work_dir.mkdir(mode=0o700)
            staged_plugin_root = root_dir / "plugin"
            self._stage_plugin_distribution(entry, staged_plugin_root)
            api_module_copy = api_root_dir / "plugin_architecture.py"
            shutil.copyfile(Path(__file__).resolve(), api_module_copy)
            api_module_copy.chmod(0o400)
            if backend == "seatbelt":
                # Seatbelt grants writes only beneath work_dir; keep the result channel there.
                output = (work_dir / "plugin-output.json").open("w+b")
            else:
                output = tempfile.TemporaryFile(mode="w+b")
            output_fd = output.fileno()
            process = None
            try:
                if backend == "bubblewrap":
                    command = self._linux_command(sandbox_executable, name, entry, api_root_dir,
                                                  staged_plugin_root)
                else:
                    command = self._macos_command(sandbox_executable, name, entry,
                                                  work_dir, api_root_dir, staged_plugin_root)
                env = {
                    "PATH": "/usr/bin:/bin", "HOME": str(work_dir),
                    "TMPDIR": str(work_dir), "LANG": "C.UTF-8",
                }
                process = subprocess.Popen(
                    command, stdin=subprocess.PIPE, stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL, cwd=str(work_dir), env=env,
                    pass_fds=(output_fd,), close_fds=True, start_new_session=True,
                    preexec_fn=lambda: self._prepare_sandbox_child(output_fd) if os.name == "posix" else None,
                )
                try:
                    process.communicate(input=encoded_input, timeout=PLUGIN_TIMEOUT_SECONDS)
                except subprocess.TimeoutExpired:
                    self._terminate_sandbox(process)
                    raise PluginError(f"plugin exceeded the {PLUGIN_TIMEOUT_SECONDS}-second time limit") from None
                output.seek(0)
                raw = output.read(MAX_PLUGIN_OUTPUT_BYTES + 1)
            except (OSError, ValueError, subprocess.SubprocessError) as exc:
                if process is not None and process.poll() is None:
                    self._terminate_sandbox(process)
                raise PluginError(f"could not safely run the {backend} plugin sandbox: {type(exc).__name__}") from None
            finally:
                output.close()

            if process is None or process.returncode != 0:
                code = process.returncode if process is not None else "not-started"
                raise PluginError(f"plugin failed inside the {backend} sandbox (exit {code})")
            if len(raw) > MAX_PLUGIN_OUTPUT_BYTES:
                raise PluginError(f"plugin output exceeds {MAX_PLUGIN_OUTPUT_BYTES} bytes")

            def reject_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
                result: dict[str, Any] = {}
                for key, value in pairs:
                    if key in result:
                        raise ValueError("duplicate JSON key")
                    result[key] = value
                return result

            try:
                response = json.loads(
                    raw.decode("utf-8"), object_pairs_hook=reject_duplicates,
                    parse_constant=lambda value: (_ for _ in ()).throw(ValueError("invalid number")),
                )
            except (UnicodeDecodeError, json.JSONDecodeError, RecursionError, ValueError):
                raise PluginError("plugin sandbox returned an invalid result") from None
            if not isinstance(response, dict) or set(response) != {"manifest", "result"}:
                raise PluginError("plugin sandbox returned an invalid result shape")
            manifest_data = response.get("manifest")
            result = response.get("result")
            if not isinstance(manifest_data, dict) or not isinstance(result, dict):
                raise PluginError("plugin sandbox returned an invalid manifest or result")
            try:
                manifest = PluginManifest(**manifest_data).validate()
            except (TypeError, PluginError):
                raise PluginError("plugin returned an invalid manifest") from None
            if manifest.name != name:
                raise PluginError("plugin manifest name does not match the selected entry point")
            return {"plugin": asdict(manifest), "result": result}
    def run(self, name: str, payload: Mapping[str, Any], *, allow_external: bool = False) -> dict[str, Any]:
        if not isinstance(name, str) or not _NAME_RE.fullmatch(name):
            raise PluginError("invalid plugin name")
        if not isinstance(payload, Mapping):
            raise PluginError("plugin input root must be a JSON object")
        if name in self._builtins:
            plugin = self._builtins[name]
            manifest = plugin.manifest.validate()
            try:
                result = plugin.analyze(dict(payload))
                encoded = json.dumps(result, ensure_ascii=False, allow_nan=False, separators=(",", ":"))
            except (TypeError, ValueError, RecursionError):
                raise PluginError("plugin output must contain finite JSON-compatible values") from None
            if not isinstance(result, Mapping):
                raise PluginError("plugin output root must be a JSON object")
            if len(encoded.encode("utf-8")) > MAX_PLUGIN_OUTPUT_BYTES:
                raise PluginError(f"plugin output exceeds {MAX_PLUGIN_OUTPUT_BYTES} bytes")
            return {"plugin": asdict(manifest), "result": json.loads(encoded)}

        matches = [entry for entry in self._entry_points() if entry.name == name]
        if len(matches) != 1:
            raise PluginError(f"plugin {name!r} was not found uniquely; use --plugin-list")
        if not allow_external:
            raise PluginError(
                "external plugin execution is disabled by default; review the plugin and pass "
                "--allow-sandboxed-plugins to run it in a supported OS sandbox"
            )
        return self._run_external_sandboxed(name, payload, matches[0])


def load_plugin_input(path: str) -> dict[str, Any]:
    try:
        with Path(path).open("rb") as handle:
            raw = handle.read(MAX_PLUGIN_INPUT_BYTES + 1)
    except OSError:
        raise
    if len(raw) > MAX_PLUGIN_INPUT_BYTES:
        raise PluginError(f"plugin input exceeds {MAX_PLUGIN_INPUT_BYTES} bytes")

    def reject_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in pairs:
            if key in result:
                raise PluginError(f"duplicate JSON key {key!r}")
            result[key] = value
        return result

    try:
        parsed = json.loads(raw.decode("utf-8"), object_pairs_hook=reject_duplicates,
                            parse_constant=lambda value: (_ for _ in ()).throw(PluginError("non-standard JSON number")))
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError) as exc:
        raise PluginError(f"plugin input must be valid UTF-8 JSON ({type(exc).__name__})") from None
    if not isinstance(parsed, dict):
        raise PluginError("plugin input root must be a JSON object")
    return parsed
