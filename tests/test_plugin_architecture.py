from __future__ import annotations

import json
import platform
import shutil
import subprocess
import sys
import tempfile
import textwrap
from pathlib import Path

import pytest

import api_sentinel as sentinel
from plugin_architecture import (
    PLUGIN_API_VERSION, _PLUGIN_WORKER, PluginError, PluginManager, PluginManifest, SentinelPlugin, load_plugin_input,
)


def test_list_does_not_import_or_execute_external_entry_points(monkeypatch):
    class EP:
        name = "external-test"
        module = "external_mod"
        attr = "Plugin"
        dist = None
        def load(self):
            raise AssertionError("listing must not load an external plugin")
    monkeypatch.setattr(PluginManager, "_entry_points", staticmethod(lambda: [EP()]))
    rows = PluginManager().list_plugins()
    assert [row["name"] for row in rows] == ["report-overview", "external-test"]
    assert rows[1]["source"] == "external"
    assert rows[1]["api_version"] == "checked in sandbox"


def test_builtin_report_overview_returns_aggregates_only():
    result = PluginManager().run("report-overview", {
        "version": "0.27.0", "schema_version": 5, "status": "complete",
        "target": "https://tenant.example.test/orders/secret-id",
        "summary": {"confirmed": 1, "undetermined": 2, "incomplete": 0, "residue": 0},
        "findings": [{"category": "confirmed", "severity": "high", "status": "confirmed",
                      "check": "bola", "endpoint": "/orders/secret-id", "evidence": ["private"]}],
    })
    assert result["result"]["summary"]["confirmed"] == 1
    encoded = json.dumps(result)
    assert "secret-id" not in encoded and "private" not in encoded and "tenant.example" not in encoded


def test_plugin_rejects_invalid_names_and_unknown_plugins():
    manager = PluginManager()
    with pytest.raises(PluginError):
        manager.run("../bad", {})
    with pytest.raises(PluginError, match="not found"):
        manager.run("no-such-plugin", {})


def test_plugin_rejects_non_mapping_input_and_non_json_output():
    manager = PluginManager()
    with pytest.raises(PluginError, match="JSON object"):
        manager.run("report-overview", [])  # type: ignore[arg-type]

    class BadPlugin(SentinelPlugin):
        manifest = PluginManifest("bad-plugin", "1.0", PLUGIN_API_VERSION, "test")
        def analyze(self, payload):
            return {"not_json": object()}
    manager._builtins["bad-plugin"] = BadPlugin()
    with pytest.raises(PluginError, match="JSON-compatible"):
        manager.run("bad-plugin", {})


def test_plugin_rejects_api_version_mismatch():
    class OldPlugin(SentinelPlugin):
        manifest = PluginManifest("old-plugin", "1.0", "0.1", "old")
        def analyze(self, payload):
            return {}
    manager = PluginManager()
    manager._builtins["old-plugin"] = OldPlugin()
    with pytest.raises(PluginError, match="supported API"):
        manager.run("old-plugin", {})


def test_plugin_rejects_oversized_output():
    class BigPlugin(SentinelPlugin):
        manifest = PluginManifest("big-plugin", "1.0", PLUGIN_API_VERSION, "big")
        def analyze(self, payload):
            return {"blob": "x" * (1024 * 1024 + 1)}
    manager = PluginManager()
    manager._builtins["big-plugin"] = BigPlugin()
    with pytest.raises(PluginError, match="exceeds"):
        manager.run("big-plugin", {})


def test_plugin_input_rejects_duplicate_keys_and_non_object(tmp_path):
    p = tmp_path / "bad.json"
    p.write_text('{"x":1,"x":2}', encoding="utf-8")
    with pytest.raises(PluginError, match="duplicate"):
        load_plugin_input(str(p))
    p.write_text('[1,2]', encoding="utf-8")
    with pytest.raises(PluginError, match="root"):
        load_plugin_input(str(p))


def test_plugin_input_is_bounded(tmp_path):
    p = tmp_path / "large.json"
    p.write_bytes(b" " * (4 * 1024 * 1024 + 1))
    with pytest.raises(PluginError, match="exceeds"):
        load_plugin_input(str(p))


def test_cli_plugin_list_is_metadata_only(capsys):
    assert sentinel.cli(["--plugin-list"]) == sentinel.EXIT_OK
    output = capsys.readouterr().out
    assert "report-overview" in output
    assert "External plugin code was not imported" in output


def test_cli_runs_builtin_plugin_and_writes_output(tmp_path, capsys):
    source = tmp_path / "report.json"
    source.write_text(json.dumps({"version": "0.27.0", "schema_version": 5, "status": "complete",
                                  "summary": {"confirmed": 3}, "findings": []}), encoding="utf-8")
    output = tmp_path / "overview.json"
    code = sentinel.cli(["--plugin-run", "report-overview", "--plugin-input", str(source),
                         "--plugin-output", str(output)])
    assert code == sentinel.EXIT_OK
    payload = json.loads(output.read_text(encoding="utf-8"))
    assert payload["result"]["summary"]["confirmed"] == 3
    assert "completed" in capsys.readouterr().out


def test_cli_plugin_mode_refuses_active_scan_options(capsys):
    code = sentinel.cli(["--plugin-list", "--url", "https://example.test/items/{id}"])
    assert code == sentinel.EXIT_CONFIG
    assert "cannot be combined" in capsys.readouterr().err


def _external_fixture():
    class ExternalPlugin(SentinelPlugin):
        manifest = PluginManifest("external-test", "2.0", PLUGIN_API_VERSION, "external test")
        def analyze(self, payload):
            return {"input_keys": sorted(payload)}
    class EP:
        name = "external-test"
        module = "external_mod"
        attr = "Plugin"
        dist = None
        def load(self):
            raise AssertionError("external code must never be imported by the parent process")
    return ExternalPlugin, EP


def test_external_plugin_requires_optin_and_is_delegated_to_sandbox(monkeypatch):
    ExternalPlugin, EP = _external_fixture()
    monkeypatch.setattr(PluginManager, "_entry_points", staticmethod(lambda: [EP()]))
    manager = PluginManager()
    assert any(row["name"] == "external-test" for row in manager.list_plugins())
    with pytest.raises(PluginError, match="disabled by default"):
        manager.run("external-test", {"a": 1})

    calls = []
    def fake_runner(self, name, payload, entry):
        calls.append((name, dict(payload), entry.name))
        return {"plugin": {"name": "external-test", "version": "2.0", "api_version": "1.0",
                            "description": "external test"},
                "result": {"input_keys": sorted(payload)}}
    monkeypatch.setattr(PluginManager, "_run_external_sandboxed", fake_runner)
    result = manager.run("external-test", {"a": 1, "b": 2}, allow_external=True)
    assert result["plugin"]["version"] == "2.0"
    assert result["result"]["input_keys"] == ["a", "b"]
    assert calls == [("external-test", {"a": 1, "b": 2}, "external-test")]


def test_external_plugin_fails_closed_without_supported_sandbox(monkeypatch):
    _, EP = _external_fixture()
    monkeypatch.setattr(PluginManager, "_entry_points", staticmethod(lambda: [EP()]))
    monkeypatch.setattr("plugin_architecture.platform.system", lambda: "Windows")
    with pytest.raises(PluginError, match="no supported OS sandbox"):
        PluginManager().run("external-test", {}, allow_external=True)


def test_cli_external_plugin_uses_sandbox_and_keeps_legacy_flag_safe(monkeypatch, tmp_path, capsys):
    _, EP = _external_fixture()
    monkeypatch.setattr(PluginManager, "_entry_points", staticmethod(lambda: [EP()]))
    source = tmp_path / "input.json"
    source.write_text("{}", encoding="utf-8")

    denied = sentinel.cli(["--plugin-run", "external-test", "--plugin-input", str(source)])
    assert denied == sentinel.EXIT_CONFIG
    assert "disabled by default" in capsys.readouterr().err

    calls = []
    def fake_runner(self, name, payload, entry):
        calls.append(name)
        return {"plugin": {"name": name, "version": "2.0", "api_version": "1.0", "description": "safe"},
                "result": {"ok": True}}
    monkeypatch.setattr(PluginManager, "_run_external_sandboxed", fake_runner)
    allowed = sentinel.cli(["--plugin-run", "external-test", "--plugin-input", str(source),
                            "--allow-sandboxed-plugins"])
    assert allowed == sentinel.EXIT_OK
    captured = capsys.readouterr()
    assert "inside an OS sandbox" in captured.out
    assert "no sandbox is provided" not in captured.err
    assert calls == ["external-test"]

    # The old spelling is retained only as an alias to the sandboxed path; it cannot opt into unsafe execution.
    legacy = sentinel.cli(["--plugin-run", "external-test", "--plugin-input", str(source),
                           "--allow-unsafe-plugins"])
    assert legacy == sentinel.EXIT_OK
    capsys.readouterr()
    assert calls == ["external-test", "external-test"]


def test_linux_sandbox_command_uses_private_mounts_and_hardened_namespaces(tmp_path):
    import sys
    manager = PluginManager()
    api_root = tmp_path / "api"
    api_root.mkdir()
    command = manager._linux_command("/usr/bin/bwrap", "sample-plugin", object(), api_root)
    assert command[0] == "/usr/bin/bwrap"
    for option in ("--unshare-all", "--unshare-user", "--disable-userns",
                   "--cap-drop", "ALL", "--as-pid-1", "--die-with-parent", "--new-session"):
        assert option in command
    assert command.index("--unshare-user") < command.index("--disable-userns")
    assert "--assert-userns-disabled" not in command
    assert "--tmpfs" in command and "/tmp" in command
    assert "--size" in command
    assert "--clearenv" in command
    assert "--preserve-fds" in command and command[command.index("--preserve-fds") + 1] == "1"
    assert str(Path(sys.executable).resolve()) in command
    assert "/opt/api-sentinel" in command
    assert "sample-plugin" in command
    assert command[-4] == "3"
    assert command[-2:] == ["", ""]
    assert "--seccomp" not in command
    assert "-S" in command
    for site_root in PluginManager._site_package_roots():
        if site_root.exists():
            assert any(command[index] == "--tmpfs" and command[index + 1] == str(site_root)
                       for index in range(len(command) - 1))


def test_shared_site_packages_plugin_root_is_rejected(tmp_path, monkeypatch):
    manager = PluginManager()
    runtime = tmp_path / "python-runtime"
    plugin_root = runtime / "lib" / "python3.13" / "site-packages"
    plugin_root.mkdir(parents=True)
    monkeypatch.setattr("plugin_architecture.sys.prefix", str(runtime))
    monkeypatch.setattr("plugin_architecture.sys.base_prefix", str(runtime))
    monkeypatch.setattr("plugin_architecture.site.getsitepackages", lambda: [str(plugin_root)])
    entry = _SandboxTestEntryPoint(plugin_root)

    with pytest.raises(PluginError, match="shared Python environment"):
        manager._validate_isolated_plugin_root(entry)


def test_macos_sandbox_profile_denies_network_processes_and_api_writes(tmp_path):
    import sys
    manager = PluginManager()
    work_dir = tmp_path / "work"
    api_root = tmp_path / "api"
    work_dir.mkdir()
    api_root.mkdir()
    command = manager._macos_command("/usr/bin/sandbox-exec", "sample-plugin", object(),
                                     work_dir, api_root)
    profile = command[2]
    assert command[0] == "/usr/bin/sandbox-exec"
    assert "(deny default)" in profile
    assert "(deny network*)" in profile
    assert "(deny process-fork*)" in profile
    assert "(deny process-exec*)" in profile
    assert f'(allow process-exec (literal "{Path(sys.executable).resolve()}"))' in profile
    assert f'(allow file-read* (subpath "{Path(sys.executable).resolve()}"))' in profile
    assert f'(allow file-write* (subpath "{work_dir.resolve()}"))' in profile
    assert f'(deny file-write* (subpath "{api_root.resolve()}"))' in profile
    assert '(allow file-write* (literal "/dev/null"))' in profile
    assert "-S" in command
    for site_root in PluginManager._site_package_roots():
        if site_root.exists():
            assert f'(deny file-read* (subpath "{site_root}"))' in profile
    assert profile.index("(allow file-write* (subpath") < profile.index("(deny file-write* (subpath")
    assert '(allow file-read* (subpath "/"))' not in profile


def test_sbpl_literal_rejects_control_characters():
    with pytest.raises(PluginError, match="control characters"):
        PluginManager._sbpl_literal("/tmp/bad\npath")


@pytest.mark.skipif(sys.platform != "linux" or platform.machine().lower() not in ("x86_64", "amd64", "aarch64", "arm64"),
                    reason="Linux seccomp probe supports x86_64 and arm64")
def test_linux_worker_blocks_network_and_process_creation_but_allows_threads(tmp_path):
    root = tmp_path / "plugin-site"
    root.mkdir()
    plugin_code = textwrap.dedent('''
        import socket, subprocess, sys, threading
        class Probe:
            manifest = type("Manifest", (), {"name":"sandbox-probe", "version":"1.0", "api_version":"1.0", "description":"probe"})()
            def analyze(self, payload):
                result = {}
                def mark_thread():
                    result["thread_allowed"] = True
                thread = threading.Thread(target=mark_thread)
                thread.start()
                thread.join()
                try:
                    socket.socket()
                    result["network_blocked"] = False
                except OSError:
                    result["network_blocked"] = True
                try:
                    subprocess.run([sys.executable, "-c", "pass"], check=True)
                    result["process_creation_blocked"] = False
                except (OSError, subprocess.SubprocessError):
                    result["process_creation_blocked"] = True
                return result
    ''')
    (root / "probe.py").write_text(plugin_code, encoding="utf-8")
    dist = root / "sandbox_probe-1.0.dist-info"
    dist.mkdir()
    (dist / "METADATA").write_text(
        "Metadata-Version: 2.1\nName: sandbox-probe\nVersion: 1.0\n", encoding="utf-8")
    (dist / "entry_points.txt").write_text(
        "[api_sentinel.plugins]\nsandbox-probe = probe:Probe\n", encoding="utf-8")

    output = tempfile.TemporaryFile(mode="w+b")
    worker_code = f"exec({_PLUGIN_WORKER!r})"
    process = subprocess.Popen(
        [sys.executable, "-I", "-c", worker_code, "sandbox-probe", str(root), str(output.fileno()),
         str(root), "probe", "Probe"],
        stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
        pass_fds=(output.fileno(),), close_fds=True,
    )
    try:
        _stdout, stderr = process.communicate(b"{}", timeout=8)
    finally:
        if process.poll() is None:
            process.kill()
            process.wait(timeout=2)
    output.seek(0)
    raw = output.read(1024 * 1024 + 1)
    output.close()
    assert process.returncode == 0, stderr.decode("utf-8", errors="replace")
    response = json.loads(raw.decode("utf-8"))
    assert response["result"] == {
        "thread_allowed": True,
        "network_blocked": True,
        "process_creation_blocked": True,
    }


def test_resource_limits_disable_core_dumps_and_bound_descriptors():
    script = textwrap.dedent('''
        import json, resource
        from plugin_architecture import PluginManager
        PluginManager._apply_resource_limits()
        print(json.dumps({
            "core": resource.getrlimit(resource.RLIMIT_CORE),
            "nofile": resource.getrlimit(resource.RLIMIT_NOFILE),
            "cpu": resource.getrlimit(resource.RLIMIT_CPU),
            "fsize": resource.getrlimit(resource.RLIMIT_FSIZE),
        }))
    ''')
    result = subprocess.run([sys.executable, "-c", script], cwd=Path(__file__).resolve().parents[1],
                            text=True, capture_output=True, timeout=10, check=True)
    limits = json.loads(result.stdout)
    assert limits["core"] == [0, 0]
    assert limits["nofile"][0] <= 32 and limits["nofile"][1] <= 32
    assert limits["cpu"][0] <= 5 and limits["cpu"][1] <= 6
    assert limits["fsize"] == [2 * 1024 * 1024, 2 * 1024 * 1024]


def test_timeout_termination_kills_sandbox_process_group():
    manager = PluginManager()
    process = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"],
                               stdin=subprocess.PIPE, stdout=subprocess.DEVNULL,
                               stderr=subprocess.DEVNULL, start_new_session=True)
    manager._terminate_sandbox(process)
    assert process.poll() is not None


class _SandboxTestDistribution:
    def __init__(self, root: Path):
        self.root = root
        self.metadata = {"Name": "sandbox-probe"}
        self.version = "1.0"
        self.files = [Path("probe.py")]
        self.requires = []

    def locate_file(self, path):
        return self.root / str(path)


class _SandboxTestEntryPoint:
    name = "sandbox-probe"
    module = "probe"
    attr = "Probe"

    def __init__(self, root: Path):
        self.dist = _SandboxTestDistribution(root)

    def load(self):  # pragma: no cover - the parent must never call this
        raise AssertionError("external plugin code must only load in the sandbox")


def _create_live_sandbox_fixture(base: Path):
    root = base / "plugin-dist"
    root.mkdir()
    sentinel = base / "host-secret.txt"
    sentinel.write_text("host-only-secret", encoding="utf-8")
    plugin_code = """\
import os, socket, subprocess, time
from pathlib import Path
class Probe:
    manifest = type("Manifest", (), {
        "name": "sandbox-probe", "version": "1.0",
        "api_version": "1.0", "description": "live sandbox fixture"
    })()
    def analyze(self, payload):
        if payload.get("mode") == "hang":
            time.sleep(30)
        result = {}
        try:
            socket.socket()
            result["network_blocked"] = False
        except OSError:
            result["network_blocked"] = True
        try:
            subprocess.run(["/bin/sh", "-c", "true"], check=True,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            result["process_creation_blocked"] = False
        except (OSError, subprocess.SubprocessError):
            result["process_creation_blocked"] = True
        try:
            Path(payload["host_secret_path"]).read_text(encoding="utf-8")
            result["host_file_blocked"] = False
        except OSError:
            result["host_file_blocked"] = True
        try:
            Path(payload["host_secret_path"]).write_text("tampered", encoding="utf-8")
            result["host_write_blocked"] = False
        except OSError:
            result["host_write_blocked"] = True
        try:
            marker = Path(os.environ["TMPDIR"]) / "plugin-write-probe.txt"
            marker.write_text("inside", encoding="utf-8")
            result["workspace_write_allowed"] = marker.read_text(encoding="utf-8") == "inside"
        except OSError:
            result["workspace_write_allowed"] = False
        return result
"""
    (root / "probe.py").write_text(plugin_code, encoding="utf-8")
    dist = root / "sandbox_probe-1.0.dist-info"
    dist.mkdir()
    (dist / "METADATA").write_text(
        "Metadata-Version: 2.1\nName: sandbox-probe\nVersion: 1.0\n", encoding="utf-8")
    (dist / "entry_points.txt").write_text(
        "[api_sentinel.plugins]\nsandbox-probe = probe:Probe\n", encoding="utf-8")
    return root, sentinel


def _run_live_sandbox_probe(monkeypatch, root: Path, sentinel: Path, payload=None):
    monkeypatch.setattr(PluginManager, "_entry_points", staticmethod(lambda: [_SandboxTestEntryPoint(root)]))
    return PluginManager().run(
        "sandbox-probe", payload or {"host_secret_path": str(sentinel)}, allow_external=True)


@pytest.mark.skipif(sys.platform != "linux" or not shutil.which("bwrap"),
                    reason="live Bubblewrap integration requires Linux and bubblewrap")
def test_live_bubblewrap_blocks_host_files_network_and_processes(monkeypatch):
    # Keep the fixture outside /tmp because the sandbox replaces /tmp with a fresh tmpfs.
    base = Path(__file__).resolve().parents[1] / ".live-plugin-sandbox-test"
    base.mkdir(exist_ok=True)
    try:
        root, sentinel = _create_live_sandbox_fixture(base)
        try:
            result = _run_live_sandbox_probe(monkeypatch, root, sentinel)["result"]
        except PluginError as exc:
            # Namespace creation may be disabled by the host/container policy.
            if "could not safely run" in str(exc):
                pytest.skip(f"host kernel/container policy does not permit Bubblewrap: {exc}")
            raise
        assert result == {
            "network_blocked": True,
            "process_creation_blocked": True,
            "host_file_blocked": True,
            "host_write_blocked": True,
            "workspace_write_allowed": True,
        }
        with pytest.raises(PluginError, match="failed inside"):
            _run_live_sandbox_probe(monkeypatch, root, sentinel,
                                    {"mode": "crash", "host_secret_path": str(sentinel)})
        monkeypatch.setattr("plugin_architecture.PLUGIN_TIMEOUT_SECONDS", 0.3)
        with pytest.raises(PluginError, match="exceeded the 0.3-second time limit"):
            _run_live_sandbox_probe(monkeypatch, root, sentinel,
                                    {"mode": "hang", "host_secret_path": str(sentinel)})
    finally:
        shutil.rmtree(base, ignore_errors=True)


@pytest.mark.skipif(sys.platform != "darwin" or not shutil.which("sandbox-exec"),
                    reason="live Seatbelt integration requires macOS sandbox-exec")
def test_live_macos_seatbelt_blocks_host_files_network_and_processes(monkeypatch):
    base = Path(__file__).resolve().parents[1] / ".live-plugin-sandbox-test"
    base.mkdir(exist_ok=True)
    try:
        root, sentinel = _create_live_sandbox_fixture(base)
        result = _run_live_sandbox_probe(monkeypatch, root, sentinel)["result"]
        assert result == {
            "network_blocked": True,
            "process_creation_blocked": True,
            "host_file_blocked": True,
            "host_write_blocked": True,
            "workspace_write_allowed": True,
        }
        with pytest.raises(PluginError, match="failed inside"):
            _run_live_sandbox_probe(monkeypatch, root, sentinel,
                                    {"mode": "crash", "host_secret_path": str(sentinel)})
        monkeypatch.setattr("plugin_architecture.PLUGIN_TIMEOUT_SECONDS", 0.3)
        with pytest.raises(PluginError, match="exceeded the 0.3-second time limit"):
            _run_live_sandbox_probe(monkeypatch, root, sentinel,
                                    {"mode": "hang", "host_secret_path": str(sentinel)})
    finally:
        shutil.rmtree(base, ignore_errors=True)




def test_entry_point_target_is_resolved_from_metadata_without_loading():
    class Entry:
        value = "trusted_plugin.worker:Plugin"
    assert PluginManager._entry_point_target(Entry()) == ("trusted_plugin.worker", "Plugin")

    class InvalidEntry:
        value = "../outside:Plugin"
    assert PluginManager._entry_point_target(InvalidEntry()) == ("", "")


def test_plugin_distribution_staging_copies_only_plugin_and_declared_dependencies(tmp_path, monkeypatch):
    class FakeDistribution:
        def __init__(self, root, name, version, files, requires=()):
            self.root = Path(root)
            self.metadata = {"Name": name}
            self.version = version
            self.files = [Path(item) for item in files]
            self.requires = list(requires)
        def locate_file(self, item):
            return self.root / str(item)

    plugin_root = tmp_path / "shared-site-packages"
    dependency_root = plugin_root
    plugin_root.mkdir()
    (plugin_root / "sample_plugin.py").write_text("class Plugin: pass\n", encoding="utf-8")
    (plugin_root / "sample_plugin-1.0.dist-info").mkdir()
    (plugin_root / "sample_plugin-1.0.dist-info" / "METADATA").write_text(
        "Name: sample-plugin\nVersion: 1.0\n", encoding="utf-8")
    (plugin_root / "helper_lib.py").write_text("VALUE = 42\n", encoding="utf-8")
    (plugin_root / "helper_lib-2.0.dist-info").mkdir()
    (plugin_root / "helper_lib-2.0.dist-info" / "METADATA").write_text(
        "Name: helper-lib\nVersion: 2.0\n", encoding="utf-8")
    (plugin_root / "unrelated_secret_package.py").write_text("SECRET = True\n", encoding="utf-8")

    dependency = FakeDistribution(dependency_root, "helper-lib", "2.0", [
        "helper_lib.py", "helper_lib-2.0.dist-info/METADATA"
    ])
    plugin = FakeDistribution(plugin_root, "sample-plugin", "1.0", [
        "sample_plugin.py", "sample_plugin-1.0.dist-info/METADATA"
    ], ["helper-lib>=1.0"])
    class Entry:
        module = "sample_plugin"
        attr = "Plugin"
        dist = plugin
    unrelated_a = FakeDistribution(plugin_root, "unrelated-extra", "1.0", [])
    unrelated_b = FakeDistribution(plugin_root, "unrelated_extra", "2.0", [])
    monkeypatch.setattr(
        "importlib.metadata.distributions",
        lambda: [plugin, dependency, unrelated_a, unrelated_b],
    )

    destination = tmp_path / "staged-plugin"
    staged = PluginManager._stage_plugin_distribution(Entry(), destination)
    assert (staged / "sample_plugin.py").is_file()
    assert (staged / "helper_lib.py").is_file()
    assert (staged / "sample_plugin-1.0.dist-info" / "METADATA").is_file()
    assert not (staged / "unrelated_secret_package.py").exists()

def test_plugin_distribution_staging_rejects_duplicate_required_dependency(tmp_path, monkeypatch):
    class FakeDistribution:
        def __init__(self, root, name, files, requires=()):
            self.root = Path(root)
            self.metadata = {"Name": name}
            self.version = "2.0"
            self.files = [Path(item) for item in files]
            self.requires = list(requires)

        def locate_file(self, item):
            return self.root / str(item)

    root = tmp_path / "site-packages"
    root.mkdir()
    (root / "plugin.py").write_text("VALUE = 1\\n", encoding="utf-8")
    (root / "helper.py").write_text("VALUE = 2\\n", encoding="utf-8")

    plugin = FakeDistribution(root, "sample-plugin", ["plugin.py"], ["helper-lib>=1.0"])
    dependency = FakeDistribution(root, "helper-lib", ["helper.py"])
    duplicate = FakeDistribution(root, "helper_lib", [])

    class Entry:
        module = "plugin"
        attr = "Plugin"
        dist = plugin

    monkeypatch.setattr(
        "importlib.metadata.distributions",
        lambda: [plugin, dependency, duplicate],
    )

    with pytest.raises(PluginError, match="ambiguous installed distribution metadata"):
        PluginManager._stage_plugin_distribution(Entry(), tmp_path / "stage")


def test_plugin_distribution_staging_rejects_unsafe_paths(tmp_path, monkeypatch):
    class FakeDistribution:
        metadata = {"Name": "unsafe-plugin"}
        version = "1.0"
        requires = []
        files = [Path("../outside.py")]
        def __init__(self, root):
            self.root = Path(root)
        def locate_file(self, item):
            return self.root / str(item)
    root = tmp_path / "site-packages"
    root.mkdir()
    class Entry:
        module = "outside"
        attr = "Plugin"
        dist = FakeDistribution(root)
    monkeypatch.setattr("importlib.metadata.distributions", lambda: [Entry.dist])
    with pytest.raises(PluginError, match="unsafe file path"):
        PluginManager._stage_plugin_distribution(Entry(), tmp_path / "stage")


def test_plugin_distribution_staging_rejects_missing_dependencies(tmp_path, monkeypatch):
    class FakeDistribution:
        metadata = {"Name": "plugin-with-missing-dependency"}
        version = "1.0"
        requires = ["missing-helper>=1"]
        files = [Path("plugin.py")]
        def __init__(self, root):
            self.root = Path(root)
            (self.root / "plugin.py").write_text("VALUE = 1\n", encoding="utf-8")
        def locate_file(self, item):
            return self.root / str(item)
    root = tmp_path / "site-packages"
    root.mkdir()
    class Entry:
        module = "plugin"
        attr = "Plugin"
        dist = FakeDistribution(root)
    monkeypatch.setattr("importlib.metadata.distributions", lambda: [Entry.dist])
    with pytest.raises(PluginError, match="not installed"):
        PluginManager._stage_plugin_distribution(Entry(), tmp_path / "stage")


def test_plugin_distribution_root_is_passed_to_isolated_worker(tmp_path):
    manager = PluginManager()
    root = tmp_path / "site-packages"
    root.mkdir()
    entry = _SandboxTestEntryPoint(root)
    assert manager._plugin_root(entry) == str(root.resolve())
    assert manager._plugin_root(object()) == ""


def test_worker_receives_explicit_plugin_root_and_parent_resolved_target():
    assert 'plugin_root = sys.argv[4] if len(sys.argv) > 4 else ""' in _PLUGIN_WORKER
    assert 'module_name = sys.argv[5] if len(sys.argv) > 5 else ""' in _PLUGIN_WORKER
    assert "if plugin_root and plugin_root not in sys.path" in _PLUGIN_WORKER
    assert "importlib.import_module(module_name)" in _PLUGIN_WORKER
    assert "metadata.entry_points()" not in _PLUGIN_WORKER


def test_bubblewrap_mounts_the_explicit_plugin_distribution_read_only(tmp_path):
    manager = PluginManager()
    plugin_root = tmp_path / "third-party-site"
    plugin_root.mkdir()
    api_root = tmp_path / "api"
    api_root.mkdir()
    command = manager._linux_command(
        "/usr/bin/bwrap", "sample-plugin", _SandboxTestEntryPoint(plugin_root), api_root)
    assert str(plugin_root.resolve()) in command
    assert manager._plugin_root(_SandboxTestEntryPoint(plugin_root)) == str(plugin_root.resolve())
    bind_index = command.index("--ro-bind")
    # The plugin root is included in the set of read-only source mounts.
    assert any(command[index] == "--ro-bind" and command[index + 1] == str(plugin_root.resolve())
               for index in range(len(command) - 2))



def test_macos_worker_receives_staged_plugin_distribution(tmp_path):
    manager = PluginManager()
    source_root = tmp_path / "installed-plugin"
    staged_root = tmp_path / "private-stage"
    api_root = tmp_path / "api"
    work_dir = tmp_path / "work"
    for directory in (source_root, staged_root, api_root, work_dir):
        directory.mkdir()
    command = manager._macos_command(
        "/usr/bin/sandbox-exec", "sample-plugin", _SandboxTestEntryPoint(source_root),
        work_dir, api_root, staged_root,
    )
    # Worker argv: name, API root, output fd, plugin root, module, attribute.
    assert command[-3] == str(staged_root.resolve())
    assert command[-3] != str(source_root.resolve())


def test_external_plugin_workspace_is_removed_after_worker_failure(tmp_path, monkeypatch):
    import plugin_architecture as plugin_module

    class Entry:
        name = "external-test"
        module = "external_mod"
        attr = "Plugin"
        dist = None

    manager = PluginManager()
    monkeypatch.setattr(manager, "_sandbox_backend", lambda: ("seatbelt", "sandbox-exec"))

    def stage(_entry, destination):
        destination.mkdir(mode=0o700, parents=True)
        (destination / "staged.marker").write_text("private", encoding="utf-8")
        return destination

    monkeypatch.setattr(manager, "_stage_plugin_distribution", stage)
    monkeypatch.setattr(
        manager, "_macos_command",
        lambda *args, **kwargs: [sys.executable, "-c", "raise SystemExit(7)"],
    )

    real_temp_directory = plugin_module.tempfile.TemporaryDirectory
    created_paths = []

    def tracked_temp_directory(*args, **kwargs):
        context = real_temp_directory(*args, **kwargs)
        created_paths.append(Path(context.name))
        return context

    monkeypatch.setattr(plugin_module.tempfile, "TemporaryDirectory", tracked_temp_directory)
    with pytest.raises(PluginError, match="failed inside"):
        manager._run_external_sandboxed("external-test", {"safe": True}, Entry())

    assert len(created_paths) == 1
    assert not created_paths[0].exists()

def test_prepare_sandbox_child_pins_result_descriptor_at_fd_three(monkeypatch):
    import os
    calls = []
    monkeypatch.setattr(os, "dup2", lambda source, target, inheritable=False: calls.append((source, target, inheritable)))
    monkeypatch.setattr(os, "close", lambda fd: calls.append(("close", fd)))
    monkeypatch.setattr(PluginManager, "_apply_resource_limits", staticmethod(lambda: calls.append(("limits",))))
    PluginManager._prepare_sandbox_child(19)
    assert calls == [(19, 3, True), ("close", 19), ("limits",)]


def test_plugin_staging_requires_entry_point_module_to_belong_to_selected_distribution(tmp_path):
    root = tmp_path / "plugin-dist"
    root.mkdir()
    (root / "other.py").write_text("VALUE = 'not the entry point'\\n", encoding="utf-8")
    entry = _SandboxTestEntryPoint(root)
    entry.module = "os"
    entry.dist.files = [Path("other.py")]
    with pytest.raises(PluginError, match="not owned by the selected distribution"):
        PluginManager._stage_plugin_distribution(entry, tmp_path / "stage")


def test_plugin_staging_accepts_owned_nested_entry_point_module(tmp_path):
    root = tmp_path / "plugin-dist"
    root.mkdir()
    package = root / "sample_package"
    package.mkdir()
    (package / "__init__.py").write_text("", encoding="utf-8")
    (package / "plugin.py").write_text("class Plugin: pass\\n", encoding="utf-8")

    class Dist(_SandboxTestDistribution):
        def __init__(self, path):
            super().__init__(path)
            self.files = [Path("sample_package/__init__.py"), Path("sample_package/plugin.py")]

    class Entry(_SandboxTestEntryPoint):
        module = "sample_package.plugin"

        def __init__(self, path):
            self.dist = Dist(path)

    stage = PluginManager._stage_plugin_distribution(Entry(root), tmp_path / "stage")
    assert (stage / "sample_package" / "plugin.py").is_file()


def test_plugin_cli_output_is_valid_redacted_json_and_preserves_aggregate_labels(tmp_path, monkeypatch, capsys):
    source = tmp_path / "input.json"
    source.write_text("{}", encoding="utf-8")
    output = tmp_path / "plugin-output.json"

    plugin_result = {
        "plugin": {"name": "report-overview", "version": "1.0.0", "api_version": "1.0",
                   "description": "overview"},
        "result": {
            "finding_categories": {"authorization": 2, "token": 1},
            "access_token": "must-not-be-exported",
            "message": "token=must-not-be-exported",
        },
    }
    monkeypatch.setattr(PluginManager, "run", lambda self, name, payload, **kwargs: plugin_result)

    code = sentinel.cli(["--plugin-run", "report-overview", "--plugin-input", str(source),
                         "--plugin-output", str(output)])
    assert code == sentinel.EXIT_OK
    captured = capsys.readouterr()

    exported = json.loads(output.read_text(encoding="utf-8"))
    assert exported["result"]["finding_categories"] == {"authorization": 2, "token": 1}
    assert exported["result"]["access_token"] == "[REDACTED]"
    assert "must-not-be-exported" not in output.read_text(encoding="utf-8")

    # Console JSON is written through the structured-redaction path too; harmless
    # aggregate labels remain visible rather than being corrupted by text regexes.
    assert '"authorization": 2' in captured.out
    assert "must-not-be-exported" not in captured.out
