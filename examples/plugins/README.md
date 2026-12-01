# Writing an API Sentinel plugin

`operation_counter.py` is a small external-plugin example. It consumes a local JSON
object and returns aggregate method counts. It does not send requests or read files.

A distributable plugin package should:

1. Import `PluginManifest` and `SentinelPlugin` from `plugin_architecture`.
2. Expose a class with a class-level `manifest` using plugin API version `1.0`.
3. Implement `analyze(payload)` and return a JSON-compatible mapping.
4. Register the class as an entry point in its own `pyproject.toml`:

   ```toml
   [project.entry-points."api_sentinel.plugins"]
   operation-counter = "my_plugin.operation_counter:OperationCounter"
   ```

After installing the package, `api-sentinel --plugin-list` displays its entry point.
The user explicitly runs it with `--plugin-run operation-counter --plugin-input input.json --allow-sandboxed-plugins`.

**Trust boundary:** listing plugins never imports their code. Explicit third-party execution
uses a separate interpreter under bubblewrap on Linux or Seatbelt (`sandbox-exec`) on macOS.
If the OS sandbox is unavailable, the run is refused; there is no unsandboxed fallback.
The sandbox is defense-in-depth, not a formal guarantee against every OS or kernel escape.
Review plugin source before installing it. Windows currently fails closed for external plugins.
