# axon role

Puts Lua snippet files on the host for Synapse's axon snippets, the
`snippet:` section that the synapse role writes from `synapse_config_snippet`.
It runs before the synapse role in `playbook.yml`, because the
`synapse --check-config` that guards `config.yaml` loads every file the
section names: a file that is not there yet fails the check, and the old
config stays. While `axon_files` is empty the role does nothing, unless
`axon_prune` is true: then it removes every `*.lua` file in `axon_dir`.

```yaml
axon_files:
  - files/axon/00_common.lua
  - files/axon/10_outbound_portscan.lua

synapse_config_snippet:
  enabled: true
  shared_dicts: [{ name: scan_seen, entries: 200000 }]
  flow_by_axon:
    files:
      - /etc/synapse/axon/00_common.lua
      - /etc/synapse/axon/10_outbound_portscan.lua
    allow_block: false
```

The snippets themselves need a Synapse built with the `axon` feature. For
working examples, see the axon use-cases in
[gen0sec/example](https://github.com/gen0sec/example/tree/main/use-cases).

## Variables

| Variable | Default | Meaning |
|---|---|---|
| `axon_files` | `[]` | Lua files on the control machine: absolute, or relative to the playbook's directory or its `files/`. Each is installed under `axon_dir` with its own name; the names must be distinct and end in `.lua`. |
| `axon_dir` | `/etc/synapse/axon` | Where they go. A directory of their own: `/`, `/etc`, `/etc/synapse` and a path with a `.` or `..` segment are refused. A trailing `/` is ignored. |
| `axon_owner`, `axon_group` | `root` | Owner of the directory and the files, which are mode 0644. Synapse refuses a snippet file that is world-writable or owned by another user than the one it runs as (`synapse_config_daemon_user`, root by default). |
| `axon_prune` | `false` | `true` removes the `*.lua` files in `axon_dir` that `axon_files` does not list, such as a renamed snippet. Nothing else in the directory is touched. |
| `axon_manage_service` | `true` | `false` skips the reload (for tests). |

## Reload, not restart

A changed or removed file reloads the agent (`SIGHUP`). Synapse re-reads the
snippet files and keeps its shared dictionaries, so counters such as "ports
seen from this source" survive. A change to `config.yaml`, such as a file added
to `files:`, restarts the agent through the synapse role's handler, which
empties the dictionaries. No reload is sent while `synapse_service_state` is
`stopped`.
