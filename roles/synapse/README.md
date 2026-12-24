# Synapse Role

This role installs Synapse from the Gen0Sec package repositories and configures it.

## Role Variables

- `gen0sec_repo_key`: repository key (default: `GEN0SEC_REPO_KEY` from the control machine's environment). Required.
- `synapse_config_mode`: `agent` (default) or `proxy`.
- `synapse_ml`: install the `-ml` package (default: `false`)
- `synapse_version`: `""` for the repository's current version, or a pin such as `0.9.0` or `0.9.0~rc.1`
- `synapse_package_state`: `present` (default) or `latest`
- `synapse_service_state`: `started` (default) or `stopped`
- `synapse_apt_url`, `synapse_rpm_url`, `synapse_apt_suite`, `synapse_apt_component`, `synapse_apt_keyring`, `synapse_keyserver_url`, `synapse_repo_key_fingerprint`: repository and signing key settings
- `gen0sec_api_key`: Gen0Sec API key to set in config.yaml (optional)
- `synapse_config_network_interfaces`: per-interface XDP attach and features (`network.interfaces`); replaces `synapse_config_network_iface`/`_ifaces` when set
- `synapse_config_capture_*`, `synapse_config_firewall_*`, `synapse_config_ids_*`, `synapse_config_ml_*`: the capture, firewall/smart firewall, IDS and ML switches. Each section is written only when one of its variables is set; unset, Synapse's code defaults apply, and the IDS is off. See `defaults/main.yml` for the list
- `synapse_config_tags`, `synapse_config_exclude_tags`: the agent's rule segmentation selectors (`tags:`, `exclude_tags:`). The agent loads a rule the platform tagged with a segment tag only when one of its tags matches a selector and none matches an exclude; untagged rules always load. Unset, there are no selectors and every rule loads. The policy role creates segment tags (`segment_tags` in a policy file). Both variables must be lists. A selector is 1 to 64 of `a-z`, `0-9`, `_` and `-`, with an optional trailing `*` (a prefix match, not counted in the 64); a bare `*`, upper case, spaces and a `*` anywhere but the end are invalid. The role refuses an invalid selector before it installs anything, because the agent would keep it and never match it.
- `synapse_config_proxy_listeners`: the proxy's named listeners (`proxy.listeners:`, proxy mode only). A list of `name`, `address` and `mode` (`http` serves plaintext, `tls` terminates TLS; it is never inferred from the port), and an optional `tcp_mss` (88 to 32767). Unset, null or empty, the role writes `address_http` and `address_tls` (`synapse_config_proxy_address_http`, `synapse_config_proxy_address_tls`; `0.0.0.0:80` and `0.0.0.0:443`) and the output is unchanged. When set, only `listeners:` is written, because Synapse refuses a file that sets both forms. The role refuses a list with a repeated name or address, a missing field, a `mode` other than `http` or `tls`, a `tcp_mss` out of range or an unknown key, before it installs anything. Hosts bind to listeners by name in the upstreams file (`listeners: [name]`).
- `synapse_config_snippet`: the `snippet:` section (axon Lua snippets), written as given. The Lua files come from the [axon role](../axon/README.md) (`axon_files`), which runs first, because the config check that guards `config.yaml` loads every file the section names. Unset, there is no `snippet:` section.
- `synapse_config_logging_file_enabled`, `_directory`, `_max_size`, `_file_count`: the application log files. Without them a daemonized Synapse's log, including its startup errors, is not kept anywhere
- ACME: Synapse 0.9.0 removed its embedded ACME client, and the role no longer renders `proxy.acme`. A play that sets `synapse_config_acme_enabled: true` is refused before anything is installed. Get certificates with certbot or another external client and point `proxy.certificates` (`synapse_config_proxy_certificates`) at them. The WAF still lets `/.well-known/acme-challenge/<token>` through
- `clamav_enabled`: Enable ClamAV installation and configuration (default: `true`)
- `redis_enabled`: Enable Redis installation (default: `true`)

## What This Role Does

1. Checks the OS (Debian family, or RHEL family with dnf), the key and the variables, and picks the package
2. Sets up the APT or DNF repository with the key in a root-only file; the signing key must be exactly one primary key with the pinned fingerprint. The package index is refreshed whenever the credential, the key or the source changed
3. Installs dependencies (curl, sed), and optionally ClamAV and Redis
4. Removes a legacy `synapse.service` that matches the old role exactly (only once the repository works, so a wrong key leaves the host as it was)
5. Removes the other three Synapse packages and installs the chosen one
6. Renders `/etc/synapse/config.yaml` (0640), checked with `synapse --check-config` before it replaces the live file when supported; `/etc/synapse` is 0750
7. Restarts on a config change, then enables and starts the unit named after the package

Secret files are re-checked to be root-only on every run, and tasks that handle
the key use `no_log` and `diff: false`.

## Usage

```yaml
- hosts: all
  roles:
    - synapse
```

With variables (keep the repository key in the environment or a vault):

```yaml
- hosts: all
  roles:
    - role: synapse
      vars:
        synapse_config_mode: proxy
        synapse_version: "0.9.0"
```
