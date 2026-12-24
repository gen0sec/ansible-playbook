#!/usr/bin/env bash
# Render roles/synapse/templates/config.yaml.j2 for several variable
# sets and validate each result with `synapse --check-config`.
#
# Synapse 0.8.9 and later have --check-config. Without a synapse binary the
# binary step is skipped, visibly: each variant prints a SKIP line and the run
# ends with a count, while the render and the line checks below still run. CI
# has no binary. To run the full check, point it at a release binary:
#
#   SYNAPSE_BIN=/path/to/synapse test/render_and_check.sh
#
# A variant passes when the checker exits 0 and reports no unused (unknown)
# config key ("Unused config options in ..."). The checker also warns that the
# default security_rules.yaml is absent; that is about the host, not the
# template, and is ignored. Needs ansible-playbook.
set -u

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
# Only the default lookup of `synapse` on PATH may be skipped. A SYNAPSE_BIN
# that was set explicitly but is missing or has no --check-config is an error.
if [ -n "${SYNAPSE_BIN:-}" ]; then explicit_bin=1; else explicit_bin=0; fi
SYNAPSE_BIN="${SYNAPSE_BIN:-synapse}"
have_bin=0
skipped=0
if ! command -v "$SYNAPSE_BIN" >/dev/null 2>&1; then
  if [ "$explicit_bin" -eq 1 ]; then
    echo "FAIL: SYNAPSE_BIN='$SYNAPSE_BIN' was set but is not an executable"; exit 1
  fi
  echo "SKIP: synapse binary '$SYNAPSE_BIN' not found; --check-config will not run (set SYNAPSE_BIN to run it)"
elif ! "$SYNAPSE_BIN" --help 2>&1 | grep -q -- '--check-config'; then
  if [ "$explicit_bin" -eq 1 ]; then
    echo "FAIL: SYNAPSE_BIN='$SYNAPSE_BIN' has no --check-config flag"; exit 1
  fi
  echo "SKIP: '$SYNAPSE_BIN' has no --check-config flag; it will not run (set SYNAPSE_BIN to a build that has it)"
else
  have_bin=1
fi
OUT="$(mktemp -d)"
trap 'rm -rf "$OUT"' EXIT

cat > "$OUT/render.yml" <<'PLAY'
- hosts: localhost
  connection: local
  gather_facts: false
  vars_files:
    - "{{ role_dir }}/defaults/main.yml"
    - "{{ group_vars_file }}"
  tasks:
    - ansible.builtin.template:
        src: "{{ role_dir }}/templates/config.yaml.j2"
        dest: "{{ out }}"
PLAY

# name|extra vars (JSON)|ERE that must match the rendered file|ERE that must not match
# (the last two are optional)
# shellcheck disable=SC2016  # $HOME_NET is a Suricata variable, not shell
VARIANTS=(
  'agent|{"synapse_config_mode":"agent"}|^platform:|^proxy:'
  'agent_default_mode|{}'
  'proxy|{"synapse_config_mode":"proxy"}|^proxy:'
  'proxy_geoip_defaults|{"synapse_config_mode":"proxy"}|^      path: "/var/lib/synapse/ipinfo_lite.mmdb"$|^      path: "?/var/lib/synapse"?$|GeoLite2-(ASN|City)'
  'proxy_redis_disabled|{"synapse_config_mode":"proxy","redis_enabled":false}|^    url: ""$'
  'proxy_redis_disabled_remote_url|{"synapse_config_mode":"proxy","redis_enabled":false,"synapse_config_redis_url":"redis://r.example:6379/0"}|^    url: "redis://r.example:6379/0"$'
  'proxy_clamav|{"synapse_config_mode":"proxy","clamav_enabled":true,"synapse_config_content_scanning_enabled":true,"synapse_config_content_scanning_clamav_server":"127.0.0.1:3310"}'
  'proxy_no_clamav|{"synapse_config_mode":"proxy","clamav_enabled":false,"synapse_config_content_scanning_enabled":false}'
  'proxy_redis_ssl|{"synapse_config_mode":"proxy","redis_enabled":true,"synapse_config_redis_ssl":true,"synapse_config_redis_ssl_ca_cert_path":"/etc/ssl/ca.pem","synapse_config_redis_ssl_client_cert_path":"/etc/ssl/c.pem","synapse_config_redis_ssl_client_key_path":"/etc/ssl/c.key","synapse_config_redis_ssl_insecure":false}'
  'agent_fingerprint_log_file|{"synapse_config_mode":"agent","synapse_config_logging_fingerprint_log_file":"/var/log/synapse/fp.log"}'
  'proxy_api_key|{"synapse_config_mode":"proxy","synapse_config_platform_api_key":"test-key"}'
  'proxy_no_acme|{"synapse_config_mode":"proxy"}|^proxy:|(^|[[:space:]])acme:'
  'agent_interfaces|{"synapse_config_mode":"agent","synapse_config_network_interfaces":{"wan":{"match":{"name":"eth1"},"features":["firewall","ids","smart_firewall","fingerprint"],"require_native":true},"lan":{"match":{"pattern":"enp3s*"},"features":["firewall"]}},"synapse_config_ids_enabled":true,"synapse_config_firewall_amygdala_enabled":true}|^  interfaces:$|^  iface:'
  'agent_sensor|{"synapse_config_mode":"agent","synapse_config_network_interfaces":{"p0":{"match":{"name":"eth1"},"features":["firewall","ids"]}},"synapse_config_capture_enabled":true,"synapse_config_capture_mode":"xdp","synapse_config_firewall_enabled":true,"synapse_config_firewall_mode":"xdp","synapse_config_firewall_amygdala_enabled":true,"synapse_config_ids_enabled":true,"synapse_config_ids_capture_mode":"xdp","synapse_config_ids_rule_paths":["/etc/synapse/rules/*.rules"],"synapse_config_ids_enforce_block":true,"synapse_config_ids_snaplen":2048,"synapse_config_ids_address_vars":{"HOME_NET":"[10.0.0.0/8]","EXTERNAL_NET":"!$HOME_NET"},"synapse_config_ml_fingerprint_classifier_enabled":true,"synapse_config_ml_traffic_classifier_enabled":true}|^  enforce_block: true$'
  'agent_ids_off|{"synapse_config_mode":"agent","synapse_config_ids_enabled":false}|^  enabled: false$|^firewall:'
  'agent_snippet|{"synapse_config_mode":"agent","synapse_config_snippet":{"enabled":true,"shared_dicts":[{"name":"seen","entries":1000}],"flow_by_axon":{"block":"local n = axon.shared.seen\nreturn nil\n","allow_block":false}}}|^    allow_block: false$'
  'agent_no_snippet|{"synapse_config_mode":"agent"}||^snippet:'
  'agent_tags|{"synapse_config_mode":"agent","synapse_config_tags":["wan-edge","site-*"],"synapse_config_exclude_tags":["lab"]}|^exclude_tags: \["lab"\]$'
  'agent_tags_max|{"synapse_config_mode":"agent","synapse_config_tags":["aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa*"]}|^tags: \["aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\*"\]$'
  'agent_no_tags|{"synapse_config_mode":"agent"}||^(tags|exclude_tags):'
  'proxy_listeners|{"synapse_config_mode":"proxy","synapse_config_proxy_listeners":[{"name":"public","address":"0.0.0.0:443","mode":"tls","tcp_mss":1360},{"name":"public-http","address":"0.0.0.0:80","mode":"http"}]}|^  listeners:$|^  address_(http|tls):'
  'proxy_listeners_tcp_mss|{"synapse_config_mode":"proxy","synapse_config_proxy_listeners":[{"name":"public","address":"0.0.0.0:443","mode":"tls","tcp_mss":1360},{"name":"public-http","address":"0.0.0.0:80","mode":"http"}]}|^      tcp_mss: 1360$'
  'proxy_no_listeners|{"synapse_config_mode":"proxy"}|^  address_http: "?0\.0\.0\.0:80"?$|^  listeners:'
  'proxy_empty_listeners|{"synapse_config_mode":"proxy","synapse_config_proxy_listeners":[]}|^  address_tls: "?0\.0\.0\.0:443"?$|^  listeners:'
  'agent_file_logging|{"synapse_config_mode":"agent","synapse_config_logging_file_enabled":true,"synapse_config_logging_directory":"/var/log/synapse","synapse_config_logging_max_size":1048576,"synapse_config_logging_file_count":5}|^  file_logging_enabled: true$'
  'agent_no_file_logging_keys|{"synapse_config_mode":"agent"}||^  (file_logging_enabled|log_directory|max_log_size|log_file_count):'
)

rc=0
for v in "${VARIANTS[@]}"; do
  IFS='|' read -r name vars must_match must_not_match <<< "$v"
  cfg="$OUT/$name.yaml"
  if ! ANSIBLE_LOCALHOST_WARNING=False ANSIBLE_INVENTORY_UNPARSED_WARNING=False \
      ansible-playbook -i localhost, "$OUT/render.yml" \
      -e "role_dir=$ROOT/roles/synapse" \
      -e "group_vars_file=$ROOT/group_vars/all_example.yml" \
      -e "out=$cfg" \
      -e '{"ansible_facts":{"default_ipv4":{"interface":"eth0"}}}' \
      -e "$vars" > "$OUT/$name.render.log" 2>&1; then
    echo "FAIL $name: render error"; cat "$OUT/$name.render.log"; rc=1; continue
  fi
  st=0
  : > "$OUT/$name.check.log"
  if [ "$have_bin" -eq 1 ]; then
    "$SYNAPSE_BIN" --check-config -c "$cfg" \
      --upstream-conf "$ROOT/roles/synapse/files/upstreams_example.yaml" > "$OUT/$name.check.log" 2>&1
    st=$?
  fi
  if [ "$st" -ne 0 ] || grep -qiE 'unused config|unknown' "$OUT/$name.check.log"; then
    echo "FAIL $name (exit $st)"; cat "$OUT/$name.check.log"; rc=1
  elif [ -n "${must_match:-}" ] && ! grep -qE -- "$must_match" "$cfg"; then
    echo "FAIL $name: rendered config lacks a line matching: $must_match"; rc=1
  elif [ -n "${must_not_match:-}" ] && grep -qE -- "$must_not_match" "$cfg"; then
    echo "FAIL $name: rendered config has a line matching: $must_not_match"; rc=1
  elif [ "$have_bin" -eq 0 ]; then
    echo "SKIP $name: rendered and line checks passed; --check-config not run (no usable synapse binary)"
    skipped=$((skipped + 1))
  else
    echo "ok   $name"
  fi
done

# Inventories that still set a pre-rename variable must be refused by the role
# instead of having the setting silently dropped.
cat > "$OUT/legacy.yml" <<'PLAY'
- hosts: localhost
  connection: local
  gather_facts: false
  tasks:
    - ansible.builtin.include_tasks: "{{ role_dir }}/tasks/check_legacy_vars.yml"
PLAY
run_legacy() { # extra-vars JSON
  ANSIBLE_LOCALHOST_WARNING=False ANSIBLE_INVENTORY_UNPARSED_WARNING=False \
    ansible-playbook -i localhost, "$OUT/legacy.yml" -e "role_dir=$ROOT/roles/synapse" -e "$1" 2>&1
}
if out="$(run_legacy '{}')"; then echo "ok   legacy_vars_none"; else
  echo "FAIL legacy_vars_none: refused a clean inventory"; echo "$out"; rc=1; fi
for var in synapse_config_arxignis_log_sending_enabled synapse_config_pingora_proxy_address_http \
    synapse_config_bpf_stats_enabled synapse_config_tcp_fingerprint_enabled \
    synapse_config_network_disable_xdp synapse_config_daemon_stdout synapse_config_daemon_stderr; do
  if out="$(run_legacy "{\"$var\":\"x\"}")"; then
    echo "FAIL legacy_vars $var: not refused"; rc=1
  elif ! grep -q "$var" <<< "$out"; then
    echo "FAIL legacy_vars $var: refused without naming it"; echo "$out"; rc=1
  else
    echo "ok   legacy_vars $var"
  fi
done

# Segment selectors are checked by the role before anything is installed: 1 to
# 64 of a-z, 0-9, _ and -, with an optional trailing *. The * is not counted.
cat > "$OUT/select.yml" <<'PLAY'
- hosts: localhost
  connection: local
  gather_facts: false
  vars_files:
    - "{{ role_dir }}/defaults/main.yml"
  tasks:
    - ansible.builtin.include_tasks: "{{ role_dir }}/tasks/select.yml"
PLAY
run_select() { # extra-vars JSON
  GEN0SEC_REPO_KEY=select-test-key-not-a-secret ANSIBLE_BECOME=False \
    ANSIBLE_LOCALHOST_WARNING=False ANSIBLE_INVENTORY_UNPARSED_WARNING=False \
    ansible-playbook -i localhost, "$OUT/select.yml" -e "role_dir=$ROOT/roles/synapse" \
    -e '{"ansible_facts":{"os_family":"Debian","distribution":"Ubuntu","distribution_major_version":"22","pkg_mgr":"apt"}}' \
    -e "$1" </dev/null 2>&1
}
STEM64="$(printf 'a%.0s' $(seq 64))"
STEM65="${STEM64}a"
for sel in '"web"' '"web-*"' '"wan_edge-1"' "\"$STEM64*\"" "\"$STEM64\""; do
  if out="$(run_select "{\"synapse_config_tags\":[$sel],\"synapse_config_exclude_tags\":[$sel]}")"; then
    echo "ok   selector accepted $sel"
  else
    echo "FAIL selector $sel: refused"; echo "$out"; rc=1
  fi
done
for sel in '"WAN-Edge"' '"*"' '"**"' '"we*b"' '"*web"' '"web-*-*"' '"a b"' '"web*x"' '""' "\"$STEM65\"" "\"$STEM65*\"" '5' 'null' \
  '"web\n"' '"web*\n"' "\"$STEM64\\n\""; do
  for var in synapse_config_tags synapse_config_exclude_tags; do
    if out="$(run_select "{\"$var\":[$sel]}")"; then
      echo "FAIL selector $var $sel: not refused"; rc=1
    elif ! grep -q "$var" <<< "$out"; then
      echo "FAIL selector $var $sel: refused without naming the variable"; echo "$out"; rc=1
    else
      echo "ok   selector refused $var $sel"
    fi
  done
done
for val in '"web"' '{"a":"b"}'; do
  if out="$(run_select "{\"synapse_config_tags\":$val}")"; then
    echo "FAIL selector list $val: not refused"; rc=1
  else
    echo "ok   selector list refused $val"
  fi
done

# Synapse 0.9.0 removed the embedded ACME client. A play that still turns it on
# is refused by the role, with a message that points to certbot.
if out="$(run_select '{"synapse_config_acme_enabled":true}')"; then
  echo "FAIL acme_enabled: not refused"; rc=1
elif ! grep -q 'synapse_config_acme_enabled' <<< "$out" || ! grep -q '0\.9\.0' <<< "$out" \
    || ! grep -q 'certbot' <<< "$out" || ! grep -q 'proxy\.certificates' <<< "$out"; then
  echo "FAIL acme_enabled: refused without the explanation"; echo "$out"; rc=1
else
  echo "ok   acme_enabled refused"
fi
if out="$(run_select '{"synapse_config_acme_enabled":false}')"; then
  echo "ok   acme_disabled accepted"
else
  echo "FAIL acme_disabled: refused"; echo "$out"; rc=1
fi

# proxy.listeners: an empty list renders exactly what an unset variable does,
# and a bad list is refused by the role before anything is installed.
# The template as it was before listeners existed, to compare the defaults with.
if git -C "$ROOT" show origin/main:roles/synapse/templates/config.yaml.j2 > "$OUT/base.j2" 2>/dev/null; then
  # Drop what the ACME removal changed, so only the listeners change is compared.
  # A no-op once origin/main has the removal.
  sed -i -e '/^  # ACME Configuration/,/synapse_config_acme_redis_url/d' \
    -e 's/(ACME certificate cache)/(shared state)/; s/for ACME cache storage/for shared state/; s/Redis ACME cache entries/Redis entries/' "$OUT/base.j2"
  sed 's|{{ role_dir }}/templates/config.yaml.j2|{{ src }}|' "$OUT/render.yml" > "$OUT/render_base.yml"
  for mode in proxy agent; do
    for name in unset empty null; do
      vars="{\"synapse_config_mode\":\"$mode\"}"
      [ "$name" = empty ] && vars="{\"synapse_config_mode\":\"$mode\",\"synapse_config_proxy_listeners\":[]}"
      [ "$name" = null ] && vars="{\"synapse_config_mode\":\"$mode\",\"synapse_config_proxy_listeners\":null}"
      ok=1
      ANSIBLE_LOCALHOST_WARNING=False ANSIBLE_INVENTORY_UNPARSED_WARNING=False \
        ansible-playbook -i localhost, "$OUT/render.yml" -e "role_dir=$ROOT/roles/synapse" \
        -e "group_vars_file=$ROOT/group_vars/all_example.yml" -e "out=$OUT/new_${mode}_$name.yaml" \
        -e '{"ansible_facts":{"default_ipv4":{"interface":"eth0"}}}' -e "$vars" > "$OUT/new_${mode}_$name.log" 2>&1 || ok=0
      ANSIBLE_LOCALHOST_WARNING=False ANSIBLE_INVENTORY_UNPARSED_WARNING=False \
        ansible-playbook -i localhost, "$OUT/render_base.yml" -e "role_dir=$ROOT/roles/synapse" -e "src=$OUT/base.j2" \
        -e "group_vars_file=$ROOT/group_vars/all_example.yml" -e "out=$OUT/base_${mode}_$name.yaml" \
        -e '{"ansible_facts":{"default_ipv4":{"interface":"eth0"}}}' -e "$vars" > "$OUT/base_${mode}_$name.log" 2>&1 || ok=0
      if [ "$ok" -eq 0 ] || [ ! -s "$OUT/base_${mode}_$name.yaml" ] \
          || ! cmp -s "$OUT/base_${mode}_$name.yaml" "$OUT/new_${mode}_$name.yaml"; then
        echo "FAIL listeners_default_identical $mode $name: differs from origin/main, or a render failed"
        diff "$OUT/base_${mode}_$name.yaml" "$OUT/new_${mode}_$name.yaml" | head -10; rc=1
      else
        echo "ok   listeners_default_identical $mode $name"
      fi
    done
  done
else
  echo "SKIP listeners_default_identical: no origin/main to compare with"
fi
LA='{"name":"a","address":"0.0.0.0:443","mode":"tls"}'
for bad in \
  "[$LA,{\"name\":\"a\",\"address\":\"0.0.0.0:80\",\"mode\":\"http\"}]" \
  "[$LA,{\"name\":\"b\",\"address\":\"0.0.0.0:443\",\"mode\":\"http\"}]" \
  '[{"address":"0.0.0.0:80","mode":"http"}]' \
  '[{"name":"a","mode":"http"}]' \
  '[{"name":"a","address":"0.0.0.0:80"}]' \
  '[{"name":"a","address":"0.0.0.0:80","mode":"https"}]' \
  '[{"name":"a","address":"0.0.0.0:80","mode":"http","tcp_mss":87}]' \
  '[{"name":"a","address":"0.0.0.0:80","mode":"http","tcp_mss":32768}]' \
  '[{"name":"a","address":"0.0.0.0:80","mode":"http","port":80}]' \
  '[{"name":"a b","address":"0.0.0.0:80","mode":"http"}]' \
  '[{"name":"a\n","address":"0.0.0.0:80","mode":"http"}]' \
  '[{"name":"a","address":"0.0.0.0:80\n","mode":"http"}]' \
  '[{"name":"a","address":"0.0.0.0: 80","mode":"http"}]' \
  '[{"name":5,"address":"0.0.0.0:80","mode":"http"}]' \
  '[{"name":["a"],"address":"0.0.0.0:80","mode":"http"}]' \
  '"a"' '{"name":"a"}' '["a"]'; do
  if out="$(run_select "{\"synapse_config_proxy_listeners\":$bad}")"; then
    echo "FAIL listeners $bad: not refused"; rc=1
  elif ! grep -q synapse_config_proxy_listeners <<< "$out"; then
    echo "FAIL listeners $bad: refused without naming the variable"; echo "$out"; rc=1
  else
    echo "ok   listeners refused $bad"
  fi
done
for ok_val in 'null' '[]'; do
  if out="$(run_select "{\"synapse_config_proxy_listeners\":$ok_val}")"; then
    echo "ok   listeners $ok_val accepted as empty"
  else
    echo "FAIL listeners $ok_val: refused"; echo "$out"; rc=1
  fi
done
if out="$(run_select "{\"synapse_config_proxy_listeners\":[$LA,{\"name\":\"b\",\"address\":\"0.0.0.0:80\",\"mode\":\"http\",\"tcp_mss\":1360}]}")"; then
  echo "ok   listeners accepted"
else
  echo "FAIL listeners accepted: refused"; echo "$out"; rc=1
fi

if [ "$skipped" -gt 0 ]; then
  echo "NOTE: $skipped variant(s) were not checked with --check-config (no usable synapse binary)"
fi
exit "$rc"
