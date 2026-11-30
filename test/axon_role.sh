#!/usr/bin/env bash
# Checks the axon role without root, a service or a synapse binary: it runs
# the role against localhost into a scratch directory, owned by the current
# user, with axon_manage_service false (no reload).
#
#   - the files are installed with mode 0644 under their own names;
#   - a second run changes nothing, and a changed source changes one file;
#   - axon_prune false leaves an unlisted .lua file, true removes it and
#     keeps the listed files and anything that is not .lua;
#   - an empty axon_files does nothing, unless axon_prune is true: then it
#     removes the .lua files (and creates no directory that is missing);
#   - a trailing slash on axon_dir keeps the listed files when pruning;
#   - the variable checks refuse a duplicate name, a file that is not .lua,
#     axon_dir "/" and "/etc/synapse/";
#   - playbook.yml runs axon before synapse (the synapse role's config check
#     loads the files).
set -u

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT="$(mktemp -d)"
trap 'rm -rf "$OUT"' EXIT
fail=0
ok()  { echo "ok   $1"; }
bad() { echo "FAIL $1"; fail=1; }

mkdir -p "$OUT/src/a" "$OUT/src/b" "$OUT/dest"
printf 'return nil\n' > "$OUT/src/a/00_common.lua"
printf 'return { tag = "x" }\n' > "$OUT/src/a/10_tag.lua"
printf 'return nil\n' > "$OUT/src/b/00_common.lua"
printf 'return nil\n' > "$OUT/src/a/notes.txt"

cat > "$OUT/play.yml" <<'PLAY'
- hosts: localhost
  connection: local
  gather_facts: false
  become: false
  roles:
    - axon
PLAY

# run NAME EXTRA_VARS_JSON: run the role, keep the output in $OUT/NAME.log
run() {
  ANSIBLE_ROLES_PATH="$ROOT/roles" ANSIBLE_LOCALHOST_WARNING=False \
    ANSIBLE_INVENTORY_UNPARSED_WARNING=False ANSIBLE_BECOME=False \
    ansible-playbook -i localhost, "$OUT/play.yml" \
    -e "{\"axon_dir\":\"$OUT/dest\",\"axon_owner\":\"$(id -un)\",\"axon_group\":\"$(id -gn)\",\"axon_manage_service\":false}" \
    -e "$2" > "$OUT/$1.log" 2>&1
}
changed() { grep -E '^localhost +:' "$OUT/$1.log" | sed -E 's/.*changed=([0-9]+).*/\1/'; }
files="[\"$OUT/src/a/00_common.lua\",\"$OUT/src/a/10_tag.lua\"]"

run first "{\"axon_files\":$files}" || { bad "first run failed"; cat "$OUT/first.log"; }
if [ -f "$OUT/dest/00_common.lua" ] && [ -f "$OUT/dest/10_tag.lua" ] \
   && cmp -s "$OUT/src/a/10_tag.lua" "$OUT/dest/10_tag.lua"; then
  ok "the files are installed under their own names"
else
  bad "the files were not installed"
fi
mode=$(python3 -c 'import os,stat,sys; print(oct(stat.S_IMODE(os.stat(sys.argv[1]).st_mode)))' "$OUT/dest/10_tag.lua" 2>/dev/null)
if [ "$mode" = "0o644" ]; then ok "mode 0644"; else bad "mode is $mode, not 0644"; fi

run second "{\"axon_files\":$files}"
if [ "$(changed second)" = "0" ]; then ok "a second run changes nothing"; else bad "a second run changed $(changed second) task(s)"; fi

printf 'return { tag = "y" }\n' > "$OUT/src/a/10_tag.lua"
run edit "{\"axon_files\":$files}"
if grep -q '"y"' "$OUT/dest/10_tag.lua" && [ "$(changed edit)" = "1" ]; then
  ok "a changed source changes one task"
else
  bad "a changed source: changed=$(changed edit)"
fi

printf 'return nil\n' > "$OUT/dest/99_old.lua"
printf 'keep\n' > "$OUT/dest/README.txt"
run keep "{\"axon_files\":$files,\"axon_prune\":false}"
if [ -f "$OUT/dest/99_old.lua" ]; then ok "axon_prune false keeps an unlisted .lua file"; else bad "axon_prune false removed 99_old.lua"; fi
run prune "{\"axon_files\":$files,\"axon_prune\":true}"
if [ ! -f "$OUT/dest/99_old.lua" ] && [ -f "$OUT/dest/README.txt" ] \
   && [ -f "$OUT/dest/00_common.lua" ] && [ -f "$OUT/dest/10_tag.lua" ]; then
  ok "axon_prune true removes only the unlisted .lua file"
else
  bad "axon_prune true left: $(find "$OUT/dest" -type f -exec basename {} \; | tr '\n' ' ')"
fi

rm -rf "$OUT/dest"
run empty '{"axon_files":[]}'
if [ ! -e "$OUT/dest" ] && [ "$(changed empty)" = "0" ]; then ok "an empty axon_files does nothing"; else bad "an empty axon_files changed something"; fi

if run emptymissing '{"axon_files":[],"axon_prune":true}' && [ ! -e "$OUT/dest" ]; then
  ok "an empty axon_files with axon_prune true and no directory creates nothing"
else
  bad "an empty axon_files with axon_prune true and no directory failed or created it"
fi

mkdir -p "$OUT/dest"
printf 'return nil\n' > "$OUT/dest/50_gone.lua"
printf 'keep\n' > "$OUT/dest/README.txt"
run emptyprune '{"axon_files":[],"axon_prune":true}'
if [ ! -e "$OUT/dest/50_gone.lua" ] && [ -f "$OUT/dest/README.txt" ]; then
  ok "an empty axon_files with axon_prune true removes the last .lua file"
else
  bad "an empty axon_files with axon_prune true left: $(find "$OUT/dest" -type f -exec basename {} \; | tr '\n' ' ')"
fi

slash="{\"axon_files\":$files,\"axon_prune\":true,\"axon_dir\":\"$OUT/dest/\"}"
run slash "$slash"
run slash2 "$slash"
if [ -f "$OUT/dest/00_common.lua" ] && [ -f "$OUT/dest/10_tag.lua" ] && [ "$(changed slash2)" = "0" ]; then
  ok "axon_dir with a trailing slash keeps the listed files"
else
  bad "axon_dir with a trailing slash: changed=$(changed slash2), left: $(find "$OUT/dest" -type f -exec basename {} \; | tr '\n' ' ')"
fi

refused() {  # LOG WHAT VARS: the run must fail on the variable check
  if run "$1" "$3"; then bad "$2 was accepted"
  elif grep -q "axon_files must be a list" "$OUT/$1.log"; then ok "$2 is refused"
  else bad "$2 failed for another reason"; tail -5 "$OUT/$1.log"
  fi
}
refused dup "a duplicate file name" "{\"axon_files\":[\"$OUT/src/a/00_common.lua\",\"$OUT/src/b/00_common.lua\"]}"
refused txt "a file that is not .lua" "{\"axon_files\":[\"$OUT/src/a/notes.txt\"]}"
refused root "axon_dir /" "{\"axon_files\":$files,\"axon_dir\":\"/\"}"
refused etcslash "axon_dir /etc/synapse/" "{\"axon_files\":$files,\"axon_dir\":\"/etc/synapse/\"}"
refused dotdot "axon_dir /etc/synapse/.." "{\"axon_files\":$files,\"axon_dir\":\"/etc/synapse/..\"}"
refused dot "axon_dir /etc/./synapse" "{\"axon_files\":$files,\"axon_dir\":\"/etc/./synapse\"}"

if python3 - "$ROOT/playbook.yml" <<'PY'
import sys, yaml
roles = [r if isinstance(r, str) else r.get("role") for r in yaml.safe_load(open(sys.argv[1]))[0]["roles"]]
sys.exit(0 if "axon" in roles and roles.index("axon") < roles.index("synapse") else 1)
PY
then ok "playbook.yml runs axon before synapse"
else bad "playbook.yml does not run axon before synapse"
fi

exit $fail
