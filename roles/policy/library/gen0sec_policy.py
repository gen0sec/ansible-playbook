#!/usr/bin/python
# -*- coding: utf-8 -*-
# Reconcile a Gen0Sec workspace's policy through the management API.

from __future__ import annotations

DOCUMENTATION = r"""
module: gen0sec_policy
short_description: Reconcile a Gen0Sec workspace's features and rules
description:
  - Brings one workspace of the Gen0Sec management API to the desired policy in
    a single call: managed IDS threat classes, managed smart firewall rules,
    L3/L4 firewall rules, access rules, smart firewall rules and custom WAF
    rules (proxy mode).
  - Only rules carrying I(owner_tag) are managed. Rules made in the dashboard or
    by other tools are left alone, unless I(unowned=delete).
  - Firewall, smart firewall and WAF rules are matched by a C([ansible:<key>]) marker
    at the end of their description; access rules by their type and value.
  - All writes are sent as one batch (C(POST .../batch)): applied in order, in one
    transaction, all or nothing, so agents receive the new policy as one
    configuration instead of one intermediate state per write. More than 100
    writes go in several batches, in the same order. Without the batch endpoint
    (HTTP 404/405) the writes are sent one by one, allow rules first.
  - Segment tags (I(segment_tags)) route rules to the agents that carry the
    same tag. Each listed tag is created as a segment tag, or switched to one,
    before the rules that carry it, in the same batch. The module never switches
    a segment tag off or deletes one; the API refuses both while a rule carries
    the tag.
  - A rule's own C(tags) are added to I(owner_tag) and I(extra_tags). Put a
    segment tag there to send the rule only to that segment's agents.
  - Supports check mode and diff mode.
options:
  api_key: {type: str, required: true, no_log: true, description: Management API key with read/write/delete on the managed types.}
  endpoint: {type: str, default: "https://api.gen0sec.com", description: API base URL. https only, except localhost.}
  user_agent: {type: str, default: "gen0sec-policy-ansible/1.0", description: "User-Agent header of every request: a product/version string the API's bot protection accepts."}
  workspace_id: {type: str, required: true}
  owner_tag: {type: str, default: ansible, description: Tag marking the rules this module owns.}
  extra_tags: {type: list, elements: str, default: [], description: More tags put on every owned rule.}
  segment_tags: {type: list, elements: str, default: [], description: "Tags the workspace must have as segment tags (1 to 64 of a-z, 0-9, _ and -). Created, or switched to segment tags, before the rules; never switched off or deleted."}
  prune: {type: bool, default: true, description: Delete owned rules that are no longer in the desired policy.}
  unowned: {type: str, default: keep, choices: [keep, delete], description: "What to do with rules not carrying I(owner_tag) (dashboard or other tools): keep, or delete so the workspace holds only the desired policy. Applies to firewall, access and smart firewall rules. Unowned WAF rules are always kept: signal integrations write rules there too."}
  firewall_rules: {type: dict, default: {}, description: "key -> rule (name, direction, action, ip_version, protocol, source, destination, source_ports, destination_ports, conn_state, tcp_flags, priority, enabled, description, expires_at, tags). All rules of one ruleset (same name) need the same segment tags."}
  access_rules: {type: dict, default: {}, description: "label -> rule (type, value, action, description, expires_at, tags). Matched by type and value; the label is only for you."}
  smart_firewall_rules: {type: dict, default: {}, description: "key -> rule (name, expression, action, enabled, order, description, expires_at, tags)."}
  waf_rules: {type: dict, default: {}, description: "key -> custom WAF rule (name, expression, action, enabled, order, description, expires_at, tags). Evaluated by agents in proxy mode; order lower runs first, managed WAF rules run at 100."}
  managed_ids: {type: dict, description: "Omit to leave IDS classes alone. Keys: default_tier (alert|block|null), tiers (class -> tier), disabled (list of classes)."}
  managed_smart_firewall: {type: dict, description: "Omit to leave managed smart firewall rules alone. Keys: enabled (bool), excluded (list of rule ids)."}
  batch: {type: str, default: auto, choices: [auto, always, never], description: "auto: one batch, single calls if the API has no batch endpoint; always: fail without it; never: single calls."}
  timeout: {type: int, default: 30}
"""

RETURN = r"""
requests: {description: "How the writes were sent: number of batches and of single calls.", type: dict}
actions: {description: What was (or in check mode would be) created, updated and deleted, per collection., type: dict}
agents: {description: "The workspace's agents (hostname, online, version, mode, tags).", type: list}
ids_classes: {description: "threat class -> alert, block or off, after the run.", type: dict}
"""

import json
import re
import time
import uuid
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode, urlparse
from urllib.request import Request, urlopen

from ansible.module_utils.basic import AnsibleModule

# Agents apply every change as soon as the platform pushes it, one write at a
# time, so the order of writes matters: a deny that lands before its allows
# can cut an agent off (from SSH, or from the platform, so the allows never
# arrive). Writes therefore open before they close: creations and updates in
# allow-first order, deletions deny-first.
DENY_ACTIONS = ("drop", "reject", "block")


def open_first(spec):
    """Sort key: allow/log rules first, deny rules last, then by priority/order."""
    deny = (spec.get("action") or "") in DENY_ACTIONS
    rank = spec.get("priority", spec.get("order"))
    return (deny, rank if isinstance(rank, int) else 1 << 30)


MARKER = re.compile(r"\s*\[ansible:([A-Za-z0-9_.-]+)\]\s*$")
PAGE_SIZE = 100
# Operations per batch (the API's MaxBatchOperations).
BATCH_MAX = 100
BATCH_FAILED_OP = re.compile(r"operations\[(\d+)\]")

# Writable fields per collection (as the Terraform provider sends them), and
# the server-side defaults of optional fields left out.
FIREWALL_FIELDS = ["name", "direction", "action", "ip_version", "protocol", "source",
                   "destination", "source_ports", "destination_ports", "conn_state",
                   "tcp_flags", "priority", "enabled", "description", "expires_at", "tags"]
FIREWALL_DEFAULTS = {"ip_version": 4, "protocol": "any", "enabled": True}
ACCESS_FIELDS = ["type", "value", "action", "description", "expires_at", "tags"]
SMART_FIELDS = ["name", "expression", "action", "enabled", "order", "description", "expires_at", "tags"]
SMART_DEFAULTS = {"enabled": True}
WAF_FIELDS = ["name", "expression", "action", "enabled", "order", "description", "expires_at", "tags"]
WAF_DEFAULTS = {"enabled": True}
# Left out, these keep the server's value (a new rule goes last).
KEEP_IF_OMITTED = {"priority", "order"}
# A segment tag's name, as the API and the agents' selectors accept it.
SEGMENT_NAME = re.compile(r"^[a-z0-9_-]{1,64}$")


class ApiError(Exception):
    def __init__(self, status, detail, code=None):
        super().__init__("%s (HTTP %s)" % (detail, status))
        self.detail = detail
        self.status = status
        self.code = code


class Client:
    def __init__(self, endpoint, api_key, timeout, user_agent="gen0sec-policy-ansible/1.0"):
        u = urlparse(endpoint)
        if u.scheme != "https" and not (u.scheme == "http" and u.hostname in ("localhost", "127.0.0.1", "::1")):
            raise ValueError("endpoint must be https (plain http only for localhost): %s" % endpoint)
        self.base = endpoint.rstrip("/")
        self.key = api_key
        self.timeout = timeout
        self.user_agent = user_agent

    def do(self, method, path, body=None, headers=None, retry_network=True):
        payload = json.dumps(body).encode() if body is not None else None
        hdrs = {"Authorization": "Bearer " + self.key, "Accept": "application/json",
                "User-Agent": self.user_agent}
        if payload is not None:
            hdrs["Content-Type"] = "application/json"
        hdrs.update(headers or {})
        last = None
        for attempt in range(1, 5):
            req = Request(self.base + path, data=payload, method=method, headers=hdrs)
            try:
                with urlopen(req, timeout=self.timeout) as res:
                    raw = res.read()
                    return json.loads(raw) if raw else {}
            except HTTPError as e:
                raw = e.read()
                try:
                    p = json.loads(raw)
                except ValueError:
                    p = {}
                detail = p.get("detail") or raw.decode(errors="replace").strip() or e.reason
                errs = "; ".join("%s: %s" % (x.get("location"), x.get("message")) for x in p.get("errors") or [])
                last = ApiError(e.code, detail + (" [" + errs + "]" if errs else ""), p.get("code"))
                if e.code != 429 and e.code < 500:
                    raise last
            except URLError as e:
                last = ApiError(0, "%s %s: %s" % (method, path, e.reason))
                if not retry_network:
                    # Unknown whether the request was applied: do not resend.
                    raise last
            if attempt < 4:
                time.sleep(0.25 * (2 ** attempt))
        raise last

    def list(self, path, query=None):
        q = dict(query or {})
        q["page_size"] = PAGE_SIZE
        items = []
        while True:
            res = self.do("GET", path + "?" + urlencode(q))
            items.extend(res.get("items") or [])
            token = res.get("next_page_token")
            if not token:
                return items
            q["page_token"] = token


def if_match(obj):
    return {"If-Match": '"%s"' % obj.get("version", 0)}


def body_of(desired, fields):
    return {k: desired[k] for k in fields if desired.get(k) is not None}


def differs(desired, current, fields, defaults):
    """Fields whose desired value the current object does not hold."""
    out = []
    for f in fields:
        want = desired.get(f)
        if want is None and f in KEEP_IF_OMITTED:
            continue
        if want is None:
            want = defaults.get(f)
        have = current.get(f)
        if f == "tags":
            if sorted(want or []) != sorted(have or []):
                out.append(f)
        elif want != have and not (want in (None, "") and have in (None, "")):
            out.append(f)
    return out


class Reconciler:
    def __init__(self, module, client):
        self.m = module
        self.c = client
        self.check = module.check_mode
        p = module.params
        self.ws = "/management/v1/workspaces/" + p["workspace_id"]
        self.owner = p["owner_tag"]
        self.tags = sorted(set([self.owner] + list(p["extra_tags"])))
        self.prune = p["prune"]
        self.unowned = p["unowned"]
        self.actions = {}
        self.diff = {"before": {}, "after": {}}
        self.batch_mode = p["batch"]
        # Writes collected in order, sent by flush().
        self.ops = []
        self.sent = {"batches": 0, "single": 0}
        self.listed = {}
        self.segments = set()
        self.retagged = []

    def note(self, coll, action, key, before=None, after=None):
        self.actions.setdefault(coll, {"created": [], "updated": [], "deleted": []})[action].append(key)
        label = "%s/%s" % (coll, key)
        if before is not None:
            self.diff["before"][label] = before
        if after is not None:
            self.diff["after"][label] = after

    # --- writes ---------------------------------------------------------------------
    def write(self, method, path, body=None, current=None, missing_ok=False, group=None):
        """Queue one write. path is relative to the workspace (collection or
        item). Writes of one group (the rows of one firewall ruleset) always go
        in the same batch: the API refuses a commit that leaves a ruleset's rows
        with different segment tags."""
        if self.check:
            return
        self.ops.append({"method": method, "path": path.lstrip("/"), "body": body,
                         "if_match": if_match(current)["If-Match"] if current is not None else None,
                         "missing_ok": missing_ok, "group": group})

    def refuse_retag(self):
        """One by one, a ruleset of several rows is inconsistent between its
        first and its last write, and the API refuses that."""
        if self.retagged:
            self.m.fail_json(msg="ruleset %s: its rows change their segment tags, which needs the batch endpoint "
                                 "(one transaction); single calls cannot do it"
                                 % ", ".join(repr(n) for n in self.retagged))

    def flush(self):
        ops, self.ops = self.ops, []
        if not ops:
            return
        if self.batch_mode != "never":
            chunks = self.chunks(ops)
            for n, chunk in enumerate(chunks):
                if not self.send_batch(chunk):
                    if self.batch_mode == "always":
                        raise ApiError(404, "the API has no batch endpoint (batch=always)")
                    # Older API: the rest one by one (none of this chunk was applied).
                    done = {id(o) for c in chunks[:n] for o in c}
                    ops = [o for o in ops if id(o) not in done]
                    self.refuse_retag()
                    break
            else:
                return
        for op in ops:
            self.send_single(op)

    @staticmethod
    def chunks(ops):
        """Split ops into batches of at most BATCH_MAX without splitting a
        group. A group goes in the batch its first write would go in; the
        writes keep their order within a batch."""
        size = {}
        for o in ops:
            if o.get("group") is not None:
                size[o["group"]] = size.get(o["group"], 0) + 1
        chunks, fill, home = [[]], 0, {}
        for o in ops:
            g = o.get("group")
            if g is not None and g in home:
                chunks[home[g]].append(o)
                continue
            need = size[g] if g is not None else 1
            if need > BATCH_MAX:
                raise ApiError(422, "%s: %d writes, more than one batch (%d) can hold" % (g, need, BATCH_MAX))
            if fill + need > BATCH_MAX:
                chunks.append([])
                fill = 0
            fill += need
            if g is not None:
                home[g] = len(chunks) - 1
            chunks[-1].append(o)
        return [c for c in chunks if c]

    def send_batch(self, ops):
        """Send ops as one batch. False when the API has no batch endpoint."""
        while ops:
            body = {"operations": [
                {k: v for k, v in (("method", o["method"]), ("path", o["path"]),
                                   ("if_match", o["if_match"]), ("body", o["body"])) if v is not None}
                for o in ops]}
            try:
                # A batch that failed applied nothing, so 429/5xx are retried; a
                # network error may have hit after the commit, so it is not.
                self.c.do("POST", self.ws + "/batch", body, retry_network=False)
                self.sent["batches"] += 1
                return True
            except ApiError as e:
                m = BATCH_FAILED_OP.search(str(e))
                if m is None and e.status in (404, 405):
                    return False
                i = int(m.group(1)) if m else -1
                if 0 <= i < len(ops) and e.status == 404 and ops[i]["missing_ok"]:
                    ops = ops[:i] + ops[i + 1:]   # already gone: drop it and resend
                    continue
                if 0 <= i < len(ops):
                    raise ApiError(e.status, "batch: %s %s: %s" % (ops[i]["method"], ops[i]["path"], e.detail), e.code)
                raise
        return True

    def send_single(self, op):
        path = self.ws + "/" + op["path"]
        headers = {"If-Match": op["if_match"]} if op["if_match"] else {}
        if op["method"] == "POST":
            headers["Idempotency-Key"] = str(uuid.uuid4())
        try:
            self.c.do(op["method"], path, op["body"], headers)
            self.sent["single"] += 1
        except ApiError as e:
            if not (e.status == 404 and op["missing_ok"]):
                raise

    # --- owned rule collections -------------------------------------------------
    def rules(self, coll, path, desired_map, fields, defaults, identity, desired_identity=None,
              keep_unowned=False):
        if desired_identity is not None:
            rekeyed = {}
            for label, spec in desired_map.items():
                ident = desired_identity(spec)
                if ident in rekeyed:
                    self.m.fail_json(msg="%s: %r and another entry are the same rule (%s)" % (coll, label, ident))
                rekeyed[ident] = spec
            desired_map = rekeyed
        owned, unowned, _ = self.classify(self.stored(path), identity)

        for key, spec in sorted(desired_map.items(), key=lambda kv: (open_first(kv[1]), kv[0])):
            want = dict(spec)
            # Send the defaults of omitted fields too: the API requires some of
            # them (ip_version) in the body although it documents a default.
            for f, v in defaults.items():
                want.setdefault(f, v)
            want["tags"] = sorted(set(self.tags) | set(spec.get("tags") or []))
            if coll != "access_rules":
                desc = (want.get("description") or "").strip()
                want["description"] = (desc + " " if desc else "") + "[ansible:%s]" % key
            cur = owned.pop(key, None)
            body = body_of(want, fields)
            group = "ruleset %r" % want.get("name") if coll == "firewall_rules" else None
            if cur is None:
                self.note(coll, "created", key, after=body)
                self.write("POST", path, body, group=group)
            else:
                changed = differs(want, cur, fields, defaults)
                if changed:
                    self.note(coll, "updated", key,
                              before={f: cur.get(f) for f in changed},
                              after={f: want.get(f, defaults.get(f)) for f in changed})
                    self.write("PUT", "%s/%s" % (path, cur["id"]), body, cur, group=group)

        if self.unowned == "delete" and not keep_unowned:
            for cur in sorted(unowned, key=lambda o: (not open_first(o)[0], o.get("name") or o.get("value") or "", o["id"])):
                label = "unowned:%s#%s" % (cur.get("name") or "%s:%s" % (cur.get("type"), cur.get("value")), cur["id"][:8])
                self.note(coll, "deleted", label, before=body_of(cur, fields))
                self.write("DELETE", "%s/%s" % (path, cur["id"]), current=cur, missing_ok=True)

        if self.prune:
            for key, cur in sorted(owned.items(), key=lambda kv: (not open_first(kv[1])[0], kv[0])):
                self.note(coll, "deleted", key, before=body_of(cur, fields))
                self.write("DELETE", "%s/%s" % (path, cur["id"]), current=cur, missing_ok=True)

    def stored(self, path):
        """The stored rules of a collection, listed once per run."""
        if path not in self.listed:
            self.listed[path] = self.c.list(self.ws + path)
        return self.listed[path]

    def classify(self, objs, identity):
        """(owned by identity, unowned, left alone: a tagged rule without a
        marker, or a duplicate)."""
        owned, unowned, ignored = {}, [], []
        for obj in objs:
            if self.owner not in (obj.get("tags") or []):
                unowned.append(obj)
                continue
            key = identity(obj)
            if key is None or key in owned:
                ignored.append(obj)
                continue
            owned[key] = obj
        return owned, unowned, ignored

    @staticmethod
    def marker_key(obj):
        m = MARKER.search(obj.get("description") or "")
        return m.group(1) if m else None

    # --- managed catalogues (switches) --------------------------------------------
    def managed(self, coll, path, desired_for):
        """desired_for(entry) -> None (leave), False (off) or a dict of writable fields (on)."""
        for entry in self.c.list(self.ws + path):
            want = desired_for(entry)
            if want is None:
                continue
            key = entry.get("threat_class") or entry.get("name") or entry["id"]
            item = "%s/%s" % (path, entry["id"])
            if want is False:
                if entry.get("enabled") and entry.get("version", 0) > 0:
                    self.note(coll, "deleted", key, before={"enabled": True}, after={"enabled": False})
                    self.write("DELETE", item, current=entry)
                continue
            changed = [f for f, v in want.items() if entry.get(f) != v]
            if not changed:
                continue
            body = dict(want, managed_rule_id=entry["id"])
            before = {f: entry.get(f) for f in changed}
            if entry.get("version", 0) == 0:
                self.note(coll, "created", key, before=before, after=want)
                self.write("POST", path, body)
            else:
                self.note(coll, "updated", key, before=before, after=want)
                self.write("PUT", item, body, entry)

    def segment_tags(self, names):
        """Every name an active segment tag of the workspace, before any rule
        that carries it: created, or switched on. Never switched off."""
        have = {t.get("name"): t for t in self.c.list(self.ws + "/tags")}
        self.segments = {n for n, t in have.items() if t.get("segment")} | set(names)
        for name in sorted(set(names)):
            cur = have.get(name)
            if cur is None:
                self.note("segment_tags", "created", name, after={"segment": True})
                self.write("POST", "/tags", {"name": name, "segment": True})
            elif not cur.get("segment"):
                body = {"name": name, "segment": True}
                for f in ("color", "description"):
                    if cur.get(f):
                        body[f] = cur[f]
                self.note("segment_tags", "updated", name, before={"segment": False}, after={"segment": True})
                self.write("PUT", "/tags/%s" % cur["id"], body, cur)

    def check_rulesets(self):
        """The API refuses a ruleset (firewall rules of one name) whose rows
        carry different segment tags, and with it the whole batch: say which,
        before anything is sent. The rows are those that will exist after the
        run: the desired ones, and the stored ones it leaves in place. Also
        notes the rulesets whose stored rows change their segment tags."""
        p = self.m.params
        folded = {s.lower(): s for s in self.segments}

        def typo(where, t):
            if t not in self.segments and t.lower() in folded:
                self.m.fail_json(msg="%s: tag %r differs only in case from the segment tag %r; "
                                     "write it exactly, or pick another name for a label"
                                     % (where, t, folded[t.lower()]))

        for t in p["extra_tags"]:
            typo("extra_tags", t)
        for coll in ("firewall_rules", "access_rules", "smart_firewall_rules", "waf_rules"):
            for key, spec in p[coll].items():
                for t in spec.get("tags") or []:
                    typo("%s %r" % (coll, key), t)

        def segs(tags):
            return frozenset(self.segments & set(tags or []))

        owned, unowned, ignored = self.classify(self.stored("/firewall-rules"), self.marker_key)
        rows = {}  # name -> [(label, segment tags, stored row's segment tags or None)]
        for key, spec in p["firewall_rules"].items():
            cur = owned.get(key)
            rows.setdefault(spec.get("name"), []).append(
                (key, segs(set(self.tags) | set(spec.get("tags") or [])), segs(cur.get("tags")) if cur else None))
        stay = ignored + ([] if self.unowned == "delete" else unowned)
        if not self.prune:
            stay += [o for k, o in owned.items() if k not in p["firewall_rules"]]
        for obj in stay:
            seg = segs(obj.get("tags"))
            rows.setdefault(obj.get("name"), []).append(("stored:%s" % obj["id"][:8], seg, seg))
        gone = [o for o in unowned if self.unowned == "delete"]
        if self.prune:
            gone += [o for k, o in owned.items() if k not in p["firewall_rules"]]
        gone_sets = {}  # name -> segment tag sets of the stored rows this run deletes
        for obj in gone:
            gone_sets.setdefault(obj.get("name"), set()).add(segs(obj.get("tags")))
        retagged = []
        for name, group in sorted(rows.items(), key=lambda kv: str(kv[0])):
            sets = {}
            for label, seg, _ in group:
                sets.setdefault(seg, []).append(label)
            if len(sets) > 1:
                self.m.fail_json(msg="firewall_rules ruleset %r: every rule of one name needs the same segment tags, got %s"
                                 % (name, {", ".join(sorted(s)) or "none": sorted(k) for s, k in sets.items()}))
            if (len(group) > 1 and any(old is not None and old != seg for _, seg, old in group)) \
                    or any(old != next(iter(sets)) for old in gone_sets.get(name, ())):
                retagged.append(name)
        self.retagged = retagged

    def run(self):
        p = self.m.params
        self.segment_tags(p["segment_tags"])
        self.check_rulesets()
        if self.batch_mode == "never":
            self.refuse_retag()
        if p.get("managed_ids") is not None:
            cfg = p["managed_ids"]
            tiers = cfg.get("tiers") or {}
            default = cfg.get("default_tier", "alert")
            disabled = set(cfg.get("disabled") or [])
            for t in list(tiers.values()) + ([default] if default is not None else []):
                if t not in ("alert", "block"):
                    self.m.fail_json(msg="managed_ids tiers must be alert or block, got %r" % t)

            def ids_want(e):
                cls = e.get("threat_class")
                if cls in disabled:
                    return False
                want = {"enabled": True}
                tier = tiers.get(cls, default)
                if tier is not None:
                    want["tier_override"] = tier
                return want
            self.managed("managed_ids", "/managed-ids-rules", ids_want)

        if p.get("managed_smart_firewall") is not None:
            cfg = p["managed_smart_firewall"]
            on = bool(cfg.get("enabled", True))
            excluded = set(cfg.get("excluded") or [])
            self.managed("managed_smart_firewall", "/managed-smart-firewall-rules",
                         lambda e: False if (not on or e["id"] in excluded) else {"enabled": True})

        self.rules("firewall_rules", "/firewall-rules", p["firewall_rules"],
                   FIREWALL_FIELDS, FIREWALL_DEFAULTS, self.marker_key)
        ident = lambda o: "%s:%s" % (o.get("type"), o.get("value"))  # noqa: E731
        self.rules("access_rules", "/access-rules", p["access_rules"],
                   ACCESS_FIELDS, {}, ident, desired_identity=ident)
        self.rules("smart_firewall_rules", "/smart-firewall-rules", p["smart_firewall_rules"],
                   SMART_FIELDS, SMART_DEFAULTS, self.marker_key)
        self.rules("waf_rules", "/waf-rules", p["waf_rules"],
                   WAF_FIELDS, WAF_DEFAULTS, self.marker_key, keep_unowned=True)
        self.flush()

    def report(self):
        agents = [{k: a.get(k) for k in ("hostname", "online", "version", "mode", "tags")}
                  for a in self.c.list(self.ws + "/agents")]
        ids = {}
        if not self.check:
            for e in self.c.list(self.ws + "/managed-ids-rules"):
                ids[e.get("threat_class")] = (e.get("tier") or "alert") if e.get("enabled") else "off"
        return agents, ids


def main():
    module = AnsibleModule(
        argument_spec=dict(
            api_key=dict(type="str", required=True, no_log=True),
            endpoint=dict(type="str", default="https://api.gen0sec.com"),
            user_agent=dict(type="str", default="gen0sec-policy-ansible/1.0"),
            workspace_id=dict(type="str", required=True),
            owner_tag=dict(type="str", default="ansible"),
            extra_tags=dict(type="list", elements="str", default=[]),
            segment_tags=dict(type="list", elements="str", default=[]),
            prune=dict(type="bool", default=True),
            unowned=dict(type="str", default="keep", choices=["keep", "delete"]),
            firewall_rules=dict(type="dict", default={}),
            access_rules=dict(type="dict", default={}),
            smart_firewall_rules=dict(type="dict", default={}),
            waf_rules=dict(type="dict", default={}),
            managed_ids=dict(type="dict"),
            managed_smart_firewall=dict(type="dict"),
            batch=dict(type="str", default="auto", choices=["auto", "always", "never"]),
            timeout=dict(type="int", default=30),
        ),
        supports_check_mode=True,
    )
    p = module.params
    for coll in ("firewall_rules", "smart_firewall_rules", "waf_rules"):
        for key in p[coll]:
            if not re.match(r"^[A-Za-z0-9_.-]+$", key):
                module.fail_json(msg="%s key %r: use letters, digits, '_', '.', '-'" % (coll, key))
    bad = [t for t in p["segment_tags"] if not SEGMENT_NAME.match(t)]
    if bad:
        module.fail_json(msg="segment_tags %s: a segment tag is 1 to 64 of a-z, 0-9, _ and -" % bad)
    for coll in ("firewall_rules", "access_rules", "smart_firewall_rules", "waf_rules"):
        for key, spec in p[coll].items():
            if not isinstance(spec, dict):
                module.fail_json(msg="%s %r: a rule must be a mapping of fields" % (coll, key))
            tags = spec.get("tags")
            if tags is not None and (not isinstance(tags, list) or not all(isinstance(t, str) for t in tags)):
                module.fail_json(msg="%s %r: tags must be a list of names" % (coll, key))
    try:
        client = Client(p["endpoint"], p["api_key"], p["timeout"], p["user_agent"])
        r = Reconciler(module, client)
        r.run()
        agents, ids = r.report()
    except (ApiError, ValueError) as e:
        module.fail_json(msg=str(e))
    changed = any(v for a in r.actions.values() for v in a.values())
    result = dict(changed=changed, actions=r.actions, agents=agents, ids_classes=ids, requests=r.sent)
    if module._diff:
        result["diff"] = r.diff
    module.exit_json(**result)


if __name__ == "__main__":
    main()
