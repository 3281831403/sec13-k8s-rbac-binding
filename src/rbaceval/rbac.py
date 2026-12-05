"""RBAC review: role aggregation, subject resolution and permission match."""

from __future__ import annotations

import json

ERROR = "invalid rbac configuration"
STAGES = ("parse", "aggregate", "subject", "authorize", "explain")
ROLE_KINDS = ("ClusterRole", "Role")
BINDING_KINDS = ("RoleBinding", "ClusterRoleBinding")
SUBJECT_KINDS = ("User", "Group", "ServiceAccount")
VERBS = (
    "get",
    "list",
    "watch",
    "create",
    "update",
    "patch",
    "delete",
    "deletecollection",
)
OPERATORS = ("In", "NotIn", "Exists", "DoesNotExist")
WILDCARD = "*"
MAX_RULES = 12
MAX_SELECTORS = 3
MAX_EXPRESSIONS = 3
MAX_VALUES = 4
MAX_SUBJECTS = 6
MAX_LABELS = 4
MAX_DEPTH = 3


def _label(value, limit=64):
    if not isinstance(value, str) or not value.isascii():
        raise ValueError(ERROR)
    if not 1 <= len(value) <= limit:
        raise ValueError(ERROR)
    return value


def _tuple(values, high, check):
    if not isinstance(values, list) or not 1 <= len(values) <= high:
        raise ValueError(ERROR)
    out = []
    for item in values:
        value = check(item)
        if value in out:
            raise ValueError(ERROR)
        out.append(value)
    return tuple(out)


def _verb(value):
    if value != WILDCARD and value not in VERBS:
        raise ValueError(ERROR)
    return value


def _group(value):
    return _label(value, 64) if value else ""


def _resource(value):
    if value == WILDCARD:
        return value
    text = _label(value, 64)
    for part in text.split("/"):
        if not part or not part.islower() or not part.replace("-", "").isalnum():
            raise ValueError(ERROR)
    return text


def _name(value):
    return _label(value, 64)


def _url(value):
    text = _label(value, 96)
    if not text.startswith("/"):
        raise ValueError(ERROR)
    if text.count(WILDCARD) > 1 or (WILDCARD in text and not text.endswith(WILDCARD)):
        raise ValueError(ERROR)
    return text


def profile():
    """Report the rbac vocabulary and the aggregation budgets."""
    return {
        "stages": list(STAGES),
        "role_kinds": list(ROLE_KINDS),
        "binding_kinds": list(BINDING_KINDS),
        "subject_kinds": list(SUBJECT_KINDS),
        "verbs": list(VERBS),
        "operators": list(OPERATORS),
        "max_depth": MAX_DEPTH,
        "max_subjects": MAX_SUBJECTS,
    }


def _parse_rule(raw):
    if not isinstance(raw, dict):
        raise ValueError(ERROR)
    if not set(raw) <= {"apiGroups", "resources", "verbs", "resourceNames", "nonResourceURLs"}:
        raise ValueError(ERROR)
    if "verbs" not in raw:
        raise ValueError(ERROR)
    verbs = _tuple(raw["verbs"], 6, _verb)
    if "nonResourceURLs" in raw:
        if set(raw) & {"apiGroups", "resources", "resourceNames"}:
            raise ValueError(ERROR)
        return {
            "apiGroups": (),
            "resources": (),
            "resourceNames": (),
            "nonResourceURLs": _tuple(raw["nonResourceURLs"], MAX_VALUES, _url),
            "verbs": verbs,
        }
    if "apiGroups" not in raw or "resources" not in raw:
        raise ValueError(ERROR)
    names = ()
    if "resourceNames" in raw:
        names = _tuple(raw["resourceNames"], MAX_VALUES, _name)
    return {
        "apiGroups": _tuple(raw["apiGroups"], MAX_VALUES, _group),
        "resources": _tuple(raw["resources"], MAX_VALUES, _resource),
        "resourceNames": names,
        "nonResourceURLs": (),
        "verbs": verbs,
    }


def _parse_selector(raw):
    if not isinstance(raw, dict) or not set(raw) <= {"matchLabels", "matchExpressions"}:
        raise ValueError(ERROR)
    if not raw:
        raise ValueError(ERROR)
    labels = raw.get("matchLabels", {})
    if not isinstance(labels, dict) or len(labels) > MAX_LABELS:
        raise ValueError(ERROR)
    clean = {}
    for key, value in labels.items():
        clean[_label(key, 63)] = _label(value, 63)
    expressions = []
    for item in raw.get("matchExpressions", []):
        if not isinstance(item, dict) or set(item) != {"key", "operator", "values"}:
            raise ValueError(ERROR)
        operator = item["operator"]
        if operator not in OPERATORS:
            raise ValueError(ERROR)
        values = []
        for value in item["values"]:
            text = _label(value, 63)
            if text in values:
                raise ValueError(ERROR)
            values.append(text)
        if operator in ("In", "NotIn") and not values:
            raise ValueError(ERROR)
        if operator in ("Exists", "DoesNotExist") and values:
            raise ValueError(ERROR)
        if len(values) > MAX_VALUES:
            raise ValueError(ERROR)
        expressions.append(
            {"key": _label(item["key"], 63), "operator": operator, "values": values}
        )
    return {"matchLabels": clean, "matchExpressions": expressions}


def parse_role(document):
    """Validate one cluster role or role and normalize its rules."""
    if not isinstance(document, dict):
        raise ValueError(ERROR)
    fields = {"kind", "metadata", "rules"}
    if "aggregationRule" in document:
        fields = fields | {"aggregationRule"}
    if set(document) != fields:
        raise ValueError(ERROR)
    kind = document["kind"]
    if kind not in ROLE_KINDS:
        raise ValueError(ERROR)
    meta = document["metadata"]
    if not isinstance(meta, dict) or not set(meta) <= {"name", "labels", "namespace"}:
        raise ValueError(ERROR)
    if "name" not in meta or "labels" not in meta:
        raise ValueError(ERROR)
    name = _label(meta["name"], 63)
    labels = {}
    for key, value in meta["labels"].items():
        labels[_label(key, 63)] = _label(value, 63)
    if len(labels) > MAX_LABELS:
        raise ValueError(ERROR)
    namespace = ""
    if kind == "Role":
        if "namespace" not in meta:
            raise ValueError(ERROR)
        namespace = _label(meta["namespace"], 40)
    elif "namespace" in meta:
        raise ValueError(ERROR)
    rules = []
    for item in document["rules"]:
        rules.append(_parse_rule(item))
    if len(rules) > MAX_RULES:
        raise ValueError(ERROR)
    aggregation = None
    if "aggregationRule" in document:
        if kind != "ClusterRole":
            raise ValueError(ERROR)
        if rules:
            raise ValueError(ERROR)
        body = document["aggregationRule"]
        if not isinstance(body, dict) or set(body) != {"clusterRoleSelectors"}:
            raise ValueError(ERROR)
        selectors = body["clusterRoleSelectors"]
        if not isinstance(selectors, list) or not 1 <= len(selectors) <= MAX_SELECTORS:
            raise ValueError(ERROR)
        aggregation = [_parse_selector(item) for item in selectors]
    return {
        "state": "role",
        "kind": kind,
        "name": name,
        "namespace": namespace,
        "labels": labels,
        "rules": rules,
        "aggregation": aggregation,
    }


def parse_binding(document):
    """Validate one role binding and normalize its subjects."""
    if not isinstance(document, dict):
        raise ValueError(ERROR)
    if set(document) != {"kind", "metadata", "roleRef", "subjects"}:
        raise ValueError(ERROR)
    kind = document["kind"]
    if kind not in BINDING_KINDS:
        raise ValueError(ERROR)
    meta = document["metadata"]
    if not isinstance(meta, dict) or not set(meta) <= {"name", "namespace"}:
        raise ValueError(ERROR)
    if "name" not in meta:
        raise ValueError(ERROR)
    namespace = ""
    if kind == "RoleBinding":
        if "namespace" not in meta:
            raise ValueError(ERROR)
        namespace = _label(meta["namespace"], 40)
    elif "namespace" in meta:
        raise ValueError(ERROR)
    ref = document["roleRef"]
    if not isinstance(ref, dict) or set(ref) != {"kind", "name"}:
        raise ValueError(ERROR)
    if ref["kind"] not in ROLE_KINDS:
        raise ValueError(ERROR)
    role_ref = {"kind": ref["kind"], "name": _label(ref["name"], 63)}
    subjects = document["subjects"]
    if not isinstance(subjects, list) or not 1 <= len(subjects) <= MAX_SUBJECTS:
        raise ValueError(ERROR)
    clean = []
    seen = []
    for item in subjects:
        if not isinstance(item, dict):
            raise ValueError(ERROR)
        if set(item) not in ({"kind", "name"}, {"kind", "name", "namespace"}):
            raise ValueError(ERROR)
        if item["kind"] not in SUBJECT_KINDS:
            raise ValueError(ERROR)
        name = _label(item["name"], 63)
        subject = {"kind": item["kind"], "name": name}
        if item["kind"] == "ServiceAccount":
            if "namespace" in item:
                subject["namespace"] = _label(item["namespace"], 40)
            elif kind == "ClusterRoleBinding":
                raise ValueError(ERROR)
        elif "namespace" in item:
            subject["namespace"] = _label(item["namespace"], 40)
        key = (subject["kind"], subject["name"], subject.get("namespace", ""))
        if key in seen:
            raise ValueError(ERROR)
        seen.append(key)
        clean.append(subject)
    return {
        "state": "binding",
        "kind": kind,
        "name": _label(meta["name"], 63),
        "namespace": namespace,
        "roleRef": role_ref,
        "subjects": clean,
    }


def _expression_match(labels, item):
    key = item["key"]
    if item["operator"] == "In":
        return key in labels and labels[key] in item["values"]
    if item["operator"] == "NotIn":
        return key in labels and labels[key] not in item["values"]
    if item["operator"] == "Exists":
        return key in labels
    return key not in labels


def _selector_match(labels, selector):
    checks = []
    for key, value in selector["matchLabels"].items():
        checks.append(labels.get(key) == value)
    for item in selector["matchExpressions"]:
        checks.append(_expression_match(labels, item))
    return all(checks)


def _rule_key(rule):
    return json.dumps(
        {
            "apiGroups": list(rule["apiGroups"]),
            "resources": list(rule["resources"]),
            "resourceNames": list(rule["resourceNames"]),
            "nonResourceURLs": list(rule["nonResourceURLs"]),
            "verbs": list(rule["verbs"]),
        },
        sort_keys=True,
    )


def _aggregated(role, rules, sources, via):
    return {
        "state": "aggregated",
        "stage": "aggregate",
        "stages": list(STAGES[:2]),
        "name": role["name"],
        "kind": role["kind"],
        "namespace": role["namespace"],
        "rules": rules,
        "sources": sources,
        "via": via,
    }


def _resolve(role, catalog, visited, depth):
    if depth > MAX_DEPTH:
        raise ValueError(ERROR)
    if role["name"] in visited:
        raise ValueError(ERROR)
    if role["aggregation"] is None:
        return _aggregated(role, [dict(item) for item in role["rules"]], [], "direct")
    visited = visited | {role["name"]}
    selected = []
    for name in sorted(catalog):
        target = catalog[name]
        if target["name"] == role["name"]:
            continue
        for selector in role["aggregation"]:
            if _selector_match(target["labels"], selector):
                if target["name"] not in selected:
                    selected.append(target["name"])
                break
    rules = []
    sources = []
    for name in sorted(selected):
        inner = _resolve(catalog[name], catalog, visited, depth + 1)
        sources.append(name)
        rules.extend(inner["rules"])
    unique = []
    keys = []
    for item in rules:
        key = _rule_key(item)
        if key in keys:
            continue
        keys.append(key)
        unique.append(item)
    return _aggregated(role, unique, sources, "selector")


def aggregate_role(role, catalog):
    """Expand one role through its label selectors with cycle detection."""
    if role.get("state") != "role":
        return role
    if not isinstance(catalog, dict):
        raise ValueError(ERROR)
    return _resolve(role, catalog, frozenset(), 0)


def resolve_subject(binding, request):
    """Decide whether the request identity appears among the binding subjects."""
    if binding.get("state") != "binding":
        return binding
    user = request["user"]
    for subject in binding["subjects"]:
        if subject["kind"] == "User":
            if user["kind"] == "User" and subject["name"] == user["name"]:
                return True
        elif subject["kind"] == "Group":
            if subject["name"] in request["groups"]:
                return True
        else:
            if user["kind"] != "ServiceAccount" or subject["name"] != user["name"]:
                continue
            namespace = subject.get("namespace") or binding["namespace"]
            if namespace == user["namespace"]:
                return True
    return False


def _verbs_allow(rule, request):
    return WILDCARD in rule["verbs"] or request["verb"] in rule["verbs"]


def _groups_allow(rule, request):
    return WILDCARD in rule["apiGroups"] or request["group"] in rule["apiGroups"]


def _resources_allow(rule, request):
    return WILDCARD in rule["resources"] or request["resource"] in rule["resources"]


def _urls_allow(rule, url):
    for pattern in rule["nonResourceURLs"]:
        if pattern.endswith(WILDCARD):
            if url.startswith(pattern[:-1]):
                return True
        elif pattern == url:
            return True
    return False


def _rule_allows(rules, request):
    for index, rule in enumerate(rules):
        if not _verbs_allow(rule, request):
            continue
        if rule["nonResourceURLs"]:
            if not request["nonResourceURL"]:
                continue
            if _urls_allow(rule, request["nonResourceURL"]):
                return index
            continue
        if request["nonResourceURL"]:
            continue
        if not _groups_allow(rule, request) or not _resources_allow(rule, request):
            continue
        names = rule["resourceNames"]
        if names and request["name"] not in names:
            continue
        return index
    return -1


def authorize(bindings, effective, request):
    """Walk candidate bindings and return the first granting rule."""
    if not isinstance(bindings, list) or not isinstance(effective, dict):
        raise ValueError(ERROR)
    for binding in sorted(bindings, key=lambda item: (item["kind"], item["name"])):
        if binding["kind"] == "RoleBinding" and request["namespace"] != binding["namespace"]:
            continue
        key = (
            binding["roleRef"]["kind"],
            binding["roleRef"]["name"],
            binding["namespace"] if binding["roleRef"]["kind"] == "Role" else "",
        )
        entry = effective.get(key)
        if entry is None:
            continue
        index = _rule_allows(entry["rules"], request)
        if index < 0:
            continue
        return {
            "state": "allowed",
            "stage": "authorize",
            "stages": list(STAGES[:4]),
            "allowed": True,
            "binding": binding["name"],
            "binding_kind": binding["kind"],
            "role": binding["roleRef"]["name"],
            "role_kind": binding["roleRef"]["kind"],
            "rule": index,
            "via": entry["via"],
            "reason": "granted",
        }
    return {
        "state": "denied",
        "stage": "authorize",
        "stages": list(STAGES[:4]),
        "allowed": False,
        "binding": "",
        "binding_kind": "",
        "role": "",
        "role_kind": "",
        "rule": -1,
        "via": "",
        "reason": "no_grant",
    }


def _normalize_request(raw):
    if not isinstance(raw, dict):
        raise ValueError(ERROR)
    fields = {"verb", "group", "resource", "namespace", "name", "nonResourceURL", "user", "groups"}
    if set(raw) != fields:
        raise ValueError(ERROR)
    if raw["verb"] not in VERBS:
        raise ValueError(ERROR)
    user = raw["user"]
    if not isinstance(user, dict) or set(user) != {"kind", "name", "namespace"}:
        raise ValueError(ERROR)
    if user["kind"] not in ("User", "ServiceAccount"):
        raise ValueError(ERROR)
    groups = []
    for item in raw["groups"]:
        groups.append(_label(item, 63))
    url = raw["nonResourceURL"]
    if not isinstance(url, str) or not url.isascii():
        raise ValueError(ERROR)
    if url and not url.startswith("/"):
        raise ValueError(ERROR)
    return {
        "verb": raw["verb"],
        "group": _label(raw["group"], 64) if raw["group"] else "",
        "resource": _label(raw["resource"], 64) if raw["resource"] else "",
        "namespace": _label(raw["namespace"], 40) if raw["namespace"] else "",
        "name": _label(raw["name"], 64) if raw["name"] else "",
        "nonResourceURL": url,
        "user": {
            "kind": user["kind"],
            "name": _label(user["name"], 63),
            "namespace": _label(user["namespace"], 40) if user["namespace"] else "",
        },
        "groups": groups,
    }


def _reject(stage, reason):
    return {
        "state": "rejected",
        "stage": stage,
        "reason": reason,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "allowed": False,
        "binding": "",
        "role": "",
        "rule": -1,
        "via": "",
    }


def run_authz(documents, bindings, request):
    """Drive parse, aggregate, subject, authorize and explain over one request."""
    if not isinstance(documents, list) or not documents:
        raise ValueError(ERROR)
    if not isinstance(bindings, list):
        raise ValueError(ERROR)
    try:
        clean = _normalize_request(request)
    except ValueError:
        raise
    roles = {}
    catalog = {}
    parsed_bindings = []
    for document in documents:
        role = parse_role(document)
        key = (role["kind"], role["name"], role["namespace"])
        if key in roles:
            return _reject("parse", "duplicate_role")
        roles[key] = role
        if role["kind"] == "ClusterRole":
            catalog[role["name"]] = role
    for document in bindings:
        parsed_bindings.append(parse_binding(document))
    try:
        effective = {}
        for key, role in roles.items():
            effective[key] = aggregate_role(role, catalog)
    except ValueError:
        return _reject("aggregate", "aggregation_failed")
    candidates = [item for item in parsed_bindings if resolve_subject(item, clean)]
    decision = authorize(candidates, effective, clean)
    record = {
        "verb": clean["verb"],
        "resource": clean["resource"],
        "namespace": clean["namespace"],
        "nonResourceURL": clean["nonResourceURL"],
        "user": clean["user"]["name"],
        "kind": clean["user"]["kind"],
        "allowed": decision["allowed"],
        "reason": decision["reason"],
        "binding": decision["binding"],
        "role": decision["role"],
        "rule": decision["rule"],
        "via": decision["via"],
        "candidates": len(candidates),
    }
    return {
        "state": "allowed" if decision["allowed"] else "denied",
        "stage": "explain",
        "reason": decision["reason"],
        "stages": list(STAGES),
        "allowed": decision["allowed"],
        "binding": decision["binding"],
        "binding_kind": decision["binding_kind"],
        "role": decision["role"],
        "role_kind": decision["role_kind"],
        "rule": decision["rule"],
        "via": decision["via"],
        "candidates": len(candidates),
        "record": record,
    }
