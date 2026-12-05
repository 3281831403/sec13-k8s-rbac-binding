"""Public acceptance tests for RBAC review."""

from __future__ import annotations

import pytest

from rbaceval import (
    STAGES,
    aggregate_role,
    authorize,
    parse_binding,
    parse_role,
    profile,
    resolve_subject,
    run_authz,
)


def rule(verbs=("get",), groups=("",), resources=("pods",), names=None, urls=None):
    body = {"verbs": list(verbs)}
    if urls is not None:
        body["nonResourceURLs"] = list(urls)
    else:
        body["apiGroups"] = list(groups)
        body["resources"] = list(resources)
        if names is not None:
            body["resourceNames"] = list(names)
    return body


def role(name="reader", labels=None, rules=None, aggregation=None, kind="ClusterRole", namespace=""):
    meta = {"name": name, "labels": dict(labels or {})}
    if namespace:
        meta["namespace"] = namespace
    body = {"kind": kind, "metadata": meta, "rules": list(rules or [])}
    if aggregation is not None:
        body["aggregationRule"] = aggregation
    return body


def selector(labels=None, expressions=None):
    body = {}
    if labels is not None:
        body["matchLabels"] = dict(labels)
    if expressions is not None:
        body["matchExpressions"] = list(expressions)
    return body


def aggregation(*selectors):
    return {"clusterRoleSelectors": list(selectors)}


def subject(kind="User", name="alice", namespace=None):
    body = {"kind": kind, "name": name}
    if namespace is not None:
        body["namespace"] = namespace
    return body


def binding(name="b1", kind="ClusterRoleBinding", role_name="reader", role_kind="ClusterRole", subjects=None, namespace=""):
    meta = {"name": name}
    if namespace:
        meta["namespace"] = namespace
    return {
        "kind": kind,
        "metadata": meta,
        "roleRef": {"kind": role_kind, "name": role_name},
        "subjects": list(subjects or [subject()]),
    }


def request(
    verb="get",
    group="",
    resource="pods",
    namespace="prod",
    name="web",
    url="",
    user_kind="User",
    user_name="alice",
    user_namespace="",
    groups=("dev",),
):
    return {
        "verb": verb,
        "group": group,
        "resource": resource,
        "namespace": namespace,
        "name": name,
        "nonResourceURL": url,
        "user": {"kind": user_kind, "name": user_name, "namespace": user_namespace},
        "groups": list(groups),
    }


def catalog_of(documents):
    return {item["metadata"]["name"]: parse_role(item) for item in documents}


def test_profile_and_role_shape():
    front = profile()
    assert front["stages"] == list(STAGES)
    assert front["role_kinds"] == ["ClusterRole", "Role"]
    assert front["subject_kinds"] == ["User", "Group", "ServiceAccount"]
    assert front["operators"] == ["In", "NotIn", "Exists", "DoesNotExist"]
    assert front["max_depth"] == 3 and front["max_subjects"] == 6

    assert parse_role(role())["state"] == "role"
    assert parse_role(role(kind="Role", namespace="prod"))["name"] == "reader"

    with pytest.raises(ValueError):
        parse_role(role(kind="Role"))

    with pytest.raises(ValueError):
        parse_role(role(kind="Role", namespace="prod", aggregation=aggregation(selector(labels={"a": "b"}))))

    with pytest.raises(ValueError):
        parse_role(role(rules=[rule()], aggregation=aggregation(selector(labels={"a": "b"}))))

    with pytest.raises(ValueError):
        parse_binding(binding(subjects=[subject(kind="ServiceAccount", name="builder")]))

    with pytest.raises(ValueError):
        parse_role(role(rules=[rule(verbs=("GET",))]))


def test_aggregation_selectors_and_inline_rules():
    documents = [
        role("agg", labels={"agg": "yes"}, aggregation=aggregation(selector(labels={"tier": "prod"}))),
        role("alpha", labels={"tier": "prod", "team": "core"}, rules=[rule(resources=("pods",))]),
        role("beta", labels={"tier": "prod", "team": "edge"}, rules=[rule(resources=("pods",))]),
        role("gamma", labels={"tier": "dev"}, rules=[rule(resources=("deployments",))]),
    ]
    catalog = catalog_of(documents)
    expanded = aggregate_role(catalog["agg"], catalog)
    assert expanded["state"] == "aggregated" and expanded["stages"] == list(STAGES[:2])
    assert expanded["sources"] == ["alpha", "beta"] and expanded["via"] == "selector"
    assert len(expanded["rules"]) == 1

    strict = catalog_of(
        [
            role("agg", labels={"agg": "yes"}, aggregation=aggregation(selector(labels={"tier": "prod", "team": "edge"}))),
            role("alpha", labels={"tier": "prod"}, rules=[rule()]),
        ]
    )
    assert aggregate_role(strict["agg"], strict)["sources"] == []

    inline = role(
        "agg",
        labels={"agg": "yes"},
        rules=[rule(resources=("secrets",))],
        aggregation=aggregation(selector(labels={"tier": "prod"})),
    )
    with pytest.raises(ValueError):
        parse_role(inline)

    cycle_a = role("a", labels={"tier": "prod"}, aggregation=aggregation(selector(labels={"tier": "prod"})))
    cycle_b = role("b", labels={"tier": "prod"}, aggregation=aggregation(selector(labels={"tier": "prod"})))
    catalog = catalog_of([cycle_a, cycle_b])
    with pytest.raises(ValueError):
        aggregate_role(catalog["a"], catalog)

    self_ref = role("solo", labels={"tier": "prod"}, aggregation=aggregation(selector(labels={"tier": "prod"})))
    alone = aggregate_role(catalog_of([self_ref])["solo"], catalog_of([self_ref]))
    assert alone["rules"] == [] and alone["sources"] == []

    deep = role("top", labels={"tier": "prod"}, aggregation=aggregation(selector(labels={"level": "1"})))
    mid = role("mid", labels={"level": "1"}, aggregation=aggregation(selector(labels={"level": "2"})))
    leaf = role("leaf", labels={"level": "2"}, rules=[rule(resources=("pods",), groups=("",))])
    expanded = aggregate_role(catalog_of([deep, mid, leaf])["top"], catalog_of([deep, mid, leaf]))
    assert expanded["sources"] == ["mid"] and len(expanded["rules"]) == 1


def test_subject_resolution_and_binding_scope():
    binding_state = parse_binding(binding(kind="RoleBinding", namespace="prod", subjects=[subject()]))
    assert binding_state["state"] == "binding" and binding_state["namespace"] == "prod"
    assert resolve_subject(binding_state, request()) is True
    assert resolve_subject(binding_state, request(user_name="bob")) is False
    group_binding = parse_binding(binding(subjects=[subject(kind="Group", name="dev")]))
    assert resolve_subject(group_binding, request(groups=("ops", "dev"))) is True
    assert resolve_subject(group_binding, request(groups=("ops",))) is False

    builder = parse_binding(
        binding(kind="RoleBinding", namespace="prod", subjects=[subject(kind="ServiceAccount", name="builder")])
    )
    assert resolve_subject(builder, request(user_kind="ServiceAccount", user_name="builder", user_namespace="prod")) is True
    assert resolve_subject(builder, request(user_kind="ServiceAccount", user_name="builder", user_namespace="dev")) is False

    other = parse_binding(binding(kind="RoleBinding", namespace="other", subjects=[subject()]))
    effective = {
        ("ClusterRole", "reader", ""): aggregate_role(
            parse_role(role(rules=[rule()])), catalog_of([role(rules=[rule()])])
        )
    }
    assert authorize([other], effective, request())["allowed"] is False
    assert authorize([other], effective, request(namespace="other"))["allowed"] is True


def test_rule_matching_wildcards_and_names():
    reader = role(rules=[rule(verbs=("*",), resources=("*",), groups=("*",))])
    effective = {("ClusterRole", "reader", ""): aggregate_role(parse_role(reader), catalog_of([reader]))}
    assert authorize([parse_binding(binding())], effective, request(verb="delete", group="batch", resource="jobs"))["allowed"] is True
    assert authorize([parse_binding(binding())], effective, request(verb="get", group="", resource="pods"))["rule"] == 0

    named = role(rules=[rule(resources=("secrets",), names=("db",))])
    scoped = {("ClusterRole", "reader", ""): aggregate_role(parse_role(named), catalog_of([named]))}
    assert authorize([parse_binding(binding())], scoped, request(resource="secrets", name="db"))["allowed"] is True
    assert authorize([parse_binding(binding())], scoped, request(resource="secrets", name="other"))["allowed"] is False

    urls = role(rules=[rule(verbs=("get",), urls=("/healthz*",))])
    url_map = {("ClusterRole", "reader", ""): aggregate_role(parse_role(urls), catalog_of([urls]))}
    assert authorize([parse_binding(binding())], url_map, request(url="/healthz/ready"))["allowed"] is True
    assert authorize([parse_binding(binding())], url_map, request(url="/metrics"))["allowed"] is False


def test_end_to_end_decision_record():
    documents = [
        role("reader", rules=[rule(verbs=("get", "list"), resources=("pods",))]),
        role("writer", rules=[rule(verbs=("create",), resources=("deployments",), groups=("apps",))]),
    ]
    bindings = [
        binding("read-all", role_name="reader", subjects=[subject(kind="Group", name="dev")]),
        binding("write-prod", kind="RoleBinding", namespace="prod", role_name="writer", subjects=[subject()]),
    ]
    out = run_authz(documents, bindings, request(verb="list"))
    assert out["state"] == "allowed" and out["stages"] == list(STAGES)
    assert out["binding"] == "read-all" and out["via"] == "direct"
    assert out["record"]["candidates"] == 2

    denied = run_authz(documents, bindings, request(verb="patch"))
    assert denied["state"] == "denied" and denied["reason"] == "no_grant"
    assert denied["binding"] == "" and denied["rule"] == -1

    via_role = run_authz(documents, bindings, request(verb="create", group="apps", resource="deployments"))
    assert via_role["state"] == "allowed" and via_role["binding"] == "write-prod"

    with pytest.raises(ValueError):
        run_authz(documents, bindings, request(verb="GET"))

    scoped = [binding("scoped", kind="RoleBinding", namespace="prod", role_name="reader")]
    assert run_authz(documents, scoped, request(namespace="dev"))["state"] == "denied"
    assert run_authz(documents, scoped, request(namespace="prod"))["state"] == "allowed"
