import json

from localvault_sdk.server import OrgMembership, dropped_organization_count, map_organizations, map_roles

uuid1 = "e891d6d2-2b3a-4b7e-9a1a-1a2b3c4d5e6f"
uuid2 = "11b0f2a1-7c4d-4e2a-8b9c-9f8e7d6c5b4a"
uuid3 = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
T1 = "3f2504e0-4f89-41d3-9a0c-0305e82c3301"
T2 = "7c9e6679-7425-40de-944b-e07fc1f90ae7"


def tn(t):
    return {"tenant_id": [t]}


def test_maps_two_tenants_keyed_by_alias():
    claim = {"initech": {"id": uuid1, **tn(T1)}, "globex": {"id": uuid2, **tn(T2)}}
    assert map_organizations(claim) == {"initech": OrgMembership(uuid1, T1), "globex": OrgMembership(uuid2, T2)}


def test_maps_exactly_one():
    assert map_organizations({"globex": {"id": uuid2, **tn(T1)}}) == {"globex": OrgMembership(uuid2, T1)}


def test_absent_or_empty_claim_is_empty_map():
    assert map_organizations(None) == {}
    assert map_organizations({}) == {}
    assert map_organizations("x") == {}
    assert map_organizations([1]) == {}


def test_drops_bad_ids_without_throwing():
    claim = {
        "good": {"id": uuid1, **tn(T1)},
        "noId": {**tn(T1)},
        "numericId": {"id": 12345, **tn(T1)},
        "notAUuid": {"id": "initech", **tn(T1)},
        "nullValue": None,
    }
    assert map_organizations(claim) == {"good": OrgMembership(uuid1, T1)}


def test_case_insensitive_on_org_uuid_but_not_normalised():
    up = uuid3.upper()
    assert map_organizations({"org": {"id": up, **tn(T1)}}) == {"org": OrgMembership(up, T1)}


def test_changed_membership_set_overwrites_not_merges():
    first = map_organizations({"initech": {"id": uuid1, **tn(T1)}, "globex": {"id": uuid2, **tn(T2)}})
    second = map_organizations({"initech": {"id": uuid1, **tn(T1)}})
    assert list(first) == ["initech", "globex"]
    assert second == {"initech": OrgMembership(uuid1, T1)}


def test_org_without_tenant_id_is_dropped_and_counted():
    claim = {"tenanted": {"id": uuid1, **tn(T1)}, "legacy": {"id": uuid2}}
    mapped = map_organizations(claim)
    assert mapped == {"tenanted": OrgMembership(uuid1, T1)}
    assert dropped_organization_count(claim, mapped) == 1


def test_malformed_tenant_id_rejected():
    claim = {
        "notUuid": {"id": uuid1, "tenant_id": ["acme"]},
        "empty": {"id": uuid2, "tenant_id": []},
        "numeric": {"id": uuid3, "tenant_id": [42]},
        "two": {"id": "c1a2b3c4-1111-4222-8333-444455556666", "tenant_id": [T1, T2]},
        "notArray": {"id": "d1a2b3c4-1111-4222-8333-444455556666", "tenant_id": {"x": 1}},
        "sqlish": {"id": "e1a2b3c4-1111-4222-8333-444455556666", "tenant_id": [f"{T1}'; drop table x;--"]},
        "trailingNewline": {"id": "f1a2b3c4-1111-4222-8333-444455556666", "tenant_id": [T1 + "\n"]},
    }
    assert map_organizations(claim) == {}


def test_bare_string_tenant_id_accepted_and_lowercased():
    assert map_organizations({"a": {"id": uuid1, "tenant_id": T1.upper()}}) == {"a": OrgMembership(uuid1, T1)}


def test_every_org_untenanted_gives_no_memberships():
    assert map_organizations({"a": {"id": uuid1}, "b": {"id": uuid2}}) == {}


def test_name_from_display_name_attribute_unwrapped():
    i = "0f8c2b1e-6a4d-4c3b-9e2f-7d5a1b3c4e6f"
    claim = {"initech": {"id": i, **tn(T1), "displayName": ["Initech SA"]}}
    assert map_organizations(claim) == {"initech": OrgMembership(i, T1, "Initech SA")}


def test_name_absent_without_attribute_and_blank_ignored():
    i = "3a9e7c2d-1b4f-4e8a-b6d0-c5f2e9a1d7b3"
    assert map_organizations({"s": {"id": i, **tn(T1)}})["s"] == OrgMembership(i, T1)
    assert map_organizations({"a": {"id": i, **tn(T1), "displayName": ["  "]}})["a"] == OrgMembership(i, T1)


def test_proto_alias_is_an_ordinary_key():
    claim = json.loads(f'{{"__proto__":{{"id":"{uuid1}","tenant_id":["{T1}"]}},"acme":{{"id":"{uuid2}","tenant_id":["{T1}"]}}}}')
    assert len(map_organizations(claim)) == 2


def test_map_roles_keeps_only_strings():
    assert map_roles({"roles": ["a", 1, None, "b"]}) == ["a", "b"]
    assert map_roles(None) == [] and map_roles({"roles": "x"}) == []
