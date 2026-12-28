"""Server groups: storage, selection matching and the parallel connect (no GUI)."""
import json
import os
import stat
import threading

import pytest

from helpers import ORG_A, ORG_B, FakeSession, Resp, paged


def uid(n):
    return f"{n:08x}-0000-0000-0000-000000000000"


def cat(n, name, org="OrgA", org_href=ORG_A):
    return {"name": name, "href": f"https://vcd.example/api/admin/catalog/{uid(n)}", "org": org_href, "orgName": org}


def ds(n, name, vc=900, vc_name="vc1"):
    return {"name": name, "href": f"https://vcd.example/api/admin/extension/datastore/{uid(n)}",
            "vc": f"https://vcd.example/api/admin/extension/vimServer/{uid(vc)}", "vcName": vc_name}


GOLD, SILVER, OTHER = cat(1, "Gold"), cat(2, "Silver"), cat(3, "Other", "OrgB", ORG_B)
DS1, DS2 = ds(11, "ds1"), ds(12, "ds2")


def member(sid, org="OrgA", catalogs=(GOLD,), datastores=(DS1,)):
    return {"saved_server_id": sid, "org": org, "catalogs": list(catalogs), "datastores": list(datastores)}


def profile(sid, server, **kw):
    return {"id": sid, "name": f"name-{sid}", "server": server, "auth_type": "password",
            "username": "admin", "org": "", "skip_ssl_verify": True, **kw}


def good_routes(**over):
    routes = {
        "POST /cloudapi/1.0.0/sessions/provider":
            lambda c: Resp(200, {}, headers={"X-VMWARE-VCLOUD-ACCESS-TOKEN": "tok"}),
        "POST /oauth/provider/token": lambda c: Resp(200, {"access_token": "tok"}),
        "GET /api/org": lambda c: Resp(200, {"org": [{"name": "OrgA", "href": ORG_A}, {"name": "OrgB", "href": ORG_B}]}),
        "adminCatalog": paged([GOLD, SILVER, OTHER]),
        "datastore": paged([DS1, DS2]),
        "DELETE": lambda c: Resp(204),
    }
    routes.update(over)
    return routes


BAD_LOGIN = {"POST": lambda c: Resp(401, {"message": "bad credentials"}),
             "POST /cloudapi/1.0.0/sessions/provider": lambda c: Resp(401, {"message": "bad credentials"}),
             "POST /oauth/provider/token": lambda c: Resp(401)}


class Hosts:
    """requests.Session stand-in that sends each request to its host's FakeSession."""

    def __init__(self, by_host):
        self.by_host = {h: FakeSession(r) for h, r in by_host.items()}
        self.verify = False

    def request(self, method, url, **kw):
        return self.by_host[url.split("/")[2].lower()].request(method, url, **kw)

    def posts(self, host):
        return self.by_host[host].of("POST")

    def logouts(self, host):
        return self.by_host[host].of("DELETE")


@pytest.fixture
def hosts(vsc, monkeypatch):
    def _install(by_host):
        h = Hosts(by_host)
        monkeypatch.setattr(vsc.requests, "Session", lambda: h)
        return h
    return _install


def connect(vsc, members, profiles, creds, sessions=(), cancel=None):
    jobs = vsc.plan_group_connect({"id": "g", "name": "G", "members": members}, profiles, list(sessions),
                                  lambda sid: creds.get(sid, ""))
    return vsc.connect_server_group(jobs, cancel)


def names(items):
    return [i["name"] for i in items]


# ---- storage ----

def test_round_trip_rename_delete(vsc):
    assert vsc.load_server_groups() == []                       # missing file: no groups
    g = vsc.save_server_group("  Prod ", [member("a"), member("b", "system", [SILVER], [DS1, DS2])])
    assert vsc.load_server_groups() == [g]
    assert g["name"] == "Prod" and [m["saved_server_id"] for m in g["members"]] == ["a", "b"]
    assert g["members"][1]["org"] == "system" and names(g["members"][1]["datastores"]) == ["ds1", "ds2"]
    assert g["members"][0]["catalogs"][0]["href"] == GOLD["href"]
    vsc.rename_server_group(g["id"], "Lab")
    assert [(x["id"], x["name"]) for x in vsc.load_server_groups()] == [(g["id"], "Lab")]
    vsc.delete_server_group(g["id"])
    assert vsc.load_server_groups() == []


def test_names_are_unique_ignoring_case(vsc):
    first = vsc.save_server_group("Prod", [member("a")])
    with pytest.raises(vsc.ServerGroupExistsError):
        vsc.save_server_group("PROD", [member("b")])
    assert vsc.load_server_groups() == [first]
    updated = vsc.save_server_group("PROD", [member("b")], overwrite=True)
    assert updated["id"] == first["id"] and vsc.load_server_groups() == [updated]
    lab = vsc.save_server_group("Lab", [member("a")])
    with pytest.raises(vsc.ServerGroupExistsError):
        vsc.rename_server_group(lab["id"], "prod")
    vsc.rename_server_group(lab["id"], "LAB")                   # only its own case changes
    assert [g["name"] for g in vsc.load_server_groups()] == ["PROD", "LAB"]


@pytest.mark.skipif(os.name == "nt", reason="POSIX file modes")
def test_file_is_0600_and_no_temp_files_remain(vsc):
    vsc.save_server_group("Prod", [member("a")])
    path = vsc._server_groups_file()
    os.chmod(path, 0o644)
    vsc.save_server_group("Lab", [member("a")])
    assert stat.S_IMODE(os.stat(path).st_mode) == 0o600
    assert os.listdir(vsc._CONFIG_DIR) == ["server_groups.json"]


def test_only_identities_are_stored_never_a_credential(vsc):
    m = member("a", catalogs=[{**GOLD, "token": "S3CRET"}], datastores=[{**DS1, "x": "S3CRET"}])
    m.update(credential="S3CRET", client="S3CRET", password="S3CRET")
    vsc.save_server_group("Prod", [m])
    text = open(vsc._server_groups_file()).read()
    assert "S3CRET" not in text
    saved = json.loads(text)[0]
    assert set(saved) == {"id", "name", "members"}
    assert set(saved["members"][0]) == {"saved_server_id", "org", "catalogs", "datastores"}


@pytest.mark.parametrize("content", [b"{not json", b"", b"\xff\xfe\x00", b'{"a": 1}', b'[{"name": "x"}]', b"null",
                                     b'[{"id": "g", "name": "x", "members": [{"saved_server_id": "a"}]}]'])
def test_damaged_file_is_reported_and_never_overwritten(vsc, content):
    os.makedirs(vsc._CONFIG_DIR)
    path = vsc._server_groups_file()
    with open(path, "wb") as f:
        f.write(content)
    for change in (vsc.load_server_groups,
                   lambda: vsc.save_server_group("Prod", [member("a")], overwrite=True),
                   lambda: vsc.rename_server_group("g", "y"),
                   lambda: vsc.delete_server_group("g")):
        with pytest.raises(vsc.ServerGroupsError):
            change()
    assert open(path, "rb").read() == content


def test_unreadable_path_is_an_error_not_empty(vsc):
    os.makedirs(vsc._server_groups_file())                      # a directory: open() fails
    with pytest.raises(vsc.ServerGroupsError):
        vsc.load_server_groups()


# ---- which sessions can be saved ----

def test_members_need_a_saved_server_that_still_matches(vsc):
    def session(sid, server="vcd1.example"):
        return {"server": server, "org": "OrgA", "client": None, "catalogs": [GOLD], "datastores": [DS1],
                "saved_server_id": sid}
    no_key = session(None, "vcd4.example")
    del no_key["saved_server_id"]
    members, unsaved = vsc.group_members_from_sessions(
        [session("a"), session(None, "vcd2.example"), session("gone", "vcd3.example"), no_key,
         session("a", "elsewhere.example")],
        [profile("a", "https://VCD1.example/")])
    assert members == [member("a")]
    assert unsaved == ["vcd2.example / OrgA", "vcd3.example / OrgA", "vcd4.example / OrgA", "elsewhere.example / OrgA"]


def test_profile_match_rules(vsc):
    p = profile("a", "vcd1.example")
    conn = {"server": "vcd1.example", "auth_type": "password", "username": "admin", "token": ""}
    assert vsc.profile_matches_connection(p, conn)
    assert not vsc.profile_matches_connection(None, conn)
    for change in ({"server": "vcd2.example"}, {"username": "other"}, {"auth_type": "token", "username": ""}):
        assert not vsc.profile_matches_connection(p, {**conn, **change})
    tp = profile("t", "vcd1.example", auth_type="token", username="")
    tconn = {"server": "vcd1.example", "auth_type": "token", "username": "", "token": "T1"}
    assert vsc.profile_matches_connection(tp, tconn, "T1")
    assert vsc.profile_matches_connection(tp, tconn, "")
    assert not vsc.profile_matches_connection(tp, tconn, "T2")


# ---- selection matching ----

def test_match_by_id_returns_the_servers_current_entry(vsc):
    renamed = {**GOLD, "name": "Gold-renamed"}
    decoy = cat(77, "Gold")                                     # same name and org, other id
    matched, missing, notes = vsc.match_selection([GOLD], [decoy, renamed], "catalog")
    assert matched == [renamed] and missing == [] and notes == []


def test_match_by_name_needs_the_same_org_or_vcenter(vsc):
    recreated = cat(50, "Gold")
    matched, missing, notes = vsc.match_selection([GOLD], [cat(51, "Gold", "OrgB", ORG_B), recreated], "catalog")
    assert matched == [recreated] and missing == [] and "matched by name" in notes[0]
    matched, missing, _ = vsc.match_selection([GOLD], [cat(51, "Gold", "OrgB", ORG_B)], "catalog")
    assert matched == [] and missing == ["catalog 'Gold' (OrgA) was not found"]
    matched, missing, _ = vsc.match_selection([DS1], [ds(60, "ds1", 901, "vc2")], "datastore")
    assert matched == [] and missing == ["datastore 'ds1' (vc1) was not found"]
    # nothing to compare the scope with: not assumed to be the same
    assert vsc.match_selection([{"name": "ds1"}], [ds(60, "ds1")], "datastore")[0] == []


def test_ambiguous_name_is_missing_not_both(vsc):
    matched, missing, _ = vsc.match_selection([DS1], [ds(60, "ds1"), ds(61, "ds1")], "datastore")
    assert matched == [] and "matches 2 entries" in missing[0]


def test_matching_never_widens(vsc):
    available = [GOLD, SILVER, OTHER]
    assert vsc.match_selection([], available, "catalog") == ([], [], [])
    assert vsc.match_selection([{}], available + [{"name": "", "href": ""}], "catalog")[0] == []
    assert vsc.match_selection([GOLD, dict(GOLD)], available, "catalog")[0] == [GOLD]


# ---- connect ----

def test_one_failing_member_does_not_stop_the_others(vsc, hosts):
    h = hosts({"vcd1.example": good_routes(), "vcd2.example": good_routes(**BAD_LOGIN), "vcd3.example": good_routes(),
               "vcd4.example": good_routes(adminCatalog=lambda c: Resp(500))})
    profiles = [profile("a", "vcd1.example"), profile("b", "vcd2.example"),
                profile("c", "vcd3.example", auth_type="token", username=""), profile("d", "vcd4.example")]
    res = connect(vsc, [member("c", "OrgA", [SILVER, GOLD], [DS2]), member("b"), member("d"), member("a", "system", [OTHER])],
                  profiles, {"a": "pw", "b": "pw", "c": "tok", "d": "pw"})
    assert [(r.label, r.status) for r in res] == [
        ("vcd3.example / OrgA", "connected"), ("vcd2.example / OrgA", "failed"),
        ("vcd4.example / OrgA", "failed"), ("vcd1.example / system", "connected")]
    s = res[0].session
    assert (s["server"], s["org"], s["saved_server_id"]) == ("vcd3.example", "OrgA", "c")
    assert names(s["catalogs"]) == ["Silver", "Gold"] and names(s["datastores"]) == ["ds2"]
    assert s["client"].current_org == "OrgA" and s["client"].access_token == "tok"
    assert names(res[3].session["catalogs"]) == ["Other"]       # system: catalogs of every org
    assert "check the username and password" in res[1].message and res[1].session is None
    assert "500" in res[2].message
    assert len(h.logouts("vcd4.example")) == 1                  # logged in, not kept: logged out
    assert h.logouts("vcd1.example") == [] and h.logouts("vcd3.example") == []


def test_logs_in_as_provider_then_uses_the_org(vsc, hosts):
    h = hosts({"vcd1.example": good_routes()})
    connect(vsc, [member("a")], [profile("a", "vcd1.example")], {"a": "pw"})
    assert [c.path for c in h.posts("vcd1.example")] == ["/cloudapi/1.0.0/sessions/provider"]
    first = h.by_host["vcd1.example"].of(qtype="adminCatalog")[0]
    assert first.query["filter"] == "orgName==OrgA"


@pytest.mark.parametrize("status", [401, 403, 500, 503])
def test_wrong_password_is_sent_exactly_once(vsc, hosts, sleeps, status):
    h = hosts({"vcd1.example": good_routes(**{"POST": lambda c: Resp(status),
                                             "POST /cloudapi/1.0.0/sessions/provider": lambda c: Resp(status)})})
    res = connect(vsc, [member("a")], [profile("a", "vcd1.example")], {"a": "bad"})
    assert res[0].status == "failed" and str(status) in res[0].message
    assert len(h.posts("vcd1.example")) == 1


def test_rejected_token_is_sent_exactly_once(vsc, hosts):
    h = hosts({"vcd1.example": good_routes(**BAD_LOGIN)})
    res = connect(vsc, [member("a")], [profile("a", "vcd1.example", auth_type="token")], {"a": "bad"})
    assert res[0].status == "failed" and len(h.posts("vcd1.example")) == 1


def test_same_login_in_two_members_is_rejected_only_once(vsc, hosts):
    h = hosts({"vcd1.example": good_routes(**BAD_LOGIN)})
    res = connect(vsc, [member("a", "OrgA"), member("a", "OrgB")], [profile("a", "vcd1.example")], {"a": "bad"})
    assert [r.status for r in res] == ["failed", "failed"]
    assert len(h.posts("vcd1.example")) == 1
    assert sum("not attempted" in r.message for r in res) == 1


def test_legacy_login_is_used_only_when_cloudapi_is_absent(vsc, hosts):
    h = hosts({"vcd1.example": good_routes(**{
        "POST /cloudapi/1.0.0/sessions/provider": lambda c: Resp(404),
        "POST /api/sessions": lambda c: Resp(200, {}, headers={"X-VMWARE-VCLOUD-ACCESS-TOKEN": "tok"})})})
    res = connect(vsc, [member("a")], [profile("a", "vcd1.example")], {"a": "pw"})
    assert res[0].status == "connected" and len(h.posts("vcd1.example")) == 2


def test_no_credential_no_profile_and_already_connected_contact_nobody(vsc, hosts):
    h = hosts({"vcd1.example": good_routes(), "vcd2.example": good_routes(), "vcd3.example": good_routes()})
    asked = []

    def get_credential(sid):
        asked.append(sid)
        return {"c": "pw"}.get(sid, "")

    group = {"members": [member("a"), member("gone"), member("c", "orga"), member("c", "OrgB", [OTHER])]}
    jobs = vsc.plan_group_connect(
        group, [profile("a", "vcd1.example"), profile("c", "https://VCD3.example")],
        [{"server": "vcd3.example", "org": "OrgA"}], get_credential)
    assert asked == ["a", "c"]                                  # not for the already connected one
    res = vsc.connect_server_group(jobs)
    assert [r.status for r in res] == ["failed", "failed", "skipped", "connected"]
    assert "no stored credential" in res[0].message
    assert "no longer exists" in res[1].message and res[1].label == "vcd.example / OrgA"
    assert "already connected" in res[2].message
    assert h.by_host["vcd1.example"].calls == [] and h.by_host["vcd2.example"].calls == []
    assert len(h.posts("vcd3.example")) == 1
    assert all(j.credential == "" for j in jobs)                # not kept after the connect


def test_nothing_matched_is_not_added_and_partial_is_reported(vsc, hosts):
    h = hosts({"vcd1.example": good_routes(), "vcd2.example": good_routes(), "vcd3.example": good_routes(),
               "vcd4.example": good_routes()})
    gone_cat, gone_ds = cat(99, "Gone"), ds(98, "dsgone")
    ids = ("a", "b", "c", "d")
    res = connect(vsc, [member("a", catalogs=[gone_cat]), member("b", datastores=[gone_ds]),
                        member("c", catalogs=[GOLD, gone_cat], datastores=[DS1, gone_ds]), member("d", "OrgGone")],
                  [profile(i, f"vcd{n}.example") for n, i in enumerate(ids, 1)], dict.fromkeys(ids, "pw"))
    assert [r.status for r in res] == ["failed", "failed", "connected", "failed"]
    assert "catalogs" in res[0].message and "datastores" not in res[0].message
    assert "datastores" in res[1].message and "catalogs" not in res[1].message
    assert names(res[2].session["catalogs"]) == ["Gold"] and names(res[2].session["datastores"]) == ["ds1"]
    assert res[2].missing == ["catalog 'Gone' (OrgA) was not found", "datastore 'dsgone' (vc1) was not found"]
    assert "'OrgGone' was not found" in res[3].message
    assert [len(h.logouts(f"vcd{n}.example")) for n in (1, 2, 3, 4)] == [1, 1, 0, 1]
    text = vsc.format_group_summary("G", res)
    assert "Connected 1 of 4" in text and "catalog 'Gone' (OrgA) was not found" in text


def test_members_connect_in_parallel(vsc, hosts):
    barrier = threading.Barrier(3, timeout=10)

    def login(call):
        barrier.wait()                                          # passes only when all three are in flight
        return Resp(200, {}, headers={"X-VMWARE-VCLOUD-ACCESS-TOKEN": "tok"})

    ids = ("a", "b", "c")
    hosts({f"vcd{n}.example": good_routes(**{"POST /cloudapi/1.0.0/sessions/provider": login}) for n in (1, 2, 3)})
    res = connect(vsc, [member(i) for i in ids], [profile(i, f"vcd{n}.example") for n, i in enumerate(ids, 1)],
                  dict.fromkeys(ids, "pw"))
    assert [r.status for r in res] == ["connected"] * 3


def test_cancelled_connect_sends_no_login(vsc, hosts):
    h = hosts({"vcd1.example": good_routes()})
    cancel = threading.Event()
    cancel.set()
    res = connect(vsc, [member("a")], [profile("a", "vcd1.example")], {"a": "pw"}, cancel=cancel)
    assert res[0].status == "failed" and h.by_host["vcd1.example"].calls == []


def test_summary_is_empty_only_when_everything_was_restored(vsc):
    R = vsc.GroupMemberResult
    assert vsc.format_group_summary("G", [R("x", "connected", notes=["matched by name"])]) == ""
    for r in (R("x", "connected", missing=["catalog 'a' was not found"]), R("x", "skipped", "m"), R("x", "failed", "m")):
        assert vsc.format_group_summary("G", [r])
