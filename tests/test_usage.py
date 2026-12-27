"""Active usage: counting the VMs that use each shadow's parent template.

Offline: a fake VCD session serves adminVAppTemplate, adminVApp, adminVM and virtualCenter pages.
The join is shadow parent template -> its appTemplateId -> vApps / vApp templates with that id ->
their VMs on the shadow's datastore (and vCenter).
"""
import json

import pytest

from helpers import AUDIT, ORG_A, S, T, Resp, audit_log, make_client, paged

U = "{n}{n}{n}{n}{n}{n}{n}{n}-{n}{n}{n}{n}-{n}{n}{n}{n}-{n}{n}{n}{n}-" + "{n}" * 12


def uid(n):
    return U.format(n=n)


APP = "https://vcd.example/api/vApp/vapp-"
VC = "https://vcd.example/api/admin/extension/vimServer/"
TPL1, TPL2, TPL3, TPL_OTHER = uid(1), uid(2), uid(3), uid(4)   # vApp template uuids
LIN1, LIN2, LIN3 = uid("a"), uid("b"), uid("c")                # appTemplateId lineages
VC_A, VC_B = uid(7), uid(8)


def tpl_rec(tpl_uuid, lineage, name="t"):
    rec = {"name": name, "href": T + tpl_uuid}
    if lineage:
        rec["appTemplateId"] = lineage
    return rec


def vapp_rec(n, lineage):
    rec = {"name": f"vapp{n}", "href": APP + uid(n)}
    if lineage:
        rec["appTemplateId"] = lineage
    return rec


def vm_rec(name, container, ds="ds1", vc=VC + VC_A, container_name="c", **kw):
    rec = {"name": name, "href": f"https://vcd.example/api/vApp/vm-{name}", "container": container,
           "containerName": container_name, "datastoreName": ds, "vc": vc, "isDeployed": True}
    rec.update(kw)
    return rec


def shadow(vsc, name, tpl_uuid, ds="ds1", vc_name="vc1", server="vcd.example"):
    return vsc.ShadowVM(name=name, href=S + name, container_name="web", container_id="", datastore_name=ds,
                        vm_id=name, primary_vm_href="", catalog_name="Gold", vcd_server=server,
                        org_name="OrgA", vc_name=vc_name, template_href=T + tpl_uuid,
                        parent_ref=T + tpl_uuid, match_strength="exact", match_rule="parent_ref")


def usage_routes(templates, vapps, vms, vcs=None, **over):
    r = {
        "adminVAppTemplate": paged(templates),
        "adminVApp": paged(vapps),
        "adminVM": paged(vms),
        "virtualCenter": paged(vcs if vcs is not None else [
            {"name": "vc1", "href": VC + VC_A}, {"name": "vc2", "href": VC + VC_B}]),
        AUDIT: audit_log([]),
    }
    r.update(over)
    return r


TEMPLATES = [tpl_rec(TPL1, LIN1, "web"), tpl_rec(TPL2, LIN2, "db"), tpl_rec(TPL3, None, "old"),
             tpl_rec(TPL_OTHER, LIN1, "web copy")]
VAPPS = [vapp_rec(1, LIN1), vapp_rec(2, LIN1), vapp_rec(3, LIN2), vapp_rec(4, None)]


def test_counts_each_template_and_assigns_it_to_every_shadow(vsc):
    vms = [vm_rec("a1", APP + uid(1)), vm_rec("a2", APP + uid(1)),     # two VMs in one vApp
           vm_rec("b1", APP + uid(2)),                                 # vApp from the same lineage
           vm_rec("c1", APP + uid(3)),                                 # lineage of another template
           vm_rec("d1", APP + uid(4)),                                 # vApp with no appTemplateId
           vm_rec("x1", APP + uid(1), ds="ds2")]                       # same lineage, other datastore
    c = make_client(vsc, usage_routes(TEMPLATES, VAPPS, vms))
    s1, s2, s3 = shadow(vsc, "w1", TPL1), shadow(vsc, "w2", TPL1), shadow(vsc, "d1", TPL2)
    res = vsc.scan_active_usage(c, [s1, s2, s3])
    assert res.complete and res.assessed == 3
    assert (s1.active_usage_count, s2.active_usage_count, s3.active_usage_count) == (3, 3, 1)
    assert sorted(s1.usage_consumers) == ["c / a1", "c / a2", "c / b1"]
    # the VM query is filtered to the datastore; nothing else is written
    q = [x for x in c.session.calls if x.query.get("type") == "adminVM"]
    assert q and all(x.query["filter"] == "datastoreName==ds1" for x in q)
    assert all(x.method == "GET" for x in c.session.calls)
    # the VMs in the vApp without a template link are called out as unattributable
    assert any("no template link" in w for w in res.warnings)


def test_join_goes_through_the_template_lineage_not_the_template_uuid(vsc):
    """A vApp whose appTemplateId equals the shadow's parent template uuid is NOT a consumer;
    only the lineage id (appTemplateId of the parent template record) links them."""
    vapps = [vapp_rec(1, TPL1)]
    vms = [vm_rec("a1", APP + uid(1))]
    c = make_client(vsc, usage_routes(TEMPLATES, vapps, vms))
    s = shadow(vsc, "w1", TPL1)
    vsc.scan_active_usage(c, [s])
    assert s.active_usage_count == 0


def test_vapp_template_containers(vsc):
    tvm = "https://vcd.example/api/vAppTemplate/vappTemplate-"
    vms = [vm_rec("own", tvm + TPL1),            # the parent template's own VM: not a consumer
           vm_rec("copy", tvm + TPL_OTHER, container_name="web copy"),   # same lineage: counted
           vm_rec("other", tvm + TPL2),          # other lineage
           vm_rec("a1", APP + uid(1))]
    c = make_client(vsc, usage_routes(TEMPLATES, VAPPS, vms))
    s = shadow(vsc, "w1", TPL1)
    vsc.scan_active_usage(c, [s])
    assert s.active_usage_count == 2
    assert "web copy / copy (template)" in s.usage_consumers


def test_same_datastore_name_on_another_vcenter_is_ignored(vsc):
    vms = [vm_rec("a1", APP + uid(1)), vm_rec("a2", APP + uid(1), vc=VC + VC_B)]
    c = make_client(vsc, usage_routes(TEMPLATES, VAPPS, vms))
    s = shadow(vsc, "w1", TPL1, vc_name="vc1")
    vsc.scan_active_usage(c, [s])
    assert s.active_usage_count == 1
    s2 = shadow(vsc, "w2", TPL1, vc_name="vc2")
    vsc.scan_active_usage(c, [s2])
    assert s2.active_usage_count == 1


def test_deleted_vms_are_not_counted(vsc):
    vms = [vm_rec("a1", APP + uid(1)), vm_rec("a2", APP + uid(1), isDeleted=True)]
    c = make_client(vsc, usage_routes(TEMPLATES, VAPPS, vms))
    s = shadow(vsc, "w1", TPL1)
    vsc.scan_active_usage(c, [s])
    assert s.active_usage_count == 1


def test_zero_consumers_is_zero_not_none(vsc):
    c = make_client(vsc, usage_routes(TEMPLATES, VAPPS, []))
    s = shadow(vsc, "w1", TPL1)
    res = vsc.scan_active_usage(c, [s])
    assert res.complete and s.active_usage_count == 0 and s.usage_consumers == []


def test_parent_template_without_lineage_is_not_assessed(vsc):
    c = make_client(vsc, usage_routes(TEMPLATES, VAPPS, [vm_rec("a1", APP + uid(1))]))
    s = shadow(vsc, "old1", TPL3)
    res = vsc.scan_active_usage(c, [s])
    assert s.active_usage_count is None
    assert any("no appTemplateId" in w for w in res.warnings)


def test_shadow_without_parent_template_is_not_assessed(vsc):
    c = make_client(vsc, usage_routes(TEMPLATES, VAPPS, []))
    s = shadow(vsc, "w1", TPL1)
    s.template_href = s.parent_ref = ""
    res = vsc.scan_active_usage(c, [s])
    assert s.active_usage_count is None and res.assessed == 0
    assert c.session.calls == []


@pytest.mark.parametrize("failing", ["adminVM", "adminVApp", "adminVAppTemplate"])
def test_failure_leaves_none_never_zero(vsc, sleeps, failing):
    vms = [vm_rec("a1", APP + uid(1))]
    c = make_client(vsc, usage_routes(TEMPLATES, VAPPS, vms, **{failing: lambda call: Resp(503)}))
    s1, s2 = shadow(vsc, "w1", TPL1), shadow(vsc, "d1", TPL2)
    res = vsc.scan_active_usage(c, [s1, s2], vcd_server="vcd.example")
    assert not res.complete and res.errors[0]["server"] == "vcd.example"
    assert res.errors[0]["http_status"] == 503
    assert s1.active_usage_count is None and s2.active_usage_count is None
    assert res.assessed == 0


def test_stale_counts_are_cleared_when_a_rescan_fails(vsc):
    c = make_client(vsc, usage_routes(TEMPLATES, VAPPS, [], adminVM=lambda call: Resp(500)))
    s = shadow(vsc, "w1", TPL1)
    s.active_usage_count, s.usage_consumers = 9, ["old"]
    vsc.scan_active_usage(c, [s])
    assert s.active_usage_count is None and s.usage_consumers == []


def test_one_failed_datastore_leaves_only_its_shadows_unassessed(vsc, sleeps):
    def vm_handler(call):
        if call.query.get("filter") == "datastoreName==ds2":
            return Resp(503)
        return paged([vm_rec("a1", APP + uid(1))])(call)

    c = make_client(vsc, usage_routes(TEMPLATES, VAPPS, [], adminVM=vm_handler))
    s1, s2 = shadow(vsc, "w1", TPL1, ds="ds1"), shadow(vsc, "w2", TPL1, ds="ds2")
    res = vsc.scan_active_usage(c, [s1, s2])
    assert not res.complete
    assert s1.active_usage_count == 1 and s2.active_usage_count is None


def test_vcenter_lookup_failure_only_affects_shadows_that_need_it(vsc):
    c = make_client(vsc, usage_routes(TEMPLATES, VAPPS, [vm_rec("a1", APP + uid(1))],
                                      virtualCenter=lambda call: Resp(500)))
    with_vc, without_vc = shadow(vsc, "w1", TPL1, vc_name="vc1"), shadow(vsc, "w2", TPL1, vc_name="")
    res = vsc.scan_active_usage(c, [with_vc, without_vc])
    assert not res.complete
    assert with_vc.active_usage_count is None and without_vc.active_usage_count == 1


def test_pagination_counts_every_page(vsc):
    vms = [vm_rec(f"v{i}", APP + uid(1)) for i in range(150)]
    routes = usage_routes(TEMPLATES, VAPPS, [])
    routes["adminVM"] = paged(vms, cap=60)
    c = make_client(vsc, routes)
    s = shadow(vsc, "w1", TPL1)
    vsc.scan_active_usage(c, [s])
    assert s.active_usage_count == 150
    assert len(s.usage_consumers) == vsc.USAGE_MAX_CONSUMERS
    pages = [x for x in c.session.calls if x.query.get("type") == "adminVM"]
    assert [p.query["page"] for p in pages] == ["1", "2", "3"]
    assert pages[0].query["pageSize"] == "128"


def test_unsafe_datastore_name_is_filtered_client_side(vsc):
    vms = [vm_rec("a1", APP + uid(1), ds="ds(1)"), vm_rec("a2", APP + uid(1), ds="other")]
    c = make_client(vsc, usage_routes(TEMPLATES, VAPPS, vms))
    s = shadow(vsc, "w1", TPL1, ds="ds(1)")
    vsc.scan_active_usage(c, [s])
    assert s.active_usage_count == 1
    assert all("filter" not in x.query for x in c.session.calls if x.query.get("type") == "adminVM")


# ---- sessions ----

def test_sessions_keep_partial_results_and_report_the_failed_one(vsc, sleeps):
    good = make_client(vsc, usage_routes(TEMPLATES, VAPPS, [vm_rec("a1", APP + uid(1))]))
    bad = make_client(vsc, usage_routes(TEMPLATES, VAPPS, [], adminVApp=lambda call: Resp(503)))
    s_good, s_bad, s_orphan = (shadow(vsc, "g", TPL1, server="good"), shadow(vsc, "b", TPL1, server="bad"),
                               shadow(vsc, "o", TPL1, server="gone"))
    res = vsc.scan_usage_sessions([{"server": "good", "client": good}, {"server": "bad", "client": bad}],
                                  [s_good, s_bad, s_orphan])
    assert s_good.active_usage_count == 1
    assert s_bad.active_usage_count is None and s_orphan.active_usage_count is None
    assert {e["server"] for e in res.errors} == {"bad", "gone"}
    assert not res.complete and res.assessed == 1


# ---- display helpers ----

def test_group_usage_counts_each_template_once(vsc):
    a, b, c = shadow(vsc, "a", TPL1), shadow(vsc, "b", TPL1), shadow(vsc, "c", TPL2)
    assert vsc.format_group_usage([a, b]) == vsc.NOT_ASSESSED == "–"
    a.active_usage_count = b.active_usage_count = 4
    assert vsc.group_usage([a, b]) == (4, True)          # not 8: both shadows share the template count
    assert vsc.format_group_usage([a, b]) == "4"
    c.active_usage_count = 3
    assert vsc.format_group_usage([a, b, c]) == "7"
    b.active_usage_count = None
    assert vsc.format_group_usage([a, b]) == "4+"        # one shadow not assessed
    assert vsc.format_usage(None) == "–" and vsc.format_usage(0) == "0"


def test_shadow_json_carries_the_count(vsc):
    s = shadow(vsc, "a", TPL1)
    assert vsc._shadow_json(s)["active_usage_count"] is None
    s.active_usage_count, s.usage_consumers = 2, ["c / a1"]
    d = vsc._shadow_json(s)
    assert d["active_usage_count"] == 2 and d["usage_consumers"] == ["c / a1"]


# ---- CLI ----

CLI_BASE = ["--cli", "--server", "vcd.example", "--token", "tok", "--catalog", "Gold", "--datastore", "ds1",
            "--dry-run", "--json"]
CATALOGS = [{"name": "Gold", "href": "https://vcd.example/api/catalog/A", "orgName": "OrgA", "org": ORG_A}]
DATASTORES = [{"name": "ds1", "href": "https://vcd.example/api/admin/extension/datastore/1", "vcName": "vc1"}]
CLI_TEMPLATES = [dict(tpl_rec(TPL1, LIN1, "web"), catalogName="Gold")]
CLI_SHADOWS = [{"name": f"web-{i}", "href": S + f"e{i}", "datastoreName": "ds1", "vcName": "vc1",
                "primaryVAppTemplate": T + TPL1} for i in range(2)]


def cli_routes(vms=None, **over):
    r = {
        "POST": lambda call: Resp(200, {"access_token": "x"}),
        "adminCatalog": paged(CATALOGS),
        "datastore": paged(DATASTORES),
        "adminShadowVM": paged(CLI_SHADOWS),
        "DELETE": lambda call: Resp(204),
    }
    ur = usage_routes(CLI_TEMPLATES, VAPPS, vms if vms is not None else [vm_rec("a1", APP + uid(1))])
    r.update(ur)
    r.update(over)
    return r


def test_cli_check_usage_adds_counts_to_json(run_main):
    rc, out, err, s = run_main(CLI_BASE + ["--check-usage"], cli_routes())
    assert rc == 0
    doc = json.loads(out)
    assert doc["complete"] is True and doc["usage_checked"] is True
    assert [x["active_usage_count"] for x in doc["shadow_vms"]] == [1, 1]
    assert doc["shadow_vms"][0]["usage_consumers"] == ["c / a1"]


def test_cli_without_flag_makes_no_usage_queries(run_main):
    rc, out, err, s = run_main(CLI_BASE, cli_routes())
    assert rc == 0
    doc = json.loads(out)
    assert doc["usage_checked"] is False
    assert [x["active_usage_count"] for x in doc["shadow_vms"]] == [None, None]
    assert not s.of(qtype="adminVM") and not s.of(qtype="adminVApp") and not s.of(qtype="virtualCenter")


def test_cli_usage_failure_exits_4_incomplete_and_never_deletes(run_main):
    rc, out, err, s = run_main(CLI_BASE[:-2] + ["--check-usage", "--json"],
                               cli_routes(adminVM=lambda call: Resp(503)))
    assert rc == 4
    doc = json.loads(out)
    assert doc["complete"] is False and doc["errors"][0]["stage"] == "usage VMs"
    assert [x["active_usage_count"] for x in doc["shadow_vms"]] == [None, None]
    assert not [c for c in s.calls if c.method == "DELETE" and "/api/session" not in c.path]


def test_cli_text_table_has_active_vms_column(run_main):
    rc, out, err, s = run_main(CLI_BASE[:-1] + ["--check-usage"], cli_routes())
    assert rc == 0
    header = next(line for line in out.splitlines() if "Shadow VM Name" in line)
    assert "Active VMs" in header
    row = next(line for line in out.splitlines() if line.startswith("| web-0"))
    cells = dict(zip([c.strip() for c in header.split("|")], [c.strip() for c in row.split("|")]))
    assert cells["Active VMs"] == "1"
    rc, out, err, s = run_main(CLI_BASE[:-1], cli_routes())
    assert "Active VMs" not in out
