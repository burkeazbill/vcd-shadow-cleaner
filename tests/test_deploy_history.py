"""Deployment history: vApp create events of the VCD audit log, counted per parent template.

Offline: audit_log() (helpers) serves /cloudapi/1.0.0/auditTrail with VCD's filter, sort and paging.
"""
import json
import threading

import pytest

from helpers import AUDIT, DAY, T, Resp, audit_log, create_event, iso, make_client
from test_usage import (APP, CLI_BASE, TEMPLATES, TPL1, TPL2, VAPPS, cli_routes, shadow, uid,
                        usage_routes, vm_rec)

NOW = 1_797_000_000_000 + 123       # a fixed "now" with odd milliseconds


@pytest.fixture(autouse=True)
def fixed_now(vsc, monkeypatch):
    monkeypatch.setattr(vsc, "_now_ms", lambda: NOW)


def ago(days, extra=0):
    return NOW - int(days * DAY) + extra


def client_for(vsc, events, **over):
    routes = usage_routes(TEMPLATES, VAPPS, [vm_rec("a1", APP + uid(1))], **{AUDIT: audit_log(events)})
    routes.update(over)
    return make_client(vsc, routes)


def audit_calls(client):
    return [c for c in client.session.calls if c.path.endswith("/auditTrail")]


def usage(vsc, clients, shadows, days=14, **kw):
    """scan_usage_sessions + apply, as the CLI and the GUI do."""
    res = vsc.scan_usage_sessions([{"server": s, "client": c} for s, c in clients.items()], shadows, **kw)
    vsc.apply_deploy_history(shadows, res.deploy_histories, days)
    return res


# ---- times and windows ----

@pytest.mark.parametrize("text,expected", [
    ("2026-12-20T00:00:00.000Z", 0), ("2026-12-20T00:00:00Z", 0), ("2026-12-20T00:00:00.5Z", 500),
    ("2026-12-20T00:00:00.123456Z", 123), ("2026-12-20T02:00:00.007+0200", 7),
    ("2026-12-19T19:00:00.000-05:00", 0), ("2026-12-20T00:00:00.000", 0)])
def test_timestamps(vsc, text, expected):
    base = vsc._parse_vcd_time("2026-12-20T00:00:00.000Z")
    assert vsc._utc_iso(base) == "2026-12-20T00:00:00.000Z"
    assert vsc._parse_vcd_time(text) - base == expected


@pytest.mark.parametrize("text", [None, "", "yesterday", "2026-12-20", 1797000000])
def test_unreadable_timestamps_raise(vsc, text):
    with pytest.raises(ValueError):
        vsc._parse_vcd_time(text)


@pytest.mark.parametrize("length", [1, DAY - 1, DAY, DAY + 1, 45 * DAY, 45 * DAY + 7])
def test_windows_have_no_gap_and_no_overlap(vsc, length):
    w = vsc.split_windows(NOW - length, NOW)
    assert w[0][0] == NOW - length and w[-1][1] == NOW
    assert all(a[1] == b[0] for a, b in zip(w, w[1:]))
    assert all(0 < b - a <= DAY for a, b in w)
    assert len(w) == -(-length // DAY)
    assert vsc.split_windows(NOW, NOW) == []


def test_events_on_window_boundaries_are_counted_once(vsc):
    start = ago(5)
    events = [create_event(start + i * DAY + d, TPL1) for i in range(5) for d in (-1, 0, 1)][1:]
    c = client_for(vsc, events)
    h = vsc.read_deploy_history(c, "vcd.example")
    assert h.events == h.deployments == len(events) == 14
    assert h.by_template == {TPL1: sorted(e["_ms"] for e in events)}
    windows = [c_.query["filter"].split(";")[1:] for c_ in audit_calls(c) if "timestamp" in c_.query["filter"]]
    edges = sorted((a.split("=ge=")[1], b.split("=lt=")[1]) for a, b in windows)
    assert edges[0][0] == iso(start) and all(x[1] == y[0] for x, y in zip(edges, edges[1:]))


def test_lookback_is_capped_at_90_days(vsc):
    events = [create_event(ago(200), TPL1), create_event(ago(90, -1), TPL1), create_event(ago(90), TPL1),
              create_event(ago(1), TPL1)]
    c = client_for(vsc, events)
    h = vsc.read_deploy_history(c)
    assert h.log_start_ms == ago(90) and h.log_days == 90 and h.covers(90)
    assert h.deployments == 2
    assert len(audit_calls(c)) <= 1 + 91


def test_events_from_a_vcd_clock_slightly_ahead_are_counted(vsc):
    h = vsc.read_deploy_history(client_for(vsc, [create_event(ago(1), TPL1), create_event(NOW + 60_000, TPL1)]))
    assert h.count(TPL1, 7) == 2


def test_log_that_starts_after_this_clock_is_an_error_not_zero(vsc):
    with pytest.raises(vsc.VCDQueryError, match="clock"):
        vsc.read_deploy_history(client_for(vsc, [create_event(NOW + 2 * DAY, TPL1)]))


# ---- reading: request shape, paging, dedupe, completeness ----

def test_first_request_finds_the_oldest_event_and_all_are_filtered_gets(vsc):
    c = client_for(vsc, [create_event(ago(3), TPL1)])
    vsc.read_deploy_history(c)
    calls = audit_calls(c)
    first = calls[0].query
    assert (first["pageSize"], first["page"], first["sortAsc"]) == ("1", "1", "timestamp")
    assert all(x.method == "GET" and x.query["filter"].startswith("eventType==") for x in calls)
    assert all(x.timeout for x in calls)
    assert {x.query["pageSize"] for x in calls[1:]} == {"128"}


@pytest.mark.parametrize("max_page", [128, 50])     # 50: a server that caps the page size lower
def test_paging_reads_every_page(vsc, max_page):
    events = [create_event(ago(1, i), TPL1) for i in range(300)]
    c = client_for(vsc, [], **{AUDIT: audit_log(events, max_page=max_page)})
    h = vsc.read_deploy_history(c)
    assert h.count(TPL1, 7) == 300
    pages = [x.query["page"] for x in audit_calls(c)[1:] if iso(ago(1)) in x.query["filter"].split(";")[1]]
    assert pages == [str(i + 1) for i in range(-(-300 // max_page))]


def test_short_result_is_an_error(vsc):
    events = [create_event(ago(1, i), TPL1) for i in range(5)]

    def short(call):
        r = audit_log(events)(call)
        if f"=ge={iso(ago(1))}" in call.query["filter"]:
            r._body["resultTotal"] += 2     # VCD says 7, only 5 can be read
        return r

    with pytest.raises(vsc.VCDQueryError, match="read 5 unique events, VCD reports 7"):
        vsc.read_deploy_history(client_for(vsc, [], **{AUDIT: short}))


def test_total_smaller_than_the_page_is_an_error(vsc):
    events = [create_event(ago(1, i), TPL1) for i in range(5)]

    def understated(call):
        r = audit_log(events)(call)
        r._body["resultTotal"] = min(r._body["resultTotal"], 3)
        return r

    with pytest.raises(vsc.VCDQueryError):
        vsc.read_deploy_history(client_for(vsc, [], **{AUDIT: understated}))


@pytest.mark.parametrize("body", [{"values": []}, {"values": "x", "resultTotal": 1}, {"resultTotal": "n/a"},
                                  {"values": ["x"], "resultTotal": 1}, {"values": [], "resultTotal": 4}])
def test_unexpected_response_shapes_are_errors(vsc, body):
    with pytest.raises(vsc.VCDQueryError):
        vsc.read_deploy_history(client_for(vsc, [], **{AUDIT: lambda call: Resp(200, body)}))


def test_event_repeated_across_pages_is_reread_and_counted_once(vsc):
    """Events with one timestamp have no fixed order, so a page can repeat one and drop another."""
    events = [create_event(ago(1), TPL1, n=f"tie{i}") for i in range(200)]

    def shuffled(call):
        r = audit_log(events)(call)
        if call.query.get("sortAsc") and call.query["page"] == "2":
            r._body["values"][0] = events[0]    # tie0 again instead of tie128
        return r

    c = client_for(vsc, [], **{AUDIT: shuffled})
    h = vsc.read_deploy_history(c)
    assert h.events == h.count(TPL1, 7) == 200
    assert any("sortDesc" in x.query for x in audit_calls(c))


def test_events_purged_while_paging_are_noticed(vsc):
    """A purge of old events shifts later pages: rows would be skipped although the totals fit."""
    events = [create_event(ago(1, i), TPL1) for i in range(300)]
    purged = []

    def purging(call):
        if call.query["page"] == "2" and not purged:
            purged.append(True)
            del events[:10]
        return audit_log(events)(call)

    h = vsc.read_deploy_history(client_for(vsc, [], **{AUDIT: purging}))
    assert h.by_template[TPL1] == [e["_ms"] for e in events] and len(events) == 290


def test_event_arriving_while_paging_is_read_too(vsc):
    events = [create_event(ago(0, -1000 + i), TPL1) for i in range(200)]

    def growing(call):
        if call.query["page"] == "2" and len(events) == 200:
            events.append(create_event(NOW, TPL1))
        return audit_log(events)(call)

    assert vsc.read_deploy_history(client_for(vsc, [], **{AUDIT: growing})).count(TPL1, 7) == 201


def test_at_most_four_windows_at_a_time(vsc):
    lock, state = threading.Lock(), {"now": 0, "max": 0}
    gate = threading.Barrier(4)
    base = audit_log([create_event(ago(12), TPL1)])

    def handler(call):
        if call.query["pageSize"] == "1":
            return base(call)
        with lock:
            state["now"] += 1
            state["max"] = max(state["max"], state["now"])
        try:
            try:
                gate.wait(0.2)      # hold the first windows until four overlap (or give up)
            except threading.BrokenBarrierError:
                pass
            return base(call)
        finally:
            with lock:
                state["now"] -= 1

    vsc.read_deploy_history(client_for(vsc, [], **{AUDIT: handler}))
    assert state["max"] == vsc.DEPLOY_WORKERS == 4


# ---- what counts ----

def test_only_successful_creations_from_a_template_count(vsc):
    events = [create_event(ago(2), TPL1),
              create_event(ago(2), TPL1, status="FAILURE"),
              create_event(ago(2), TPL1, ref_type=None),
              create_event(ago(2), TPL1, ref_type="com.vmware.vcloud.entity.vapp"),
              create_event(ago(2), None),
              create_event(ago(2), TPL1, additionalProperties=None),
              create_event(ago(2), TPL1, additionalProperties={"vapp.sourceVmContainer.ref": None}),
              create_event(ago(2), TPL1, eventType="com/vmware/vcloud/event/vapp/delete")]
    h = vsc.read_deploy_history(client_for(vsc, events))
    assert h.by_template == {TPL1: [ago(2)]} and h.events == 7


def test_matches_the_template_uuid_directly_not_the_lineage(vsc):
    """The event names the shadow's own parent template uuid (any letter case)."""
    other = uid("a")        # TPL1's appTemplateId: must not match
    s1, s2 = shadow(vsc, "w1", TPL1), shadow(vsc, "d1", TPL2)
    s1.parent_ref = T + TPL1.upper()
    res = usage(vsc, {"vcd.example": client_for(vsc, [create_event(ago(1), TPL1), create_event(ago(1), other)])},
                [s1, s2])
    assert res.complete and (s1.deploy_count, s2.deploy_count) == (1, 0)


# ---- N, coverage, None versus 0 ----

def test_changing_days_recounts_without_a_request(vsc):
    events = [create_event(ago(d), TPL1) for d in (1, 6, 7, 7.001, 13, 29, 44)]
    c = client_for(vsc, events)
    s = shadow(vsc, "w1", TPL1)
    res = usage(vsc, {"vcd.example": c}, [s], days=7)
    calls = len(c.session.calls)
    assert s.deploy_count == 3 and s.deploy_days == 7        # exactly 7 days ago still counts
    for days, n in ((14, 5), (30, 6), (45, 7), (90, 7), (7, 3)):
        assert vsc.apply_deploy_history([s], res.deploy_histories, days) == 1
        assert (s.deploy_count, s.deploy_days, s.last_deployed_ms) == (n, days, ago(1))
    assert len(c.session.calls) == calls


def test_coverage_shorter_than_days_is_said(vsc):
    s1, s2 = shadow(vsc, "w1", TPL1), shadow(vsc, "d1", TPL2)
    res = usage(vsc, {"vcd.example": client_for(vsc, [create_event(ago(20.5), TPL1)])}, [s1, s2], days=30)
    assert res.complete and s1.deploy_log_days == 20 and s1.deploy_log_start_ms == ago(20.5)
    notes = vsc.deploy_coverage_notes(res.deploy_histories, 30)
    assert len(notes) == 1 and "vcd.example: the audit log goes back only 20 days" in notes[0]
    assert vsc.deploy_coverage_notes(res.deploy_histories, 14) == []
    # no deployment: the real coverage, never "never"
    assert (s2.deploy_count, s2.last_deployed_ms) == (0, None)
    assert vsc.format_last_deployed(s2) == "> 20 days"


def test_empty_log_is_zero_with_unknown_coverage(vsc):
    s = shadow(vsc, "w1", TPL1)
    res = usage(vsc, {"vcd.example": client_for(vsc, [])}, [s])
    assert res.complete and s.deploy_count == 0 and s.deploy_log_days is None
    assert vsc.format_last_deployed(s) == "none in log"
    assert "holds no vApp creation events" in vsc.deploy_coverage_notes(res.deploy_histories, 14)[0]


def test_shadow_without_parent_reference_stays_none(vsc):
    """Also a name match: its template_href is a guess, not a reference."""
    linked, weak, bare = shadow(vsc, "w1", TPL1), shadow(vsc, "w2", TPL1), shadow(vsc, "w3", TPL1)
    weak.parent_ref, weak.match_strength = "", "name"
    bare.parent_ref = bare.template_href = ""
    res = usage(vsc, {"vcd.example": client_for(vsc, [create_event(ago(1), TPL1)])}, [linked, weak, bare])
    assert (linked.deploy_count, weak.deploy_count, bare.deploy_count) == (1, None, None)
    assert vsc.format_last_deployed(weak) == vsc.NOT_ASSESSED
    assert any("2 shadow VM(s) have no parent template reference; deployment history" in w for w in res.warnings)


def test_no_linked_shadow_means_no_audit_request(vsc):
    s = shadow(vsc, "w1", TPL1)
    s.parent_ref, s.match_strength = "", "name"
    c = client_for(vsc, [create_event(ago(1), TPL1)])
    usage(vsc, {"vcd.example": c}, [s])
    assert not audit_calls(c) and s.active_usage_count == 1


# ---- failure isolation ----

@pytest.mark.parametrize("status", [401, 403])
def test_no_audit_permission_is_a_warning_with_none(vsc, status):
    s = shadow(vsc, "w1", TPL1)
    c = client_for(vsc, [], **{AUDIT: lambda call: Resp(status, {"message": "no"})})
    res = usage(vsc, {"vcd.example": c}, [s])
    assert res.complete and s.deploy_count is None and s.active_usage_count == 1
    assert any(f"no permission to read the audit log (HTTP {status})" in w for w in res.warnings)
    assert len(audit_calls(c)) == 1


@pytest.mark.parametrize("status", [404, 500, 503])
def test_other_audit_errors_are_incomplete_with_none(vsc, sleeps, status):
    s = shadow(vsc, "w1", TPL1)
    c = client_for(vsc, [], **{AUDIT: lambda call: Resp(status)})
    res = usage(vsc, {"vcd.example": c}, [s])
    assert not res.complete and s.deploy_count is None and s.active_usage_count == 1
    assert [(e["server"], e["stage"], e["http_status"]) for e in res.errors] == [
        ("vcd.example", "deployment history", status)]


@pytest.mark.parametrize("status", [401, 500])
def test_one_failed_window_fails_the_history(vsc, status):
    """Never a partial count. A 401 after the first query is a lost session, not a permission."""
    events = [create_event(ago(d), TPL1) for d in range(1, 30)]

    def handler(call):
        if f"=ge={iso(ago(20))}" in call.query["filter"]:
            return Resp(status)
        return audit_log(events)(call)

    s = shadow(vsc, "w1", TPL1)
    c = client_for(vsc, [], **{AUDIT: handler})
    # the oldest event is 29 days old, so one window starts exactly 20 days ago
    res = usage(vsc, {"vcd.example": c}, [s])
    assert not res.complete and s.deploy_count is None and not res.deploy_histories
    assert res.errors[0]["http_status"] == status


def test_active_vms_failure_leaves_the_history(vsc, sleeps):
    s = shadow(vsc, "w1", TPL1)
    res = usage(vsc, {"vcd.example": client_for(vsc, [create_event(ago(1), TPL1)],
                                                adminVM=lambda call: Resp(503))}, [s])
    assert not res.complete and s.active_usage_count is None and s.deploy_count == 1


def test_one_vcd_failing_leaves_the_others(vsc, sleeps):
    good = client_for(vsc, [create_event(ago(1), TPL1)])
    bad = client_for(vsc, [], **{AUDIT: lambda call: Resp(503)})
    a, b = shadow(vsc, "a", TPL1, server="vcd-a.example"), shadow(vsc, "b", TPL1, server="vcd-b.example")
    res = usage(vsc, {"vcd-a.example": good, "vcd-b.example": bad}, [a, b])
    assert (a.deploy_count, b.deploy_count) == (1, None)
    assert (a.active_usage_count, b.active_usage_count) == (1, 1)
    assert {e["server"] for e in res.errors} == {"vcd-b.example"}


def test_counts_do_not_leak_between_vcds_with_the_same_template_uuid(vsc):
    a, b = shadow(vsc, "a", TPL1, server="vcd-a.example"), shadow(vsc, "b", TPL1, server="vcd-b.example")
    usage(vsc, {"vcd-a.example": client_for(vsc, [create_event(ago(1), TPL1)]),
                "vcd-b.example": client_for(vsc, [create_event(ago(3), TPL2)])}, [a, b])
    assert (a.deploy_count, b.deploy_count) == (1, 0)


# ---- parallel, once per VCD, progress, cancel ----

def test_vcds_and_both_scans_run_in_parallel(vsc):
    """Every scan's first request waits for the other three: passes only when all four overlap."""
    gate = threading.Barrier(4, timeout=10)

    def client():
        base = audit_log([create_event(ago(1), TPL1)])

        def oldest(call):
            if call.query["pageSize"] == "1":
                gate.wait()
            return base(call)

        c = client_for(vsc, [], **{AUDIT: oldest})
        templates = c.session.routes["adminVAppTemplate"]

        def first(call):
            gate.wait()
            return templates(call)

        c.session.routes["adminVAppTemplate"] = first
        return c

    a, b = shadow(vsc, "a", TPL1, server="vcd-a.example"), shadow(vsc, "b", TPL1, server="vcd-b.example")
    res = usage(vsc, {"vcd-a.example": client(), "vcd-b.example": client()}, [a, b])
    assert res.complete and (a.deploy_count, b.deploy_count) == (1, 1)


def test_log_is_read_once_for_many_shadows(vsc):
    c = client_for(vsc, [create_event(ago(2.5), TPL1)])
    shadows = [shadow(vsc, f"w{i}", tpl, ds=ds) for i in range(5) for tpl in (TPL1, TPL2) for ds in ("ds1", "ds2")]
    usage(vsc, {"vcd.example": c}, shadows)
    assert len(audit_calls(c)) == 1 + 3
    assert {s.deploy_count for s in shadows if s.parent_ref.endswith(TPL1)} == {1}


def test_progress_is_aggregated_ordered_and_reaches_its_total(vsc):
    seen = []
    a, b = shadow(vsc, "a", TPL1, server="vcd-a.example"), shadow(vsc, "b", TPL1, server="vcd-b.example")
    usage(vsc, {"vcd-a.example": client_for(vsc, [create_event(ago(9.5), TPL1)]),
                "vcd-b.example": client_for(vsc, [create_event(ago(4.5), TPL1)])}, [a, b],
          on_progress=lambda *p: seen.append(p))
    known = [p for p in seen if p[1]]
    assert {p[1] for p in known} == {10 + 5 + 2}      # days of both VCDs + one active-VM unit each
    assert [p[0] for p in known] == sorted(p[0] for p in known)
    assert seen[-1] == (17, 17, "Usage scan finished")
    assert any("vcd-a.example 3/10 days" in p[2] for p in seen)
    assert all(p[2].startswith(("Reading deployment history: ", "Counting active VMs: ", "Usage scan")) for p in seen)


def test_progress_reaches_its_total_after_failures(vsc, sleeps):
    seen = []
    a, b = shadow(vsc, "a", TPL1, server="vcd-a.example"), shadow(vsc, "b", TPL1, server="vcd-b.example")
    usage(vsc, {"vcd-a.example": client_for(vsc, [], **{AUDIT: lambda call: Resp(403)}),
                "vcd-b.example": client_for(vsc, [create_event(ago(4.5), TPL1)], adminVApp=lambda c: Resp(500))},
          [a, b], on_progress=lambda *p: seen.append(p))
    assert seen[-1][0] == seen[-1][1] == 5 + 2


def test_progress_text_is_short_for_many_vcds(vsc):
    seen = []
    p = vsc._UsageProgress([f"vcd{i}.example" for i in range(5)], lambda *a: seen.append(a))
    for i in range(5):
        p.days(f"vcd{i}.example", i, 45)
    assert seen[0][1] == 0 and seen[-1] == (10, 230, "Reading deployment history: 5 VCDs 10/225 days")


def test_cancel_starts_no_further_windows(vsc):
    cancel = threading.Event()
    base = audit_log([create_event(ago(40), TPL1)])

    def handler(call):
        if call.query["pageSize"] != "1":
            cancel.set()
        return base(call)

    c = client_for(vsc, [], **{AUDIT: handler})
    s = shadow(vsc, "w1", TPL1)
    with pytest.raises(vsc.UsageCancelled):
        vsc.read_deploy_history(c, cancel=cancel)
    assert len(audit_calls(c)) <= 1 + vsc.DEPLOY_WORKERS
    before = len(c.session.calls)
    res = usage(vsc, {"vcd.example": c}, [s], cancel=cancel)       # already cancelled: no request at all
    assert len(c.session.calls) == before
    assert not res.complete and s.deploy_count is None and s.active_usage_count is None


def test_a_rescan_clears_old_values_first(vsc, sleeps):
    s = shadow(vsc, "w1", TPL1)
    usage(vsc, {"vcd.example": client_for(vsc, [create_event(ago(1), TPL1)])}, [s])
    assert s.deploy_count == 1
    usage(vsc, {"vcd.example": client_for(vsc, [], **{AUDIT: lambda call: Resp(500)})}, [s])
    assert (s.deploy_count, s.deploy_days, s.last_deployed_ms, s.deploy_log_start_ms, s.deploy_log_days) == (None,) * 5


# ---- group rows and formats ----

def test_group_shows_a_template_once(vsc):
    a, b, c = shadow(vsc, "a", TPL1), shadow(vsc, "b", TPL1), shadow(vsc, "c", TPL2)
    assert vsc.group_deploys([a, b]) == ("–", "–", -2.0)
    usage(vsc, {"vcd.example": client_for(vsc, [create_event(ago(d), TPL1) for d in (2, 3, 10.5)])}, [a, b, c])
    local = vsc._local_time(ago(2)).strftime("%Y-%m-%d")
    assert vsc.group_deploys([a, b]) == ("3", local, float(ago(2)))
    assert vsc.group_deploys([c]) == ("0", "> 10 days", -1.0)
    assert vsc.group_deploys([a, b, c])[0] == "3"
    weak = shadow(vsc, "w", TPL1)
    assert vsc.group_deploys([a, weak])[:2] == ("3+", local)     # one shadow not assessed


# ---- JSON and CLI ----

def cli_doc(run_main, argv, events, **over):
    rc, out, err, s = run_main(CLI_BASE + argv, cli_routes(**dict({AUDIT: audit_log(events)}, **over)))
    return rc, json.loads(out), err, s


def test_cli_json_has_the_deployment_fields(run_main):
    rc, doc, err, s = cli_doc(run_main, ["--check-usage"], [create_event(ago(d), TPL1) for d in (1, 13, 20)])
    assert rc == 0 and doc["complete"] is True and doc["usage_days"] == 14
    for x in doc["shadow_vms"]:
        assert (x["deploy_count"], x["deploy_days"]) == (2, 14)
        assert (x["last_deployed"], x["deploy_log_start"]) == (iso(ago(1)), iso(ago(20)))
    assert "Reading deployment history" in err and "Usage scan finished" in err


def test_cli_usage_days_and_short_coverage(run_main):
    rc, doc, err, s = cli_doc(run_main, ["--check-usage", "--usage-days", "30"],
                              [create_event(ago(d), TPL1) for d in (1, 13, 20)])
    assert rc == 0 and doc["shadow_vms"][0]["deploy_count"] == 3 and doc["usage_days"] == 30
    assert any("goes back only 20 days" in w for w in doc["warnings"]) and "goes back only 20 days" in err


@pytest.mark.parametrize("value", ["0", "-3", "91", "abc", "7.5", ""])
def test_cli_usage_days_is_validated(run_main, value):
    rc, out, err, s = run_main(CLI_BASE + ["--check-usage", f"--usage-days={value}"], cli_routes())
    assert rc == 2 and "from 1 to 90" in err and not s.calls


def test_cli_audit_403_is_a_warning_and_500_is_incomplete(run_main):
    rc, doc, err, s = cli_doc(run_main, ["--check-usage"], [], **{AUDIT: lambda call: Resp(403)})
    assert rc == 0 and doc["complete"] is True and any("no permission" in w for w in doc["warnings"])
    assert doc["shadow_vms"][0]["deploy_count"] is None and doc["shadow_vms"][0]["active_usage_count"] == 1
    rc, doc, err, s = cli_doc(run_main, ["--check-usage"], [], **{AUDIT: lambda call: Resp(500)})
    assert rc == 4 and doc["complete"] is False and doc["errors"][0]["stage"] == "deployment history"
    assert doc["shadow_vms"][0]["deploy_count"] is None and doc["shadow_vms"][0]["active_usage_count"] == 1


def test_cli_without_check_usage_reads_no_audit_log(run_main):
    rc, doc, err, s = cli_doc(run_main, [], [create_event(ago(1), TPL1)])
    assert rc == 0 and doc["usage_days"] is None and doc["shadow_vms"][0]["deploy_count"] is None
    assert not [c for c in s.calls if c.path.endswith("/auditTrail")]


def test_cli_table_has_the_deployment_columns(run_main):
    argv = [a for a in CLI_BASE if a != "--json"] + ["--check-usage", "--usage-days", "7"]
    rc, out, err, s = run_main(argv, cli_routes(**{AUDIT: audit_log([create_event(ago(10.5), TPL2)])}))
    assert rc == 0
    header = next(line for line in out.splitlines() if "Shadow VM Name" in line)
    row = next(line for line in out.splitlines() if line.startswith("| web-0"))
    cells = dict(zip([c.strip() for c in header.split("|")], [c.strip() for c in row.split("|")]))
    assert cells["Deploys (last 7 days)"] == "0" and cells["Last deployed"] == "> 10 days"
