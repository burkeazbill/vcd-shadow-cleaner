"""Offscreen GUI: the Deploys and Last deployed columns, the days control, progress, resets, close."""
import csv
import os
import threading

import pytest

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
pytest.importorskip("PySide6", exc_type=ImportError)
pytest.importorskip("PySide6.QtWidgets", exc_type=ImportError)

from PySide6.QtWidgets import QFileDialog  # noqa: E402

from helpers import AUDIT, Resp, audit_log, create_event  # noqa: E402
from test_deploy_history import ago, audit_calls, client_for, fixed_now  # noqa: E402,F401
from test_usage import TPL1, TPL2, TPL3, shadow  # noqa: E402
from test_usage_gui import app, make_window, quiet_dialogs, run_usage  # noqa: E402,F401

COL_CHECK, COL_TEMPLATE, COL_USAGE, COL_DEPLOYS, COL_LAST = 0, 1, 8, 9, 10


def texts(w, col):
    """{group: (group text, [child texts])}"""
    m = w._tree_model
    return {m.item(r, COL_TEMPLATE).text(): (m.item(r, col).text(), [
        m.item(r, COL_CHECK).child(i, col).text() for i in range(m.item(r, COL_CHECK).rowCount())])
        for r in range(m.rowCount())}


def order(w):
    return [w._tree_model.item(r, COL_TEMPLATE).text() for r in range(w._tree_model.rowCount())]


def local(vsc, ms):
    return vsc._local_time(ms).strftime("%Y-%m-%d")


def set_days(w, days):
    w.deploy_days_combo.setCurrentIndex(w.deploy_days_combo.findData(days))


@pytest.fixture
def events():
    return [create_event(ago(d), TPL1) for d in (2, 3, 10, 20.5)] + [create_event(ago(12), TPL3)]


def test_columns_start_with_dashes_and_the_default_period(vsc, app, events):
    w = make_window(vsc, client_for(vsc, events))
    m = w._tree_model
    assert [m.horizontalHeaderItem(c).text() for c in (8, 9, 10)] == [
        "Active VMs", "Deploys (last 14 days)", "Last deployed"]
    assert [w.deploy_days_combo.itemData(i) for i in range(w.deploy_days_combo.count())] == [7, 14, 30, 45, 90]
    assert texts(w, COL_DEPLOYS) == texts(w, COL_LAST) == {"web": ("–", ["–", "–"]), "db": ("–", ["–"])}
    w.close()


def test_scan_fills_the_columns_and_the_group_shows_the_count_once(vsc, app, events):
    w = make_window(vsc, client_for(vsc, events))
    run_usage(w, app)
    assert texts(w, COL_DEPLOYS) == {"web": ("3", ["3", "3"]), "db": ("0", ["0"])}
    day = local(vsc, ago(2))
    assert texts(w, COL_LAST) == {"web": (day, [day, day]), "db": ("> 20 days", ["> 20 days"])}
    assert "deployment history for 3" in w.log_text.toPlainText()
    w.close()


def test_changing_days_recounts_at_once_without_a_request(vsc, app, events):
    c = client_for(vsc, events)
    w = make_window(vsc, c)
    run_usage(w, app)
    calls = len(c.session.calls)
    set_days(w, 7)
    assert texts(w, COL_DEPLOYS)["web"] == ("2", ["2", "2"])
    header = w._tree_model.horizontalHeaderItem(COL_DEPLOYS)
    assert header.text() == "Deploys (last 7 days)" and "goes back only" not in header.toolTip()
    assert "goes back only" not in w.log_text.toPlainText()
    set_days(w, 30)
    assert texts(w, COL_DEPLOYS)["web"] == ("4", ["4", "4"])
    # the log covers 20 days: said in the header tooltip, the cell tooltips and the log
    assert "goes back only 20 days" in header.toolTip()
    assert "goes back only 20 days" in w.log_text.toPlainText()
    tip = w._tree_model.item(0, COL_CHECK).child(0, COL_DEPLOYS).toolTip()
    assert "covers only that period, not 30 days" in tip
    assert len(c.session.calls) == calls
    w.close()


def test_days_picked_before_and_during_the_scan_apply(vsc, app, events):
    w = make_window(vsc, client_for(vsc, events))
    set_days(w, 7)
    assert texts(w, COL_DEPLOYS)["web"][0] == "–"
    w.scan_active_usage_clicked()
    set_days(w, 30)
    w.usage_worker.wait()
    app.processEvents()
    assert texts(w, COL_DEPLOYS)["web"][0] == "4"
    w.close()


def sort_window(vsc, app):
    """Four groups: 12 deploys, 3 deploys (most recent), none in the log, not assessed."""
    events = [create_event(ago(5, i), TPL1) for i in range(12)] + [create_event(ago(1, i), TPL2) for i in range(3)]
    shadows = [shadow(vsc, n, t) for n, t in (("a", TPL1), ("b", TPL2), ("c", TPL3), ("d", TPL1))]
    shadows[3].parent_ref, shadows[3].match_strength = "", "name"
    w = make_window(vsc, client_for(vsc, events))
    for s, name in zip(shadows, ("twelve", "three", "zero", "unknown")):
        s.container_name = name
    w._on_scan_finished(vsc.ScanResult(shadows=shadows))
    run_usage(w, app)
    return w


def test_sort_by_deploys_is_numeric_with_not_assessed_lowest(vsc, app):
    w = sort_window(vsc, app)
    w._on_sort_requested(COL_DEPLOYS)
    assert order(w) == ["unknown", "zero", "three", "twelve"]
    w._on_sort_requested(COL_DEPLOYS)
    assert order(w) == ["twelve", "three", "zero", "unknown"]
    w.close()


def test_sort_by_last_deployed_is_by_date(vsc, app):
    w = sort_window(vsc, app)
    w._on_sort_requested(COL_LAST)
    assert order(w) == ["unknown", "zero", "twelve", "three"]
    w._on_sort_requested(COL_LAST)
    assert order(w) == ["three", "twelve", "zero", "unknown"]
    w.close()


def test_changing_days_keeps_a_deploys_sort_correct(vsc, app):
    events = [create_event(ago(1), TPL1)] + [create_event(ago(20, i), TPL2) for i in range(5)]
    w = make_window(vsc, client_for(vsc, events))
    run_usage(w, app)
    w._on_sort_requested(COL_DEPLOYS)
    assert order(w) == ["db", "web"]
    set_days(w, 30)
    assert order(w) == ["web", "db"]
    w.close()


def test_no_audit_permission_shows_dashes_and_no_dialog(vsc, app, quiet_dialogs):
    w = make_window(vsc, client_for(vsc, [], **{AUDIT: lambda call: Resp(403)}))
    run_usage(w, app)
    assert texts(w, COL_DEPLOYS)["web"] == ("–", ["–", "–"])
    assert texts(w, COL_USAGE) == {"web": ("1", ["1", "1"]), "db": ("0", ["0"])}    # independent
    assert "no permission to read the audit log" in w.log_text.toPlainText() and quiet_dialogs == []
    w.close()


def test_audit_error_shows_dashes_and_the_incomplete_dialog(vsc, app, sleeps, quiet_dialogs):
    w = make_window(vsc, client_for(vsc, [], **{AUDIT: lambda call: Resp(503)}))
    run_usage(w, app)
    assert texts(w, COL_LAST)["web"] == ("–", ["–", "–"])
    assert [t for _, t, _ in quiet_dialogs] == ["Active Usage Incomplete"]
    w.close()


def test_progress_bar_and_status_on_the_ui_thread(vsc, app, events, monkeypatch):
    w = make_window(vsc, client_for(vsc, events))
    seen = []
    real = w.progress_bar.setValue
    monkeypatch.setattr(w.progress_bar, "setValue", lambda v: (
        seen.append((threading.current_thread(), v, w.progress_bar.maximum())), real(v)))
    messages = []
    w.statusBar().messageChanged.connect(messages.append)
    run_usage(w, app)
    assert {t for t, _, _ in seen} == {threading.main_thread()}
    assert seen[-1][1] == seen[-1][2] == 21 + 1         # 21 days + the active-VM count
    assert any(m.startswith("Reading deployment history: vcd.example ") and m.endswith("/21 days") for m in messages)
    assert not w.progress_bar.isVisibleTo(w)
    w.close()


def blocking_client(vsc, events):
    """A client whose day windows wait until release is set."""
    started, release = threading.Event(), threading.Event()
    base = audit_log(events)

    def handler(call):
        if call.query["pageSize"] != "1":
            started.set()
            assert release.wait(10)
        return base(call)

    return client_for(vsc, [], **{AUDIT: handler}), started, release


def test_reset_during_the_scan_discards_results_and_stops_new_windows(vsc, app, events):
    c, started, release = blocking_client(vsc, events)
    w = make_window(vsc, c)
    w.scan_active_usage_clicked()
    assert started.wait(10)
    w._reset_usage()                    # a session was removed, for example
    release.set()
    w.usage_worker.wait()
    app.processEvents()
    assert len(audit_calls(c)) <= 1 + vsc.DEPLOY_WORKERS
    assert texts(w, COL_DEPLOYS)["web"][0] == "–" and w._deploy_histories == {}
    assert not w.usage_btn.isEnabled() and w.scan_btn.isEnabled()
    assert "discarded" in w.statusBar().currentMessage()
    set_days(w, 30)                     # nothing left to recount from
    assert texts(w, COL_DEPLOYS)["web"][0] == "–"
    w.close()


def test_rescan_during_the_scan_keeps_the_new_results_usable(vsc, app, events):
    """The old scan ends after a new one finished: it must not disable or clear the new results."""
    c, started, release = blocking_client(vsc, events)
    w = make_window(vsc, c)
    w.scan_active_usage_clicked()
    assert started.wait(10)
    w._reset_usage()
    w._on_scan_finished(vsc.ScanResult(shadows=[shadow(vsc, "web-9", TPL1)]))
    assert w.usage_btn.isEnabled()
    old = w.usage_worker
    w.scan_active_usage_clicked()       # refused: the old scan is still stopping
    assert w.usage_worker is old and "still stopping" in w.statusBar().currentMessage()
    release.set()
    old.wait()
    app.processEvents()
    assert w.usage_btn.isEnabled()
    run_usage(w, app)
    assert texts(w, COL_DEPLOYS)["web"] == ("3", ["3"])
    w.close()


def test_reset_after_a_scan_clears_the_columns(vsc, app, events):
    w = make_window(vsc, client_for(vsc, events))
    run_usage(w, app)
    w._remove_vcd_session(0)
    assert w._deploy_histories == {} and not w.usage_btn.isEnabled()
    w.close()


def test_closing_during_the_scan_stops_it_quietly(vsc, app, events, quiet_dialogs):
    c, started, release = blocking_client(vsc, events)
    w = make_window(vsc, c)
    w.scan_active_usage_clicked()
    assert started.wait(10)
    threading.Timer(0.2, release.set).start()
    w.close()                           # waits for the requests in flight only
    assert w.usage_worker.isFinished()
    app.processEvents()                 # late signals reach the closed window
    assert len(audit_calls(c)) <= 1 + vsc.DEPLOY_WORKERS
    assert quiet_dialogs == []


def test_csv_exports_have_the_deployment_columns(vsc, app, events, tmp_path, monkeypatch):
    w = make_window(vsc, client_for(vsc, events))
    run_usage(w, app)
    set_days(w, 30)
    out = tmp_path / "s.csv"
    monkeypatch.setattr(QFileDialog, "getSaveFileName", staticmethod(lambda *a, **k: (str(out), "")))
    names = ["Deploys (last 30 days)", "Last deployed", "Deploy log since"]
    web, db = ["4", local(vsc, ago(2)), local(vsc, ago(20.5))], ["0", "> 20 days", local(vsc, ago(20.5))]
    w._export_csv(include_shadows=True)
    rows = list(csv.reader(open(out, encoding="utf-8")))
    assert rows[0][-3:] == names and {len(r) for r in rows} == {10}
    assert {r[1]: r[-3:] for r in rows[1:]} == {"web-1": web, "web-2": web, "db-1": db}
    w._export_csv(include_shadows=False)
    rows = list(csv.reader(open(out, encoding="utf-8")))
    assert rows[0][-3:] == names and {r[0]: r[-3:] for r in rows[1:]} == {"web": web, "db": db}
    w._reset_usage()                    # not assessed: empty, never 0
    for include in (True, False):
        w._export_csv(include_shadows=include)
        rows = list(csv.reader(open(out, encoding="utf-8")))
        assert {tuple(r[-3:]) for r in rows[1:]} == {("", "", "")}
    w.close()


def test_usage_scan_with_history_never_changes_the_delete_selection(vsc, app, events):
    w = make_window(vsc, client_for(vsc, events))
    w._on_header_select_all_clicked()
    before = [s.name for s in w._collect_delete_selection()[0]]
    run_usage(w, app)
    set_days(w, 90)
    assert [s.name for s in w._collect_delete_selection()[0]] == before and len(before) == 3
    w.close()
