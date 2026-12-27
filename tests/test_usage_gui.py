"""Offscreen GUI: the Scan for Active Usage button, the Active VMs column, resets and CSV export."""
import csv
import os

import pytest

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
pytest.importorskip("PySide6", exc_type=ImportError)
pytest.importorskip("PySide6.QtWidgets", exc_type=ImportError)

from PySide6.QtCore import Qt  # noqa: E402
from PySide6.QtWidgets import QApplication, QFileDialog, QMessageBox  # noqa: E402

from helpers import Resp, make_client  # noqa: E402
from test_usage import (APP, LIN1, TEMPLATES, TPL1, TPL2, VAPPS, shadow, uid,  # noqa: E402
                        usage_routes, vm_rec)

COL_CHECK, COL_TEMPLATE, COL_CATALOG, COL_VMNAME, COL_USAGE = 0, 1, 2, 3, 8
ROLE = Qt.ItemDataRole.UserRole + 1


@pytest.fixture(scope="module")
def app():
    return QApplication.instance() or QApplication([])


@pytest.fixture(autouse=True)
def quiet_dialogs(monkeypatch):
    """Record message boxes instead of showing them."""
    shown = []
    for kind in ("information", "warning", "critical"):
        monkeypatch.setattr(QMessageBox, kind,
                            staticmethod(lambda parent, title, text, *a, _k=kind, **k: shown.append((_k, title, text))))
    return shown


def make_window(vsc, client, shadows=None):
    w = vsc.run_gui(build_only=True)["MainWindow"]()
    w.vcd_sessions = [{"server": "vcd.example", "org": "OrgA", "client": client, "catalogs": [], "datastores": []}]
    shadows = shadows if shadows is not None else [
        shadow(vsc, "web-1", TPL1), shadow(vsc, "web-2", TPL1), shadow(vsc, "db-1", TPL2)]
    for s in shadows:
        s.container_name = "db" if s.template_href.endswith(TPL2) else "web"
    w._on_scan_finished(vsc.ScanResult(shadows=shadows))
    return w


def run_usage(w, app):
    w.scan_active_usage_clicked()
    w.usage_worker.wait()
    app.processEvents()


def cells(w):
    """{group name: (group text, {shadow name: text})}"""
    m = w._tree_model
    out = {}
    for r in range(m.rowCount()):
        g = m.item(r, COL_CHECK)
        out[m.item(r, COL_TEMPLATE).text()] = (
            m.item(r, COL_USAGE).text(),
            {g.child(i, COL_CATALOG).data(ROLE).name: g.child(i, COL_USAGE).text() for i in range(g.rowCount())})
    return out


@pytest.fixture
def good_client(vsc):
    vms = [vm_rec("a1", APP + uid(1)), vm_rec("a2", APP + uid(1)), vm_rec("b1", APP + uid(3))]
    return make_client(vsc, usage_routes(TEMPLATES, VAPPS, vms))


def test_button_sits_between_scan_and_cleanup_and_starts_disabled(vsc, app):
    w = vsc.run_gui(build_only=True)["MainWindow"]()
    assert w.usage_btn.text() == "Scan for Active Usage"
    assert not w.usage_btn.isEnabled()
    layout = w.scan_btn.parentWidget().layout()
    # the button row is the QHBoxLayout holding the three buttons
    row = next(layout.itemAt(i).layout() for i in range(layout.count())
               if layout.itemAt(i).layout() is not None
               and layout.itemAt(i).layout().indexOf(w.usage_btn) >= 0)
    assert [row.itemAt(i).widget() for i in range(row.count())] == [w.scan_btn, w.usage_btn, w.cleanup_btn]
    assert w._tree_model.horizontalHeaderItem(COL_USAGE).text() == "Active VMs"
    w.close()


def test_scan_with_shadows_enables_button_and_shows_dashes(vsc, app, good_client):
    w = make_window(vsc, good_client)
    assert w.usage_btn.isEnabled()
    assert cells(w) == {"web": ("–", {"web-1": "–", "web-2": "–"}),
                        "db": ("–", {"db-1": "–"})}
    w.close()


def test_scan_with_no_shadows_keeps_button_disabled(vsc, app, good_client):
    w = make_window(vsc, good_client, shadows=[])
    assert not w.usage_btn.isEnabled()
    w.close()


def test_usage_scan_fills_column_group_shows_template_count_not_sum(vsc, app, good_client):
    w = make_window(vsc, good_client)
    run_usage(w, app)
    # two shadows of "web" share one template count of 2: the group shows 2, not 4
    assert cells(w) == {"web": ("2", {"web-1": "2", "web-2": "2"}), "db": ("1", {"db-1": "1"})}
    assert w.usage_btn.isEnabled() and w.scan_btn.isEnabled() and w.cleanup_btn.isEnabled()
    tip = w._tree_model.item(0, COL_CHECK).child(0, COL_USAGE).toolTip()
    assert "use this shadow's parent template" in tip
    w.close()


def test_failed_usage_scan_shows_dashes_not_zero(vsc, app, sleeps, quiet_dialogs):
    client = make_client(vsc, usage_routes(TEMPLATES, VAPPS, [], adminVM=lambda call: Resp(503)))
    w = make_window(vsc, client)
    run_usage(w, app)
    assert cells(w)["web"] == ("–", {"web-1": "–", "web-2": "–"})
    assert [k for k, t, _ in quiet_dialogs] == ["warning"] and quiet_dialogs[0][1] == "Active Usage Incomplete"
    assert w.usage_btn.isEnabled()      # can be retried
    w.close()


def test_sort_by_active_vms_is_numeric(vsc, app):
    vms = [vm_rec(f"v{i}", APP + uid(1)) for i in range(10)] + [vm_rec("d", APP + uid(3))]
    client = make_client(vsc, usage_routes(TEMPLATES, VAPPS, vms))
    w = make_window(vsc, client)
    run_usage(w, app)                      # web = 10, db = 1
    w._on_sort_requested(COL_USAGE)
    assert [w._tree_model.item(r, COL_TEMPLATE).text() for r in range(2)] == ["db", "web"]
    w._on_sort_requested(COL_USAGE)
    assert [w._tree_model.item(r, COL_TEMPLATE).text() for r in range(2)] == ["web", "db"]
    w.close()


def test_new_scan_results_start_unassessed_and_reenable_button(vsc, app, good_client):
    w = make_window(vsc, good_client)
    run_usage(w, app)
    assert cells(w)["web"][0] == "2"
    w._on_scan_finished(vsc.ScanResult(shadows=[shadow(vsc, "web-9", TPL1)]))
    assert w.usage_btn.isEnabled()
    assert cells(w) == {"web": ("\u2013", {"web-9": "\u2013"})}
    w.close()


def test_scan_button_press_resets_usage(vsc, app, good_client, monkeypatch):
    w = make_window(vsc, good_client)
    run_usage(w, app)
    monkeypatch.setattr(vsc, "scan_sessions", lambda sessions: vsc.ScanResult())
    w.scan_shadow_vms()
    w.scan_worker.wait()
    assert not w.usage_btn.isEnabled()     # disabled while scanning
    assert all(s.active_usage_count is None for s in w.shadow_vms)
    app.processEvents()                    # scan finished: nothing found, still disabled
    assert not w.usage_btn.isEnabled()
    w.close()


def test_removing_a_session_clears_counts_and_disables_button(vsc, app, good_client):
    w = make_window(vsc, good_client)
    other = shadow(vsc, "o-1", TPL1, server="vcd2")
    w.vcd_sessions.append({"server": "vcd2", "org": "OrgB", "client": good_client, "catalogs": [], "datastores": []})
    w._on_scan_finished(vsc.ScanResult(shadows=w.shadow_vms + [other]))
    run_usage(w, app)
    assert other.active_usage_count == 2
    kept = [s for s in w.shadow_vms if s.vcd_server == "vcd.example"]
    w._remove_vcd_session(1)
    assert not w.usage_btn.isEnabled()
    assert all(s.active_usage_count is None for s in kept)
    assert cells(w)["web"][0] == "–"
    w.close()


def test_delete_clears_counts_and_disables_button(vsc, app, good_client):
    w = make_window(vsc, good_client)
    run_usage(w, app)
    w._deleted_shadow_ids = {id(w.shadow_vms[2])}
    w._on_delete_finished({"deleted": 1, "unverified": 0, "failed": 0, "skipped": 0, "stopped": []})
    assert not w.usage_btn.isEnabled()
    assert [s.name for s in w.shadow_vms] == ["web-1", "web-2"]
    assert all(s.active_usage_count is None for s in w.shadow_vms)
    assert cells(w)["web"][0] == "–"
    w.close()


def test_results_arriving_after_a_reset_are_discarded(vsc, app, good_client):
    w = make_window(vsc, good_client)
    w.scan_active_usage_clicked()
    w.usage_worker.wait()
    w._reset_usage()                       # e.g. the user removed a session while it ran
    app.processEvents()
    assert all(s.active_usage_count is None for s in w.shadow_vms)
    assert cells(w)["web"][0] == "–"
    assert not w.usage_btn.isEnabled()
    w.close()


def test_usage_never_changes_delete_selection_or_buttons(vsc, app, good_client):
    w = make_window(vsc, good_client)
    w._on_header_select_all_clicked()
    before = sorted(s.name for s in w._collect_delete_selection()[0])
    run_usage(w, app)
    assert sorted(s.name for s in w._collect_delete_selection()[0]) == before == ["db-1", "web-1", "web-2"]
    w.close()


def test_csv_exports_include_active_vms(vsc, app, good_client, tmp_path, monkeypatch):
    w = make_window(vsc, good_client)
    run_usage(w, app)
    out = tmp_path / "s.csv"
    monkeypatch.setattr(QFileDialog, "getSaveFileName", staticmethod(lambda *a, **k: (str(out), "")))
    w._export_csv(include_shadows=True)
    rows = list(csv.reader(open(out, encoding="utf-8")))
    col = rows[0].index("Active VMs")
    assert {r[1]: r[col] for r in rows[1:]} == {"web-1": "2", "web-2": "2", "db-1": "1"}
    w._export_csv(include_shadows=False)
    rows = list(csv.reader(open(out, encoding="utf-8")))
    assert rows[0].index("Active VMs") == col and {r[0]: r[col] for r in rows[1:]} == {"web": "2", "db": "1"}
    # not assessed: empty cell, never 0
    w._reset_usage()
    w._export_csv(include_shadows=True)
    rows = list(csv.reader(open(out, encoding="utf-8")))
    assert {r[col] for r in rows[1:]} == {""}
    w.close()
