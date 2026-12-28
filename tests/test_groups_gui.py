"""Offscreen GUI: save as group, connect a group, controls during the connect, closing the window."""
import os
import threading
import time

import pytest

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
pytest.importorskip("PySide6", exc_type=ImportError)
pytest.importorskip("PySide6.QtWidgets", exc_type=ImportError)

from PySide6.QtWidgets import QApplication, QDialog, QInputDialog, QMessageBox, QPushButton  # noqa: E402

from helpers import Resp  # noqa: E402
from test_groups import (BAD_LOGIN, DS1, DS2, GOLD, SILVER, cat, good_routes, hosts, member, names,  # noqa: E402,F401
                         profile)

LOGIN = "POST /cloudapi/1.0.0/sessions/provider"


@pytest.fixture(scope="module")
def app():
    return QApplication.instance() or QApplication([])


@pytest.fixture(autouse=True)
def boxes(monkeypatch):
    """Record message boxes instead of showing them; questions answer .answer."""
    class Shown(list):
        answer = QMessageBox.StandardButton.Yes
    shown = Shown()

    def record(kind):
        def _box(parent, title, text, *a, **k):
            shown.append((kind, title, text))
            return shown.answer
        return staticmethod(_box)
    for kind in ("information", "warning", "critical", "question"):
        monkeypatch.setattr(QMessageBox, kind, record(kind))
    return shown


@pytest.fixture
def gui(vsc, app):
    return vsc.run_gui(build_only=True)


@pytest.fixture
def window(gui):
    w = gui["MainWindow"]()
    yield w
    w.close()


def save_profiles(vsc, *profiles, password="pw"):
    vsc._persist_saved_servers(list(profiles))
    for p in profiles:
        vsc._set_credential(p["id"], password)


def session(sid, server, org="OrgA", catalogs=(GOLD,), datastores=(DS1,)):
    return {"server": server, "org": org, "client": None, "catalogs": list(catalogs),
            "datastores": list(datastores), "saved_server_id": sid}


def type_text(monkeypatch, text, ok=True):
    monkeypatch.setattr(QInputDialog, "getText", staticmethod(lambda *a, **k: (text, ok)))


def menu(w):
    w._populate_groups_menu()
    return {a.text(): a for a in w._groups_menu.actions() if not a.isSeparator()}


def finish(w, app):
    w.group_worker.wait()
    app.processEvents()


def log(w):
    return w.log_text.toPlainText()


def remove_buttons(w):
    return w._sessions_list_container.findChildren(QPushButton)


def controls(w):
    return {n: getattr(w, n).isEnabled()
            for n in ("scan_btn", "usage_btn", "cleanup_btn", "_add_instance_btn", "_groups_btn")}


# ---- menu and saving ----

def test_menu_without_groups_or_connections(window):
    m = menu(window)
    assert {t: a.isEnabled() for t, a in m.items()} == {
        "No saved groups": False, "Save as Group…": False, "Manage Groups…": False}


def test_save_as_group_then_connect_restores_the_selection(vsc, app, gui, window, hosts, monkeypatch, boxes):  # noqa: F811
    save_profiles(vsc, profile("a", "vcd1.example"), profile("b", "vcd2.example"))
    window.vcd_sessions = [session("b", "vcd2.example", "OrgA", [SILVER], [DS2]), session("a", "vcd1.example")]
    type_text(monkeypatch, "R&D")
    menu(window)["Save as Group…"].trigger()
    assert boxes == []
    assert "pw" not in open(vsc._server_groups_file()).read()

    h = hosts({"vcd1.example": good_routes(), "vcd2.example": good_routes()})
    w = gui["MainWindow"]()
    menu(w)["Connect “R&&D” (2 server(s))"].trigger()
    finish(w, app)
    assert [(s["server"], s["org"], names(s["catalogs"]), names(s["datastores"]), s["saved_server_id"])
            for s in w.vcd_sessions] == [("vcd2.example", "OrgA", ["Silver"], ["ds2"], "b"),
                                         ("vcd1.example", "OrgA", ["Gold"], ["ds1"], "a")]
    assert boxes == []                                          # everything restored: no dialog
    assert controls(w) == {"scan_btn": True, "usage_btn": False, "cleanup_btn": False,
                           "_add_instance_btn": True, "_groups_btn": True}
    assert w._add_instance_btn.text() == "+ Add VCD Instance"
    assert "Configured: vcd2.example / OrgA" in log(w) and "2 of 2 server(s) connected" in log(w)

    # connecting it again skips both and changes nothing
    menu(w)["Connect “R&&D” (2 server(s))"].trigger()
    finish(w, app)
    assert len(w.vcd_sessions) == 2 and len(h.posts("vcd1.example")) == 1
    assert [b[0] for b in boxes] == ["warning"] and "already connected" in boxes[0][2]
    w.close()


def test_unsaved_instances_are_refused_by_name(vsc, window, monkeypatch, boxes):
    save_profiles(vsc, profile("a", "vcd1.example"))
    window.vcd_sessions = [session("a", "vcd1.example"), session(None, "vcd2.example", "OrgB")]
    type_text(monkeypatch, "Prod")
    menu(window)["Save as Group…"].trigger()
    assert boxes[0][0] == "warning" and "- vcd2.example / OrgB" in boxes[0][2]
    assert "- vcd1.example" not in boxes[0][2] and "Save Connection" in boxes[0][2]
    assert not os.path.exists(vsc._server_groups_file())


def test_existing_name_asks_before_replacing(vsc, window, monkeypatch, boxes):
    save_profiles(vsc, profile("a", "vcd1.example"))
    old = vsc.save_server_group("Prod", [member("x"), member("y")])
    window.vcd_sessions = [session("a", "vcd1.example")]
    type_text(monkeypatch, "prod")
    boxes.answer = QMessageBox.StandardButton.No
    menu(window)["Save as Group…"].trigger()
    assert [b[0] for b in boxes] == ["question"] and vsc.load_server_groups() == [old]
    boxes.answer = QMessageBox.StandardButton.Yes
    menu(window)["Save as Group…"].trigger()
    (g,) = vsc.load_server_groups()
    assert g["id"] == old["id"] and [m["saved_server_id"] for m in g["members"]] == ["a"]


def test_damaged_file_is_shown_and_blocks_saving(vsc, window, monkeypatch, boxes):
    save_profiles(vsc, profile("a", "vcd1.example"))
    with open(vsc._server_groups_file(), "w") as f:
        f.write("{oops")
    window.vcd_sessions = [session("a", "vcd1.example")]
    m = menu(window)
    assert not m["Save as Group…"].isEnabled()
    m["Server groups cannot be read…"].trigger()
    type_text(monkeypatch, "Prod")
    window._save_as_group()                                     # even if called: not overwritten
    assert [b[0] for b in boxes] == ["critical", "critical"]
    assert open(vsc._server_groups_file()).read() == "{oops"


def test_manage_dialog_renames_and_deletes(vsc, gui, monkeypatch, boxes):
    save_profiles(vsc, profile("a", "vcd1.example"))
    vsc.save_server_group("Prod", [member("a"), member("gone")])
    vsc.save_server_group("Lab", [member("a")])
    dlg = gui["ManageServerGroupsDialog"]()
    assert not dlg._rename_btn.isEnabled() and not dlg._del_btn.isEnabled()
    dlg._list.setCurrentRow(0)
    assert "vcd1.example / OrgA" in dlg._detail.text() and "[saved server deleted]" in dlg._detail.text()
    type_text(monkeypatch, "lab")
    dlg._do_rename()                                            # name taken
    assert boxes[0][0] == "warning"
    dlg._list.setCurrentRow(0)
    type_text(monkeypatch, "Production")
    dlg._do_rename()
    assert [g["name"] for g in vsc.load_server_groups()] == ["Production", "Lab"]
    dlg._list.setCurrentRow(1)
    boxes.answer = QMessageBox.StandardButton.No
    dlg._do_delete()
    assert len(vsc.load_server_groups()) == 2
    boxes.answer = QMessageBox.StandardButton.Yes
    dlg._do_delete()
    assert [g["name"] for g in vsc.load_server_groups()] == ["Production"] and dlg._list.count() == 1


# ---- connecting ----

def test_failures_are_summarised_once_and_others_connect(vsc, app, window, hosts, boxes):  # noqa: F811
    save_profiles(vsc, profile("a", "vcd1.example"), profile("b", "vcd2.example"), profile("n", "vcd3.example"))
    vsc._delete_credential("n")
    g = vsc.save_server_group("Prod", [member("b"), member("n"), member("gone"),
                                       member("a", catalogs=[GOLD, cat(99, "Gone")])])
    h = hosts({"vcd1.example": good_routes(), "vcd2.example": good_routes(**BAD_LOGIN)})
    window._connect_group(g)
    finish(window, app)
    assert [s["server"] for s in window.vcd_sessions] == ["vcd1.example"]
    assert len(h.posts("vcd2.example")) == 1
    assert len(boxes) == 1 and boxes[0][0] == "warning"
    text = boxes[0][2]
    for part in ("Connected 1 of 4", "vcd2.example / OrgA: Login failed", "no stored credential",
                 "no longer exists", "catalog 'Gone' (OrgA) was not found"):
        assert part in text
    assert log(window).count("Not connected:") == 3 and window.scan_btn.isEnabled()


def test_nothing_connected_leaves_scan_disabled(vsc, app, window, hosts):  # noqa: F811
    save_profiles(vsc, profile("a", "vcd1.example"))
    g = vsc.save_server_group("Prod", [member("a")])
    hosts({"vcd1.example": good_routes(**BAD_LOGIN)})
    window._connect_group(g)
    finish(window, app)
    assert window.vcd_sessions == []
    assert controls(window) == {"scan_btn": False, "usage_btn": False, "cleanup_btn": False,
                                "_add_instance_btn": True, "_groups_btn": True}


def shadow_result(vsc):
    s = vsc.ShadowVM(name="web-1", href="https://vcd.example/api/shadow/1", container_name="web", container_id="",
                     datastore_name="ds1", vm_id="1", primary_vm_href="", catalog_name="Gold",
                     vcd_server="vcd9.example", org_name="OrgA")
    s.match_strength, s.match_rule = "exact", "parent_ref"
    return vsc.ScanResult(shadows=[s])


@pytest.mark.parametrize("usage_was_enabled", [True, False])
def test_controls_are_disabled_during_the_connect_then_restored(vsc, app, window, hosts, usage_was_enabled):  # noqa: F811
    save_profiles(vsc, profile("a", "vcd1.example"))
    g = vsc.save_server_group("Prod", [member("a")])
    release, started = threading.Event(), threading.Event()

    def login(call):
        started.set()
        assert release.wait(10)
        return Resp(200, {}, headers={"X-VMWARE-VCLOUD-ACCESS-TOKEN": "tok"})

    hosts({"vcd1.example": good_routes(**{LOGIN: login})})
    window.vcd_sessions = [session(None, "vcd9.example")]
    window._refresh_sessions_ui()
    window._on_scan_finished(shadow_result(vsc))
    if not usage_was_enabled:
        window._reset_usage()                                   # as after a delete: needs a new scan
    window._connect_group(g)
    try:
        assert started.wait(10)                                 # the login runs off the UI thread
        app.processEvents()
        assert not any(controls(window).values())
        assert remove_buttons(window) and not any(b.isEnabled() for b in remove_buttons(window))
        window._connect_group(g)                                # a second connect is ignored
    finally:
        release.set()
    finish(window, app)
    assert controls(window) == {"scan_btn": True, "usage_btn": usage_was_enabled, "cleanup_btn": True,
                                "_add_instance_btn": True, "_groups_btn": True}
    assert all(b.isEnabled() for b in remove_buttons(window))
    assert [s["server"] for s in window.vcd_sessions] == ["vcd9.example", "vcd1.example"]
    assert window.progress_bar.isHidden()


def test_group_connect_is_unavailable_while_something_else_runs(vsc, app, window, monkeypatch, boxes):
    g = vsc.save_server_group("Prod", [member("a")])
    release = threading.Event()

    def blocked(result):
        def _run(*a, **k):
            assert release.wait(10)
            return result
        return _run

    window.vcd_sessions = [session(None, "vcd9.example")]
    monkeypatch.setattr(vsc, "scan_sessions", blocked(shadow_result(vsc)))
    monkeypatch.setattr(vsc, "scan_usage_sessions", blocked(vsc.UsageResult()))
    monkeypatch.setattr(vsc, "delete_shadow_vms", blocked(vsc.DeleteRun()))

    def check(start, worker_name):
        release.clear()
        start()
        try:
            assert not window._groups_btn.isEnabled()
            window._connect_group(g)
            assert not hasattr(window, "group_worker")
        finally:
            release.set()
        getattr(window, worker_name).wait()
        app.processEvents()
        assert window._groups_btn.isEnabled()

    check(window.scan_shadow_vms, "scan_worker")
    check(window.scan_active_usage_clicked, "usage_worker")
    window._on_header_select_all_clicked()
    check(window.cleanup_shadows, "delete_worker")
    window._op_started("scan")
    window._on_scan_error("boom")
    assert window._groups_btn.isEnabled()


@pytest.mark.parametrize("finished_first", [False, True])
def test_closing_the_window_during_a_connect(vsc, app, gui, hosts, boxes, finished_first):  # noqa: F811
    save_profiles(vsc, profile("a", "vcd1.example"))
    g = vsc.save_server_group("Prod", [member("a")])
    started = threading.Event()

    def login(call):
        started.set()
        if not finished_first:
            time.sleep(0.2)
        return Resp(200, {}, headers={"X-VMWARE-VCLOUD-ACCESS-TOKEN": "tok"})

    h = hosts({"vcd1.example": good_routes(**{LOGIN: login})})
    w = gui["MainWindow"]()
    w._connect_group(g)
    assert started.wait(10)
    if finished_first:
        w.group_worker.wait()                                   # done, but its result is still queued
    w.close()
    assert not w.group_worker.isRunning()
    app.processEvents()                                         # the late result must be ignored
    assert w.vcd_sessions == [] and boxes == []
    assert len(h.logouts("vcd1.example")) == 1                  # no VCD session left behind


# ---- which saved server a connection belongs to ----

@pytest.fixture
def dialog(vsc, app, gui, hosts):  # noqa: F811
    save_profiles(vsc, profile("a", "vcd1.example"),
                  profile("t", "vcd1.example", auth_type="token", username=""))
    hosts({"vcd1.example": good_routes(), "vcd2.example": good_routes()})
    dlg = gui["VCDInstanceDialog"]()
    yield dlg
    dlg.close()


def dialog_connect(dlg, app):
    dlg._do_connect()
    dlg._connect_worker.wait()
    app.processEvents()


def dialog_session(dlg):
    dlg._catalog_select_all()
    dlg._ds_select_all_fn()
    dlg._on_accept()
    return dlg.get_session()


@pytest.mark.parametrize("index,sid", [(1, "a"), (2, "t")])
def test_session_records_the_saved_server(app, dialog, index, sid):
    dialog._dlg_saved_combo.setCurrentIndex(index)
    dialog_connect(dialog, app)
    assert dialog_session(dialog)["saved_server_id"] == sid


@pytest.mark.parametrize("when", ["before", "after"])
@pytest.mark.parametrize("edit", [
    lambda d: d._server_input.setText("vcd2.example"),
    lambda d: d._username_input.setText("someone"),
    lambda d: (d._token_check.setChecked(True), d._token_input.setText("tok")),
])
def test_edited_connection_is_not_the_saved_server(app, dialog, edit, when):
    dialog._dlg_saved_combo.setCurrentIndex(1)
    if when == "before":
        edit(dialog)
    dialog_connect(dialog, app)
    if when == "after":
        edit(dialog)
    assert dialog_session(dialog)["saved_server_id"] is None


def test_other_token_is_not_the_saved_server(app, dialog):
    dialog._dlg_saved_combo.setCurrentIndex(2)
    dialog._token_input.setText("another-token")
    dialog_connect(dialog, app)
    assert dialog_session(dialog)["saved_server_id"] is None


def test_new_connection_has_no_saved_server_until_it_is_saved(vsc, app, dialog, monkeypatch, gui):
    dialog._server_input.setText("vcd2.example")
    dialog._username_input.setText("admin")
    dialog._password_input.setText("pw")
    dialog_connect(dialog, app)
    assert dialog_session(dialog)["saved_server_id"] is None

    def press_save(edit_dialog):
        edit_dialog._on_save()
        return QDialog.DialogCode.Accepted
    monkeypatch.setattr(gui["EditSavedServerDialog"], "exec", press_save)
    dialog._save_dlg_connection()
    sid = dialog_session(dialog)["saved_server_id"]
    assert sid and vsc._find_saved_server(sid)["server"] == "vcd2.example"


def test_added_instance_uses_the_same_path(app, gui, window, monkeypatch):
    s = session("a", "vcd1.example")
    monkeypatch.setattr(gui["VCDInstanceDialog"], "exec", lambda self: QDialog.DialogCode.Accepted)
    monkeypatch.setattr(gui["VCDInstanceDialog"], "get_session", lambda self: s)
    window._add_vcd_instance()
    assert window.vcd_sessions == [s] and window.scan_btn.isEnabled()
    assert "Configured: vcd1.example / OrgA — 1 catalog(s), 1 datastore(s)" in log(window)


# ---- the Group row in the Add VCD Instance dialog ----

def pick_group(dlg, name):
    i = dlg._group_combo.findData(name)
    assert i > 0
    dlg._group_combo.setCurrentIndex(i)


def stored(vsc, name):
    g = vsc.find_server_group(vsc.load_server_groups(), name)
    return [(m["saved_server_id"], m["org"], names(m["catalogs"]), names(m["datastores"])) for m in g["members"]]


def test_no_group_is_the_default_and_saves_nothing(vsc, app, dialog):
    dialog._dlg_saved_combo.setCurrentIndex(1)
    dialog_connect(dialog, app)
    assert dialog_session(dialog) and dialog._group_combo.currentText() == "-- No Group --"
    assert vsc.load_server_groups() == [] and dialog.group_message == ""


def test_new_group_is_created_on_ok_only(vsc, app, dialog, monkeypatch, boxes):
    dialog._dlg_saved_combo.setCurrentIndex(1)
    type_text(monkeypatch, " Prod ")
    dialog._group_new_btn.click()
    assert dialog._group_combo.currentText() == "Prod" and vsc.load_server_groups() == []
    dialog_connect(dialog, app)
    s = dialog_session(dialog)
    assert dialog.result() == QDialog.DialogCode.Accepted and boxes == []
    assert stored(vsc, "prod") == [("a", s["org"], names(s["catalogs"]), names(s["datastores"]))]
    assert "Created group 'Prod'" in dialog.group_message


def test_new_group_with_an_existing_name_selects_it(vsc, gui, app, monkeypatch):
    save_profiles(vsc, profile("a", "vcd1.example"))
    vsc.save_server_group("Prod", [member("a")])
    dlg = gui["VCDInstanceDialog"]()
    type_text(monkeypatch, "PROD")
    dlg._group_new_btn.click()
    assert dlg._group_combo.count() == 2 and dlg._group_combo.currentText() == "Prod"
    dlg.close()


def test_adding_and_updating_keeps_the_other_members(vsc):
    profiles = [profile("a", "vcd1.example"), profile("b", "vcd2.example"), profile("b2", "VCD2.example")]
    assert vsc.add_server_group_member("G", member("a"), profiles) == "created"
    assert vsc.add_server_group_member("g", member("b"), profiles) == "added"
    assert vsc.add_server_group_member("G", member("b", "OrgB"), profiles) == "added"      # another tenant
    # same host and tenant through another saved server: replaced in place, not duplicated
    assert vsc.add_server_group_member("G", member("b2", "orga", [SILVER], [DS2]), profiles) == "updated"
    assert stored(vsc, "G") == [("a", "OrgA", ["Gold"], ["ds1"]), ("b2", "orga", ["Silver"], ["ds2"]),
                                ("b", "OrgB", ["Gold"], ["ds1"])]
    assert len(vsc.load_server_groups()) == 1


@pytest.mark.parametrize("save", [True, False])
def test_unsaved_connection_is_offered_to_be_saved(vsc, app, gui, dialog, monkeypatch, boxes, save):
    def press_save(edit_dialog):
        edit_dialog._on_save()
        return QDialog.DialogCode.Accepted
    monkeypatch.setattr(gui["EditSavedServerDialog"], "exec", press_save)
    boxes.answer = QMessageBox.StandardButton.Yes if save else QMessageBox.StandardButton.No
    type_text(monkeypatch, "Prod")
    dialog._group_new_btn.click()
    dialog._server_input.setText("vcd2.example")
    dialog._username_input.setText("admin")
    dialog._password_input.setText("pw")
    dialog_connect(dialog, app)
    s = dialog_session(dialog)
    assert [b[0] for b in boxes] == ["question"]
    if save:
        assert vsc._find_saved_server(s["saved_server_id"])["server"] == "vcd2.example"
        assert stored(vsc, "Prod")[0][0] == s["saved_server_id"]
    else:                                                       # the dialog stays open
        assert s is None and dialog.result() != QDialog.DialogCode.Accepted
        assert vsc.load_server_groups() == []


def test_connection_edited_after_connecting_is_not_grouped(vsc, app, dialog, monkeypatch, boxes):
    type_text(monkeypatch, "Prod")
    dialog._group_new_btn.click()
    dialog._dlg_saved_combo.setCurrentIndex(1)
    dialog_connect(dialog, app)
    dialog._server_input.setText("vcd2.example")
    assert dialog_session(dialog) is None
    assert [b[0] for b in boxes] == ["warning"] and vsc.load_server_groups() == []


def test_damaged_group_file_disables_the_row_but_not_the_dialog(vsc, app, gui, dialog):
    with open(vsc._server_groups_file(), "w") as f:
        f.write("{broken")
    dlg = gui["VCDInstanceDialog"]()
    assert not dlg._group_combo.isEnabled() and not dlg._group_new_btn.isEnabled()
    dlg._dlg_saved_combo.setCurrentIndex(1)
    dialog_connect(dlg, app)
    assert dialog_session(dlg)["saved_server_id"] == "a"
    assert open(vsc._server_groups_file()).read() == "{broken"
    dlg.close()


def test_group_assignment_is_logged_by_the_main_window(app, gui, window, monkeypatch):
    def ok(self):
        self.group_message = "Added vcd1.example / OrgA to group 'Prod'"
        return QDialog.DialogCode.Accepted
    monkeypatch.setattr(gui["VCDInstanceDialog"], "exec", ok)
    monkeypatch.setattr(gui["VCDInstanceDialog"], "get_session", lambda self: session("a", "vcd1.example"))
    window._add_vcd_instance()
    assert "to group 'Prod'" in log(window)
