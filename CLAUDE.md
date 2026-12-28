# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Running the application

```bash
# Launcher: uses venv/bin/python, works from any directory, passes all flags through
./run.sh            # e.g. ./run.sh --cli --list-servers

# Or activate the virtual environment first
source venv/bin/activate

# GUI mode (default)
python vcd_shadow_cleaner.py

# CLI mode
python vcd_shadow_cleaner.py --cli --server <vcd_host> --token <api_token> \
    --tenant <tenant_name> --catalog <catalog_name> --datastore <datastore_name> \
    [--dry-run] [--include-weak] [--check-usage [--usage-days N]] [--json] [--skip-ssl-verify]

# CLI mode with a saved server profile (created in the GUI; credential from OS keyring)
python vcd_shadow_cleaner.py --cli --saved-server "<profile_name>" \
    --catalog <catalog_name> --datastore <datastore_name> [--dry-run] [--json]

# Discovery (each implies --cli): --list-servers, --list-tenants, --list-catalogs, --list-datastores

# Tests (offline, fake VCD session; the GUI test runs offscreen)
venv/bin/python -m pytest -q tests
```

CLI safety: unless `--dry-run` is given, the CLI prompts "Are you sure?" on the controlling terminal (`_open_tty()`: `/dev/tty`, `CONIN$` on Windows) and requires typing `yes`; stdin is never read for it, and with no terminal it refuses (exit 5). There is deliberately no `--yes`/`--force` bypass flag. It deletes exact matches only unless `--include-weak`. Exit codes: 0 ok, 1 internal/usage, 2 catalog/datastore name not found, 3 auth failed, 4 VCD/network error (incomplete; JSON `complete: false` + `errors`), 5 no terminal to confirm, 7 deletes failed or skipped. `--check-usage` (opt-in, informational) adds `active_usage_count` / `usage_consumers` per shadow to the table and JSON (`usage_checked`); it also adds `deploy_count` / `deploy_days` / `last_deployed` / `deploy_log_start` for the last `--usage-days N` (1-90, default 14; top-level `usage_days`), with progress on stderr; a failed usage query follows the incomplete convention (exit 4, `complete: false`) and never changes what is deleted. `--json` prints machine-readable results on stdout and moves all progress output to stderr. Saved-server credentials are used only to authenticate the shadow-VM scan/cleanup session.

## Building standalone executables

```bash
# macOS
pyinstaller vcd_shadow_cleaner.py --noconsole --onefile --add-data "vcd_shadow_cleaner.svg:." --icon "vcd_shadow_cleaner.icns"

# Windows (must be run on Windows)
pyinstaller vcd_shadow_cleaner.py --noconsole --onefile --add-data "vcd_shadow_cleaner.svg:." --icon "vcd_shadow_cleaner.ico"

# Output is placed in dist/
```

## Architecture

The entire application lives in a single file: `vcd_shadow_cleaner.py`. Tests live in `tests/` (pytest; `tests/helpers.py` holds the fake HTTP session). Set `VSC_MODULE_PATH` to run them against another copy of the file.

### Key classes and data flow

**`VCDClient`** — all VCD API calls. Handles authentication (API token via OAuth refresh, or username/password via CloudAPI/legacy sessions), pagination, and deletion. Uses VCD API version `38.0`. Every request goes through `_request()` (timeout `HTTP_TIMEOUT`, GET-only retry on 429/502/503/504, query values encoded via `params=`). Failures raise `VCDAuthError` / `VCDQueryError` (stage, target, HTTP status); no query returns an empty list on error.

**`scan_shadow_vms()`** (module-level) takes catalog/datastore names or the identity dicts from discovery, filters template and shadow records client-side by catalog org / datastore / vCenter where the record carries the field (warning otherwise), and returns a `ScanResult` (`shadows`, `counts`, `errors`, `warnings`, `complete`). Each matched `ShadowVM` gets `match_strength`: **exact** (parent reference is a selected template) → **name** (container name, or name prefix) → **substring** (token boundaries `- _ space . ( )` only); longest template name first, other fits in `ambiguous_with`. A shadow whose parent reference points at an unselected template counts as `other_template` and is never name-matched. `scan_sessions()` scans several GUI sessions and keeps partial results when one fails.

**`scan_active_usage()`** (module-level, read-only, informational; `scan_usage_sessions()` runs it per GUI session) fills `ShadowVM.active_usage_count` (None = not assessed, shown as a dash, never 0 after a failure) and `usage_consumers` (up to 5 names) and returns a `UsageResult` (`assessed`, `errors`, `warnings`, `complete`). VCD has no shadow-to-consumer link, so it joins by lineage: the shadow's parent template record has `appTemplateId`; vApps (`adminVApp`) and vApp templates (`adminVAppTemplate`) carry the same field; their VMs (`adminVM`, filtered by datastore, then by vCenter name via `virtualCenter`) are the consumers (the parent template's own VMs are excluded). The shadow's own template uuid is NOT the `appTemplateId`. The count is the parent template's consumer count on that datastore, shared by every shadow of that template there (the GUI group row shows it once, not summed); vApps with no `appTemplateId` cannot be attributed, so counts can be low, and vApp-template consumers are unverified. It never affects deletion.

**Deployment history** (module-level, read-only, informational) — `scan_usage_sessions()` (GUI and CLI) runs, for all VCDs in parallel, `scan_active_usage()` and `read_deploy_history()`; the two fail independently. `read_deploy_history(client, vcd_server, on_progress=, cancel=)` reads the vApp create events of the audit log once per VCD: oldest event first, then one-day windows to now (90 days at most, 4 workers), and returns a `DeployHistory` (creation times per source template uuid, coverage start). It raises instead of returning a partial history: `get_vapp_creates()` requires unique events == `resultTotal`. The event's `vapp.sourceVmContainer.ref` uuid equals the uuid in the shadow's `parent_ref` (a direct match, NOT the `appTemplateId` lineage). `apply_deploy_history(shadows, histories, days)` fills the `ShadowVM.deploy_*` / `last_deployed_ms` fields locally, so changing N never fetches. None = not assessed (also for name-only matches); 0 only after a complete read. 401/403 on the first audit query is a warning, anything else an error. Always filter audit queries by `eventType`: unfiltered ones take a minute. In the GUI, `_invalidate_usage()` drops the histories and cancels a running scan (reset, re-scan, close), and results of an older `_usage_gen` are discarded. Limits: per template across the whole VCD, never per datastore; only as far back as VCD keeps events; VMs added from a template to an existing vApp are not counted; a tenant login likely sees only its own org.

**`delete_shadow_vms()`** — the one delete loop for CLI and GUI: 3 s pause, stop after 3 consecutive failures or any 401/403. `VCDClient.delete_shadow_vm()` polls a returned task and reports deleted / accepted_unverified / failed / timeout.

**Server groups** (GUI only; the logic is module-level) — `server_groups.json` in `_CONFIG_DIR` holds `[{id, name, members: [{saved_server_id, org, catalogs, datastores}]}]`: identities only, never a credential. `load_server_groups()` raises `ServerGroupsError` on a damaged file, and every change loads first, so such a file is never overwritten. `plan_group_connect()` (main thread) reads credentials and settles members with no profile/credential or already connected; `connect_server_group()` (worker thread) connects the rest in parallel, logging in as `system` and then selecting the org like the dialog. A rejected login is never repeated: `single_attempt=True` skips the legacy fallback unless CloudAPI is absent, and members sharing a login stop after the first rejection. `match_selection()` matches by href/id, else by unique name in the same org/vCenter; it never widens, and a member with no catalogs or no datastores is not added. The Add VCD Instance dialog's Group row saves the instance on OK through `add_server_group_member()` (creates the group, or adds/replaces the member for that host and org, keeping the others). A session dict's `saved_server_id` is set only while the connection still matches its profile.

**`ShadowVM` / `VAppTemplate`** — plain dataclasses representing API resources.

**`run_gui()`** — PySide6 GUI, defined entirely inside this function. Contains nested class definitions for all Qt widgets, workers, and models. Key nested classes:
- `ColumnFilterProxyModel` — Excel-style per-column filter proxy
- `FilterPopupDialog` — multi-select filter popup
- `WorkerThread(QThread)` — background thread for connect/discovery/scan; emits `finished(object)` and `error(str)`
- `DeleteWorker(QThread)` — runs `delete_shadow_vms()` per VCD instance in parallel
- `ManageServerGroupsDialog` — rename/delete server groups
- `MainWindow(QMainWindow)` — the main GUI window; cascading dropdowns load tenants → catalogs (multi-select) → datastores; results shown as a tree view grouped by parent template, with Match and Active VMs columns; a "Scan for Active Usage" button (between Scan and Cleanup) fills the latter after a scan, and is disabled and cleared on re-scan, session removal and delete. Header/group checkboxes select exact matches only unless "Include weak matches in bulk select" is on; deletion takes only checked rows visible under the filters. The "Server Groups" menu connects/saves/manages groups; `_running_ops` disables it during a scan, usage scan or delete, and `_group_run` disables every action while a group connects. New sessions go through `_add_session()`.

`run_gui(build_only=True)` returns the GUI classes without starting the app (used by the offscreen test).

**`run_cli(args)`** — CLI wrapper around `VCDClient` + `scan_shadow_vms`; resolves catalog/datastore names via discovery (in `--tenant`'s org) before scanning.

### VCD API endpoints used

| Resource | Endpoint |
|---|---|
| Token auth | `/oauth/provider/token` or `/oauth/tenant/{org}/token` |
| CloudAPI session | `/cloudapi/1.0.0/sessions[/provider]` |
| Legacy session | `/api/sessions` |
| Organizations | `/api/org` |
| Catalogs / templates | `/api/query?type=adminCatalog\|catalog\|adminVAppTemplate` |
| Datastores | `/api/query?type=datastore` |
| Shadow VMs | `/api/query?type=adminShadowVM&filter=datastoreName==<name>` |
| Active usage | `/api/query?type=adminVAppTemplate` and `adminVApp` (all, for `appTemplateId`), `adminVM&filter=datastoreName==<name>` (pageSize 128), `virtualCenter` |
| Deployment history | `/cloudapi/1.0.0/auditTrail` with `filter=eventType==com/vmware/vcloud/event/vapp/create;timestamp=ge=<UTC>;timestamp=lt=<UTC>`, pageSize 128, `sortAsc=timestamp`, Accept `application/json` |
| Delete shadow VM | `DELETE <shadow_vm.href>`, then `GET` the task (Location header or task href) until it finishes |

All paginated endpoints use `page` / `pageSize=100` / `sortAsc=name` and page until `total` is reached. Filter values containing filter-syntax characters (`; , ( ) = ! < > ~ *` and quotes) are not sent server-side; those records are filtered client-side.

### Environment variables / `.env` file

The app loads a `.env` file from the working directory on startup. Supported variables: `VCD_SERVER`, `VCD_TOKEN`, `VCD_USER`, `VCD_PASSWORD`, `VCD_TENANT`, `VCD_CATALOG`, `VCD_DATASTORE`.

## Important constraints

- **Destructive tool** — deletions are permanent and cannot be undone. The GUI requires explicit confirmation before any delete; the CLI requires `yes` typed on the controlling terminal.
- SSL verification is disabled by default (`verify_ssl=False`) via `urllib3.disable_warnings`. The UI exposes a toggle for this.
- The shared delete loop applies a 3-second sleep between each VM deletion to avoid hitting VCD rate limits.
- `servers.json` and `server_groups.json` are written atomically with mode 0600; a credential falls back to its base64 copy in `servers.json` when the keyring has none.
- Multi-catalog selection is supported in the GUI (checkboxes in a list); CLI accepts comma-separated catalog names.
