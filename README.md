# VMware Cloud Director Shadow VM Cleaner

![Application Icon](images/vcd_shadow_cleaner_thumb.png)

A Python application for managing Shadow VMs in VMware Cloud Director. This tool helps identify and clean up Shadow VMs that may accumulate over time, particularly after datastore re-allocations. It allows you to remove all or select Shadow VMs from a specified datastore.

## WARNING - USE WITH CAUTION

> [!CAUTION]
> This script is designed to DELETE content from VMware Cloud Director. Deletion will not occur until you click the "Yes" button on the confirmation popup that appears when you click the Cleanup Shadows button. Verify and re-verify before proceeding since the delete will be a permanent action that cannot be undone.
>
> The results table has a **Match** column. *exact* means the Shadow VM's parent template reference is one of the selected templates; *name* and *substring* are **weak** matches found only from names, and can be wrong. The header and group checkboxes select only exact matches unless **Include weak matches in bulk select** is on; weak rows can always be checked one by one. Only checked rows that are visible under the current filters are deleted, and the confirmation shows the exact/weak counts and how many hidden checked rows were skipped.

![Delete Confirmation](images/image-3.png)

## Features

* **GUI:** User-friendly graphical interface for easy interaction.
* **Authentication:** Supports API token and username/password authentication to VCD.
* **Tenant Support:** Ability to specify a tenant or use the system tenant (provider).
* **Catalog and Datastore Filtering:** Scan for Shadow VMs within a specific catalog and on a particular datastore.
* **Deployment History (informational):** **Scan for Active Usage** (GUI) or `--check-usage` (CLI) also fills **Deploys (last N days)** and **Last deployed**: how many vApps were created from each Shadow VM's parent template, and when last, from the VCD audit log. Pick N next to the results summary (7, 14, 30, 45 or 90 days; default 14); the GUI recounts at once, without another scan. In the CLI, use `--usage-days N` (1-90). All connected VCDs are read in parallel, with a progress bar. See [Deployment history limits](#deployment-history-limits).
* **Active Usage (informational):** After a scan, **Scan for Active Usage** (GUI) or `--check-usage` (CLI) counts the VMs in vApps and vApp templates that use each Shadow VM's parent template, in an **Active VMs** column. It changes nothing and does not affect cleanup. The count belongs to the parent template on that datastore (every Shadow VM of that template there shows the same number), and a dash means not assessed. VCD links a vApp to its template only through the `appTemplateId` field, so vApps without it cannot be attributed and counts can be low; vApp-template consumers are matched the same way and are unverified.
* **Server Groups (GUI):** Save the connected VCD instances, with their tenant, catalog and datastore selections, as a named group, and later connect them all at once with their stored credentials.
* **Dry Run:** Preview deletion operations without making actual changes.
* **SSL Verification Control:** Option to skip SSL verification for lab or development environments.
* **Application Icon:** A custom SVG icon for better visual identification.
* **Graceful Disconnection:** Automatically disconnects from VCD when the application closes.

## Requirements

* Python 3.8+
* PySide6 (for GUI mode)
* requests

## Installation

1. **Clone the repository:**

    ```bash
    git clone https://github.com/burkeazbill/vcd-shadow-cleaner.git
    cd vcd-shadow-cleaner
    ```

2. **Create a virtual environment (recommended):**

    ```bash
    python3 -m venv venv
    source venv/bin/activate
    ```

3. **Install dependencies:**

    ```bash
    pip3 install -r requirements.txt
    ```

## Usage

### GUI Mode (Default)

Simply run the script without any arguments:

```bash
python vcd_shadow_cleaner.py
```

The GUI will launch, allowing you to enter your VCD server details, authenticate, and then scan and clean up Shadow VMs.

#### Server groups

A group connects several saved servers at once and restores each one's tenant, catalog and datastore selection, ready to scan.

1. In the *Add VCD Instance* dialog, connect and choose the tenant, catalogs and datastores as usual.
2. Under **Group**, pick a group or click **New...** to name one, then click **OK**. The instance and its selection are saved in that group. Only saved servers can be in a group, so a new connection is offered to be saved first. Choosing the group again for the same server and tenant updates its selection.
3. Later, choose **Server Groups > Connect "name"** in the main window.

**Server Groups > Save as Group…** saves all currently connected instances as one group, replacing a group of the same name (after a confirmation). **Server Groups > Manage Groups…** renames and deletes groups.

All servers connect in parallel, with no password prompts. Each login is tried once, so an outdated stored password cannot use up several attempts towards an account lockout. A server that is already connected (same host and tenant) is skipped, and one that fails does not stop the others. Saved catalogs and datastores are found again by id, or else by name within the same tenant or vCenter. Anything missing is reported, and a server left with no catalog or no datastore is not added; the selection is never widened. Groups are stored in `~/.vcd-shadow-cleaner/server_groups.json` (mode 0600), which never contains credentials. A damaged file is reported and left unchanged.

### CLI Mode

Use the `--cli` flag along with the required arguments. Connection details can come from three places (in order of precedence): command-line arguments, environment variables (`VCD_SERVER`, `VCD_TOKEN`, `VCD_USER`, `VCD_PASSWORD`, `VCD_TENANT`, `VCD_CATALOG`, `VCD_DATASTORE`; a `.env` file is also supported), or a **saved server profile** created in the GUI (`--saved-server`).

```bash
python vcd_shadow_cleaner.py --cli --server <vcd_host> --token <api_token> \
    --tenant <tenant_name> --catalog <catalog_name> --datastore <datastore_name> \
    [--dry-run] [--include-weak] [--check-usage [--usage-days N]] [--json] [--skip-ssl-verify]
```

> [!IMPORTANT]
> Deletion is permanent. Unless `--dry-run` is given, the CLI asks **"Are you sure?"** on the controlling terminal (`/dev/tty`, or `CONIN$` on Windows) and requires typing `yes`. The answer is never read from stdin, so piping `yes` into the tool cannot confirm a delete; with no terminal the CLI refuses to delete and exits 5. There is deliberately no flag to skip the confirmation — use `--dry-run` for unattended analysis.
>
> By default the CLI deletes only **exact** matches (the Shadow VM's parent template reference is one of the selected templates). `--include-weak` adds **name** and **substring** matches, which the confirmation lists separately. A Shadow VM whose parent reference points at a template outside the selection is never matched by name.

**Exit codes:** 0 success; 1 internal or usage error; 2 catalog or datastore name not found; 3 authentication failed; 4 VCD or network error (results incomplete, nothing deleted; JSON has `"complete": false` and `errors`); 5 delete refused (no terminal); 7 some deletes failed, timed out, or were skipped after the run stopped.

**Deletes:** when VCD returns a task, the tool polls it and reports the real outcome; a delete accepted without a task is reported as *accepted, not verified*. The run stops after 3 failures in a row or on any 401/403.

**Using stored credentials:** server profiles saved in the GUI (Manage Saved Servers) can be reused from the CLI with `--saved-server <name>`. The profile supplies the server hostname, the stored credential (retrieved from the OS keyring), the default org, and the SSL setting. Stored credentials are only ever used to authenticate the shadow-VM scan/cleanup session — they are never printed or used for anything else.

**How credentials are stored:** profiles live in `~/.vcd-shadow-cleaner/servers.json` (mode 0600). The password or token goes into the OS keyring (macOS Keychain, Windows Credential Manager, Secret Service on Linux) through the `keyring` package. If `keyring` is not installed or the keyring write fails, the credential is stored **base64-encoded, not encrypted**, in `servers.json` under `_credential_b64`, and the tool warns once (a dialog in the GUI, a stderr line in the CLI). Reads try the keyring first, then the base64 copy. Saving a credential to the keyring removes any base64 copy, and deleting a profile removes both.

**Moving base64 credentials into the keyring:** after installing `keyring`, run

```bash
python vcd_shadow_cleaner.py --migrate-credentials --dry-run   # preview, changes nothing
python vcd_shadow_cleaner.py --migrate-credentials [--json]
```

It backs up `servers.json` to `servers.json.bak-<UTC timestamp>` (mode 0600), writes each base64 credential to the keyring and reads it back, and drops the base64 copy only when the read-back matches. When the keyring already holds a *different* value for a profile, neither copy is changed and the profile is reported as a `conflict`. Each profile gets one outcome: `migrated`, `already_in_keyring_same`, `conflict`, `failed` or (dry run) `would_migrate`; credential values are never shown. It exits 0 when everything migrated or there was nothing to do, and 1 on any conflict or failure, or when no keyring is available. The backup still contains the base64 credentials: delete it once you have checked the result.

**Examples:**

* **List saved server profiles (credentials are never shown):**

    ```bash
    python vcd_shadow_cleaner.py --list-servers
    ```

* **Dry run using a saved server profile:**

    ```bash
    python vcd_shadow_cleaner.py --cli --saved-server "Production VCD" \
        --catalog MyCatalog --datastore MyDatastore --dry-run
    ```

* **Discover tenant, catalog, and datastore names before scanning:**

    ```bash
    python vcd_shadow_cleaner.py --cli --saved-server "Production VCD" \
        --list-tenants --list-catalogs --list-datastores
    ```

* **Dry Run with API Token:**

    ```bash
    python vcd_shadow_cleaner.py --cli --server vcd.example.com --token YOUR_API_TOKEN \
        --tenant MyTenant --catalog MyCatalog --datastore MyDatastore --dry-run
    ```

* **Using Username/Password:**

    ```bash
    python vcd_shadow_cleaner.py --cli --server vcd.example.com --username admin@system --password password \
        --tenant MyTenant --catalog MyCatalog --datastore MyDatastore
    ```

* **Machine-readable output for scripts and AI agents** (JSON on stdout, progress on stderr):

    ```bash
    python vcd_shadow_cleaner.py --cli --saved-server "Production VCD" \
        --catalog MyCatalog --datastore MyDatastore --dry-run --json
    ```

* **Display Help Information:**

    ```bash
    python vcd_shadow_cleaner.py --help
    ```

Multiple catalogs or datastores can be scanned in one run by passing comma-separated names to `--catalog` / `--datastore`. Names are resolved against the discovered catalogs (in `--tenant`'s org, when given) and datastores, so results stay scoped to that org and vCenter. During deletion the CLI pauses 3 seconds between VMs (same rate limiting as the GUI).

### Deployment history limits

* The count is per template **across the whole VCD**, not per datastore: these events carry no datastore. Every Shadow VM of a template shows the same number, and the group row shows it once.
* It reaches back only as far as VCD keeps its events (configurable per VCD, often about 45 days; the tool reads at most 90). When that is shorter than N, the log and the column tooltip say so. **Last deployed** then shows, for example, `> 45 days`: none in the 45 days the log covers, which does not mean never. `none in log` means the log holds no vApp creation at all.
* VMs added from a template to an existing vApp are not counted; only vApp creations are.
* A tenant login probably sees only its own organization's events, so its counts can be low.
* A dash (empty in CSV, `null` in JSON) means not assessed: the audit log could not be read, or the Shadow VM has no parent template reference (matched by name only). An account without permission to read the audit log gets a warning; any other failure makes the result incomplete (CLI exit 4).

### Tests

```bash
pip install -r requirements.txt -r requirements-dev.txt
python -m pytest -q tests
```

The tests run offline against a fake VCD session; the GUI test runs offscreen and is skipped when PySide6 is missing.

## Workflow

```mermaid
graph TD
    A[Start Application] --> B{GUI or CLI?};
    B -- GUI (Default) --> C[Initialize GUI];
    B -- CLI --> D[Parse CLI Arguments];
    C --> E{Connect to VCD};
    D --> E;
    E -- Connection Successful --> F[Load Tenants, Catalogs, Datastores];
    E -- Connection Failed --> G[Display Error & Exit];
    F --> H[User Selects Filters: Tenant -> Catalog -> Datastore];
    H --> I[Scan for Shadow VMs];
    I --> J{Shadow VMs Found?};
    J -- Yes --> K[Display/Print Shadow VMs on the specified Datastore for vAppTemplates found in the selected Catalog];
    J -- No --> L[Display 'No VMs Found' & Exit];
    K -- GUI: User Selects VMs --> M["Confirm Deletion (GUI/CLI)"];
    K -- CLI: User Confirms --> M;
    M -- Confirmed --> N[Start Deletion Loop];
    N --> O{Delete VM & Apply 3s delay for Rate Limit};
    O -- VM Deleted --> N;
    N -- All VMs Processed --> P[Display Deletion Summary & Exit];
    M -- Cancelled --> P;
```

## License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.

## Building Executables (Optional)

The application can be compiled into a standalone executable for macOS, Linux, and Windows using `PyInstaller`. This process typically needs to be done on the target operating system (e.g., build a Windows executable on Windows).

### Prerequisites

1. **Install PyInstaller:** Ensure PyInstaller is installed in your virtual environment:

    ```bash
    pip install PyInstaller
    ```

### Compilation Commands

Navigate to the project's root directory in your terminal and activate your virtual environment before running these commands.

* **For Windows (from a Windows machine):**

    ```bash
    pyinstaller vcd_shadow_cleaner.py --noconsole --onefile --add-data "vcd_shadow_cleaner.svg:." --icon "vcd_shadow_cleaner.ico"
    ```

* **For macOS (from a macOS machine):**

    ```bash
    pyinstaller vcd_shadow_cleaner.py --noconsole --onefile --add-data "vcd_shadow_cleaner.svg:." --icon "vcd_shadow_cleaner.icns"
    ```

* **For Linux (from a Linux machine):**

    ```bash
    pyinstaller vcd_shadow_cleaner.py --noconsole --onefile --add-data "vcd_shadow_cleaner.svg:." --icon "vcd_shadow_cleaner.icns"
    ```

    **Note:** *For Linux, the `--icon` option primarily affects the executable's appearance in file managers. The `--add-data` ensures the SVG icon is available for the PySide6 application itself to load internally.*

After compilation, the executables will be found in the `dist/` directory.
