# Delivery Financial Control Tool (FCT)

Front end of the Delivery Financial Control Tool, served by GitHub Pages.

- **Page:** `index.html` (version shown in the header, e.g. Vr.11). It holds no project data.
- **Data:** read and written through the Cloudflare Worker `fct-tool-api`:
  - contracts are read live from the newest "Delivery Contracts Database" Excel file in the Drive contracts folder (folder and name prefix can be changed by the administrator in Settings);
  - IPCs, VOs, contracts added in the tool, settings, users and a change log are kept in the Google Sheet "FCT Database" on Google Drive.
- **Sign-in:** user names and passcodes managed by the administrator in Settings › Users and access (projects, pages, rights, approval steps, access end date).
- Restricted users (limited to some projects) receive only the contract lines of their projects from the Worker (`/api/lines`), prepared by the administrator's page; project, page and approval-step limits are enforced by the Worker.
- `worker/worker.js` is a copy of the Worker code, kept here for reference.

## Release note

**Vr.23** (23 Dec 2026): edit any contract line (including lines from the contracts file, without changing the file), Edit buttons on the contracts, payments and variations lists, correction of recorded approval steps, and fixes for saving a record twice. The Worker is unchanged.

`version.json` holds the current published version. Update it together with `index.html` on every release: pages that are open on an older version compare themselves with it and show a "newer version available" banner.
