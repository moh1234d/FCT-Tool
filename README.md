# Delivery Financial Control Tool (FCT)

Front end of the Delivery Financial Control Tool, served by GitHub Pages.

- **Page:** `index.html` (version shown in the header, e.g. Vr.11). It holds no project data.
- **Data:** read and written through the Cloudflare Worker `fct-tool-api`:
  - contracts are read live from the newest (and contracts added in the tool are written back into it) "Delivery Contracts Database" Excel file in the Drive contracts folder (folder and name prefix can be changed by the administrator in Settings);
  - IPCs, VOs, contracts added in the tool, settings, users and a change log are kept in the Google Sheet "FCT Database" on Google Drive.
- **Sign-in:** user names and passcodes managed by the administrator in Settings › Users and access (projects, pages, rights, approval steps, access end date).
- Restricted users (limited to some projects) receive only the contract lines of their projects from the Worker (`/api/lines`), prepared by the administrator's page; project, page and approval-step limits are enforced by the Worker.
- `worker/worker.js` is a copy of the Worker code, kept here for reference.

## Release note

- Vr.68: the import saves changed payments in batches (server Vr.68, deployed).
- Vr.67: the "Biggest hold-up" card also counts payments waiting for the Delivery Department to send them on.
- Vr.66: five payment cards summarising the payments in progress, each opening its list.
- Vr.65: deductions split into recoverable and non-recoverable.
- Vr.64: choose which information the payments import updates and adds.
- Vr.63: the payments import reads a "Gross Certified" column (that invoice only) and builds certified to date.
- Vr.62: the payment tracker cards on the Executive page open the list of payments behind them.
- Vr.61: certification outlook card removed from the Executive page.
- Vr.60: only recorded returns are marked as returned; payments waiting to be sent on show a plain note.
- Vr.59: exported tracker has Consultant review and PMC review headings, taller header rows and wider name columns.
- Vr.58: returned payments have an orange "Returned" header on their board card.
- Vr.57: status bar under each step card on the payments board (green on target, red past target, grey empty).
- Vr.56: all route steps fit across the payments board.
- Vr.55: separator line between the step cards and the IPC cards on the payments board.
- Vr.54: the payments board shows exactly the route's steps; returned and unsubmitted payments are marked inside their step.
- Vr.53: returned payments are revised at step 3 and sent straight back, with arrows, dates and days on the route. The worker rule for this is not deployed yet.
- Vr.52: new approval step "Work order confirmation" after the CEO.
- Vr.51: redesigned payments tracker export with a Summary sheet and a certified amount column.
**Vr.50** (30 Dec 2026): new step cards on the payments board.

**Vr.49** (30 Dec 2026): more detailed user guide (57 slides).

**Vr.48** (30 Dec 2026): new card layout on the Contracts page.

**Vr.47** (30 Dec 2026): each step card sits on top of its board column.

**Vr.46** (30 Dec 2026): cards counting IPCs under each workflow step on the Payments page.

**Vr.45** (30 Dec 2026): faster tracker import (batch saving, server Vr.45) with retry and clearer errors.

**Vr.44** (30 Dec 2026): imports the new payments tracker layout with a check list before saving.

**Vr.43** (30 Dec 2026): search box for contract, IPC and VO numbers.

**Vr.42** Record old invoices from the edit form; Source data links to the FCT Database.

**Vr.41** IPC type drop list: Advance, Interim, Final.

**Vr.40** Advance payment as IPC 00, with no certified amount.

**Vr.39** The paid-on date is optional for old payments.

**Vr.38** Record payments that were paid long ago without approval tracking.

**Vr.37** (28 Dec 2026): optional certified-to-date amount on the new contract form.

**Vr.36** (28 Dec 2026): the Guide button opens a slide presentation (guide.html, PDF copy guide.pdf; made-up demo data only).

**Vr.35** (28 Dec 2026): cost category for new contracts, written into the contracts file.

**Vr.34** (28 Dec 2026): certified amount of tool-added contracts is written into the contracts file.

**Vr.33** (28 Dec 2026): contracts added in the tool are written into the contracts file; Worker Vr.23.

**Vr.32** (28 Dec 2026): Source data page (browse Google Drive, check a file, sync status); Worker Vr.22.

**Vr.31** (28 Dec 2026): users list shows projects and options; sign-in details export to Excel.

**Vr.30** (24 Dec 2026): the value-still-to-certify figure is removed from the pages; guide v1.2.

**Vr.29** (24 Dec 2026): a Guide button in the header downloads the how-to guide (PDF).

**Vr.28** (23 Dec 2026): a company written two ways is shown once.

`version.json` holds the current published version. Update it together with `index.html` on every release: pages that are open on an older version compare themselves with it and show a "newer version available" banner.

**Vr.77** (31 Dec 2026): the tracker export asks which payments to include: current, paid or all.

**Vr.76** (31 Dec 2026): a shared payment asks which projects it belongs to and how much; each payment shows one status (Settings can show all).

**Vr.74** (31 Dec 2026): payments can be filtered by vendor or contract and grouped by vendor, contract or project, with subtotals and a total. The import also reads advance, retention, deductions, VAT and invoice number and date.

**Vr.71** (31 Dec 2026): certified and net amounts are split into this IPC and to date (certified without VAT; net without and with VAT). An import ends with a report: old and new values, the amounts, an Excel download. Guide updated.
