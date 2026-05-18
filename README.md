# Attribute-Based Access Control (ABAC) for Row Filters and Column Masks

Plug-and-play Databricks demo for **Attribute-Based Access Control (ABAC) for Row Filters and Column Masks (GA)** in Unity Catalog.

Manually attaching row filters and column masks to every table doesn't scale — banks with thousands of tables end up with policy sprawl, drift, and audit gaps. ABAC flips the model: classify data once with tags, write the policy once, and Unity Catalog enforces it everywhere.

![Hero](assets/screenshot-01-hero-dashboard.png)

## Quick Start

1. Clone this repo or download the notebook in [`notebooks/`](notebooks/).
2. Import `notebooks/abac-row-filters-column-masks-interactive-demo.py` into your Databricks workspace (File → Import → File).
3. Attach to a Unity Catalog–enabled cluster (DBR 15.4 LTS or later recommended) or a serverless SQL warehouse.
4. Run the notebook top-to-bottom — it sets up the catalog, schema, sample FSI tables, tags, and ABAC policies.

## What's Inside

- **`notebooks/abac-row-filters-column-masks-interactive-demo.py`** — End-to-end interactive demo:
  - Creates an FSI customer transactions table with columns tagged `pii` (SSN, email), `restricted_geo` (country_code), and `confidential` (account_balance).
  - Defines **one** ABAC policy that masks `pii` columns for non-compliance users and filters rows where `restricted_geo = 'SG'` for users not in the `apac_analysts` group.
  - Demonstrates the same policy auto-applying to a second `transactions_archive` table after a single tag assignment — no per-table policy edits.
- **`assets/`** — Screenshots and walkthrough GIF showing tagged columns, policy propagation, drift detection, and the catalog explorer view.

## Prerequisites

- Databricks workspace with Unity Catalog enabled.
- Permission to create catalogs, schemas, tags, and ABAC policies (typically `CREATE CATALOG` + metastore admin or equivalent).
- A serverless SQL warehouse or DBR 15.4 LTS+ cluster.
- Account groups for testing identity-aware enforcement (e.g., `compliance_team`, `apac_analysts`).

## Blog Post

Read the full walkthrough: _coming soon_.

## License

MIT — see [LICENSE](LICENSE).
