# Databricks notebook source
# MAGIC %md
# MAGIC # Attribute-Based Access Control (ABAC) for Row Filters and Column Masks — Interactive Demo
# MAGIC
# MAGIC | | |
# MAGIC |---|---|
# MAGIC | **Feature Stage** | GA |
# MAGIC | **Documentation** | [Databricks Docs](https://docs.databricks.com/aws/en/data-governance/unity-catalog/abac/) |
# MAGIC | **Domain** | Financial Services / Banking |
# MAGIC | **Runtime** | DBR 16.4+ or Serverless |
# MAGIC
# MAGIC ---
# MAGIC
# MAGIC ## What You'll Learn
# MAGIC
# MAGIC 1. **Tag once, govern everywhere** — define column / table tags in Unity Catalog and let one ABAC policy enforce row filters and column masks across hundreds of tables.
# MAGIC 2. **Practical FSI patterns** — mask SSN/email/phone, restrict APAC rows by group membership, and stack a row filter + column mask on the same table.
# MAGIC 3. **Auditability** — query `system.information_schema.column_tags` and `table_tags` to produce a one-page governance posture report.
# MAGIC
# MAGIC ## Prerequisites
# MAGIC
# MAGIC - Databricks workspace with **Unity Catalog** enabled
# MAGIC - **DBR 16.4+** on standard / dedicated compute, **or** serverless compute
# MAGIC - Permissions: `CREATE FUNCTION`, `CREATE POLICY`, `USE CATALOG`/`USE SCHEMA`
# MAGIC - **Governed tags** registered at the account level (e.g. `data_classification`, `data_residency`)
# MAGIC
# MAGIC > **Getting Started:** Configure your catalog and schema in the widgets below, then click **Run All**.
# MAGIC > The notebook generates its own sample data — no external dependencies needed.

# COMMAND ----------

# MAGIC %md
# MAGIC ## Configuration

# COMMAND ----------

dbutils.widgets.text("catalog", "lakemeter_catalog", "Catalog")
# Default to a fresh schema name so a re-run does not inherit stale ABAC policies
# from previous demo iterations on the same workspace.
dbutils.widgets.text("schema", "abac_demo_fresh_20260518", "Schema")
catalog = dbutils.widgets.get("catalog")
schema = dbutils.widgets.get("schema")

# Catalog is expected to exist; only create the schema (managed location inherits from catalog).
try:
    spark.sql(f"CREATE CATALOG IF NOT EXISTS {catalog}")
except Exception as e:
    print(f"[INFO] Catalog already exists or cannot be created here -- {str(e).splitlines()[0][:200]}")
spark.sql(f"CREATE SCHEMA IF NOT EXISTS {catalog}.{schema}")
spark.sql(f"USE CATALOG {catalog}")
spark.sql(f"USE SCHEMA {schema}")
print(f"Using: {catalog}.{schema}")

# Idempotent cleanup: drop ALL existing policies on the schema before we re-create
# tables. Pre-existing policies (from a prior run, or from another demo) would
# otherwise be evaluated during saveAsTable and could cause multi-mask conflicts.
def _drop_all_schema_policies(catalog: str, schema: str):
    try:
        rows = spark.sql(f"SHOW POLICIES ON SCHEMA {catalog}.{schema}").collect()
    except Exception as e:
        print(f"[INFO] SHOW POLICIES not available -- {str(e).splitlines()[0][:160]}")
        return
    if not rows:
        print("[INFO] No existing policies to drop.")
        return
    # SHOW POLICIES has a `name` column for the policy name across recent DBR versions.
    for r in rows:
        d = r.asDict()
        pname = d.get("name") or d.get("policy_name") or list(d.values())[0]
        try:
            spark.sql(f"DROP POLICY IF EXISTS {pname} ON SCHEMA {catalog}.{schema}")
            print(f"[OK]   Dropped pre-existing policy: {pname}")
        except Exception as e:
            print(f"[SKIP] Could not drop policy {pname} -- {str(e).splitlines()[0][:160]}")

_drop_all_schema_policies(catalog, schema)
print("Pre-run cleanup complete.")

# COMMAND ----------

# MAGIC %md
# MAGIC ## Step 1 — Generate FSI / Banking Sample Data
# MAGIC
# MAGIC We'll build a realistic **regional bank data model** with six interconnected tables that mirror what
# MAGIC governance teams at a real financial institution wrestle with every day. This data forms the foundation
# MAGIC for demonstrating how **Attribute-Based Access Control (ABAC)** can collapse hundreds of bespoke
# MAGIC row-level security and column-mask rules into a handful of tag-driven policies.
# MAGIC
# MAGIC ### Why FSI?
# MAGIC
# MAGIC Banks are the canonical example of **policy sprawl**: thousands of tables, dozens of regulations
# MAGIC (AML, KYC, PCI-DSS, SOX, GDPR), and analyst groups segmented by region and function. Without ABAC,
# MAGIC every new table requires a manual policy attach. With ABAC, you tag once and inherit forever.
# MAGIC
# MAGIC ### The Data Model
# MAGIC
# MAGIC | Table | Rows | Purpose | Key Sensitive Columns |
# MAGIC |---|---|---|---|
# MAGIC | `customers` | 500 | Customer master with PII + KYC status | `ssn`, `email`, `phone`, `region` |
# MAGIC | `transactions` | 2,000 | Daily payment / transfer activity | `account_number`, `amount` |
# MAGIC | `transactions_archive` | 1,500 | Older transactions (proves tag inheritance) | `account_number`, `amount` |
# MAGIC | `loans` | 300 | Active loan portfolio with risk grades | `principal`, `default_risk` |
# MAGIC | `compliance_reviews` | 400 | Audit trail across regulations | `findings_summary` |
# MAGIC | `account_balances` | 500 | Real-time account balances | `balance`, `currency` |
# MAGIC
# MAGIC > **Tip:** The `transactions_archive` table is intentionally created **without policies**. Later in
# MAGIC > the demo we'll tag it once and watch the existing ABAC policy auto-apply — no per-table edits required.

# COMMAND ----------

from pyspark.sql import functions as F
from pyspark.sql.types import StringType

print(f"Generating data in: {catalog}.{schema}")

# COMMAND ----------

# MAGIC %md
# MAGIC ### 1.1 — `customers` table (500 rows)
# MAGIC
# MAGIC The customer master is the **PII epicenter** of the bank. Every column here is regulated by
# MAGIC at least one framework (GDPR, GLBA, CCPA). In a traditional governance setup, you'd attach
# MAGIC column masks to `ssn`, `email`, and `phone` individually — and repeat the work for every
# MAGIC table that joins to `customer_id`.
# MAGIC
# MAGIC | Column | Type | ABAC Tag (later) | Notes |
# MAGIC |---|---|---|---|
# MAGIC | `customer_id` | BIGINT | — | Primary key |
# MAGIC | `full_name` | STRING | — | Public-facing name |
# MAGIC | `ssn` | STRING | `pii` | US tax identifier — high sensitivity |
# MAGIC | `email` | STRING | `pii` | Contact PII |
# MAGIC | `phone` | STRING | `pii` | Contact PII |
# MAGIC | `account_type` | STRING | — | savings / checking / credit / investment |
# MAGIC | `branch_code` | STRING | — | Originating branch |
# MAGIC | `region` | STRING | `restricted_geo` | APAC / EMEA / AMER (drives row filter) |
# MAGIC | `country_code` | STRING | `restricted_geo` | ISO 2-letter (e.g. SG) |
# MAGIC | `kyc_status` | STRING | — | verified / pending / failed |
# MAGIC | `risk_rating` | STRING | — | low / medium / high |
# MAGIC | `onboarded_date` | DATE | — | Account opening date |

# COMMAND ----------

first_names = [
    "James","Mary","Robert","Patricia","John","Jennifer","Michael","Linda",
    "David","Elizabeth","William","Barbara","Richard","Susan","Joseph","Jessica",
    "Wei","Mei","Aarav","Priya","Liam","Olivia","Noah","Emma","Sofia","Lucas",
    "Yuki","Hiroshi","Fatima","Ahmed","Chen","Ling","Raj","Anika","Mateo","Isabella"
]
last_names = [
    "Smith","Johnson","Williams","Brown","Jones","Garcia","Miller","Davis",
    "Rodriguez","Martinez","Hernandez","Lopez","Wilson","Anderson","Thomas",
    "Wong","Tan","Patel","Singh","Kim","Park","Yamamoto","Sato","Khan","Ali",
    "Mueller","Schmidt","Rossi","Dubois","Silva","Mendoza","O'Brien","Cohen"
]
account_types = ["savings", "checking", "credit", "investment"]
regions = ["AMER", "EMEA", "APAC"]
amer_countries = ["US", "CA", "MX", "BR"]
emea_countries = ["GB", "DE", "FR", "ES", "AE"]
apac_countries = ["SG", "JP", "AU", "IN", "HK"]
kyc_statuses = ["verified", "verified", "verified", "verified", "pending", "failed"]
risk_ratings = ["low", "low", "low", "low", "low", "medium", "medium", "high"]

customers = (
    spark.range(0, 500)
    .withColumnRenamed("id", "customer_id")
    .withColumn("_fn_idx", F.abs(F.hash("customer_id")) % len(first_names))
    .withColumn("_ln_idx", F.abs(F.hash(F.col("customer_id") + F.lit(7))) % len(last_names))
    .withColumn(
        "full_name",
        F.concat_ws(
            " ",
            F.element_at(F.array(*[F.lit(n) for n in first_names]), F.col("_fn_idx") + 1),
            F.element_at(F.array(*[F.lit(n) for n in last_names]), F.col("_ln_idx") + 1),
        ),
    )
    .withColumn(
        "ssn",
        F.format_string(
            "%03d-%02d-%04d",
            (F.abs(F.hash(F.col("customer_id") + F.lit(11))) % 900 + 100).cast("int"),
            (F.abs(F.hash(F.col("customer_id") + F.lit(13))) % 90 + 10).cast("int"),
            (F.abs(F.hash(F.col("customer_id") + F.lit(17))) % 9000 + 1000).cast("int"),
        ),
    )
    .withColumn(
        "email",
        F.concat_ws(
            "",
            F.lower(F.regexp_replace(F.col("full_name"), " ", ".")),
            F.lit("@"),
            F.element_at(
                F.array(F.lit("examplebank.com"), F.lit("clientmail.io"), F.lit("fsi-demo.net")),
                (F.abs(F.hash(F.col("customer_id") + F.lit(19))) % 3 + 1).cast("int"),
            ),
        ),
    )
    .withColumn(
        "phone",
        F.format_string(
            "+1-%03d-%03d-%04d",
            (F.abs(F.hash(F.col("customer_id") + F.lit(23))) % 800 + 200).cast("int"),
            (F.abs(F.hash(F.col("customer_id") + F.lit(29))) % 900 + 100).cast("int"),
            (F.abs(F.hash(F.col("customer_id") + F.lit(31))) % 9000 + 1000).cast("int"),
        ),
    )
    .withColumn(
        "account_type",
        F.element_at(
            F.array(*[F.lit(a) for a in account_types]),
            (F.abs(F.hash(F.col("customer_id") + F.lit(37))) % len(account_types) + 1).cast("int"),
        ),
    )
    .withColumn(
        "branch_code",
        F.format_string("BR-%04d", (F.abs(F.hash(F.col("customer_id") + F.lit(41))) % 50 + 1).cast("int")),
    )
    .withColumn(
        "region",
        F.element_at(
            F.array(*[F.lit(r) for r in regions]),
            (F.abs(F.hash(F.col("customer_id") + F.lit(43))) % len(regions) + 1).cast("int"),
        ),
    )
    .withColumn(
        "country_code",
        F.when(
            F.col("region") == "AMER",
            F.element_at(
                F.array(*[F.lit(c) for c in amer_countries]),
                (F.abs(F.hash(F.col("customer_id") + F.lit(47))) % len(amer_countries) + 1).cast("int"),
            ),
        )
        .when(
            F.col("region") == "EMEA",
            F.element_at(
                F.array(*[F.lit(c) for c in emea_countries]),
                (F.abs(F.hash(F.col("customer_id") + F.lit(47))) % len(emea_countries) + 1).cast("int"),
            ),
        )
        .otherwise(
            F.element_at(
                F.array(*[F.lit(c) for c in apac_countries]),
                (F.abs(F.hash(F.col("customer_id") + F.lit(47))) % len(apac_countries) + 1).cast("int"),
            )
        ),
    )
    .withColumn(
        "kyc_status",
        F.element_at(
            F.array(*[F.lit(k) for k in kyc_statuses]),
            (F.abs(F.hash(F.col("customer_id") + F.lit(53))) % len(kyc_statuses) + 1).cast("int"),
        ),
    )
    .withColumn(
        "risk_rating",
        F.element_at(
            F.array(*[F.lit(r) for r in risk_ratings]),
            (F.abs(F.hash(F.col("customer_id") + F.lit(59))) % len(risk_ratings) + 1).cast("int"),
        ),
    )
    .withColumn(
        "onboarded_date",
        F.date_add(
            F.lit("2018-01-01").cast("date"),
            (F.abs(F.hash(F.col("customer_id") + F.lit(61))) % 2900).cast("int"),
        ),
    )
    .drop("_fn_idx", "_ln_idx")
)

(customers
    .write.mode("overwrite")
    .option("overwriteSchema", "true")
    .saveAsTable(f"{catalog}.{schema}.customers"))

print(f"Created {catalog}.{schema}.customers")
display(spark.table(f"{catalog}.{schema}.customers").limit(5))

# COMMAND ----------

# MAGIC %md
# MAGIC ### 1.2 — `transactions` table (2,000 rows)
# MAGIC
# MAGIC The bread-and-butter of any bank: **payment activity**. We model a realistic mix of channels
# MAGIC (`ATM`, `online`, `branch`, `mobile`) and types (`deposit`, `withdrawal`, `transfer`, `payment`),
# MAGIC with amounts skewed heavily toward the small-dollar tail and a few flagged high-value outliers.
# MAGIC
# MAGIC > **Why this matters for ABAC:** Transactions inherit the customer's `region`, so a single
# MAGIC > row-filter policy keyed on `restricted_geo` can hide APAC rows from non-APAC analysts —
# MAGIC > **without ever touching this table's DDL**.

# COMMAND ----------

txn_types = ["deposit", "withdrawal", "transfer", "payment"]
channels = ["ATM", "online", "branch", "mobile"]
categories = ["groceries", "utilities", "travel", "dining", "salary", "rent", "investment", "transfer"]
merchants = [
    "FreshMart","CityElectric","SkyAirways","BistroNoir","ACME Corp",
    "MegaTel","RentalCo","BrokerPlus","CornerCafe","LuxuryHotel"
]

transactions = (
    spark.range(0, 2000)
    .withColumnRenamed("id", "txn_id")
    .withColumn("customer_id", (F.abs(F.hash(F.col("txn_id") + F.lit(101))) % 500).cast("long"))
    .withColumn(
        "account_number",
        F.format_string(
            "ACCT-%010d",
            (F.abs(F.hash(F.col("customer_id") + F.lit(103))) % 9000000000 + 1000000000).cast("long"),
        ),
    )
    .withColumn(
        "amount",
        F.when(
            F.abs(F.hash(F.col("txn_id") + F.lit(107))) % 100 < 5,
            F.round(F.rand(seed=1) * 50000 + 5000, 2),
        ).otherwise(F.round(F.rand(seed=2) * 500 + 5, 2)),
    )
    .withColumn(
        "txn_type",
        F.element_at(
            F.array(*[F.lit(t) for t in txn_types]),
            (F.abs(F.hash(F.col("txn_id") + F.lit(109))) % len(txn_types) + 1).cast("int"),
        ),
    )
    .withColumn(
        "channel",
        F.element_at(
            F.array(*[F.lit(c) for c in channels]),
            (F.abs(F.hash(F.col("txn_id") + F.lit(113))) % len(channels) + 1).cast("int"),
        ),
    )
    .withColumn(
        "category",
        F.element_at(
            F.array(*[F.lit(c) for c in categories]),
            (F.abs(F.hash(F.col("txn_id") + F.lit(127))) % len(categories) + 1).cast("int"),
        ),
    )
    .withColumn(
        "merchant",
        F.element_at(
            F.array(*[F.lit(m) for m in merchants]),
            (F.abs(F.hash(F.col("txn_id") + F.lit(131))) % len(merchants) + 1).cast("int"),
        ),
    )
    .withColumn(
        "txn_timestamp",
        (
            F.lit("2024-01-01 00:00:00").cast("timestamp").cast("long")
            + (F.abs(F.hash(F.col("txn_id") + F.lit(137))) % 31536000)
        ).cast("timestamp"),
    )
    .withColumn(
        "is_flagged",
        F.when(F.col("amount") > 10000, F.lit(True)).otherwise(F.lit(False)),
    )
    .join(
        spark.table(f"{catalog}.{schema}.customers").select("customer_id", "region", "country_code"),
        on="customer_id", how="left",
    )
)

(transactions
    .write.mode("overwrite")
    .option("overwriteSchema", "true")
    .saveAsTable(f"{catalog}.{schema}.transactions"))

print(f"Created {catalog}.{schema}.transactions")
display(spark.table(f"{catalog}.{schema}.transactions").limit(5))

# COMMAND ----------

# MAGIC %md
# MAGIC ### 1.3 — `transactions_archive` table (1,500 rows)
# MAGIC
# MAGIC This is the **"prove ABAC inheritance works"** table. We create it now, populated with older
# MAGIC transaction data, but **deliberately leave it untagged**. Later, in the demo, we'll add a single
# MAGIC tag and watch the existing ABAC policy snap into place automatically.
# MAGIC
# MAGIC > **Demo payoff:** Without ABAC, archiving a table to a new location means **re-attaching
# MAGIC > every column mask and row filter manually**. With ABAC, the policy follows the tag.

# COMMAND ----------

transactions_archive = (
    spark.range(0, 1500)
    .withColumnRenamed("id", "txn_id")
    .withColumn("txn_id", F.col("txn_id") + F.lit(100000))
    .withColumn("customer_id", (F.abs(F.hash(F.col("txn_id") + F.lit(201))) % 500).cast("long"))
    .withColumn(
        "account_number",
        F.format_string(
            "ACCT-%010d",
            (F.abs(F.hash(F.col("customer_id") + F.lit(103))) % 9000000000 + 1000000000).cast("long"),
        ),
    )
    .withColumn("amount", F.round(F.rand(seed=3) * 800 + 5, 2))
    .withColumn(
        "txn_type",
        F.element_at(
            F.array(*[F.lit(t) for t in txn_types]),
            (F.abs(F.hash(F.col("txn_id") + F.lit(211))) % len(txn_types) + 1).cast("int"),
        ),
    )
    .withColumn(
        "channel",
        F.element_at(
            F.array(*[F.lit(c) for c in channels]),
            (F.abs(F.hash(F.col("txn_id") + F.lit(223))) % len(channels) + 1).cast("int"),
        ),
    )
    .withColumn(
        "txn_timestamp",
        (
            F.lit("2022-01-01 00:00:00").cast("timestamp").cast("long")
            + (F.abs(F.hash(F.col("txn_id") + F.lit(227))) % 31536000)
        ).cast("timestamp"),
    )
    .join(
        spark.table(f"{catalog}.{schema}.customers").select("customer_id", "region", "country_code"),
        on="customer_id", how="left",
    )
)

(transactions_archive
    .write.mode("overwrite")
    .option("overwriteSchema", "true")
    .saveAsTable(f"{catalog}.{schema}.transactions_archive"))

print(f"Created {catalog}.{schema}.transactions_archive (untagged, on purpose)")
display(spark.table(f"{catalog}.{schema}.transactions_archive").limit(5))

# COMMAND ----------

# MAGIC %md
# MAGIC ### 1.4 — `loans` table (300 rows)
# MAGIC
# MAGIC The bank's **loan portfolio**. `principal` and `default_risk` are commercially sensitive —
# MAGIC visible to credit officers, masked from front-line tellers. ABAC handles this with one
# MAGIC `confidential` tag instead of a hand-crafted mask per loan product.
# MAGIC
# MAGIC | Column | Sensitivity |
# MAGIC |---|---|
# MAGIC | `principal` | **confidential** — exact balance disclosure rules vary by jurisdiction |
# MAGIC | `interest_rate` | public |
# MAGIC | `default_risk` | **confidential** — internal risk grade |
# MAGIC | `collateral_type` | public |

# COMMAND ----------

collateral_types = ["real_estate", "vehicle", "equipment", "securities", "unsecured"]
loan_statuses = ["active", "active", "active", "active", "active", "closed", "closed", "delinquent"]

loans = (
    spark.range(0, 300)
    .withColumnRenamed("id", "loan_seq")
    .withColumn("loan_id", F.format_string("LN-%06d", F.col("loan_seq").cast("int")))
    .withColumn("customer_id", (F.abs(F.hash(F.col("loan_seq") + F.lit(401))) % 500).cast("long"))
    .withColumn("principal", F.round(F.rand(seed=4) * 950000 + 5000, 2))
    .withColumn("interest_rate", F.round(F.rand(seed=5) * 12 + 2, 3))
    .withColumn(
        "term_months",
        F.element_at(
            F.array(F.lit(12), F.lit(24), F.lit(36), F.lit(60), F.lit(120), F.lit(240), F.lit(360)),
            (F.abs(F.hash(F.col("loan_seq") + F.lit(409))) % 7 + 1).cast("int"),
        ),
    )
    .withColumn(
        "collateral_type",
        F.element_at(
            F.array(*[F.lit(c) for c in collateral_types]),
            (F.abs(F.hash(F.col("loan_seq") + F.lit(419))) % len(collateral_types) + 1).cast("int"),
        ),
    )
    .withColumn("default_risk", F.round(F.rand(seed=6) * 100, 2))
    .withColumn(
        "origination_date",
        F.date_add(
            F.lit("2019-01-01").cast("date"),
            (F.abs(F.hash(F.col("loan_seq") + F.lit(421))) % 2500).cast("int"),
        ),
    )
    .withColumn(
        "status",
        F.element_at(
            F.array(*[F.lit(s) for s in loan_statuses]),
            (F.abs(F.hash(F.col("loan_seq") + F.lit(431))) % len(loan_statuses) + 1).cast("int"),
        ),
    )
    .drop("loan_seq")
)

(loans
    .write.mode("overwrite")
    .option("overwriteSchema", "true")
    .saveAsTable(f"{catalog}.{schema}.loans"))

print(f"Created {catalog}.{schema}.loans")
display(spark.table(f"{catalog}.{schema}.loans").limit(5))

# COMMAND ----------

# MAGIC %md
# MAGIC ### 1.5 — `compliance_reviews` table (400 rows)
# MAGIC
# MAGIC The **audit ledger**. Every regulated decision (AML alert, KYC re-verification, PCI-DSS scan)
# MAGIC produces a row here. `findings_summary` is free-text and may contain incidental PII —
# MAGIC we'll show how a column-mask ABAC policy can redact it for non-compliance users.
# MAGIC
# MAGIC > **Distribution:** ~70% pass, ~20% pending, ~10% fail. Realistic for a healthy compliance program.

# COMMAND ----------

regulations = ["AML", "KYC", "PCI-DSS", "SOX", "GDPR"]
check_statuses = ["pass", "pass", "pass", "pass", "pass", "pass", "pass", "pending", "pending", "fail"]
entity_types = ["customer", "transaction", "loan", "account"]
reviewers = ["alice.compliance", "bob.audit", "carol.risk", "dave.aml", "eve.kyc"]
findings_templates = [
    "Routine check complete; no exceptions.",
    "Identity verification re-run; documentation up to date.",
    "Transaction pattern within expected bounds.",
    "Source of funds documented; SAR not required.",
    "Sanctions screening clear.",
    "Customer flagged for enhanced due diligence.",
    "Cross-border activity exceeded threshold; escalated to L2.",
    "Beneficial ownership records refreshed.",
    "Card data tokenization confirmed.",
    "Privacy notice re-served per GDPR Art. 13.",
]

compliance_reviews = (
    spark.range(0, 400)
    .withColumnRenamed("id", "audit_seq")
    .withColumn("audit_id", F.format_string("AUD-%06d", F.col("audit_seq").cast("int")))
    .withColumn(
        "entity_type",
        F.element_at(
            F.array(*[F.lit(e) for e in entity_types]),
            (F.abs(F.hash(F.col("audit_seq") + F.lit(503))) % len(entity_types) + 1).cast("int"),
        ),
    )
    .withColumn(
        "entity_id",
        F.format_string(
            "ENT-%07d",
            (F.abs(F.hash(F.col("audit_seq") + F.lit(509))) % 1000000).cast("int"),
        ),
    )
    .withColumn(
        "regulation",
        F.element_at(
            F.array(*[F.lit(r) for r in regulations]),
            (F.abs(F.hash(F.col("audit_seq") + F.lit(521))) % len(regulations) + 1).cast("int"),
        ),
    )
    .withColumn(
        "check_status",
        F.element_at(
            F.array(*[F.lit(s) for s in check_statuses]),
            (F.abs(F.hash(F.col("audit_seq") + F.lit(523))) % len(check_statuses) + 1).cast("int"),
        ),
    )
    .withColumn(
        "reviewer",
        F.element_at(
            F.array(*[F.lit(r) for r in reviewers]),
            (F.abs(F.hash(F.col("audit_seq") + F.lit(541))) % len(reviewers) + 1).cast("int"),
        ),
    )
    .withColumn(
        "review_date",
        F.date_add(
            F.lit("2024-01-01").cast("date"),
            (F.abs(F.hash(F.col("audit_seq") + F.lit(547))) % 500).cast("int"),
        ),
    )
    .withColumn(
        "findings_summary",
        F.element_at(
            F.array(*[F.lit(f) for f in findings_templates]),
            (F.abs(F.hash(F.col("audit_seq") + F.lit(557))) % len(findings_templates) + 1).cast("int"),
        ),
    )
    .drop("audit_seq")
)

(compliance_reviews
    .write.mode("overwrite")
    .option("overwriteSchema", "true")
    .saveAsTable(f"{catalog}.{schema}.compliance_reviews"))

print(f"Created {catalog}.{schema}.compliance_reviews")
display(spark.table(f"{catalog}.{schema}.compliance_reviews").limit(5))

# COMMAND ----------

# MAGIC %md
# MAGIC ### 1.6 — `account_balances` table (500 rows)
# MAGIC
# MAGIC One **balance per customer**, multi-currency. The `balance` column is `confidential`
# MAGIC and should be masked for users outside the finance / treasury group. We also pull `region`
# MAGIC and `country_code` from `customers` so this table can participate in residency policies.

# COMMAND ----------

currencies = ["USD", "EUR", "GBP", "JPY", "SGD", "AUD", "INR"]

account_balances = (
    spark.range(0, 500)
    .withColumnRenamed("id", "customer_id")
    .withColumn(
        "account_id",
        F.format_string(
            "ACCT-%010d",
            (F.abs(F.hash(F.col("customer_id") + F.lit(103))) % 9000000000 + 1000000000).cast("long"),
        ),
    )
    .withColumn(
        "balance",
        F.when(
            F.abs(F.hash(F.col("customer_id") + F.lit(601))) % 100 < 10,
            F.round(F.rand(seed=7) * 950000 + 50000, 2),
        ).otherwise(F.round(F.rand(seed=8) * 25000 + 100, 2)),
    )
    .withColumn(
        "currency",
        F.element_at(
            F.array(*[F.lit(c) for c in currencies]),
            (F.abs(F.hash(F.col("customer_id") + F.lit(607))) % len(currencies) + 1).cast("int"),
        ),
    )
    .withColumn(
        "last_updated",
        (
            F.lit("2026-04-01 00:00:00").cast("timestamp").cast("long")
            + (F.abs(F.hash(F.col("customer_id") + F.lit(613))) % 3888000)
        ).cast("timestamp"),
    )
    .join(
        spark.table(f"{catalog}.{schema}.customers").select("customer_id", "region", "country_code"),
        on="customer_id", how="left",
    )
)

(account_balances
    .write.mode("overwrite")
    .option("overwriteSchema", "true")
    .saveAsTable(f"{catalog}.{schema}.account_balances"))

print(f"Created {catalog}.{schema}.account_balances")
display(spark.table(f"{catalog}.{schema}.account_balances").limit(5))

# COMMAND ----------

# MAGIC %md
# MAGIC ### 1.7 — Data Validation
# MAGIC
# MAGIC Before we layer on ABAC policies, sanity-check that:
# MAGIC
# MAGIC 1. **Row counts** match expectations (500 / 2000 / 1500 / 300 / 400 / 500)
# MAGIC 2. **Region distribution** has APAC representation (so the row filter has something to filter)
# MAGIC 3. **Risk distribution** is realistically skewed (mostly `low`)
# MAGIC 4. **Compliance** is mostly passing (healthy program signal)

# COMMAND ----------

print("=" * 70)
print("ROW COUNTS")
print("=" * 70)
for t in ["customers", "transactions", "transactions_archive", "loans", "compliance_reviews", "account_balances"]:
    cnt = spark.table(f"{catalog}.{schema}.{t}").count()
    print(f"  {t:25s} : {cnt:>6,} rows")

display(spark.table(f"{catalog}.{schema}.customers")
        .groupBy("region", "country_code").count().orderBy("region", "country_code"))

# COMMAND ----------

print("DATAGEN_COMPLETE")

# COMMAND ----------

# MAGIC %md
# MAGIC ---
# MAGIC # Step 2 — ABAC Feature Walkthrough
# MAGIC
# MAGIC With the data in place, we'll now layer on **Attribute-Based Access Control**. Each step builds
# MAGIC on the previous one and follows the same mental model:
# MAGIC
# MAGIC > **Classify data once with tags. Write the policy once. Unity Catalog enforces it everywhere —
# MAGIC > across existing tables AND tables created tomorrow.**
# MAGIC
# MAGIC ### Walkthrough Map
# MAGIC
# MAGIC | Step | Concept | Demonstrates |
# MAGIC |---|---|---|
# MAGIC | 2.1 | Single column mask via tag | The minimal viable ABAC policy |
# MAGIC | 2.2 | Multi-column PII coverage | One tag → many columns masked |
# MAGIC | 2.3 | Tag inheritance | Tag a new table, watch policy auto-apply |
# MAGIC | 2.4 | Tag-driven row filter | Geographic residency restriction |
# MAGIC | 2.5 | Stacking + edge cases | Row filter + column mask on the same table; NULL safety |
# MAGIC | 2.6 | Identity-aware masking | Self-service + group-based break-glass |
# MAGIC | 2.7 | Governance audit | Inspect tags via `system.information_schema` |
# MAGIC | 2.8 | Posture summary | A one-row-per-table dashboard for the governance team |
# MAGIC
# MAGIC > **Heads up:** ABAC requires governed tags registered at the account level, plus DBR 16.4+
# MAGIC > or serverless compute. We wrap each policy operation in a try/except so the demo continues
# MAGIC > gracefully if your environment is missing a prerequisite — the **logic and SQL are still
# MAGIC > shown verbatim** for reference.

# COMMAND ----------

# Helper: run SQL with friendly error reporting so a missing prerequisite doesn't abort the demo.
def try_sql(label, sql):
    try:
        spark.sql(sql)
        print(f"[OK]   {label}")
        return True
    except Exception as e:
        msg = str(e).splitlines()[0][:200]
        print(f"[SKIP] {label} -- {msg}")
        return False

# COMMAND ----------

# MAGIC %md
# MAGIC ## Step 2.1 — Concept introduction: one tag, one policy, one masked column
# MAGIC
# MAGIC We'll start as small as possible. Before ABAC, masking `ssn` on the `customers` table required
# MAGIC writing a UDF *and* binding it to that specific column on that specific table. ABAC inverts the
# MAGIC flow:
# MAGIC
# MAGIC 1. **Define a mask function** — pure SQL, takes a value, returns the masked value.
# MAGIC 2. **Tag the column** — attach `data_classification = pii` to `customers.ssn`.
# MAGIC 3. **Write an ABAC policy** — at the schema level, "for any column tagged `pii`, apply this mask".
# MAGIC
# MAGIC The policy has zero hard-coded table or column names. That's the whole idea.
# MAGIC
# MAGIC > **Why this matters:** at a regional bank with 800+ tables containing customer identifiers,
# MAGIC > the manual approach produces 800+ `ALTER TABLE ... SET MASK` statements that drift over time.
# MAGIC > One ABAC policy replaces all of them and stays correct as new tables land.

# COMMAND ----------

# 1. Mask function — returns 'XXX-XX-' + last 4 to non-compliance users
spark.sql(f"""
CREATE OR REPLACE FUNCTION {catalog}.{schema}.mask_ssn(ssn STRING)
RETURNS STRING
RETURN CASE
  WHEN is_account_group_member('compliance_officers') THEN ssn
  WHEN ssn IS NULL THEN NULL
  ELSE 'XXX-XX-' || RIGHT(ssn, 4)
END
""")
print("[OK]   Created mask_ssn UDF")

# 2. Tag the SSN column with the governed tag pattern: tag_key='pii', tag_value='ssn'
try_sql(
    "Tagged customers.ssn pii=ssn",
    f"ALTER TABLE {catalog}.{schema}.customers ALTER COLUMN ssn SET TAGS ('pii' = 'ssn')",
)

# 3. ABAC policy — applies to ANY column in this schema with tag pii=ssn
try_sql(
    "Created policy mask_pii_ssn",
    f"""
    CREATE OR REPLACE POLICY mask_pii_ssn
    ON SCHEMA {catalog}.{schema}
    COMMENT 'Mask SSN-shaped PII columns for non-compliance users'
    COLUMN MASK {catalog}.{schema}.mask_ssn
    TO `account users`
    FOR TABLES
    MATCH COLUMNS has_tag_value('pii', 'ssn') AS ssn
    ON COLUMN ssn
    """,
)

display(spark.sql(f"SELECT customer_id, full_name, ssn FROM {catalog}.{schema}.customers LIMIT 5"))

# COMMAND ----------

# MAGIC %md
# MAGIC ## Step 2.2 — Tag-driven masking across every PII column
# MAGIC
# MAGIC Real PII isn't just SSN. The `customers` table also holds `email` and `phone`. With ABAC we
# MAGIC don't write three more policies — we **add type-specific mask functions** and reuse the same
# MAGIC `data_classification = pii` tag, with `MATCH COLUMNS` predicates that route each column to the
# MAGIC correct masker.
# MAGIC
# MAGIC > **Tip:** keep mask functions narrow and type-matched. A `mask_string(STRING)` mask that
# MAGIC > returns `'***'` is fine for emails but useless for `account_balance` — that's why ABAC
# MAGIC > policies match columns *by tag* and route to the right function via `AS` aliases.

# COMMAND ----------

# Email mask — keep domain, redact local part
spark.sql(f"""
CREATE OR REPLACE FUNCTION {catalog}.{schema}.mask_email(email STRING)
RETURNS STRING
RETURN CASE
  WHEN is_account_group_member('compliance_officers') THEN email
  WHEN email IS NULL OR INSTR(email, '@') = 0 THEN email
  ELSE '***@' || SUBSTRING(email, INSTR(email, '@') + 1)
END
""")
print("[OK]   Created mask_email UDF")

# Phone mask — keep last 4
spark.sql(f"""
CREATE OR REPLACE FUNCTION {catalog}.{schema}.mask_phone(phone STRING)
RETURNS STRING
RETURN CASE
  WHEN is_account_group_member('compliance_officers') THEN phone
  WHEN phone IS NULL THEN NULL
  ELSE '***-***-' || RIGHT(phone, 4)
END
""")
print("[OK]   Created mask_phone UDF")

# Tag the additional PII columns with distinct tag VALUES so each policy
# matches exactly one column shape (avoids the "multiple masks per column" error).
try_sql(
    "Tagged customers.email pii=email",
    f"ALTER TABLE {catalog}.{schema}.customers ALTER COLUMN email SET TAGS ('pii' = 'email')",
)
try_sql(
    "Tagged customers.phone pii=phone",
    f"ALTER TABLE {catalog}.{schema}.customers ALTER COLUMN phone SET TAGS ('pii' = 'phone')",
)

# Email-shape policy — matches columns tagged pii=email
try_sql(
    "Created policy mask_pii_email",
    f"""
    CREATE OR REPLACE POLICY mask_pii_email
    ON SCHEMA {catalog}.{schema}
    COMMENT 'Mask columns tagged pii=email'
    COLUMN MASK {catalog}.{schema}.mask_email
    TO `account users`
    FOR TABLES
    MATCH COLUMNS has_tag_value('pii', 'email') AS email_col
    ON COLUMN email_col
    """,
)

# Phone-shape policy — matches columns tagged pii=phone
try_sql(
    "Created policy mask_pii_phone",
    f"""
    CREATE OR REPLACE POLICY mask_pii_phone
    ON SCHEMA {catalog}.{schema}
    COMMENT 'Mask columns tagged pii=phone'
    COLUMN MASK {catalog}.{schema}.mask_phone
    TO `account users`
    FOR TABLES
    MATCH COLUMNS has_tag_value('pii', 'phone') AS phone_col
    ON COLUMN phone_col
    """,
)

display(spark.sql(f"""
  SELECT customer_id, full_name, ssn, email, phone
  FROM {catalog}.{schema}.customers
  LIMIT 5
"""))

# COMMAND ----------

# MAGIC %md
# MAGIC ## Step 2.3 — Multi-table application: one tag assignment, instant coverage
# MAGIC
# MAGIC The `transactions` table has an `account_number` column (a financial identifier) we never
# MAGIC touched. The moment we tag it `data_classification = pii`, the existing schema-level policy
# MAGIC begins to enforce on it — **no DDL change to the policy, no per-table grant, no rebind step.**
# MAGIC
# MAGIC The same applies to `transactions_archive`, which we deliberately created without policies in
# MAGIC step 1.3.
# MAGIC
# MAGIC | Action | Pre-ABAC effort | ABAC effort |
# MAGIC |---|---|---|
# MAGIC | New table with PII column lands | Write `ALTER TABLE` mask | Tag the column |
# MAGIC | Mask logic improves | Update N tables | Update one function |
# MAGIC | New compliance group added | Re-grant on N tables | Edit one policy |
# MAGIC
# MAGIC > **Why this matters:** in a bank, new tables show up every week from new lines of business,
# MAGIC > acquired companies, or new vendor feeds. Tag-driven enforcement means governance keeps up
# MAGIC > with data growth without governance team headcount growth.

# COMMAND ----------

# Account-number mask UDF — keeps last 4 digits, redacts the rest
spark.sql(f"""
CREATE OR REPLACE FUNCTION {catalog}.{schema}.mask_account(acct STRING)
RETURNS STRING
RETURN CASE
  WHEN is_account_group_member('compliance_officers') THEN acct
  WHEN acct IS NULL THEN NULL
  ELSE 'ACCT-XXXXXX' || RIGHT(acct, 4)
END
""")
print("[OK]   Created mask_account UDF")

# One policy at the schema level — covers EVERY current and future table whose
# account_number column carries the pii=account tag.
try_sql(
    "Created policy mask_pii_account",
    f"""
    CREATE OR REPLACE POLICY mask_pii_account
    ON SCHEMA {catalog}.{schema}
    COMMENT 'Mask columns tagged pii=account'
    COLUMN MASK {catalog}.{schema}.mask_account
    TO `account users`
    FOR TABLES
    MATCH COLUMNS has_tag_value('pii', 'account') AS acct_col
    ON COLUMN acct_col
    """,
)

# Now tag the account_number columns on two different tables.
# The policy above auto-applies to both — no per-table edits required.
try_sql(
    "Tagged transactions.account_number pii=account",
    f"ALTER TABLE {catalog}.{schema}.transactions ALTER COLUMN account_number SET TAGS ('pii' = 'account')",
)
try_sql(
    "Tagged transactions_archive.account_number pii=account (inheritance demo)",
    f"ALTER TABLE {catalog}.{schema}.transactions_archive ALTER COLUMN account_number SET TAGS ('pii' = 'account')",
)

display(spark.sql(f"""
  SELECT 'transactions' AS source_table,
         CAST(txn_id AS STRING) AS id,
         account_number
  FROM {catalog}.{schema}.transactions LIMIT 3
"""))

display(spark.sql(f"""
  SELECT 'transactions_archive' AS source_table,
         CAST(txn_id AS STRING) AS id,
         account_number
  FROM {catalog}.{schema}.transactions_archive LIMIT 3
"""))

# COMMAND ----------

# MAGIC %md
# MAGIC ## Step 2.4 — Advanced pattern: tag-driven row filtering for restricted geographies
# MAGIC
# MAGIC Column masks hide *fields*. **Row filters** hide *rows*. ABAC handles both with the same
# MAGIC tag-driven model — only the policy clause changes from `COLUMN MASK` to `ROW FILTER`.
# MAGIC
# MAGIC The scenario: this bank's **APAC-region records** have tighter residency rules. Only members
# MAGIC of the `apac_analysts` account group should see those rows. We:
# MAGIC
# MAGIC 1. Tag the *table* with `data_residency = restricted_apac`.
# MAGIC 2. Tag the *region column* on each table so `MATCH COLUMNS` can reach it.
# MAGIC 3. Define a row filter UDF that returns `TRUE` only if the user is in `apac_analysts`
# MAGIC    *or* the row's region is not APAC.
# MAGIC 4. Write one ABAC policy that targets every table tagged `data_residency = restricted_apac`,
# MAGIC    binding the column tagged `geo_region` as the function argument.
# MAGIC
# MAGIC The filter is evaluated **at query time** against `current_user()` and group membership —
# MAGIC no precomputed views.

# COMMAND ----------

# Row filter function: keep the row if user is APAC-cleared, or if the row isn't APAC.
spark.sql(f"""
CREATE OR REPLACE FUNCTION {catalog}.{schema}.filter_apac_residency(region STRING)
RETURNS BOOLEAN
DETERMINISTIC
RETURN
  is_account_group_member('apac_analysts')
  OR region IS NULL
  OR upper(region) <> 'APAC'
""")
print("[OK]   Created filter_apac_residency UDF")

# Tag the tables (table-level governance attribute)
for t in ["customers", "transactions", "account_balances"]:
    try_sql(
        f"Tagged {t} = restricted_apac",
        f"ALTER TABLE {catalog}.{schema}.{t} SET TAGS ('data_residency' = 'restricted_apac')",
    )

# Tag the column the row filter consumes
for t in ["customers", "transactions", "account_balances"]:
    try_sql(
        f"Tagged {t}.region = geo_region",
        f"ALTER TABLE {catalog}.{schema}.{t} ALTER COLUMN region SET TAGS ('geo_region' = 'true')",
    )

# ABAC row filter policy — one rule, applies to every table with the residency tag
try_sql(
    "Created policy filter_apac_residency",
    f"""
    CREATE OR REPLACE POLICY filter_apac_residency
    ON SCHEMA {catalog}.{schema}
    COMMENT 'APAC residency: non-apac_analysts see only non-APAC rows'
    ROW FILTER {catalog}.{schema}.filter_apac_residency
    TO `account users`
    FOR TABLES
    WHEN has_tag_value('data_residency', 'restricted_apac')
    MATCH COLUMNS has_tag('geo_region') AS rgn
    USING COLUMNS (rgn)
    """,
)

# Counts after policy — non-APAC rows should be visible to a non-apac_analyst caller
display(spark.sql(f"""
  SELECT region, COUNT(*) AS visible_rows
  FROM {catalog}.{schema}.customers
  GROUP BY region
  ORDER BY region
"""))

# COMMAND ----------

# MAGIC %md
# MAGIC ## Step 2.5 — Edge cases: NULLs and stacked policies
# MAGIC
# MAGIC Three things bite teams when they roll ABAC out for the first time:
# MAGIC
# MAGIC 1. **NULL handling.** A row with `region IS NULL` will be filtered *out* if your function
# MAGIC    returns `NULL` (treated as false). Always cover NULLs explicitly — we did this in
# MAGIC    `filter_apac_residency` with `region IS NULL`.
# MAGIC 2. **Mask + filter on the same table.** ABAC lets you stack a row filter on a table *and*
# MAGIC    a column mask on a column in that table. The filter runs first (decides which rows you
# MAGIC    see), then the mask transforms the surviving rows.
# MAGIC 3. **`is_account_group_member` semantics.** Returns `NULL` (not `FALSE`) if a user is in no
# MAGIC    such group. Wrap in `COALESCE(..., FALSE)` if you ever combine it with `AND`.
# MAGIC
# MAGIC We'll demonstrate (1) and (2) below by adding a `confidential` mask on `account_balances.balance`
# MAGIC — stacked on top of the existing residency row filter.

# COMMAND ----------

# Confidential numeric mask — only finance group sees raw values, otherwise NULL
spark.sql(f"""
CREATE OR REPLACE FUNCTION {catalog}.{schema}.mask_confidential_decimal(val DOUBLE)
RETURNS DOUBLE
RETURN CASE
  WHEN is_account_group_member('finance_team') THEN val
  ELSE NULL
END
""")
print("[OK]   Created mask_confidential_decimal UDF")

# Tag the confidential financial field
try_sql(
    "Tagged account_balances.balance = confidential",
    f"ALTER TABLE {catalog}.{schema}.account_balances ALTER COLUMN balance SET TAGS ('data_classification' = 'confidential')",
)

# Schema-wide confidential mask — distinct from the pii policy chain
try_sql(
    "Created policy mask_confidential_amounts",
    f"""
    CREATE OR REPLACE POLICY mask_confidential_amounts
    ON SCHEMA {catalog}.{schema}
    COMMENT 'Hide confidential numeric fields from non-finance users'
    COLUMN MASK {catalog}.{schema}.mask_confidential_decimal
    TO `account users`
    FOR TABLES
    MATCH COLUMNS has_tag_value('data_classification', 'confidential') AS val
    ON COLUMN val
    """,
)

# Stacked enforcement: row filter (region) + column mask (balance)
display(spark.sql(f"""
  SELECT account_id, region, currency, balance
  FROM {catalog}.{schema}.account_balances
  LIMIT 5
"""))

# COMMAND ----------

# MAGIC %md
# MAGIC ## Step 2.6 — Identity-aware masking: self-service + break-glass
# MAGIC
# MAGIC ABAC composes naturally with the rest of Unity Catalog. In this step we combine:
# MAGIC
# MAGIC - **System-managed tag tables** (`system.information_schema.column_tags`) for visibility
# MAGIC - **Custom tags** (`data_classification`, `data_residency`)
# MAGIC - **Account groups** (`compliance_officers`, `apac_analysts`, `finance_team`)
# MAGIC - **Identity functions** (`current_user()`, `is_account_group_member()`)
# MAGIC
# MAGIC Together these implement a **break-glass** pattern: a compliance officer investigating a
# MAGIC suspicious activity report (SAR) gets full PII *only* when they're acting as a member of
# MAGIC `compliance_officers`. The same identity, queried outside that role context, sees masked
# MAGIC data. The policy is one statement; the enforcement decision is per-query.
# MAGIC
# MAGIC > **Best practice:** *never* hard-code user emails in mask/filter functions. Use group
# MAGIC > membership. Group membership is auditable in `system.access.audit` and revocable
# MAGIC > centrally; embedded emails are not.

# COMMAND ----------

# Identity-aware mask: full PII to compliance OR to the customer themselves
spark.sql(f"""
CREATE OR REPLACE FUNCTION {catalog}.{schema}.mask_ssn_self_or_compliance(ssn STRING, customer_email STRING)
RETURNS STRING
RETURN CASE
  WHEN is_account_group_member('compliance_officers') THEN ssn
  WHEN current_user() = customer_email THEN ssn
  WHEN ssn IS NULL THEN NULL
  ELSE 'XXX-XX-' || RIGHT(ssn, 4)
END
""")
print("[OK]   Created mask_ssn_self_or_compliance UDF")

current_user_value = spark.sql("SELECT current_user() AS u").collect()[0]["u"]
print(f"current_user() = {current_user_value}")

# COMMAND ----------

# MAGIC %md
# MAGIC ## Step 2.7 — Operational query: the compliance officer's daily audit
# MAGIC
# MAGIC On day 2, the question stops being "*can* we mask PII" and becomes "**which** columns
# MAGIC across **which** tables are tagged with **what**, and **which** policies enforce on them?"
# MAGIC ABAC was designed for this question. The answer lives entirely in Unity Catalog system tables.
# MAGIC
# MAGIC We'll build queries that produce the **PII coverage report** an auditor would actually
# MAGIC paste into a SOX or GDPR control workpaper:
# MAGIC
# MAGIC | View | Joins on |
# MAGIC |---|---|
# MAGIC | `system.information_schema.column_tags` | one row per tagged column |
# MAGIC | `system.information_schema.table_tags` | one row per tagged table |
# MAGIC | `system.information_schema.columns` | column data types |

# COMMAND ----------

# 7a. Inventory of every column tag in the schema — what's classified, where
try:
    display(spark.sql(f"""
      SELECT
        catalog_name, schema_name, table_name, column_name,
        tag_name, tag_value
      FROM system.information_schema.column_tags
      WHERE catalog_name = '{catalog}' AND schema_name = '{schema}'
      ORDER BY table_name, column_name, tag_name
    """))
except Exception as e:
    print(f"[SKIP] column_tags query -- {str(e).splitlines()[0][:200]}")

# 7b. Per-table tags (residency / sensitivity)
try:
    display(spark.sql(f"""
      SELECT
        catalog_name, schema_name, table_name, tag_name, tag_value
      FROM system.information_schema.table_tags
      WHERE catalog_name = '{catalog}' AND schema_name = '{schema}'
      ORDER BY table_name
    """))
except Exception as e:
    print(f"[SKIP] table_tags query -- {str(e).splitlines()[0][:200]}")

# 7c. The control workpaper — PII columns + their data types + the source table
try:
    display(spark.sql(f"""
      SELECT
        ct.table_name,
        ct.column_name,
        c.data_type,
        ct.tag_value AS classification,
        'mask_pii_*' AS enforced_by_policy_family
      FROM system.information_schema.column_tags ct
      JOIN system.information_schema.columns c
        ON c.table_catalog = ct.catalog_name
       AND c.table_schema  = ct.schema_name
       AND c.table_name    = ct.table_name
       AND c.column_name   = ct.column_name
      WHERE ct.catalog_name = '{catalog}'
        AND ct.schema_name  = '{schema}'
        AND ct.tag_name     IN ('pii', 'data_classification')
      ORDER BY ct.table_name, ct.column_name
    """))
except Exception as e:
    print(f"[SKIP] control workpaper query -- {str(e).splitlines()[0][:200]}")

# 7d. SHOW POLICIES — the canonical way to inspect ABAC policies on a securable
try:
    display(spark.sql(f"SHOW POLICIES ON SCHEMA {catalog}.{schema}"))
except Exception as e:
    print(f"[SKIP] SHOW POLICIES -- {str(e).splitlines()[0][:200]}")

# COMMAND ----------

# MAGIC %md
# MAGIC ## Step 2.8 — Summary dashboard: governance posture in one view
# MAGIC
# MAGIC Tying everything together: the artifact that goes on the data governance team's wall is the
# MAGIC **single-row-per-table summary** of how much of the schema is covered by ABAC. For each
# MAGIC table, we report:
# MAGIC
# MAGIC - Total columns vs. PII-classified columns
# MAGIC - Whether the table is residency-restricted
# MAGIC - The row count visible to the *current* caller (after row filters)
# MAGIC - A simple coverage score (`pii_columns / total_columns`) for the dashboard
# MAGIC
# MAGIC Combined with `system.access.audit`, this is enough for an FSI compliance program to
# MAGIC demonstrate continuous control monitoring rather than annual point-in-time review.
# MAGIC
# MAGIC > **What good looks like:** every table containing PII has at least one column tagged
# MAGIC > `data_classification = pii`, every table containing APAC data has `data_residency`, and
# MAGIC > the row count visible to a non-privileged user is strictly less than the row count
# MAGIC > visible to a privileged user.

# COMMAND ----------

import pyspark.sql.functions as F

table_list = [
    r["tableName"]
    for r in spark.sql(f"SHOW TABLES IN {catalog}.{schema}").collect()
    if not r["tableName"].startswith("_")
]

rows = []
for t in table_list:
    full = f"{catalog}.{schema}.{t}"

    try:
        total_cols = spark.sql(f"""
          SELECT COUNT(*) AS n FROM system.information_schema.columns
          WHERE table_catalog = '{catalog}' AND table_schema = '{schema}' AND table_name = '{t}'
        """).collect()[0]["n"]
    except Exception:
        total_cols = len(spark.table(full).columns)

    try:
        pii_cols = spark.sql(f"""
          SELECT COUNT(*) AS n FROM system.information_schema.column_tags
          WHERE catalog_name = '{catalog}' AND schema_name = '{schema}'
            AND table_name = '{t}' AND tag_name = 'pii'
        """).collect()[0]["n"]
    except Exception:
        pii_cols = 0

    try:
        has_residency = spark.sql(f"""
          SELECT COUNT(*) AS n FROM system.information_schema.table_tags
          WHERE catalog_name = '{catalog}' AND schema_name = '{schema}'
            AND table_name = '{t}' AND tag_name = 'data_residency'
        """).collect()[0]["n"] > 0
    except Exception:
        has_residency = False

    visible_rows = spark.sql(f"SELECT COUNT(*) AS n FROM {full}").collect()[0]["n"]

    rows.append({
        "table_name": t,
        "total_columns": int(total_cols),
        "pii_columns": int(pii_cols),
        "residency_restricted": bool(has_residency),
        "rows_visible_to_caller": int(visible_rows),
    })

summary_df = (
    spark.createDataFrame(rows)
    .withColumn(
        "pii_coverage_pct",
        F.round(100.0 * F.col("pii_columns") / F.greatest(F.col("total_columns"), F.lit(1)), 1),
    )
    .orderBy("table_name")
)

print("Single-pane governance summary across the schema:")
display(summary_df)

# COMMAND ----------

# MAGIC %md
# MAGIC ---
# MAGIC ## Summary & Key Takeaways
# MAGIC
# MAGIC | What We Did | Why It Matters |
# MAGIC |---|---|
# MAGIC | Generated 6 FSI tables with realistic PII, transactions, loans, and audit data | Mirrors the *policy sprawl* problem at any regulated data platform |
# MAGIC | Built one schema-level **column mask** policy keyed on `data_classification = pii` | A single rule replaces N hand-written `ALTER TABLE ... SET MASK` statements |
# MAGIC | Added type-specific UDFs for SSN, email, phone, and confidential numerics | One tag, multiple maskers — routed via `MATCH COLUMNS` |
# MAGIC | Demonstrated **tag inheritance** by tagging brand-new tables | The existing policy auto-applies — no policy edit needed |
# MAGIC | Built a **row filter** policy for APAC residency using table tags + column tags | Same tag-driven model for row-level security |
# MAGIC | **Stacked** a row filter and a column mask on the same table | The filter runs first; the mask transforms the surviving rows |
# MAGIC | Implemented an **identity-aware** mask using `current_user()` + group membership | Self-service + break-glass with one UDF |
# MAGIC | Inspected enforcement via `system.information_schema.column_tags` & `SHOW POLICIES` | Continuous control monitoring instead of annual review |
# MAGIC | Produced a one-row-per-table **governance posture dashboard** | The artifact for SOX / GDPR control workpapers |
# MAGIC
# MAGIC ### Production Checklist
# MAGIC
# MAGIC > Before deploying ABAC in production, ensure:
# MAGIC > 1. **Governed tags** are registered at the **account level** (not workspace) — ungoverned tags do not work with ABAC.
# MAGIC > 2. All consumer compute is **DBR 16.4+ or serverless**. Older runtimes cannot read ABAC-secured tables; use `EXCEPT` carve-outs for legacy jobs during migration.
# MAGIC > 3. UDFs are **`DETERMINISTIC`** where possible to enable pushdown and caching.
# MAGIC > 4. Mask UDFs return the **same concrete type** in every `CASE` branch — avoid implicit cast surprises.
# MAGIC > 5. Cover **NULLs explicitly** in row filter UDFs (`region IS NULL OR ...`) — `NULL` is treated as `FALSE` and silently drops rows.
# MAGIC > 6. Time travel, cloning, and Vector Search **don't propagate** through ABAC — plan migrations accordingly.
# MAGIC > 7. Keep **one effective row filter and one column mask per (user, table)** — overlapping policies cause query denial, not a silent merge.
# MAGIC
# MAGIC ### Further Reading
# MAGIC
# MAGIC - [Official Documentation: ABAC for Row Filters & Column Masks](https://docs.databricks.com/aws/en/data-governance/unity-catalog/abac/)
# MAGIC - [Unity Catalog Best Practices](https://docs.databricks.com/en/data-governance/unity-catalog/best-practices.html)
# MAGIC - [Governed Tags Overview](https://docs.databricks.com/aws/en/data-governance/unity-catalog/tags)

# COMMAND ----------

# MAGIC %md
# MAGIC ## Cleanup
# MAGIC
# MAGIC Uncomment the cell below to drop all policies, functions, and tables created by this demo.

# COMMAND ----------

# Uncomment to clean up
# for p in ["mask_pii_ssn", "mask_pii_email", "mask_pii_phone", "mask_pii_account", "filter_apac_residency", "mask_confidential_amounts"]:
#     try:
#         spark.sql(f"DROP POLICY IF EXISTS {p} ON SCHEMA {catalog}.{schema}")
#     except Exception:
#         pass
# spark.sql(f"DROP SCHEMA IF EXISTS {catalog}.{schema} CASCADE")
# print(f"Cleaned up {catalog}.{schema}")

# COMMAND ----------

print("DEMO_COMPLETE")
