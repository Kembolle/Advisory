# Security Advisory — Unauthenticated SQL Injection in xell_project (classified-ads PHP application)

**Internal ID:** RS-ADV-2026-032
**CVE:** pending (not assigned)
**Status:** draft for disclosure

---

## 1. Executive summary

The AJAX endpoint `get_cat.php` builds a SQL query by concatenating the request parameter `id` directly into a numeric `WHERE` clause, with no quoting, casting, escaping, or prepared statement, and with no authentication required to reach it. A remote, unauthenticated attacker can inject arbitrary SQL through `id` and, because the query result is echoed back into the response, read arbitrary database contents via a UNION-based payload. The same unneutralized pattern is present in the sibling endpoints `getlist.php` and `getlist2.php`.

---

## 2. Affected products

- **Product:** xell_project (classified-ads web application) (`Joezzy/xell_project`)
- **Analyzed version:** `master` @ commit `51af871` (repository published 2019; **no tagged releases**)
- **Component:** `get_cat.php` (category→subcategory AJAX lookup); same class in `getlist.php` and `getlist2.php`
- **Endpoint:** `GET/POST /get_cat.php` — parameter `id` (`$_REQUEST['id']`); likewise `getlist.php` (`id`) and `getlist2.php` (`id`)
- **Access vector:** Network; **unauthenticated**, no user interaction — https://github.com/Joezzy/xell_project

**Unaffected products/versions:** not assessed. The analysis was limited to the version above.
Distinct from other similarly categorised "classified ads" products with SQL-injection CVEs (e.g. Opensource Classified Ads Script — CVE-2017-17623 via `advance_result.php` `keyword`; PHP Classifieds Ads — CVE-2010-4911 via `classi/detail.php` `sid`; xClassified — CVE-2014-4741 via `ads.php` `catid`). Those are different codebases, files and parameters; this advisory concerns the `Joezzy/xell_project` repository, the file `get_cat.php`, and the parameter `id`.

---

## 3. Vulnerability description

`get_cat.php` reads `id` from the request and concatenates it into a numeric `WHERE cat_id=` clause, then echoes the rows back to the client:

```php
// get_cat.php
include("./inc/config.php");                 // provides $con (mysqli)

// Sink: $_REQUEST['id'] concatenated raw into a NUMERIC context (no quotes, no cast, no escape)
$sql = "SELECT sub_category FROM item_sub_cats WHERE cat_id=" . $_REQUEST['id'];
$result = mysqli_query($con,$sql);

while ($row = mysqli_fetch_array($result)){
    echo '<option >'.$row['sub_category'].'</option>';   // result reflected into the response
}
```

- **Source:** `$_REQUEST['id']`, fully attacker-controlled (query string or POST body).
- **Sink:** `mysqli_query()` over a string-concatenated query. Because `id` sits in a numeric position with no surrounding quotes, injection needs no quote-breakout — appending ` UNION SELECT ... ` is sufficient.
- **Missing controls:** no prepared statement / bound parameter, no `(int)` cast, no `mysqli_real_escape_string`, and no authentication/authorization gate on the endpoint. The selected column is reflected into the response, enabling UNION-based read.

**Required conditions:** the application deployed and reachable. No credentials, no privileges, no user interaction. (`getlist.php` and `getlist2.php` carry the identical flaw against the `colleges` and `lgas` tables; those two files use the legacy `mysql_*` extension, so they execute on a PHP 5.x / 7.0 runtime, whereas `get_cat.php` uses `mysqli` and runs on current PHP.)

---

## 4. Impact (C/I/A)

- **Confidentiality (High):** UNION-based injection with reflected output allows reading arbitrary tables, including the `members` user table (credentials/PII).
- **Integrity (High):** disclosed credentials enable account/administrative takeover of the application; integrity is reached through that access.
- **Availability (High):** the same takeover permits destructive changes (ad/user/record deletion) through the application.

The query runs through `mysqli_query()`, which does not execute stacked statements, so this specific sink is read-oriented; integrity/availability are reached through credentials disclosed by the read primitive.

---

## 5. Classification

- **CWE:** CWE-89 — Improper Neutralization of Special Elements used in an SQL Command ('SQL Injection'); additional: CWE-862 — Missing Authorization (unauthenticated endpoint)
- **CAPEC:** CAPEC-66 — SQL Injection
- **CVSS v3.1 (base):** **9.8 (Critical)**
  `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H`
  - *Scoring note:* unauthenticated (PR:N), remote (AV:N), no interaction (UI:N). C is High via direct UNION read; I/A High via credentials disclosed from the `members` table enabling full application takeover. A reviewer scoring only the direct read primitive would still reach at least 9.1 (`A:N`). CVSS reflects the defect, not the project's install base — see §14.

---

## 6. Exploitation scenario

An attacker requests `get_cat.php?id=0 UNION SELECT <column> FROM members-- -`. The endpoint, reachable without any session, builds `SELECT sub_category FROM item_sub_cats WHERE cat_id=0 UNION SELECT <column> FROM members-- -`, executes it, and echoes the UNION-selected value inside an `<option>` element in the response. By iterating columns/rows the attacker reads the full `members` table (usernames, passwords, contact data) and then signs in or administers the site. No login, token, or user interaction is involved at any step.

---

## 7. Technical evidence

- **Affected component:** `get_cat.php` (whole file, ~10 lines) — the `$_REQUEST['id']` source read and the `mysqli_query($con,$sql)` sink; `getlist.php` and `getlist2.php` replicate the pattern.
- **Data flow:**
  - *Source:* `$_REQUEST['id']`.
  - *Missing sanitization:* no cast, no escape, no prepared statement.
  - *Sink:* `mysqli_query($con, "SELECT sub_category FROM item_sub_cats WHERE cat_id=" . $_REQUEST['id'])`, result echoed to the response.

**7.1. Confirmed by source review**
- `get_cat.php` concatenates `$_REQUEST['id']` into a numeric `WHERE cat_id=` with no neutralization, and the endpoint contains no authentication check.
- The selected column is written straight into the HTTP response (`echo '<option >'.$row['sub_category']`), so a UNION payload's output is reflected — a read primitive, not merely blind.
- `getlist.php` (`WHERE category=` . `$_REQUEST['id']`) and `getlist2.php` (`WHERE lga_id=` . `$_REQUEST['id']`) share the identical flaw (legacy `mysql_*` runtime).
- **Ruled out for this advisory:** `detail.php` applies `mysqli_real_escape_string` + `ctype_alnum()` to its `u` parameter, so it is not the injection vector; the headline is the unescaped numeric endpoints.

**7.2. Dynamic validation (benign, pending per-run)**
Not performed for this draft. A benign lab confirmation would stand up the app on a local PHP+MySQL instance seeded with non-sensitive test rows, then request `get_cat.php?id=1` (normal) versus `get_cat.php?id=1 AND 1=2 UNION SELECT 'SQLI-MARKER'-- -` and observe the literal `SQLI-MARKER` reflected in the `<option>` output — demonstrating injection and reflected read without touching real data.

---

## 8. Proof of concept (PoC)

In an authorized lab only:

1. Deploy `Joezzy/xell_project` locally (PHP + MySQL, schema from `mammy.sql`) with benign test data.
2. Baseline request: `GET /get_cat.php?id=1` returns the normal subcategory options.
3. Injection (benign marker, no real data):
   ```http
   GET /get_cat.php?id=1%20AND%201=2%20UNION%20SELECT%20'SQLI-MARKER'--%20- HTTP/1.1
   Host: localhost
   ```
4. **Verification:** the response contains `<option >SQLI-MARKER</option>`, proving attacker-controlled SQL is executed and its output reflected. No real table is read in the PoC.

**PoC limitations:** lab only; benign printable marker only; no extraction of real data, no third-party systems, no live payloads.

---

## 9. Reproduction steps

1. Deploy the application at commit `51af871` on PHP + MySQL (database `mammy`).
2. Send `get_cat.php?id=<payload>` (no session).
3. Observe the injected SQL result reflected in the `<option>` output.
4. Confirm the missing control: the query is a concatenated string in a numeric context with no cast/escape/prepared statement, and the endpoint has no auth check.

---

## 10. Mitigation

- Use a prepared statement with a bound integer parameter: `mysqli_prepare($con, "SELECT sub_category FROM item_sub_cats WHERE cat_id = ?")` + `mysqli_stmt_bind_param($stmt, "i", $id)`.
- As defence in depth, cast at the boundary: `$id = (int) ($_REQUEST['id'] ?? 0);`.
- Apply the same fix to `getlist.php` and `getlist2.php`, and migrate them off the removed `mysql_*` extension.
- Encode reflected output with `htmlspecialchars()` before echoing into HTML.

---

## 11. Fix

```php
// get_cat.php (corrected)
include("./inc/config.php");

$id = isset($_REQUEST['id']) ? (int) $_REQUEST['id'] : 0;

$stmt = mysqli_prepare($con, "SELECT sub_category FROM item_sub_cats WHERE cat_id = ?");
mysqli_stmt_bind_param($stmt, "i", $id);
mysqli_stmt_execute($stmt);
$res = mysqli_stmt_get_result($stmt);

while ($row = mysqli_fetch_assoc($res)) {
    echo '<option>' . htmlspecialchars($row['sub_category'], ENT_QUOTES, 'UTF-8') . '</option>';
}
mysqli_stmt_close($stmt);
```

---

## 12. Detection and indicators

- Web/access logs showing `get_cat.php`, `getlist.php` or `getlist2.php` requests whose `id` value contains SQL metacharacters (`UNION`, `SELECT`, `--`, `/*`, `SLEEP(`, `information_schema`).
- Non-numeric `id` values on endpoints that should only ever receive integers.
- MySQL general/slow-query log showing `WHERE cat_id=` / `category=` / `lga_id=` clauses with injected `UNION`/boolean fragments.

---

## 13. Disclosure timeline

| Date | Event |
|------|-------|
| 2026-12-26 | Source identification, static analysis, CVE-absence check |
| 2026-12-26 | Unauthenticated SQL injection confirmed by source review |
| 2026-12-26 | Advisory drafting |
| _pending_ | Vendor contact |
| _pending_ | Vendor confirmation |
| _pending_ | Fix availability |
| _pending_ | Public disclosure |

---

## 14. Vendor communication

- **Vendor:** Joezzy (project author)
- **Intended channel:** public GitHub issue on the project repository (no `security.txt` / `SECURITY.md` present).
- **Status:** pending opening.

> Footprint note: small, unmaintained personal/learning project (~1 star, last updated 2019, GitHub-only, no releases, no security policy). Reported as an original, previously undocumented finding. Secondary observations (hardcoded default database credentials in the standalone endpoint files, CWE-798; use of the removed `mysql_*` extension in `getlist.php`/`getlist2.php`) are noted here but are out of scope for this advisory.

---

## 15. Credits

The vulnerability was identified and reported by:

- **Researcher:** Kembolle Amilkar
- **Contact:** contato@kembolle.com.br
- **Profile:** https://github.com/Kembolle

---

## 16. References

- CWE-89: https://cwe.mitre.org/data/definitions/89.html
- CWE-862: https://cwe.mitre.org/data/definitions/862.html
- CAPEC-66: https://capec.mitre.org/data/definitions/66.html
- CVSS v3.1 calculator: https://www.first.org/cvss/calculator/3.1
- PHP prepared statements (mysqli): https://www.php.net/manual/en/mysqli.quickstart.prepared-statements.php
- Project: https://github.com/Joezzy/xell_project

---

## 17. Revision history

| Version | Date | Change |
|---------|------|--------|
| 1.0 | 2026-12-26 | Initial version (static analysis; unauthenticated SQL injection in `get_cat.php`, with `getlist.php`/`getlist2.php` as additional endpoints) |

---

## 18. Legal notice

This advisory is for **educational and defensive** purposes. Any testing must be performed only in
an authorized, controlled lab environment against hosts the tester owns. It must not be used to
access systems or third-party data without explicit authorization.

---

## 19. Contact

- **Researcher:** Kembolle Amilkar / kembolle.com.br
