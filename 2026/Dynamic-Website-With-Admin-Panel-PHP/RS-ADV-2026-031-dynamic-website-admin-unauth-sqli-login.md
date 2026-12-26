# Security Advisory — Unauthenticated SQL Injection (Authentication Bypass) in Dynamic Website With Admin Panel (PHP)

**Internal ID:** RS-ADV-2026-031
**CVE:** pending (not assigned)
**Status:** draft for disclosure

---

## 1. Executive summary

The administrative login handler `login_post.php` builds its authentication query by concatenating the raw `email` POST parameter directly into a SQL string, with no escaping, parameterization, or input validation. An unauthenticated, remote attacker can inject SQL to bypass authentication and obtain an administrative session, and can use the same injectable parameter as a boolean/blind oracle to read arbitrary database contents. The missing control is the complete absence of prepared statements / input neutralization on a pre-authentication, network-reachable endpoint.

---

## 2. Affected products

- **Product:** Dynamic Website With Admin Panel (PHP) (`rahat-hossain/Dynamic-Website-With-Admin-Panel-PHP-`)
- **Analyzed version:** `master` @ commit `7bdf996` (repository published 2019; **no tagged releases**)
- **Component:** `login_post.php` — admin login POST handler (reached directly from `login.php`); the same anti-pattern recurs in `contact_post.php` and `admin/add_banner_post.php` (see §7)
- **Endpoint:** `POST /login_post.php` — fields `email` (injectable) and `password`
- **Access vector:** Network; **unauthenticated**, no user interaction — https://github.com/rahat-hossain/Dynamic-Website-With-Admin-Panel-PHP-

**Unaffected products/versions:** not assessed. The analysis was limited to the version above.
Distinct from `Pratikginoya/Ecommerce-dynamic-website-with-admin-panel-using-php` ("Ecommerce dynamic v1", a different author and codebase, whose public SQLi report concerns the `detail_id` GET parameter and carries no CVE). This advisory concerns a different repository, a different file (`login_post.php`), and a different parameter (`email`).

---

## 3. Vulnerability description

The login handler reads `email` straight from the request and interpolates it into a `SELECT COUNT(*)` query used as the authentication decision:

```php
// login_post.php
session_start();
require_once 'db.php';

    $email    = $_POST['email'];              // Source: raw, unsanitized attacker input
    $password = md5($_POST['password']);      // password is hashed (not injectable), but weak (MD5)

    // Sink: $email concatenated directly into SQL — no escaping, no prepared statement
    $checking_query = "SELECT COUNT(*) AS user_total FROM users WHERE email = '$email' AND password = '$password'";
    $from_db     = mysqli_query($db_connect , $checking_query);
    $after_assoc = mysqli_fetch_assoc($from_db);

    if($after_assoc['user_total'] == 1)       // auth decision based on the injectable COUNT
    {
        $_SESSION['user_status'] = "yes";     // administrative session granted
        $_SESSION['user_email']  = $email;
        header("location: admin/dashboard.php");
    }
```

- **Source:** `$_POST['email']`, fully attacker-controlled, used verbatim.
- **Sink:** `mysqli_query()` over a string-concatenated query; the single-quoted `email` literal can be broken out of with a `'` character.
- **Missing controls:** no prepared statement / bound parameter (`mysqli_prepare` + `mysqli_stmt_bind_param`), no `mysqli_real_escape_string`, no input validation on `email`. The authentication outcome is driven entirely by the attacker-influenceable `COUNT(*)`.

**Required conditions:** the application deployed and reachable; at least one row in `users` (normal for any provisioned admin panel). No credentials, no privileges, no user interaction.

---

## 4. Impact (C/I/A)

- **Confidentiality (High):** authentication bypass yields an administrator session; the same parameter is a boolean/blind SQL oracle allowing extraction of arbitrary database contents (user records, hashes, guest messages).
- **Integrity (High):** once authenticated as admin, the attacker can create/edit/delete banners, services, messages and profile data through the admin panel (DB writes).
- **Availability (High):** the admin role can delete content (banners/services/messages), degrading the site.

The query runs through `mysqli_query()`, which does not execute stacked statements, so this specific sink is read/decision-oriented; integrity and availability are reached through the administrative session obtained by the bypass.

---

## 5. Classification

- **CWE:** CWE-89 — Improper Neutralization of Special Elements used in an SQL Command ('SQL Injection'); additional: CWE-287 — Improper Authentication; CWE-327 — Use of a Broken/Risky Cryptographic Algorithm (MD5 password hashing, contributing)
- **CAPEC:** CAPEC-66 — SQL Injection; CAPEC-115 — Authentication Bypass
- **CVSS v3.1 (base):** **9.8 (Critical)**
  `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H`
  - *Scoring note:* unauthenticated (PR:N), remote (AV:N), no interaction (UI:N). C/I/A are High because the bypass grants full administrative control of the application. A stricter reviewer scoring only the direct read primitive (no admin writes) would still reach at least 9.1 (`A:N`). CVSS reflects the defect, not the project's install base — see §14.

---

## 6. Exploitation scenario

An attacker who has never registered sends a POST to `/login_post.php` with an `email` value crafted to make the `COUNT(*)` evaluate to `1` regardless of the real credentials — for example a condition that matches exactly one existing `users` row and comments out the trailing `AND password = '...'` clause. The handler sets `$_SESSION['user_status'] = "yes"` and redirects to `admin/dashboard.php`; the attacker now holds an administrator session and can read guest messages, user records and manage site content. Independently, by toggling a true-vs-false injected condition and observing whether login succeeds, the attacker turns the same field into a blind boolean oracle to read any value from the database character by character — all without credentials.

---

## 7. Technical evidence

- **Affected component:** `login_post.php` — admin login handler (whole file, ~8 statements); the `email` source read and the `mysqli_query($checking_query)` sink.
- **Data flow:**
  - *Source:* `$_POST['email']`.
  - *Missing sanitization:* no escaping, no prepared statement, no validation.
  - *Sink:* `mysqli_query($db_connect, "... WHERE email = '$email' AND password = '$password'")`.

**7.1. Confirmed by source review**
- `$email = $_POST['email'];` is assigned with no transformation and interpolated into the query literal.
- `db.php` uses the procedural `mysqli_connect()` API with no wrapper that escapes or parameterizes; every query in the project is a concatenated string.
- The authentication decision (`user_total == 1`) is computed from the injectable query, so controlling the `COUNT(*)` controls authentication.
- **Same class, additional unauthenticated endpoints (documented, not the headline):** `contact_post.php` interpolates `guest_name`/`guest_email`/`guest_message` raw into an `INSERT` (no auth, no escaping); `admin/add_banner_post.php` interpolates `banner_title`/`banner_subtitle` raw into an `INSERT` and includes no access check. These share the CWE-89 root cause.
- **Ruled out for this advisory:** the admin banner upload renames files to `<insert_id>.<ext>` and allow-lists image extensions, so it is **not** an upload→RCE primitive (scope note; kept out of this report).

**7.2. Dynamic validation (benign, pending per-run)**
Not performed for this draft. A benign lab confirmation would seed a single test admin row (`labuser@test.local`) into `users` on a local MySQL instance, then submit two POSTs that differ only in an injected boolean (`' OR '1'='1` vs `' OR '1'='2`) and observe that only the always-true variant yields the `admin/dashboard.php` redirect — demonstrating the injection and the auth bypass without reading or altering any real data.

---

## 8. Proof of concept (PoC)

In an authorized lab only:

1. Deploy the application locally (PHP + MySQL) and seed exactly one test account, e.g. `labuser@test.local`, into `users`.
2. Send the benign auth-bypass request (no valid credentials):
   ```http
   POST /login_post.php HTTP/1.1
   Host: localhost
   Content-Type: application/x-www-form-urlencoded

   email=labuser@test.local' -- &password=anything
   ```
3. The handler builds `... WHERE email = 'labuser@test.local' -- ' AND password = '...'`, the `COUNT(*)` returns `1`, and the response redirects to `admin/dashboard.php` with an authenticated session.
4. **Verification:** a boolean oracle confirms injection with no data exposure — `email=labuser@test.local' AND '1'='1` authenticates while `email=labuser@test.local' AND '1'='2` does not. The differing outcome proves attacker-controlled SQL.

**PoC limitations:** lab only; benign boolean/auth-bypass demonstration against a seeded test account; no data extraction, no third-party systems, no live payloads.

---

## 9. Reproduction steps

1. Deploy `rahat-hossain/Dynamic-Website-With-Admin-Panel-PHP-` at commit `7bdf996` on PHP + MySQL (`registration_db` schema from `registration_db.sql`) and create one test user.
2. POST to `/login_post.php` with an injected `email` value and any `password`.
3. Observe the redirect to `admin/dashboard.php` and the established admin session (`$_SESSION['user_status']`).
4. Confirm the missing control: the query is a concatenated string with no `mysqli_real_escape_string` / prepared statement.

---

## 10. Mitigation

- Use a prepared statement with a bound parameter for the lookup: `mysqli_prepare($db_connect, "SELECT ... WHERE email = ? AND password = ?")` + `mysqli_stmt_bind_param`.
- Validate `email` with `filter_var($email, FILTER_VALIDATE_EMAIL)` before use.
- Replace MD5 password storage with `password_hash()` / `password_verify()`, and select by email then verify the hash in PHP rather than matching the hash in SQL.
- Apply the same prepared-statement treatment to every other query (`contact_post.php`, `register_post.php`, all `admin/*` handlers).

---

## 11. Fix

```php
// login_post.php (corrected)
session_start();
require_once 'db.php';

$email    = trim($_POST['email'] ?? '');
$password = $_POST['password'] ?? '';

if (!filter_var($email, FILTER_VALIDATE_EMAIL)) {
    $_SESSION['login_err'] = "Invalid credentials";
    header("location: login.php");
    exit();
}

$stmt = mysqli_prepare($db_connect, "SELECT password FROM users WHERE email = ? LIMIT 1");
mysqli_stmt_bind_param($stmt, "s", $email);
mysqli_stmt_execute($stmt);
mysqli_stmt_bind_result($stmt, $stored_hash);

if (mysqli_stmt_fetch($stmt) && password_verify($password, $stored_hash)) {
    session_regenerate_id(true);
    $_SESSION['user_status'] = "yes";
    $_SESSION['user_email']  = $email;
    header("location: admin/dashboard.php");
    exit();
}

mysqli_stmt_close($stmt);
$_SESSION['login_err'] = "your email or password is wrong";
header("location: login.php");
exit();
```

---

## 12. Detection and indicators

- Web/access logs showing `POST /login_post.php` bodies containing SQL metacharacters in `email` (`'`, `--`, `OR`, `UNION`, `SLEEP(`).
- Successful redirects to `admin/dashboard.php` from requests whose `email` is not a valid address.
- MySQL general/slow-query log showing `WHERE email = '...'` clauses with injected boolean/`UNION` fragments.

---

## 13. Disclosure timeline

| Date | Event |
|------|-------|
| 2026-12-26 | Source identification, static analysis, CVE-absence check |
| 2026-12-26 | Unauthenticated SQL injection / auth bypass confirmed by source review |
| 2026-12-26 | Advisory drafting |
| _pending_ | Vendor contact |
| _pending_ | Vendor confirmation |
| _pending_ | Fix availability |
| _pending_ | Public disclosure |

---

## 14. Vendor communication

- **Vendor:** rahat-hossain (project author)
- **Intended channel:** public GitHub issue on the project repository (no `security.txt` / `SECURITY.md` present).
- **Status:** pending opening.

> Footprint note: small, unmaintained learning/demo project (~4 stars, last updated 2019, GitHub-only, no releases, no security policy). Reported as an original, previously undocumented finding. Secondary observations (same CWE-89 class in `contact_post.php` and `admin/add_banner_post.php`, broken access control in `admin/check_access.php` via `header()` without `exit`, and unauthenticated stored XSS via the guest-message flow) are noted here but are out of scope for this advisory.

---

## 15. Credits

The vulnerability was identified and reported by:

- **Researcher:** Kembolle Amilkar
- **Contact:** contato@kembolle.com.br
- **Profile:** https://github.com/Kembolle

---

## 16. References

- CWE-89: https://cwe.mitre.org/data/definitions/89.html
- CWE-287: https://cwe.mitre.org/data/definitions/287.html
- CAPEC-66: https://capec.mitre.org/data/definitions/66.html
- CVSS v3.1 calculator: https://www.first.org/cvss/calculator/3.1
- PHP prepared statements (mysqli): https://www.php.net/manual/en/mysqli.quickstart.prepared-statements.php
- Project: https://github.com/rahat-hossain/Dynamic-Website-With-Admin-Panel-PHP-

---

## 17. Revision history

| Version | Date | Change |
|---------|------|--------|
| 1.0 | 2026-12-26 | Initial version (static analysis; unauthenticated SQL injection / authentication bypass in `login_post.php`) |

---

## 18. Legal notice

This advisory is for **educational and defensive** purposes. Any testing must be performed only in
an authorized, controlled lab environment against hosts the tester owns. It must not be used to
access systems or third-party data without explicit authorization.

---

## 19. Contact

- **Researcher:** Kembolle Amilkar / kembolle.com.br
