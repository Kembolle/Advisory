# Security Advisory — Unauthenticated SQL Injection in the login handler of TaskTrack

**Internal ID:** RS-ADV-2026-030
**CVE:** pending (not assigned)
**Status:** draft for disclosure

---

## 1. Executive summary

The **TaskTrack** ticket/support management application builds its login SQL query by concatenating the
`email` and `password` POST parameters directly into a `SELECT` statement **with no sanitization or
parameterization**. The values are read with `filter_input(INPUT_POST, ...)` using the default filter,
which does not escape SQL metacharacters (the inline comment "PREVENT SQL INJECTION" is incorrect). An
**unauthenticated** attacker can therefore inject arbitrary SQL, bypass authentication, and read the
database. Because the query runs through `mysqli_query(...) or die(mysqli_error($mysqli))`, SQL errors
are reflected, enabling straightforward error-based extraction.

---

## 2. Affected products

- **Product:** TaskTrack (Routable)
- **Analyzed version:** `master` @ commit `e386b34` (no tagged releases)
- **Component:** `html/scripts/connect.php` — login handler (the POST target of the `index.php` login form, `action="/scripts/connect.php"`)
- **Endpoint:** `POST /scripts/connect.php` with `email` and `password` form fields
- **Access vector:** network, unauthenticated — https://github.com/Routable/TaskTrack

**Unaffected products/versions:** not assessed. The analysis was limited to the commit above. This is a
**distinct** application from the similarly named SourceCodester "PHP Task Management System"
(CVE-2024-3224/3225, `task-details.php`/`edit-task.php`), "Task Progress Tracker" (CVE-2024-7792) and
other ticket systems (e.g. Support Incident Tracker CVE-2011-5071); it is the GitHub project
`Routable/TaskTrack`, a framework-less PHP app, and the injection is in its own `scripts/connect.php`.

---

## 3. Vulnerability description

The login handler concatenates unsanitized request input into the query:

```php
// html/scripts/connect.php
$targetname   = strtolower(stripslashes(filter_input(INPUT_POST, 'email')));    // default filter: NO sanitization
$targetpasswd = stripslashes(filter_input(INPUT_POST, 'password'));             // default filter: NO sanitization
$sql = "SELECT FIRST_NAME FROM USERS WHERE EMAIL = '" . $targetname .
       "' AND password = sha1('" . $targetpasswd . "')";
$result = mysqli_query($mysqli, $sql) or die(mysqli_error($mysqli));
if (mysqli_num_rows($result) == 1) {
    $_SESSION['user'] = $targetname;        // the injected value becomes the session identity (second-order sink)
    header("Location: ../main.php");
}
```

- **Source:** `email` and `password` from the unauthenticated POST request.
- **Sink:** direct string concatenation into the `SELECT` passed to `mysqli_query()`.
- **Missing controls:** no prepared statement / parameter binding; `filter_input()` is called with the
  default filter (`FILTER_DEFAULT`), which performs **no** escaping; `stripslashes()` does not neutralize
  quotes. There is no `FILTER_VALIDATE_EMAIL` on `email`.
- **Error oracle:** `or die(mysqli_error($mysqli))` reflects SQL errors, enabling error-based extraction.

**Required conditions:** the application deployed and reachable; no authentication required (this is the
login endpoint itself).

---

## 4. Impact (C/I/A)

- **Confidentiality (High):** the attacker can read arbitrary data from the database (user records,
  password hashes, task data) via UNION-based or error-based injection.
- **Integrity (High):** authentication can be bypassed (`email=<known-address>' -- `) to obtain an
  authenticated session as an arbitrary user; the injected value is also stored in `$_SESSION['user']`
  and reused unsanitized in later queries (`creatingtask.php`, `displaytask.php`, `WHERE user_email =
  '$tuseremail'`), a second-order injection sink.
- **Availability (None assessed):** no direct availability impact demonstrated.

Scope is **Unchanged**.

---

## 5. Classification

- **CWE:** CWE-89 — Improper Neutralization of Special Elements used in an SQL Command (SQL Injection)
- **CAPEC:** CAPEC-66 — SQL Injection
- **CVSS v3.1 (base):** **9.8 (Critical)**
  `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H`
  - *Scoring note:* unauthenticated (`PR:N`), network-reachable login endpoint, no user interaction.
    `C:H` for full database read; `I:H` for authentication bypass and the second-order write path via
    `$_SESSION['user']`. This matches the scoring of comparable unauthenticated login SQL-injection
    issues (e.g. PHP Support Tickets CVE-2005-4264). CVSS reflects the defect, not the project's install
    base — see §14.

---

## 6. Exploitation scenario

An unauthenticated attacker sends `POST /scripts/connect.php` with
`email=victim@example.com' -- ` and any password. The query becomes
`SELECT FIRST_NAME FROM USERS WHERE EMAIL = 'victim@example.com' -- ' AND password = sha1('...')`,
which returns the victim's row without a password check; `mysqli_num_rows == 1` succeeds and the
attacker obtains an authenticated session as that user. Alternatively, a UNION- or error-based payload
in `email` extracts arbitrary table data (the `or die(mysqli_error())` branch reflects errors).

---

## 7. Technical evidence

- **Affected component:** `html/scripts/connect.php` — the `$sql` concatenation and `mysqli_query(...) or die(mysqli_error(...))` (login handler). Reached directly via the `index.php` form `action="/scripts/connect.php"`.
- **Data flow:**
  - *Source:* `filter_input(INPUT_POST, 'email')` / `filter_input(INPUT_POST, 'password')` (default filter, unsanitized).
  - *Missing sanitization:* no prepared statement; default `filter_input` filter does not escape; `stripslashes` does not neutralize quotes.
  - *Sink:* string-concatenated `SELECT ... WHERE EMAIL = '<email>' AND password = sha1('<password>')` passed to `mysqli_query()`.

**7.1. Confirmed by source review**
- `email` and `password` are concatenated into the query with no escaping or binding.
- `filter_input()` is used without a filter argument, so it returns the raw value (the "PREVENT SQL INJECTION" comment is incorrect).
- `or die(mysqli_error($mysqli))` reflects database errors (error-based oracle).
- Ruled in (secondary): `$_SESSION['user']` stores the attacker-controlled `email` and is reused unsanitized in `creatingtask.php` / `displaytask.php` (`WHERE user_email = '$tuseremail'`), a second-order injection. `creatingtask.php` uses `FILTER_SANITIZE_STRING`, which does not remove single quotes, so its INSERT is also injectable (authenticated).
- Separate observation (not scored here): database credentials are hardcoded and committed in the `scripts/*.php` files (CWE-798). This advisory does not reproduce them.

**7.2. Dynamic validation (benign, pending per-run)**
Not performed in this pass. A benign confirmation in an isolated lab is to submit
`email=marker'` (a single trailing quote) and observe the reflected `mysqli_error()` SQL syntax error,
proving the value is concatenated unsanitized. An auth-bypass confirmation uses a seeded lab test
account: `email=labuser@test.local' -- `. No real data is read or modified; the lab database holds only
test records.

---

## 8. Proof of concept (PoC)

In an authorized lab only, against a lab database seeded with a test user `labuser@test.local`:

1. Deploy TaskTrack and seed the `USERS` table with one test row.
2. Send the request:
   ```
   POST /scripts/connect.php HTTP/1.1
   Content-Type: application/x-www-form-urlencoded

   email=labuser@test.local' -- &password=anything
   ```
3. **Verification (auth bypass):** the response redirects to `../main.php` and sets an authenticated
   session for `labuser@test.local` despite an incorrect password.
4. **Verification (injection oracle):** sending `email=marker'` returns the reflected MySQL syntax
   error from `mysqli_error()`, confirming unsanitized concatenation.

**PoC limitations:** lab only; a seeded lab account and lab database only; no extraction of real data,
no data modification, no third-party systems.

---

## 9. Reproduction steps

1. Deploy TaskTrack with a lab MySQL database and a seeded test user.
2. POST the auth-bypass payload above to `/scripts/connect.php`.
3. Observe the authenticated redirect to `main.php`.
4. Confirm the `email`/`password` values are concatenated unsanitized (single-quote → reflected error).

---

## 10. Mitigation

- Use a prepared statement with bound parameters:
  `SELECT FIRST_NAME FROM USERS WHERE EMAIL = ? AND password = SHA1(?)` via `mysqli_prepare()` /
  `bind_param()` (or PDO prepared statements).
- Validate `email` with `FILTER_VALIDATE_EMAIL`; never rely on `filter_input` without a filter, or on
  `stripslashes`, for SQL safety.
- Remove the `or die(mysqli_error())` error reflection in production.
- Replace SHA1 password hashing with `password_hash()` / `password_verify()`.
- Remove hardcoded database credentials from source control and rotate them.

---

## 11. Fix

```php
$email    = filter_input(INPUT_POST, 'email', FILTER_VALIDATE_EMAIL);
$password = (string) filter_input(INPUT_POST, 'password');
if ($email === false || $email === null) { /* reject */ }

$stmt = $mysqli->prepare('SELECT FIRST_NAME, password FROM USERS WHERE EMAIL = ? LIMIT 1');
$stmt->bind_param('s', $email);
$stmt->execute();
$res = $stmt->get_result();
$row = $res->fetch_assoc();
if ($row && password_verify($password, $row['password'])) {   // after migrating hashes
    $_SESSION['user'] = $email;
    header('Location: ../main.php');
}
```

---

## 12. Detection and indicators

- Requests to `/scripts/connect.php` whose `email` or `password` contain `'`, `--`, `UNION`, `SELECT`, `#`, or `/*`.
- Application responses containing MySQL error text (from `mysqli_error()`), indicating error-based probing.

---

## 13. Disclosure timeline

| Date | Event |
|------|-------|
| 2026-12-26 | Source identification, static analysis, CVE-absence check |
| 2026-12-26 | Unsanitized SQL concatenation confirmed by source review |
| 2026-12-26 | Advisory drafting |
| _pending_ | Vendor contact |
| _pending_ | Vendor confirmation |
| _pending_ | Fix availability |
| _pending_ | Public disclosure |

---

## 14. Vendor communication

- **Vendor:** Routable (project owner)
- **Intended channel:** GitHub issue on the project repository (the project ships no security.txt or SECURITY.md).
- **Status:** pending opening.

> Footprint note: a small, framework-less PHP ticket/support app (no releases; a student/thesis-style
> project, database name `COSCPROJECT`), GitHub-primary. No existing CVE found for this project. Reported
> as an original, previously undocumented finding, **distinct** from the similarly named SourceCodester
> task-management/ticket applications and from Support Incident Tracker.

---

## 15. Credits

The vulnerability was identified and reported by:

- **Researcher:** Kembolle Amilkar
- **Contact:** contato@kembolle.com.br
- **Profile:** https://github.com/Kembolle

---

## 16. References

- CWE-89: https://cwe.mitre.org/data/definitions/89.html
- CAPEC-66: https://capec.mitre.org/data/definitions/66.html
- CVSS v3.1 calculator: https://www.first.org/cvss/calculator/3.1
- PHP prepared statements (mysqli): https://www.php.net/manual/en/mysqli.quickstart.prepared-statements.php
- Project: https://github.com/Routable/TaskTrack

---

## 17. Revision history

| Version | Date | Change |
|---------|------|--------|
| 1.0 | 2026-12-26 | Initial version (static analysis; unauthenticated SQL injection in the login handler) |

---

## 18. Legal notice

This advisory is for **educational and defensive** purposes. Any testing must be performed only in
an authorized, controlled lab environment against hosts the tester owns. It must not be used to
access systems or third-party data without explicit authorization.

---

## 19. Contact

- **Researcher:** Kembolle Amilkar / kembolle.com.br
