# Security Advisory — Cross-Site Request Forgery to Arbitrary File Deletion (path traversal) in Secure PDF Uploader

**Internal ID:** RS-ADV-2026-020
**CVE:** pending (not assigned)
**Status:** draft for disclosure

---

## 1. Executive summary

The **Secure PDF Uploader** WordPress plugin deletes files chosen entirely by the request, through
`unlink( get_home_path() . $file )`, where `$file` comes straight from `$_POST['file']` with **no
nonce verification, no path containment, and no in-handler capability check**. Because the value is
not constrained to the plugin's own directory, a traversal path (e.g. `/wp-config.php`) deletes
arbitrary files under the WordPress root. As there is no CSRF token, the deletion can be driven by
tricking a logged-in administrator into submitting a request. Deleting `wp-config.php` forces
WordPress back into its installation flow, enabling a full site takeover.

---

## 2. Affected products

- **Product:** Secure PDF Uploader (Chad Warford / DigitalDesignerOnline)
- **Analyzed version:** `1.0` — `master` @ commit `6c46aee` (2017-10-12; no tagged releases)
- **Component:** `index.php` — `delete_file()` and the `isset($_POST['submit'])` deletion handler inside `pdfupload_admin_page()`
- **Endpoint:** `POST` to the plugin's admin page (`wp-admin/admin.php?page=PDF-Uploader/pdfupload.php`) with `submit` and `file[]=<path>`
- **Access vector:** network, via CSRF against a logged-in administrator (the handler itself performs no authorization or nonce check) — https://github.com/DigitalDesignerOnline/PDF-Uploader

**Unaffected products/versions:** not assessed. The analysis was limited to the version above.

---

## 3. Vulnerability description

The deletion handler trusts the request path and is not CSRF-protected:

```php
// index.php  (inside pdfupload_admin_page())
function delete_file($file) {
    if(!unlink( get_home_path() . $file  )) {          // get_home_path() = WordPress root
        echo "Sorry! your file cannot be deleted. Please try again later";
    } else {
        echo "File deleted successfully!";
    }
}

if(isset($_POST['submit'])){
    if(!empty($_POST['file'])) {                       // no check_admin_referer / wp_verify_nonce
        foreach($_POST['file'] as $file) {             // $file fully attacker-controlled
            delete_file($file);                        // unlink(get_home_path() . $file)
        }
    } else {
        echo "No file selected. you must select at one file to delete.";
    }
}
```

The deletion form only ever renders checkbox values scoped to the plugin's engine directory
(`value="/wp-content/plugins/chadpdf/engine/<file>"`), but nothing enforces that at the sink — the
handler consumes the raw `$_POST['file']` array.

- **Source:** `$_POST['file'][]` — attacker-controlled strings.
- **Sink:** `unlink( get_home_path() . $file )` — deletes a path relative to the WordPress root.
- **Missing controls:**
  - **No CSRF token:** the deletion form emits no `wp_nonce_field()` and the handler calls no
    `check_admin_referer()` / `wp_verify_nonce()` (CWE-352).
  - **No path containment:** `$file` is concatenated onto `get_home_path()` with no `basename()`,
    no `realpath()` + prefix check, and no extension restriction, so `/wp-config.php`,
    `/../<path>`, etc. resolve outside the intended `wp-content/plugins/chadpdf/engine/` directory
    (CWE-22 path traversal).
  - **No in-handler authorization:** the page is registered with `manage_options`, but the handler
    itself re-checks nothing (CWE-862); the effective gate is page-level only, which the CSRF path
    abuses by riding an administrator's session.

**Required conditions:** the plugin active; a logged-in administrator induced to submit the request
(CSRF). No attacker account is required.

---

## 4. Impact (C/I/A)

- **Confidentiality (None):** the primitive is deletion, not disclosure.
- **Integrity (High):** arbitrary files under the WordPress root can be deleted; deleting
  `wp-config.php` drops the site into the installer, from which an attacker can reconfigure it
  against a database they control — a path to full site takeover.
- **Availability (High):** deleting core/config files breaks the site.

---

## 5. Classification

- **CWE:** CWE-352 — Cross-Site Request Forgery; with CWE-22 — Path Traversal and CWE-862 — Missing Authorization
- **CAPEC:** CAPEC-62 — Cross Site Request Forgery; CAPEC-126 — Path Traversal
- **CVSS v3.1 (base):** **8.1 (High)**
  `CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:H/A:H`
  - *Scoring note / honest caveat:* the score assumes the forged cross-site POST carries the
    administrator's session. Modern WordPress sets its auth cookies `SameSite=Lax`, so a classic
    cross-site auto-submitting POST may **not** send the session cookie in an up-to-date browser (in
    lab testing, a `data:`-page auto-submit did not delete). Practical cross-site exploitation
    therefore depends on the deployment's SameSite policy, a same-site posting position, or being
    chained with an XSS. The code defect (no nonce, no path containment) is unconditional; under a
    stricter `AC:H` reading the score is ~6.8 (Medium). CVSS reflects the defect, not the plugin's
    (small) install base — see §14.

---

## 6. Exploitation scenario

An administrator with Secure PDF Uploader active visits an attacker-controlled page (or an injected
context on the site) that submits a POST to `admin.php?page=PDF-Uploader/pdfupload.php` with
`submit=Delete+Selection` and `file[]=/wp-config.php`. The handler runs
`unlink( get_home_path() . '/wp-config.php' )`, deleting the site's configuration file. On the next
visit WordPress has no configuration and enters its installation flow, which an attacker can complete
pointing at a database they control, taking over the site.

---

## 7. Technical evidence

- **Affected component:** `index.php` — `delete_file()` (lines ~84–91) and the deletion handler (lines ~92–104); the deletion form (lines ~123–128).
- **Data flow:**
  - *Source:* `$_POST['file'][]`.
  - *Missing sanitization:* no nonce; no `basename`/`realpath` containment; no extension check.
  - *Sink:* `unlink( get_home_path() . $file )`.

**7.1. Confirmed by source review**
- `delete_file()` calls `unlink( get_home_path() . $file )` with `$file` taken unmodified from `$_POST['file']`.
- The enclosing handler runs on `isset($_POST['submit'])` with no `check_admin_referer()` / `wp_verify_nonce()`; no nonce field is emitted by the deletion form.
- No `basename()` / `realpath()` + prefix check constrains `$file` to `wp-content/plugins/chadpdf/engine/`, so traversal outside the WordPress root-relative base is unrestricted.
- The upload handler (`$_POST['submitUpload']`) is likewise nonce-less but is extension-gated to exactly `"pdf"` (`$imageFileType != "pdf"`), so it is a CSRF weakness rather than an upload-to-RCE.

**7.2. Dynamic validation (benign, performed in a prior lab run)**
Confirmed on a real WordPress 6.7.1 install (PHP 8.3 + MariaDB). A nonce-less authenticated POST with
`submit` and `file[]=/LAB-DELETE-ME.txt` returned "File deleted successfully!" and a benign marker
file placed in the WordPress root (= `get_home_path()`, outside the plugin's intended engine
directory) went from HTTP 200 to 404 — demonstrating deletion of a file outside the plugin directory.
A `data:`-page cross-site auto-submit did **not** delete (SameSite=Lax), consistent with §5. No real
files were targeted; only a lab marker.

---

## 8. Proof of concept (PoC)

In an authorized lab only, logged in as an administrator with the plugin active:

1. Place a benign marker in the WordPress root, e.g. `LAB-DELETE-ME.txt`, and confirm it loads (HTTP 200).
2. From the same browser session, submit:
   ```http
   POST /wp-admin/admin.php?page=PDF-Uploader/pdfupload.php HTTP/1.1
   Host: <target>
   Cookie: <administrator session>
   Content-Type: application/x-www-form-urlencoded

   submit=Delete+Selection&file[]=/LAB-DELETE-ME.txt
   ```
3. **Verification:** the response contains "File deleted successfully!" and the marker now returns 404 — a file outside `wp-content/plugins/chadpdf/engine/` was deleted via the request path.

**PoC limitations:** lab only; benign marker only (never `wp-config.php` or any real file); demonstrates
the traversal/deletion primitive and the missing nonce, not destruction of a live system.

---

## 9. Reproduction steps

1. Deploy WordPress with Secure PDF Uploader 1.0 active.
2. As an administrator, submit the POST above with a lab marker path.
3. Observe the deletion of a file outside the plugin directory and that no nonce was required.

---

## 10. Mitigation

- Emit a nonce on the deletion form (`wp_nonce_field()`) and verify it in the handler
  (`check_admin_referer()`); re-check `current_user_can('manage_options')` in the handler.
- Constrain the target: resolve with `realpath()` and reject anything whose resolved path is not
  inside the intended `wp-content/plugins/chadpdf/engine/` directory; use `basename()` on the
  supplied name and rebuild the full path server-side rather than trusting the posted path.
- Apply the same nonce protection to the upload handler.

---

## 11. Fix

```php
if ( isset($_POST['submit']) ) {
    if ( ! current_user_can('manage_options') ) wp_die('forbidden');
    check_admin_referer('securepdf_delete');                 // CSRF/nonce

    $base = realpath( WP_PLUGIN_DIR . '/chadpdf/engine' );
    foreach ( (array) ($_POST['file'] ?? []) as $name ) {
        $path = realpath( $base . '/' . basename($name) );    // containment
        if ( $path && strpos($path, $base . DIRECTORY_SEPARATOR) === 0 && is_file($path) ) {
            @unlink($path);
        }
    }
}
// On the form:  wp_nonce_field('securepdf_delete');
```

---

## 12. Detection and indicators

- POSTs to `admin.php?page=PDF-Uploader/pdfupload.php` carrying `submit` and `file[]` values containing `wp-config.php`, `..`, or paths outside `wp-content/plugins/chadpdf/engine/`.
- Unexpected disappearance of `wp-config.php` or other root files; WordPress unexpectedly showing the installation screen.

---

## 13. Disclosure timeline

| Date | Event |
|------|-------|
| 2026-11-18 | Source identification, static analysis, CVE-absence check, live lab confirmation (benign marker) |
| 2026-12-20 | Advisory consolidated into detailed template |
| 2026-12-20 | Vendor contact — public GitHub issue opened: DigitalDesignerOnline/PDF-Uploader#5 |
| _pending_ | Vendor confirmation |
| _pending_ | Fix availability |
| _pending_ | Public disclosure |

---

## 14. Vendor communication

- **Vendor:** Chad Warford (DigitalDesignerOnline)
- **Intended channel:** GitHub issue on the project repository (the plugin ships no security.txt or SECURITY.md).
- **Status:** opened 2026-12-20 — https://github.com/DigitalDesignerOnline/PDF-Uploader/issues/5

> Footprint note: a single-file, low-popularity GitHub-primary plugin (author members-area;
> **not** in the WordPress.org directory), last commit 2017. Reported as an original, previously
> undocumented finding. Secondary observations: the upload handler is nonce-less (CSRF, extension-gated
> to `.pdf`); uploaded filenames are echoed back (possible minor reflected XSS).

---

## 15. Credits

The vulnerability was identified and reported by:

- **Researcher:** Kembolle Amilkar
- **Contact:** contato@kembolle.com.br
- **Profile:** https://github.com/Kembolle

---

## 16. References

- CWE-352: https://cwe.mitre.org/data/definitions/352.html
- CWE-22: https://cwe.mitre.org/data/definitions/22.html
- CWE-862: https://cwe.mitre.org/data/definitions/862.html
- CVSS v3.1 calculator: https://www.first.org/cvss/calculator/3.1
- WordPress nonces: https://developer.wordpress.org/apis/security/nonces/
- Project: https://github.com/DigitalDesignerOnline/PDF-Uploader

---

## 17. Revision history

| Version | Date | Change |
|---------|------|--------|
| 1.0 | 2026-11-18 | Initial analysis + live lab confirmation |
| 1.1 | 2026-12-20 | Consolidated into detailed template for disclosure |

---

## 18. Legal notice

This advisory is for **educational and defensive** purposes. Any testing must be performed only in
an authorized, controlled lab environment against hosts the tester owns. It must not be used to
access systems or third-party data without explicit authorization.

---

## 19. Contact

- **Researcher:** Kembolle Amilkar / kembolle.com.br
