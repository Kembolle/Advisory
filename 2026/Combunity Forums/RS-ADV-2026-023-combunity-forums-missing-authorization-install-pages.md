# Security Advisory — Missing Authorization in Combunity Forums (combunity_install_pages AJAX action)

**Internal ID:** RS-ADV-2026-023
**CVE:** pending (not assigned)
**Status:** draft for disclosure

---

## 1. Executive summary

The **Combunity Forums** WordPress plugin registers the administrative setup action
`combunity_install_pages` as an authenticated AJAX handler (`wp_ajax_`) but performs **no capability
check and no nonce verification** inside it. Because `wp_ajax_` actions fire for *any* authenticated
user, a low-privileged user (e.g. a Subscriber) can invoke the action directly and make the plugin
create published WordPress Pages (authored as admin, user ID 1) and overwrite the plugin's own page
configuration options. This is a broken–access-control / missing-authorization issue (with a
secondary CSRF exposure), allowing a user without page-management rights to perform an
administrator-only setup operation.

---

## 2. Affected products

- **Product:** Combunity Forums (fifthsegment / Combunity-Forums)
- **Analyzed version:** `2.0.17` — `master` @ commit `56a4a19` (2016-12-28; no tagged releases)
- **Component:** `combunity-forums/admin/class-combunity-ashes-admin.php` — `install_pages()` (hooked on `wp_ajax_combunity_install_pages`); `combunity-forums/includes/class-fseg-wp-toolbox.php` — `create_page()` / `create_pages_fly()`
- **Endpoint:** `POST`/`GET` `wp-admin/admin-ajax.php` with `action=combunity_install_pages`, from any authenticated session
- **Access vector:** network, authenticated as any role (Subscriber and above) — https://github.com/fifthsegment/Combunity-Forums

**Unaffected products/versions:** not assessed. The analysis was limited to the version above.

---

## 3. Vulnerability description

The setup handler is reachable by any logged-in user and enforces no authorization:

```php
// admin/class-combunity-ashes-admin.php
// Registered as an authenticated AJAX action (fires for ANY logged-in user, Subscriber included):
$this->_p->loader->add_action( 'wp_ajax_combunity_install_pages', $this, 'install_pages' );

public function install_pages(){
    // No current_user_can(...) check, no check_ajax_referer(...)/nonce:
    $id = $this->_p->toolbox->create_page(array(
        'title'=>'Post Thread', 'content'=> '[combunity type="submitthread"]'));
    update_option('combunity_adminpage_postthread', $id);               // overwrites plugin config

    $id = $this->_p->toolbox->create_page(array(
        'title'=>'Entrance', 'content'=> '[combunity type="entrance"]'));
    update_option('combunity_adminpage_entrance', $id);                 // overwrites plugin config

    $data = array("error" => false, "info" => __("Installed pages"));
    echo json_encode( $data );
    exit;
}

// includes/class-fseg-wp-toolbox.php
public function create_pages_fly($pageName, $content) {
    $createPage = array(
      'post_title'   => $pageName,
      'post_content' => $content,
      'post_status'  => 'publish',      // published
      'post_author'  => 1,              // attributed to the first/admin account
      'post_type'    => 'page',
      'post_name'    => $pageName
    );
    wp_insert_post( $createPage );       // no capability check of its own
}
```

- **Source / trigger:** an authenticated request to `admin-ajax.php` with `action=combunity_install_pages`. No parameters are required.
- **Missing controls:**
  - **No authorization:** `install_pages()` does not call `current_user_can('manage_options')` (or any capability check). The action is registered only as `wp_ajax_` (authenticated), so every logged-in role — including Subscriber — can reach it. `create_pages_fly()` uses `wp_insert_post()` directly and performs no capability check either.
  - **No CSRF protection:** the handler calls no `check_ajax_referer()` / `wp_verify_nonce()`. (Other state-changing handlers in the same plugin — `post_comment_text`, `post_thread`, `post_forum_posts` — *do* use `check_ajax_referer`, so the omission here is inconsistent.)
- **Effect:**
  - Creates up to two **published** Pages ("Post Thread", "Entrance") containing plugin shortcodes, authored as user ID 1. Creation is title-guarded (`get_page_by_title`), so it is idempotent per title rather than arbitrary-content spam.
  - Overwrites the options `combunity_adminpage_postthread` and `combunity_adminpage_entrance` with the resulting page IDs, i.e. a low-privileged user can set/tamper with the plugin's page configuration.

**Required conditions:** the plugin active; any authenticated account (self-registration, where enabled, is enough to obtain a Subscriber account). No administrator interaction is required for the direct (missing-authorization) path; the missing nonce additionally allows a CSRF path against a logged-in user.

---

## 4. Impact (C/I/A)

- **Confidentiality (None):** no data is disclosed.
- **Integrity (Low):** a user without page-management rights causes creation of published Pages (authored as admin ID 1) and overwrites plugin configuration options — unauthorized state change, but bounded (two fixed-title pages + two options).
- **Availability (None assessed):** no direct availability impact (repointing the plugin's configured pages could disrupt plugin navigation, but this is not a reliable DoS).

---

## 5. Classification

- **CWE:** CWE-862 — Missing Authorization; additional: CWE-352 — Cross-Site Request Forgery
- **CAPEC:** CAPEC-122 — Privilege Abuse; CAPEC-62 — Cross Site Request Forgery
- **CVSS v3.1 (base):** **4.3 (Medium)**
  `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:L/A:N`
  - *Scoring note:* `PR:L` reflects that any authenticated low-privileged role can trigger it directly (no user interaction, hence `UI:N`). The impact is limited to integrity (`I:L`) because the created content is title-guarded and the configuration change is bounded. CVSS reflects the defect, not the plugin's (small) install base — see §14.

---

## 6. Exploitation scenario

On a site running Combunity Forums that allows user registration (or where the attacker otherwise
holds any low-privileged account), the attacker authenticates as a Subscriber and sends a single
request to `admin-ajax.php` with `action=combunity_install_pages`. The plugin — intended to be run
only by an administrator from its settings screen — creates the "Post Thread" and "Entrance" Pages as
published content authored by the admin account and overwrites the `combunity_adminpage_*` options.
The attacker thereby performs an administrator-only setup action and tampers with plugin configuration
without holding the required capability.

---

## 7. Technical evidence

- **Affected component:** `admin/class-combunity-ashes-admin.php` — `install_pages()` (lines ~109–123); hook registration (line ~67). `includes/class-fseg-wp-toolbox.php` — `create_pages_fly()` (lines ~13–25) / `create_page()` (lines ~30–49).
- **Data flow / reachability:**
  - *Entry:* `wp_ajax_combunity_install_pages` → `install_pages()`, reachable by any authenticated user.
  - *Missing check:* no `current_user_can()` and no `check_ajax_referer()` anywhere in the call path.
  - *Sink:* `create_pages_fly()` → `wp_insert_post()` (`post_status=publish`, `post_author=1`); `update_option('combunity_adminpage_postthread'|'combunity_adminpage_entrance', …)`.

**7.1. Confirmed by source review**
- The action is registered with `add_action('wp_ajax_combunity_install_pages', …)` only (no `nopriv`, no capability gating at registration).
- `install_pages()` contains no `current_user_can` / `check_ajax_referer`; it proceeds directly to `create_page()` and `update_option()`.
- `create_pages_fly()` calls `wp_insert_post()` with `post_status => 'publish'`, `post_author => 1`, `post_type => 'page'`, and performs no capability check.
- By contrast, `post_comment_text()`, `post_thread()`, and `post_forum_posts()` in `includes/class-combunity-ashes-rest-controller.php` do call `check_ajax_referer(...)`, confirming the omission in `install_pages()` is an oversight rather than a global design choice.

**7.2. Dynamic validation (benign, pending per-run)**
Not performed in this pass. A benign confirmation in an isolated lab is to log in as a Subscriber,
call `admin-ajax.php?action=combunity_install_pages`, and confirm that the "Post Thread" and
"Entrance" Pages now exist and that `get_option('combunity_adminpage_postthread')` /
`combunity_adminpage_entrance` were set — all via the plugin's own benign setup routine, with no
payload.

---

## 8. Proof of concept (PoC)

In an authorized lab only:

1. Install WordPress with Combunity Forums 2.0.17 active; create a low-privileged (Subscriber) account and log in with it.
2. From that authenticated session, issue:
   ```http
   POST /wp-admin/admin-ajax.php HTTP/1.1
   Host: <target>
   Cookie: <subscriber session>
   Content-Type: application/x-www-form-urlencoded

   action=combunity_install_pages
   ```
3. **Verification:** the JSON response is `{"error":false,"info":"Installed pages"}`, the Pages "Post Thread" and "Entrance" now exist as published pages, and the options `combunity_adminpage_postthread` / `combunity_adminpage_entrance` hold their IDs — an action a Subscriber must not be able to perform.

**PoC limitations:** lab only; invokes the plugin's own benign setup routine (no injected payload, no third-party systems). Demonstrates the missing authorization, not content weaponization.

---

## 9. Reproduction steps

1. Deploy WordPress with Combunity Forums active.
2. Authenticate as a Subscriber (or any non-admin role).
3. Send the `action=combunity_install_pages` AJAX request above.
4. Confirm the pages/options were created/changed with no capability or nonce required.

---

## 10. Mitigation

- Add an explicit capability check at the top of `install_pages()`: `if ( ! current_user_can('manage_options') ) wp_die( -1 );`.
- Add and verify a nonce: emit it on the settings screen and call `check_ajax_referer('combunity_install_pages','security')` in the handler.
- Have `create_pages_fly()` / `create_page()` likewise refuse to run without the appropriate capability, so the setup routine cannot be driven from a non-admin context through any caller.

---

## 11. Fix

```php
public function install_pages(){
    if ( ! current_user_can( 'manage_options' ) ) {              // authorization
        wp_send_json( array( 'error' => true, 'info' => 'forbidden' ), 403 );
    }
    check_admin_referer( 'combunity_install_pages', 'security' ); // CSRF/nonce

    $id = $this->_p->toolbox->create_page(array('title'=>'Post Thread', 'content'=>'[combunity type="submitthread"]'));
    update_option('combunity_adminpage_postthread', $id);
    $id = $this->_p->toolbox->create_page(array('title'=>'Entrance', 'content'=>'[combunity type="entrance"]'));
    update_option('combunity_adminpage_entrance', $id);

    wp_send_json( array( 'error' => false, 'info' => __('Installed pages') ) );
}
```

---

## 12. Detection and indicators

- `admin-ajax.php` requests with `action=combunity_install_pages` originating from non-administrator sessions.
- Unexpected creation of published Pages titled "Post Thread" / "Entrance" authored by user ID 1.
- Changes to the options `combunity_adminpage_postthread` / `combunity_adminpage_entrance` not performed by an administrator from the settings screen.

---

## 13. Disclosure timeline

| Date | Event |
|------|-------|
| 2026-12-20 | Source identification, static analysis, CVE-absence check |
| 2026-12-20 | Missing authorization + missing nonce on `combunity_install_pages` confirmed by source review |
| 2026-12-20 | Advisory drafting |
| _pending_ | Vendor contact |
| _pending_ | Vendor confirmation |
| _pending_ | Fix availability |
| _pending_ | Public disclosure |

---

## 14. Vendor communication

- **Vendor:** fifthsegment (Combunity-Forums)
- **Intended channel:** GitHub issue on the project repository (the plugin ships no security.txt or SECURITY.md).
- **Status:** pending opening.

> Footprint note: a low-popularity GitHub-primary plugin (last commit 2016). Reported as an original,
> previously undocumented finding. Secondary observations (not scored here): `combunity_get_delete_thread`,
> `combunity_post_comment_vote`, and `combunity_admin_subscribe` are also registered as `wp_ajax_`
> actions without nonce verification (CSRF, CWE-352); `auth_signup` calls `wp_create_user()` without
> checking the `users_can_register` option.

---

## 15. Credits

The vulnerability was identified and reported by:

- **Researcher:** Kembolle Amilkar
- **Contact:** contato@kembolle.com.br
- **Profile:** https://github.com/Kembolle

---

## 16. References

- CWE-862: https://cwe.mitre.org/data/definitions/862.html
- CWE-352: https://cwe.mitre.org/data/definitions/352.html
- CAPEC-122: https://capec.mitre.org/data/definitions/122.html
- CVSS v3.1 calculator: https://www.first.org/cvss/calculator/3.1
- WordPress AJAX authorization (check_ajax_referer / current_user_can): https://developer.wordpress.org/plugins/security/
- Project: https://github.com/fifthsegment/Combunity-Forums

---

## 17. Revision history

| Version | Date | Change |
|---------|------|--------|
| 1.0 | 2026-12-20 | Initial version (static analysis; missing authorization + missing nonce on combunity_install_pages) |

---

## 18. Legal notice

This advisory is for **educational and defensive** purposes. Any testing must be performed only in
an authorized, controlled lab environment against hosts the tester owns. It must not be used to
access systems or third-party data without explicit authorization.

---

## 19. Contact

- **Researcher:** Kembolle Amilkar / kembolle.com.br
