# Security Advisory — Stored Cross-Site Scripting via the `[leafly_menu]` shortcode in Leafly Menu for WordPress

**Internal ID:** RS-ADV-2026-029
**CVE:** pending (not assigned)
**Status:** draft for disclosure

---

## 1. Executive summary

The **Leafly Menu for WordPress** plugin renders its `[leafly_menu]` shortcode by echoing the
shortcode's enclosed content directly into the `src` attribute of an `<iframe>` **with no output
escaping**. The enclosed content is attacker-controllable, so a user who can author content with
shortcodes (by default Contributor and above) can break out of the double-quoted `src` attribute and
the `<iframe>` element and store JavaScript that executes in the browser of any user who views or
previews the post — including an administrator. This is a stored cross-site scripting vulnerability.

---

## 2. Affected products

- **Product:** Leafly Menu for WordPress (Drew Poland)
- **Analyzed version:** `0.1` — `master` @ commit `05d4080` (no tagged releases)
- **Component:** `views/leafly-menu.php` (rendered by `BD_Leafly_Embed::leafly_shortcode()` in `leafly-menu-wordpress.php`, registered via `add_shortcode('leafly_menu', ...)`)
- **Endpoint:** any post/page/content where the `[leafly_menu]...[/leafly_menu]` shortcode is stored and rendered (front-end render and editor preview)
- **Access vector:** network, authenticated as any role able to author shortcodes (Contributor and above) — https://github.com/bmoredrew/Leafly-Menu-WordPress

**Unaffected products/versions:** not assessed. The analysis was limited to the version above. No
existing CVE was found for this plugin.

---

## 3. Vulnerability description

The shortcode handler buffers and returns the view, which echoes the enclosed content unescaped:

```php
// leafly-menu-wordpress.php
public function __construct() {
    add_shortcode('leafly_menu', array( $this, 'leafly_shortcode' ) );
}
public function leafly_shortcode( $atts = NULL, $content ) {
    ob_start();
    include dirname( __FILE__ ) . '/views/leafly-menu.php';   // $content in scope
    return ob_get_clean();
}
```

```php
// views/leafly-menu.php
<div id="leafly-menu"><iframe
    src="http://www.leafly.com/embed/menu/<?php echo $content ?>?initialWidth=1029&amp;childId=leafly-menu"
    width="100%" scrolling="no" marginheight="0" frameborder="0" height="6347px"></iframe></div>
```

- **Source:** the `[leafly_menu]...[/leafly_menu]` enclosed content (`$content`), author-controlled text.
- **Store:** the shortcode (with its content) is persisted in the post/content.
- **Sink:** `$content` is echoed directly into the double-quoted `src` attribute of the `<iframe>` with
  no `esc_html()` / `esc_url()` / `esc_attr()`.
- **Missing controls:** no output encoding of the content. A value such as
  `"></iframe><script>…</script>` closes the `src` attribute and the `<iframe>` tag and injects
  arbitrary markup.

**Required conditions:** the plugin active; an account able to place a shortcode in content
(Contributor and above by default). The payload executes when the stored content is rendered or
previewed by any viewer.

---

## 4. Impact (C/I/A)

- **Confidentiality (Low):** injected script runs in the viewer's authenticated session and can read
  session-scoped page data / nonces available to that user.
- **Integrity (Low):** the script can drive authenticated actions as the viewer (e.g. an administrator
  previewing the post), within the actions reachable from their role; the content also permits
  arbitrary iframe source injection.
- **Availability (None assessed):** no direct availability impact.

Scope is **Changed**: the injected script executes in the browser security context of a different user
than the low-privileged author who stored it.

---

## 5. Classification

- **CWE:** CWE-79 — Improper Neutralization of Input During Web Page Generation (Stored XSS)
- **CAPEC:** CAPEC-592 — Stored XSS
- **CVSS v3.1 (base):** **6.4 (Medium)**
  `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:L/I:L/A:N`
  - *Scoring note:* `PR:L` reflects the default Contributor+ capability to author shortcodes; Scope
    **Changed** for cross-context execution; `UI:N` because the payload executes whenever the stored
    content is rendered (including editor preview by a reviewer). Same vector as comparable shortcode
    stored-XSS CVEs. CVSS reflects the defect, not the plugin's install base — see §14.

---

## 6. Exploitation scenario

A Contributor creates a post containing `[leafly_menu]"><img src=x onerror=PAYLOAD>[/leafly_menu]`.
The post is submitted for review; when an editor or administrator opens it to review or preview, the
shortcode renders and the unescaped content closes the `<iframe src>` attribute and tag, injecting the
attacker's markup, which executes `PAYLOAD` in the reviewer's authenticated session.

---

## 7. Technical evidence

- **Affected component:** `views/leafly-menu.php` (the `<?php echo $content ?>` inside the `<iframe src>`); `leafly-menu-wordpress.php` — `BD_Leafly_Embed::leafly_shortcode()` and `add_shortcode('leafly_menu', ...)`.
- **Data flow:**
  - *Source:* `[leafly_menu]` enclosed content.
  - *Missing sanitization:* none applied; no `esc_html`/`esc_url`/`esc_attr`.
  - *Sink:* `echo $content` into the `<iframe>`'s double-quoted `src` attribute.

**7.1. Confirmed by source review**
- `leafly_shortcode()` includes `views/leafly-menu.php` with `$content` in scope and returns the buffered output.
- `views/leafly-menu.php` echoes `$content` directly into the `src` attribute with no escaping.
- The attribute is double-quoted, so any value containing `"` (or `">`) breaks out of the attribute/tag context.

**7.2. Dynamic validation (benign, pending per-run)**
Not performed in this pass. A benign confirmation in an isolated lab is to publish/preview a post
containing `[leafly_menu]"><img src=x onerror=console.log(`LEAFLY-XSS-MARKER`)>[/leafly_menu]` and
observe the marker fire in the browser console when the post renders. No real payload, no third-party
systems.

---

## 8. Proof of concept (PoC)

In an authorized lab only:

1. Install WordPress with Leafly Menu for WordPress 0.1 active.
2. As a Contributor, create a post whose body contains:
   ```
   [leafly_menu]"><img src=x onerror=console.log(&#39;LEAFLY-XSS-MARKER&#39;)>[/leafly_menu]
   ```
3. Open the post for preview/review (or view it on the front end).
4. **Verification:** the browser console prints `LEAFLY-XSS-MARKER`, proving the stored content
   executes as script (the benign marker stands in for arbitrary JavaScript).

**PoC limitations:** lab only; benign `console.log` marker only; no third-party systems, no live payloads.

---

## 9. Reproduction steps

1. Deploy WordPress with Leafly Menu for WordPress 0.1 active.
2. Store the benign marker shortcode above as a Contributor.
3. Render/preview the post and confirm the marker executes.
4. Confirm the content was not escaped on output.

---

## 10. Mitigation

- Escape the content at output: use `esc_url()` for the composed iframe `src`, and validate that the
  menu identifier is of the expected form (e.g. a slug of `[A-Za-z0-9._-]`), rejecting anything else.
- Prefer building the URL from a validated menu-slug attribute rather than echoing raw enclosed content;
  prefer `https`.

---

## 11. Fix

```php
// views/leafly-menu.php
$slug = preg_replace( '/[^A-Za-z0-9._-]/', '', (string) $content );
$src  = esc_url( 'https://www.leafly.com/embed/menu/' . $slug . '?initialWidth=1029&childId=leafly-menu' );
?>
<div id="leafly-menu"><iframe src="<?php echo $src; ?>" width="100%" scrolling="no"
    marginheight="0" frameborder="0" height="6347px"></iframe></div>
```

---

## 12. Detection and indicators

- Stored `[leafly_menu]` shortcodes whose content contains `<`, `>`, `"`, `onerror`, `script`, or other markup rather than a plain menu identifier.
- Post content from low-privileged authors containing `[leafly_menu]` with suspicious enclosed values.

---

## 13. Disclosure timeline

| Date | Event |
|------|-------|
| 2026-12-25 | Source identification, static analysis, CVE-absence check |
| 2026-12-25 | Unescaped shortcode-content output confirmed by source review |
| 2026-12-25 | Advisory drafting |
| _pending_ | Vendor contact |
| _pending_ | Vendor confirmation |
| _pending_ | Fix availability |
| _pending_ | Public disclosure |

---

## 14. Vendor communication

- **Vendor:** Drew Poland (bmoredrew)
- **Intended channel:** GitHub issue on the project repository (the plugin ships no security.txt or SECURITY.md).
- **Status:** pending opening.

> Footprint note: a small single-file hobby plugin (version 0.1, Plugin URI points to the GitHub repo).
> No existing CVE found. Reported as an original, previously undocumented finding.

---

## 15. Credits

The vulnerability was identified and reported by:

- **Researcher:** Kembolle Amilkar
- **Contact:** contato@kembolle.com.br
- **Profile:** https://github.com/Kembolle

---

## 16. References

- CWE-79: https://cwe.mitre.org/data/definitions/79.html
- CAPEC-592: https://capec.mitre.org/data/definitions/592.html
- CVSS v3.1 calculator: https://www.first.org/cvss/calculator/3.1
- WordPress escaping (esc_attr / esc_url): https://developer.wordpress.org/apis/security/escaping/
- Project: https://github.com/bmoredrew/Leafly-Menu-WordPress

---

## 17. Revision history

| Version | Date | Change |
|---------|------|--------|
| 1.0 | 2026-12-25 | Initial version (static analysis; stored XSS via `[leafly_menu]` shortcode content) |

---

## 18. Legal notice

This advisory is for **educational and defensive** purposes. Any testing must be performed only in
an authorized, controlled lab environment against hosts the tester owns. It must not be used to
access systems or third-party data without explicit authorization.

---

## 19. Contact

- **Researcher:** Kembolle Amilkar / kembolle.com.br
