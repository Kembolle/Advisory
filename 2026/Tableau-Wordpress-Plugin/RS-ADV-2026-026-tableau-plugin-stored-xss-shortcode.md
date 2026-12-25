# Security Advisory — Stored Cross-Site Scripting via the `[tableau]` shortcode in Tableau Plugin

**Internal ID:** RS-ADV-2026-026
**CVE:** pending (not assigned)
**Status:** draft for disclosure

---

## 1. Executive summary

The **Tableau Plugin** for WordPress renders its `[tableau]` shortcode by concatenating every
shortcode attribute directly into an `<iframe>` tag **with no output escaping**. All ten attributes
(`server`, `workbook`, `view`, `tabs`, `toolbar`, `revert`, `refresh`, `width`, `height`,
`linktarget`) are attacker-controllable, so a user who can author content with shortcodes (by default
Contributor and above) can break out of the `src`/`width`/`height` attribute context and store
JavaScript that executes in the browser of any user who views or previews the post — including an
administrator. Because the `server` attribute is interpolated into the iframe's source URL, the same
flaw also allows arbitrary iframe source injection. This is a stored cross-site scripting
vulnerability.

---

## 2. Affected products

- **Product:** Tableau Plugin (Julie Repass / maid0marion)
- **Analyzed version:** `1.0` (plugin header) / `1.01` (changelog, 2012-03-23) — `master` @ commit `32db5b9` (no tagged releases)
- **Component:** `tableau-plugin/tableau-plugin.php` — `tableau_func()` (registered via `add_shortcode('tableau', ...)` and `add_shortcode('tableau-button', ...)`)
- **Endpoint:** any post/page/content where the `[tableau ...]` shortcode is stored and rendered (front-end render and editor preview)
- **Access vector:** network, authenticated as any role able to author shortcodes (Contributor and above) — https://github.com/maid0marion/Tableau-Wordpress-Plugin

**Unaffected products/versions:** not assessed. The analysis was limited to the version above. This is
a **distinct** plugin from the unrelated "Simple Tableau Viz" (garyhukkeri, WordPress.org,
CVE-2025-11817), "TablePress" and "WP-Table Reloaded" plugins, which have their own separate
shortcode stored-XSS CVEs. This advisory covers the GitHub-only plugin by Julie Repass at the commit
above, which was never published to the WordPress.org directory (see §14).

---

## 3. Vulnerability description

The shortcode handler builds its output by direct double-quoted string interpolation of unescaped
attributes:

```php
// tableau-plugin.php
function tableau_func( $atts, $content = null ) {
	extract( shortcode_atts( array(
    	'server'   => 'public.tableausoftware.com',
    	'workbook' => 'workbook_name',
    	'view'     => 'view_name',
		'tabs'     => 'yes',
		'toolbar'  => 'yes',
		'revert'   => '',
		'refresh'  => '',
		'width'    => '800px',
    	'height'   => '600px',
		'linktarget' => '',
		'options'  => array( /* ... */ )
    ), $atts));                                   // defaults only; NO sanitization

	$output = "<iframe src='http://{$server}/views/{$workbook}/{$view}?:embed=yes&:tabs={$tabs}"
	        . "&:toolbar={$toolbar}?:revert={$revert}?:refresh={$refresh}?:linktarget=($linktarget}'"
	        . " width='{$width}' height='{$height}'></iframe>";   // every attribute unescaped
    return $output;
}
add_shortcode( 'tableau', 'tableau_func');
add_shortcode( 'tableau-button', 'tableau_func' );
```

- **Source:** the `[tableau ...]` shortcode attributes, which are author-controlled text.
- **Store:** the shortcode (with its attributes) is persisted in the post/content.
- **Sink:** the attributes are concatenated into the single-quoted HTML attributes of an `<iframe>`
  element (`src`, `width`, `height`) and echoed as the shortcode output, with no `esc_attr()` /
  `esc_url()` / `esc_html()`.
- **Missing controls:** no output encoding of any attribute; `shortcode_atts()` only applies defaults
  and does not sanitize. A value such as `server="'><script>…</script>"` closes the single-quoted
  `src` attribute and the `<iframe>` tag; a value such as `height="600px' onload='…"` breaks out of
  the `height` attribute to add an event handler.

**Required conditions:** the plugin active; an account able to place a shortcode in content
(Contributor and above by default). The payload executes when the stored content is rendered or
previewed by any viewer.

---

## 4. Impact (C/I/A)

- **Confidentiality (Low):** injected script runs in the viewer's authenticated session and can read
  session-scoped page data / nonces available to that user.
- **Integrity (Low):** the script can drive authenticated actions as the viewer (e.g. an administrator
  previewing the post), within the actions reachable from their role; the `server` attribute also
  lets the author point the embedded iframe at an arbitrary origin (content/redirect injection).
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
    content is rendered (including editor preview by a reviewer). This is the same vector assigned to
    the comparable (but unrelated) shortcode stored-XSS CVEs, e.g. Simple Tableau Viz CVE-2025-11817
    (6.4). CVSS reflects the defect, not the plugin's install base — see §14.

---

## 6. Exploitation scenario

A Contributor creates a post containing `[tableau server="'><img src=x onerror=PAYLOAD>"]` (or an
equivalent break-out through `height`/`width`). The post is submitted for review; when an editor or
administrator opens it to review or preview, the `[tableau]` shortcode renders and the unescaped
`server` attribute closes the `src` attribute and the `<iframe>` element, injecting the attacker's
markup, which executes `PAYLOAD` in the reviewer's authenticated wp-admin/front-end session.

---

## 7. Technical evidence

- **Affected component:** `tableau-plugin/tableau-plugin.php` — `tableau_func()` (lines ~25–47); `add_shortcode('tableau', 'tableau_func')` and `add_shortcode('tableau-button', 'tableau_func')` (lines ~49–50).
- **Data flow:**
  - *Source:* `[tableau]` shortcode attributes.
  - *Missing sanitization:* `shortcode_atts()` applies defaults only; no `esc_attr`/`esc_url`/`esc_html` on output.
  - *Sink:* concatenation of the attributes into the `src`/`width`/`height` attributes of a returned `<iframe>` element.

**7.1. Confirmed by source review**
- `tableau_func()` interpolates `server`, `workbook`, `view`, `tabs`, `toolbar`, `revert`, `refresh`, `width`, `height` and `linktarget` into its returned `<iframe>` string with no escaping.
- `shortcode_atts()` performs no sanitization; there is no `esc_attr()` / `esc_url()` / `esc_html()` anywhere in the function.
- The output attributes are single-quoted (`src='…'`, `width='…'`, `height='…'`), so any attribute value containing a single quote (or `'>`) breaks out of the attribute/tag context.
- Ruled out (scope): the plugin has no other dynamic output path; `tableau_addbuttons()` / `add_tableau_mce_plugin()` only register an editor button and a static TinyMCE plugin URL, and gate on `current_user_can('edit_posts'|'edit_pages')`.

**7.2. Dynamic validation (benign, pending per-run)**
Not performed in this pass. A benign confirmation in an isolated lab is to publish/preview a post
containing `[tableau server="'><img src=x onerror=console.log(`TABLEAU-XSS-MARKER`)>"]` and observe
the marker fire in the browser console when the post renders. No real payload, no third-party systems.

---

## 8. Proof of concept (PoC)

In an authorized lab only:

1. Install WordPress with Tableau Plugin 1.0/1.01 active.
2. As a Contributor, create a post whose body contains:
   ```
   [tableau server="'><img src=x onerror=console.log(&#39;TABLEAU-XSS-MARKER&#39;)>"]
   ```
   (equivalently break out of the `height` attribute with `height="600px' onmouseover='console.log(&#39;TABLEAU-XSS-MARKER&#39;)"`).
3. Open the post for preview/review (or view it on the front end).
4. **Verification:** the browser console prints `TABLEAU-XSS-MARKER`, proving the stored attribute
   executes as script (the benign marker stands in for arbitrary JavaScript).

**PoC limitations:** lab only; benign `console.log` marker only; no third-party systems, no live payloads.

---

## 9. Reproduction steps

1. Deploy WordPress with Tableau Plugin 1.0/1.01 active.
2. Store the benign marker shortcode above as a Contributor.
3. Render/preview the post and confirm the marker executes.
4. Confirm no attribute was escaped on output.

---

## 10. Mitigation

- Escape every attribute at output: `esc_url()` for the composed iframe `src` (and validate the
  `server`/`workbook`/`view` components that build it), `esc_attr()` for `width`, `height`,
  `tabs`, `toolbar`, `revert`, `refresh`, `linktarget`.
- Build the URL from validated components (allow-list the `server` host, URL-encode `workbook`/`view`
  path segments) rather than raw interpolation; prefer `https`.
- Consider an allow-list for `tabs`/`toolbar` (`yes`/`no`) and numeric/`px` validation for
  `width`/`height`.

---

## 11. Fix

```php
$server   = esc_attr( $server );            // or allow-list the host
$workbook = rawurlencode( $workbook );
$view     = rawurlencode( $view );
$tabs     = in_array( $tabs, array('yes','no'), true ) ? $tabs : 'yes';
$toolbar  = in_array( $toolbar, array('yes','no'), true ) ? $toolbar : 'yes';
$width    = esc_attr( $width );
$height   = esc_attr( $height );
$src      = esc_url( "https://{$server}/views/{$workbook}/{$view}?:embed=yes&:tabs={$tabs}&:toolbar={$toolbar}" );
$output   = "<iframe src='{$src}' width='{$width}' height='{$height}'></iframe>";
return $output;
```

---

## 12. Detection and indicators

- Stored `[tableau ...]` shortcodes whose attribute values contain `<`, `>`, `"`, `'`, `onerror`, `onload`, `onmouseover`, or `script` rather than plain host/workbook/view/size values.
- Post content from low-privileged authors containing `[tableau]` with suspicious `server` / `width` / `height` values.

---

## 13. Disclosure timeline

| Date | Event |
|------|-------|
| 2026-12-25 | Source identification, static analysis, CVE-absence check |
| 2026-12-25 | Unescaped shortcode-attribute output confirmed by source review |
| 2026-12-25 | Advisory drafting |
| _pending_ | Vendor contact |
| _pending_ | Vendor confirmation |
| _pending_ | Fix availability |
| _pending_ | Public disclosure |

---

## 14. Vendor communication

- **Vendor:** Julie Repass (maid0marion)
- **Intended channel:** GitHub issue on the project repository (the plugin ships no security.txt or SECURITY.md).
- **Status:** pending opening.

> Footprint note: a single-file, GitHub-primary plugin (version 1.01, last changed 2012-03-23), never
> published to the WordPress.org directory (README: "What about installing this feature via a shared
> Wordpress Plugin? That is the plan."). Reported as an original, previously undocumented finding,
> **distinct** from the unrelated Simple Tableau Viz (CVE-2025-11817), TablePress and WP-Table
> Reloaded plugins, which have their own separate shortcode stored-XSS CVEs.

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
- Project: https://github.com/maid0marion/Tableau-Wordpress-Plugin

---

## 17. Revision history

| Version | Date | Change |
|---------|------|--------|
| 1.0 | 2026-12-25 | Initial version (static analysis; stored XSS via `[tableau]` shortcode attributes) |

---

## 18. Legal notice

This advisory is for **educational and defensive** purposes. Any testing must be performed only in
an authorized, controlled lab environment against hosts the tester owns. It must not be used to
access systems or third-party data without explicit authorization.

---

## 19. Contact

- **Researcher:** Kembolle Amilkar / kembolle.com.br
