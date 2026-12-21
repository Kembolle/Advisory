# Security Advisory — Stored Cross-Site Scripting via the `[thing]` shortcode in ThingView

**Internal ID:** RS-ADV-2026-024
**CVE:** pending (not assigned)
**Status:** draft for disclosure

---

## 1. Executive summary

The **ThingView** WordPress plugin renders its `[thing]` shortcode by concatenating the shortcode's
attributes directly into an inline `<script>` block and into HTML element attributes **with no output
escaping**. Every attribute (`id`, `gridsize`, `gridunit`, `color`, `background`, `class`, `width`,
`height`, `border`) is attacker-controllable and reaches the page unescaped, so a user who can author
content with shortcodes (by default Contributor and above) can store JavaScript that executes in the
browser of any user who views or previews the post — including an administrator. This is a stored
cross-site scripting vulnerability of the same class as the CVEs assigned to comparable STL-viewer
plugins.

---

## 2. Affected products

- **Product:** ThingView (Guillaume Seguin / iXce)
- **Analyzed version:** `0.1` — `master` @ commit `d85a3e8` (2013-08-23; no tagged releases)
- **Component:** `thingview.php` — `thingview_thing_shortcode()` (registered via `add_shortcode('thing', ...)`)
- **Endpoint:** any post/page/content where the `[thing ...]` shortcode is stored and rendered (front-end render and editor preview)
- **Access vector:** network, authenticated as any role able to author shortcodes (Contributor and above) — https://github.com/iXce/wp-thingview

**Unaffected products/versions:** not assessed. The analysis was limited to the version above. This is
a distinct plugin from the similarly scoped "WP ViewSTL" and "ZeM STL Viewer".

---

## 3. Vulnerability description

The shortcode handler builds its output by direct string concatenation of unescaped attributes:

```php
// thingview.php
function thingview_thing_shortcode($attributes) {
    $default_attributes = array('id'=>0,'width'=>'500px','height'=>'360px','class'=>'',
        'color'=>'#86E4FF','background'=>'inherit','border'=>'none','gridsize'=>200,'gridunit'=>10);
    $attributes = shortcode_atts($default_attributes, $attributes, 'thing');   // fills defaults only; NO sanitization
    $file_url = wp_get_attachment_url($attributes['id']);
    // ...
    return '
    <script>
      jQuery(document).ready(function() {
        thingiview' . $attributes['id'] . ' = new Thingiview("thing-' . $attributes['id'] . '", '
            . $attributes['gridsize'] . ', ' . $attributes['gridunit'] . ');
        thingiview' . $attributes['id'] . '.setObjectColor("' . $attributes['color']. '");        // unescaped
        thingiview' . $attributes['id'] . '.setBackgroundColor("' . $attributes['background'] . '"); // unescaped
        // ...
      })
    </script>
    <div id="thing-' . $attributes['id'] . '" class="' . $attributes['class'] .             // unescaped
    '" style="width:' . $attributes['width'] . '; height:' . $attributes['height'] .         // unescaped
           '; border:' . $attributes['border'] . '"></div>';                                 // unescaped
}
add_shortcode( 'thing', 'thingview_thing_shortcode' );
```

- **Source:** the `[thing ...]` shortcode attributes, which are author-controlled text.
- **Store:** the shortcode (with its attributes) is persisted in the post/content.
- **Sink:** the attributes are concatenated into an inline `<script>` (JS string literals for
  `color` / `background`, and bare JS tokens for `id` / `gridsize` / `gridunit`) and into HTML
  attributes (`id`, `class`, `width`, `height`, `border`) and echoed, with no `esc_attr()` /
  `esc_js()` / `esc_html()`.
- **Missing controls:** no output encoding of any attribute; `shortcode_atts()` only applies defaults
  and does not sanitize. A value such as `class='"><script>…</script>'` breaks out of the `class`
  attribute, and `color='");<js>//'` breaks out of the `setObjectColor("…")` JS string.

**Required conditions:** the plugin active; an account able to place a shortcode in content (Contributor
and above by default). The payload executes when the stored content is rendered or previewed by any
viewer.

---

## 4. Impact (C/I/A)

- **Confidentiality (Low):** injected script runs in the viewer's authenticated session and can read
  session-scoped page data / nonces available to that user.
- **Integrity (Low):** the script can drive authenticated actions as the viewer (e.g. an administrator
  previewing the post), within the actions reachable from their role.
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
    **Changed** for cross-context execution. `UI:N` is used because the payload executes whenever the
    stored content is rendered (including editor preview by a reviewer), matching the scoring of the
    comparable STL-viewer stored-XSS CVEs (e.g. WP ViewSTL CVE-2025-10135, 6.4). CVSS reflects the
    defect, not the plugin's (small) install base — see §14.

---

## 6. Exploitation scenario

A Contributor creates a post containing `[thing class='"><img src=x onerror=PAYLOAD>']` (or an
equivalent break-out through `color` / `background`). The post is submitted for review; when an
editor or administrator opens it to review or preview, the `[thing]` shortcode renders and the
unescaped `class` attribute injects the attacker's markup, executing `PAYLOAD` in the
reviewer's authenticated wp-admin/front-end session.

---

## 7. Technical evidence

- **Affected component:** `thingview.php` — `thingview_thing_shortcode()` (lines ~96–134); `add_shortcode('thing', ...)` (line ~135).
- **Data flow:**
  - *Source:* `[thing]` shortcode attributes.
  - *Missing sanitization:* `shortcode_atts()` applies defaults only; no `esc_attr`/`esc_js`/`esc_html` on output.
  - *Sink:* concatenation of the attributes into an inline `<script>` and into HTML attributes, returned/echoed as the shortcode output.

**7.1. Confirmed by source review**
- `thingview_thing_shortcode()` concatenates `id`, `gridsize`, `gridunit`, `color`, `background`, `class`, `width`, `height`, and `border` into its returned HTML/JS with no escaping.
- `shortcode_atts()` performs no sanitization; there is no `esc_attr()` / `esc_js()` / `esc_html()` anywhere in the function.
- Ruled out (scope): the upload handler (`thingview_handle_upload`) reads a WP-core-provided path (`$data['file']`) gated to `application/sla` + `.stl`, not an attacker-chosen path (no traversal/LFI); `thingview_delete_file` likewise acts on a core-provided path.

**7.2. Dynamic validation (benign, pending per-run)**
Not performed in this pass. A benign confirmation in an isolated lab is to publish/preview a post
containing `[thing class='"><img src=x onerror=console.log(`THINGVIEW-XSS-MARKER`)>']` and observe the
marker fire in the browser console when the post renders. No real payload, no third-party systems.

---

## 8. Proof of concept (PoC)

In an authorized lab only:

1. Install WordPress with ThingView 0.1 active.
2. As a Contributor, create a post whose body contains:
   ```
   [thing class='"><img src=x onerror=console.log(&#39;THINGVIEW-XSS-MARKER&#39;)>']
   ```
   (equivalently, break out of the JS string with `color='");console.log(&#39;THINGVIEW-XSS-MARKER&#39;)//'`).
3. Open the post for preview/review (or view it on the front end).
4. **Verification:** the browser console prints `THINGVIEW-XSS-MARKER`, proving the stored attribute
   executes as script (the benign marker stands in for arbitrary JavaScript).

**PoC limitations:** lab only; benign `console.log` marker only; no third-party systems, no live payloads.

---

## 9. Reproduction steps

1. Deploy WordPress with ThingView 0.1 active.
2. Store the benign marker shortcode above as a Contributor.
3. Render/preview the post and confirm the marker executes.
4. Confirm no attribute was escaped on output.

---

## 10. Mitigation

- Escape every attribute at output: `esc_attr()` for HTML attributes (`class`, `width`, `height`,
  `border`, the element `id`), `esc_js()` for values placed inside the inline `<script>` string
  literals (`color`, `background`), and cast/validate numeric attributes (`id`, `gridsize`,
  `gridunit`) with `intval()`.
- Prefer enqueuing configuration via `wp_localize_script()` / data attributes instead of building an
  inline `<script>` from shortcode input.

---

## 11. Fix

```php
$id        = (int) $attributes['id'];
$gridsize  = (int) $attributes['gridsize'];
$gridunit  = (int) $attributes['gridunit'];
$color     = esc_js( $attributes['color'] );
$background = esc_js( $attributes['background'] );
$class     = esc_attr( $attributes['class'] );
$width     = esc_attr( $attributes['width'] );
$height    = esc_attr( $attributes['height'] );
$border    = esc_attr( $attributes['border'] );
// ...build the output using only the sanitized locals above...
return '<div id="thing-' . $id . '" class="' . $class . '" style="width:' . $width
     . '; height:' . $height . '; border:' . $border . '"></div>';
```

---

## 12. Detection and indicators

- Stored `[thing ...]` shortcodes whose attribute values contain `<`, `>`, `"`, `onerror`, `script`, or JS break-out sequences rather than plain colors/sizes.
- Post content from low-privileged authors containing `[thing]` with suspicious `class` / `color` / `background` values.

---

## 13. Disclosure timeline

| Date | Event |
|------|-------|
| 2026-12-20 | Source identification, static analysis, CVE-absence check |
| 2026-12-20 | Unescaped shortcode-attribute output confirmed by source review |
| 2026-12-20 | Advisory drafting |
| _pending_ | Vendor contact |
| _pending_ | Vendor confirmation |
| _pending_ | Fix availability |
| _pending_ | Public disclosure |

---

## 14. Vendor communication

- **Vendor:** Guillaume Seguin (iXce)
- **Intended channel:** GitHub issue on the project repository (the plugin ships no security.txt or SECURITY.md).
- **Status:** pending opening.

> Footprint note: a single-file, low-popularity GitHub-primary plugin (last commit 2013). Reported as
> an original, previously undocumented finding, distinct from the unrelated WP ViewSTL / ZeM STL Viewer
> plugins (which have their own STL-shortcode XSS CVEs).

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
- WordPress escaping (esc_attr / esc_js): https://developer.wordpress.org/apis/security/escaping/
- Project: https://github.com/iXce/wp-thingview

---

## 17. Revision history

| Version | Date | Change |
|---------|------|--------|
| 1.0 | 2026-12-20 | Initial version (static analysis; stored XSS via `[thing]` shortcode attributes) |

---

## 18. Legal notice

This advisory is for **educational and defensive** purposes. Any testing must be performed only in
an authorized, controlled lab environment against hosts the tester owns. It must not be used to
access systems or third-party data without explicit authorization.

---

## 19. Contact

- **Researcher:** Kembolle Amilkar / kembolle.com.br
