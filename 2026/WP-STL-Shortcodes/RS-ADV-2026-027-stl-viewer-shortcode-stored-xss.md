# Security Advisory — Stored Cross-Site Scripting via the `[ghstl]` and `[sketchfab]` shortcodes in STL Viewer ShortCode

**Internal ID:** RS-ADV-2026-027
**CVE:** pending (not assigned)
**Status:** draft for disclosure

---

## 1. Executive summary

The **STL Viewer ShortCode** WordPress plugin renders its `[ghstl]` and `[sketchfab]` shortcodes by
concatenating the shortcode attributes directly into a `<script>` / `<iframe>` tag **with no output
escaping**. The `width`, `height` and `path` attributes are attacker-controllable and reach the page
unescaped (the `sanitize_gh()` / `sanitize_sf()` helpers only rewrite the URL prefix; they perform no
HTML escaping), so a user who can author content with shortcodes (by default Contributor and above)
can break out of the double-quoted attribute context and store JavaScript that executes in the
browser of any user who views or previews the post — including an administrator. This is a stored
cross-site scripting vulnerability.

---

## 2. Affected products

- **Product:** STL Viewer ShortCode (Shashi Jain / skjain2)
- **Analyzed version:** `0.1` — `master` @ commit `bb64b07` (no tagged releases)
- **Component:** `gitstl.php` — `github_stl_function()` and `sketchfab_stl_function()` (registered via `add_shortcode("ghstl", ...)` and `add_shortcode("sketchfab", ...)`)
- **Endpoint:** any post/page/content where the `[ghstl ...]` or `[sketchfab ...]` shortcode is stored and rendered (front-end render and editor preview)
- **Access vector:** network, authenticated as any role able to author shortcodes (Contributor and above) — https://github.com/skjain2/WP-STL-Shortcodes

**Unaffected products/versions:** not assessed. The analysis was limited to the version above. This is
a **distinct** plugin from the similarly scoped STL-viewer plugins that have their own separate
shortcode stored-XSS CVEs — WP ViewSTL (`[viewstl]`, CVE-2025-10135), ZeM STL Viewer (`[zemstl]`,
CVE-2026-4081) and the WordPress.org "STL Viewer" (`[stl]`, slug `stl-viewer`). This advisory covers
the GitHub-only plugin by Shashi Jain whose shortcodes are `[ghstl]` and `[sketchfab]`, never published
to the WordPress.org directory (see §14).

---

## 3. Vulnerability description

Both shortcode handlers build their output by direct string concatenation of unescaped attributes:

```php
// gitstl.php
add_shortcode("ghstl", "github_stl_handler");
add_shortcode("sketchfab", "sketchfab_stl_handler");

function github_stl_function($atts) {
   extract(shortcode_atts(array(
      'path' => "/", 'width' => 400, 'height' => 400,
   ), $atts));                                   // defaults only; NO sanitization

   $output = '<script src="https://embed.github.com/view/3d' . sanitize_gh($path)
           . '?height='. $height . '&width='. $width . '"></script>';   // unescaped
   return $output;
}

function sketchfab_stl_function($atts) {
   extract(shortcode_atts(array(
      'path' => "/", 'width' => 400, 'height' => 400,
   ), $atts));

   $output = '<iframe frameborder="0" height="' . $height . '" width="' . $width
           . '" allowFullScreen webkitallowfullscreen="true" mozallowfullscreen="true" src="'
           . sanitize_sf($path) . '?autostart=1&transparent=1&autospin=1&controls=1"></iframe>'; // unescaped
   return $output;
}

// sanitize_gh(): strpos('.com') + preg_replace('/blob\//','') — strips URL prefix, NO HTML escaping
// sanitize_sf(): preg_replace('/show/','embed') — NO HTML escaping
```

- **Source:** the `[ghstl ...]` / `[sketchfab ...]` shortcode attributes (`path`, `width`, `height`), which are author-controlled text.
- **Store:** the shortcode (with its attributes) is persisted in the post/content.
- **Sink:** the attributes are concatenated into the double-quoted `src` of a `<script>` element (`[ghstl]`) and into the double-quoted `height` / `width` / `src` of an `<iframe>` element (`[sketchfab]`), and echoed, with no `esc_attr()` / `esc_url()` / `esc_html()`.
- **Missing controls:** no output encoding of any attribute; `shortcode_atts()` only applies defaults and does not sanitize; `sanitize_gh()` / `sanitize_sf()` only rewrite the URL and do not escape HTML. A value such as `width='400"></script><img src=x onerror=…>'` closes the `src` attribute and the `<script>` tag; `height='400"><svg onload=…>'` breaks out of the `<iframe>`'s `height` attribute.

**Required conditions:** the plugin active; an account able to place a shortcode in content (Contributor
and above by default). The payload executes when the stored content is rendered or previewed by any
viewer.

---

## 4. Impact (C/I/A)

- **Confidentiality (Low):** injected script runs in the viewer's authenticated session and can read
  session-scoped page data / nonces available to that user.
- **Integrity (Low):** the script can drive authenticated actions as the viewer (e.g. an administrator
  previewing the post), within the actions reachable from their role; `path` also permits arbitrary
  iframe/script source injection.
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
    content is rendered (including editor preview by a reviewer). Same vector as the comparable (but
    unrelated) STL-viewer shortcode stored-XSS CVEs (WP ViewSTL CVE-2025-10135, ZeM STL CVE-2026-4081,
    both 6.4). CVSS reflects the defect, not the plugin's install base — see §14.

---

## 6. Exploitation scenario

A Contributor creates a post containing `[ghstl width='400"></script><img src=x onerror=PAYLOAD>']`
(or an equivalent break-out through `height`/`path`, or via the `[sketchfab]` `height`/`width`/`path`
attributes). The post is submitted for review; when an editor or administrator opens it to review or
preview, the shortcode renders and the unescaped attribute closes the surrounding tag and injects the
attacker's markup, executing `PAYLOAD` in the reviewer's authenticated wp-admin/front-end session.

---

## 7. Technical evidence

- **Affected component:** `gitstl.php` — `github_stl_function()` (lines ~22–30), `sketchfab_stl_function()` (lines ~56–64); `sanitize_gh()` (lines ~32–46), `sanitize_sf()` (lines ~73–83); `add_shortcode("ghstl", ...)` / `add_shortcode("sketchfab", ...)` (lines ~12–13).
- **Data flow:**
  - *Source:* `[ghstl]` / `[sketchfab]` shortcode attributes (`path`, `width`, `height`).
  - *Missing sanitization:* `shortcode_atts()` applies defaults only; `sanitize_gh`/`sanitize_sf` rewrite the URL but do not escape; no `esc_attr`/`esc_url`/`esc_html` on output.
  - *Sink:* concatenation of the attributes into the `<script src="...">` (ghstl) and the `<iframe height="..." width="..." src="...">` (sketchfab), returned as the shortcode output.

**7.1. Confirmed by source review**
- `github_stl_function()` concatenates `height` and `width` into the `<script>` `src` attribute, and `path` (via `sanitize_gh`) into the same URL, with no escaping.
- `sketchfab_stl_function()` concatenates `height`, `width` and `path` (via `sanitize_sf`) into the `<iframe>` attributes with no escaping.
- `sanitize_gh()` only does `strpos`/`substr` + `preg_replace('/blob\//','')`; `sanitize_sf()` only does `preg_replace('/show/','embed')` — neither escapes HTML metacharacters.
- The output attributes are double-quoted, so any attribute value containing `"` (or `">`) breaks out of the attribute/tag context.

**7.2. Dynamic validation (benign, pending per-run)**
Not performed in this pass. A benign confirmation in an isolated lab is to publish/preview a post
containing `[ghstl width='400"></script><img src=x onerror=console.log(`STLVIEWER-XSS-MARKER`)>']` and
observe the marker fire in the browser console when the post renders. No real payload, no third-party
systems.

---

## 8. Proof of concept (PoC)

In an authorized lab only:

1. Install WordPress with STL Viewer ShortCode 0.1 active.
2. As a Contributor, create a post whose body contains:
   ```
   [ghstl width='400"></script><img src=x onerror=console.log(&#39;STLVIEWER-XSS-MARKER&#39;)>']
   ```
   (equivalently via sketchfab: `[sketchfab height='400"><img src=x onerror=console.log(&#39;STLVIEWER-XSS-MARKER&#39;)>']`).
3. Open the post for preview/review (or view it on the front end).
4. **Verification:** the browser console prints `STLVIEWER-XSS-MARKER`, proving the stored attribute
   executes as script (the benign marker stands in for arbitrary JavaScript).

**PoC limitations:** lab only; benign `console.log` marker only; no third-party systems, no live payloads.

---

## 9. Reproduction steps

1. Deploy WordPress with STL Viewer ShortCode 0.1 active.
2. Store the benign marker shortcode above as a Contributor.
3. Render/preview the post and confirm the marker executes.
4. Confirm no attribute was escaped on output.

---

## 10. Mitigation

- Escape every attribute at output: `esc_url()` for the composed `src` (validate the GitHub/Sketchfab
  host and path), `esc_attr()` for `width`/`height` (and cast them with `intval()`, since they are
  pixel sizes).
- Do not treat `sanitize_gh()` / `sanitize_sf()` as sanitizers — they only rewrite the URL; add real
  output encoding in addition.

---

## 11. Fix

```php
// github_stl_function()
$height = (int) $height;
$width  = (int) $width;
$src    = esc_url('https://embed.github.com/view/3d' . sanitize_gh($path) . '?height=' . $height . '&width=' . $width);
$output = '<script src="' . $src . '"></script>';

// sketchfab_stl_function()
$height = (int) $height;
$width  = (int) $width;
$src    = esc_url(sanitize_sf($path) . '?autostart=1&transparent=1&autospin=1&controls=1');
$output = '<iframe frameborder="0" height="' . $height . '" width="' . $width
        . '" allowFullScreen webkitallowfullscreen="true" mozallowfullscreen="true" src="' . $src . '"></iframe>';
```

---

## 12. Detection and indicators

- Stored `[ghstl ...]` / `[sketchfab ...]` shortcodes whose attribute values contain `<`, `>`, `"`, `onerror`, `onload`, or `script` rather than plain URLs/sizes.
- Post content from low-privileged authors containing these shortcodes with suspicious `path` / `width` / `height` values.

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

- **Vendor:** Shashi Jain (skjain2)
- **Intended channel:** GitHub issue on the project repository (the plugin ships no security.txt or SECURITY.md).
- **Status:** pending opening.

> Footprint note: a single-file, GitHub-primary plugin (version 0.1, no releases), never published to the
> WordPress.org directory (README: "Copy to your plugins directory and activate manually, for now").
> Reported as an original, previously undocumented finding, **distinct** from the unrelated WP ViewSTL
> (CVE-2025-10135), ZeM STL Viewer (CVE-2026-4081) and WordPress.org "STL Viewer" (slug `stl-viewer`)
> plugins, which have their own separate STL-shortcode stored-XSS CVEs.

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
- Project: https://github.com/skjain2/WP-STL-Shortcodes

---

## 17. Revision history

| Version | Date | Change |
|---------|------|--------|
| 1.0 | 2026-12-25 | Initial version (static analysis; stored XSS via `[ghstl]`/`[sketchfab]` shortcode attributes) |

---

## 18. Legal notice

This advisory is for **educational and defensive** purposes. Any testing must be performed only in
an authorized, controlled lab environment against hosts the tester owns. It must not be used to
access systems or third-party data without explicit authorization.

---

## 19. Contact

- **Researcher:** Kembolle Amilkar / kembolle.com.br
