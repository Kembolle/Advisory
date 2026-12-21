# Security Advisory — Stored Cross-Site Scripting via the `[juxtapose]` shortcode in Juxtapose

**Internal ID:** RS-ADV-2026-025
**CVE:** pending (not assigned)
**Status:** draft for disclosure

---

## 1. Executive summary

The **Juxtapose** WordPress plugin renders its `[juxtapose]` shortcode by interpolating every shortcode
attribute directly into HTML attributes **with no output escaping** (the source even carries a
`// TODO: Sanitize attributes` comment). All eleven attributes are attacker-controllable, so a user who
can author content with shortcodes (by default Contributor and above) can store JavaScript that
executes in the browser of any user who views or previews the post — including an administrator. This
is a stored cross-site scripting vulnerability.

---

## 2. Affected products

- **Product:** Juxtapose (Federico Cingolani)
- **Analyzed version:** `1.0` — `master` @ commit `1caf704` (2015-05-30; no tagged releases)
- **Component:** `juxtapose.php` — `Juxtapose::shortcode()` (registered via `add_shortcode('juxtapose', ...)`)
- **Endpoint:** any post/page/content where the `[juxtapose ...]` shortcode is stored and rendered (front-end render and editor preview)
- **Access vector:** network, authenticated as any role able to author shortcodes (Contributor and above) — https://github.com/fcingolani/wordpress-juxtapose

**Unaffected products/versions:** not assessed. The analysis was limited to the version above. (The
plugin header references a `wordpress.org/plugins/juxtaposejs/` slug; this advisory covers the GitHub
source at the commit above.)

---

## 3. Vulnerability description

The shortcode handler returns a heredoc with every attribute interpolated unescaped:

```php
// juxtapose.php
// TODO: Sanitize attributes
static function shortcode( $atts ) {
    // ...
    $a = shortcode_atts( array(
        'startingposition'=>50, 'showlabels'=>true, 'showcredits'=>true, 'animate'=>true, 'mode'=>'horizontal',
        'leftsrc'=>'',  'leftlabel'=>'',  'leftcredit'=>'',
        'rightsrc'=>'', 'rightlabel'=>'', 'rightcredit'=>'',
    ), $atts );                                   // defaults only; NO sanitization

    return <<<EOT
<div class="juxtapose" data-startingposition="{$a['startingposition']}" data-showlabels="{$a['showlabels']}" data-showcredits="{$a['showcredits']}" data-animate="{$a['animate']}" data-mode="{$a['mode']}">
  <img src="{$a['leftsrc']}" data-label="{$a['leftlabel']}" data-credit="{$a['leftcredit']}">
  <img src="{$a['rightsrc']}" data-label="{$a['rightlabel']}" data-credit="{$a['rightcredit']}">
</div>
EOT;
}
```

- **Source:** the `[juxtapose ...]` shortcode attributes (author-controlled text).
- **Store:** the shortcode with its attributes is persisted in the post/content.
- **Sink:** the attributes are interpolated into the `data-*` attributes of the wrapper `<div>` and into
  the `src` / `data-label` / `data-credit` attributes of the two `<img>` tags, and returned as the
  shortcode output, with no `esc_attr()` / `esc_url()`.
- **Missing controls:** no output encoding of any attribute; `shortcode_atts()` applies defaults only and
  does not sanitize. A value such as `leftlabel='"><script>…</script>'` breaks out of the `data-label`
  attribute; `leftsrc='x" onerror="…'` breaks out of the `<img src="…">`.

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
    **Changed** for cross-context execution; `UI:N` because the payload executes whenever the stored
    content is rendered (including editor preview by a reviewer). Same scoring as comparable shortcode
    stored-XSS CVEs (e.g. Juicer CVE-2023-0172, 6.8; WP ViewSTL CVE-2025-10135, 6.4). CVSS reflects the
    defect, not the plugin's install base — see §14.

---

## 6. Exploitation scenario

A Contributor creates a post containing `[juxtapose leftlabel='"><img src=x onerror=PAYLOAD>']` (or an
equivalent break-out through any other attribute). The post is submitted for review; when an editor or
administrator opens it to review or preview, the `[juxtapose]` shortcode renders and the unescaped
`data-label` attribute injects the attacker's markup, executing `PAYLOAD` in the reviewer's
authenticated session.

---

## 7. Technical evidence

- **Affected component:** `juxtapose.php` — `Juxtapose::shortcode()` (lines ~25–53; the heredoc output at lines ~46–51); `add_shortcode('juxtapose', ...)` (line ~18). The `// TODO: Sanitize attributes` comment is at line ~24.
- **Data flow:**
  - *Source:* `[juxtapose]` shortcode attributes.
  - *Missing sanitization:* `shortcode_atts()` applies defaults only; no `esc_attr`/`esc_url` on output.
  - *Sink:* interpolation of the attributes into the `data-*`/`src`/`data-label`/`data-credit` HTML attributes of the returned markup.

**7.1. Confirmed by source review**
- `Juxtapose::shortcode()` interpolates all eleven attributes (`startingposition`, `showlabels`, `showcredits`, `animate`, `mode`, `leftsrc`, `leftlabel`, `leftcredit`, `rightsrc`, `rightlabel`, `rightcredit`) into the returned heredoc with no escaping.
- `shortcode_atts()` performs no sanitization; there is no `esc_attr()` / `esc_url()` anywhere in the function, and the author's own `// TODO: Sanitize attributes` comment acknowledges it.

**7.2. Dynamic validation (benign, pending per-run)**
Not performed in this pass. A benign confirmation in an isolated lab is to publish/preview a post
containing `[juxtapose leftlabel='"><img src=x onerror=console.log(`JUXTAPOSE-XSS-MARKER`)>']` and
observe the marker fire in the browser console when the post renders. No real payload, no third-party
systems.

---

## 8. Proof of concept (PoC)

In an authorized lab only:

1. Install WordPress with Juxtapose 1.0 active.
2. As a Contributor, create a post whose body contains:
   ```
   [juxtapose leftlabel='"><img src=x onerror=console.log(&#39;JUXTAPOSE-XSS-MARKER&#39;)>']
   ```
   (equivalently break out of the image source with `leftsrc='x" onerror="console.log(&#39;JUXTAPOSE-XSS-MARKER&#39;)'`).
3. Open the post for preview/review (or view it on the front end).
4. **Verification:** the browser console prints `JUXTAPOSE-XSS-MARKER`, proving the stored attribute
   executes as script (the benign marker stands in for arbitrary JavaScript).

**PoC limitations:** lab only; benign `console.log` marker only; no third-party systems, no live payloads.

---

## 9. Reproduction steps

1. Deploy WordPress with Juxtapose 1.0 active.
2. Store the benign marker shortcode above as a Contributor.
3. Render/preview the post and confirm the marker executes.
4. Confirm no attribute was escaped on output.

---

## 10. Mitigation

- Escape every attribute at output: `esc_url()` for `leftsrc` / `rightsrc`, `esc_attr()` for the
  label / credit / `mode` / `data-*` values, and cast/validate the numeric and boolean attributes
  (`startingposition` via `intval()`; `showlabels` / `showcredits` / `animate` normalized to a
  fixed `true`/`false`).
- Consider an allow-list for `mode` (`horizontal` / `vertical`).

---

## 11. Fix

```php
$startingposition = (int) $a['startingposition'];
$showlabels = $a['showlabels'] ? 'true' : 'false';
$showcredits = $a['showcredits'] ? 'true' : 'false';
$animate = $a['animate'] ? 'true' : 'false';
$mode = in_array($a['mode'], array('horizontal','vertical'), true) ? $a['mode'] : 'horizontal';
$leftsrc = esc_url($a['leftsrc']);   $rightsrc = esc_url($a['rightsrc']);
$leftlabel = esc_attr($a['leftlabel']);   $leftcredit = esc_attr($a['leftcredit']);
$rightlabel = esc_attr($a['rightlabel']); $rightcredit = esc_attr($a['rightcredit']);
// build the markup using only the sanitized locals above
```

---

## 12. Detection and indicators

- Stored `[juxtapose ...]` shortcodes whose attribute values contain `<`, `>`, `"`, `onerror`, or `script` rather than plain URLs/labels.
- Post content from low-privileged authors containing `[juxtapose]` with suspicious `leftsrc` / `rightsrc` / `leftlabel` / `rightlabel` values.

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

- **Vendor:** Federico Cingolani
- **Intended channel:** GitHub issue on the project repository (the plugin ships no security.txt or SECURITY.md).
- **Status:** pending opening.

> Footprint note: a single-file, low-popularity GitHub-primary plugin (last commit 2015). Reported as
> an original, previously undocumented finding.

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
- Project: https://github.com/fcingolani/wordpress-juxtapose

---

## 17. Revision history

| Version | Date | Change |
|---------|------|--------|
| 1.0 | 2026-12-20 | Initial version (static analysis; stored XSS via `[juxtapose]` shortcode attributes) |

---

## 18. Legal notice

This advisory is for **educational and defensive** purposes. Any testing must be performed only in
an authorized, controlled lab environment against hosts the tester owns. It must not be used to
access systems or third-party data without explicit authorization.

---

## 19. Contact

- **Researcher:** Kembolle Amilkar / kembolle.com.br
