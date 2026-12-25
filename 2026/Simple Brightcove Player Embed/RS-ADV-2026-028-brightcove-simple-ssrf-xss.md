# Security Advisory — Server-Side Request Forgery (and Stored XSS) via the `[bc]` shortcode in Simple Brightcove Player Embed

**Internal ID:** RS-ADV-2026-028
**CVE:** pending (not assigned)
**Status:** draft for disclosure

---

## 1. Executive summary

The **Simple Brightcove Player Embed** WordPress plugin exposes a `[bc]` shortcode that fetches a
user-supplied URL server-side with `file_get_contents()` and no host/scheme restriction beyond "must
be an http(s) URL". A user who can author shortcodes (by default Contributor and above) can therefore
make the WordPress server issue arbitrary outbound HTTP requests to internal hosts, cloud metadata
endpoints (169.254.169.254) and other non-public services — a server-side request forgery (SSRF).
Additionally, the shortcode's error branch echoes the attacker-supplied content back into the page
without output escaping, yielding a stored cross-site scripting (XSS) vulnerability.

---

## 2. Affected products

- **Product:** Simple Brightcove Player Embed (mister-ben)
- **Analyzed version:** `0.8` — `master` @ commit `148a02d` (no tagged releases on GitHub)
- **Component:** `src/brightcove-wordpress-simple.php` — `BC_Shortcode::handle_shortcode()` (registered via `add_shortcode('bc', ...)`)
- **Endpoint:** any post/page/content where the `[bc]...[/bc]` shortcode is stored and rendered (the SSRF fires when the content is rendered; the XSS when it is viewed/previewed)
- **Access vector:** network, authenticated as any role able to author shortcodes (Contributor and above) — https://github.com/mister-ben/Brightcove-Wordpress-Simple

**Unaffected products/versions:** not assessed. The analysis was limited to the version above. This is
the small single-file hobby plugin by "mister-ben" (also distributed on wordpress.org as
`simple-brightcove-player-embed`), **distinct** from Brightcove's own official "Brightcove Video
Connect" plugin.

---

## 3. Vulnerability description

The shortcode handler fetches the enclosed URL server-side:

```php
// src/brightcove-wordpress-simple.php  — BC_Shortcode::handle_shortcode()
static function handle_shortcode($atts, $content = null) {
    extract(shortcode_atts(array('height'=>null,'width'=>null,'autostart'=>null), $atts));

    // Only validation: syntactically a URL and starts with "http"
    if(!filter_var($content, FILTER_VALIDATE_URL) || substr($content, 0, 4) != 'http'){
        return '<p>"' . $content . '" is not a URL.</p>';     // (A) unescaped reflection of $content
    }

    $html = file_get_contents($content);                      // (B) SSRF: fetch attacker-controlled URL
    // ...parse_url()/parse_str()/$http_response_header follow redirects' Location...
    // ...DOMDocument->loadHTML($html); XPath for an <object class="BrightcoveExperience">...
    if ($objects->length == 0) {
        return '<p>There is no player at <a href="' . $content . '">' . $content . '</a>.</p>'; // (A') reflection
    }
    // ...
}
```

- **Source:** the `[bc]...[/bc]` enclosed content (`$content`), author-controlled text.
- **Sink (SSRF):** `file_get_contents($content)` issues an HTTP(S) request to the attacker-chosen host.
  The only gate is `FILTER_VALIDATE_URL` + a literal `http` prefix — there is **no allow-list of hosts,
  no block of loopback / RFC1918 / link-local / cloud-metadata addresses, and no restriction to the
  Brightcove domains** the plugin is meant for. Redirects are implicitly followed (the code reads
  `$http_response_header` for a `Location:` header), widening reach.
- **Sink (XSS):** on the two error branches `$content` is concatenated into the returned HTML with no
  `esc_html()` / `esc_url()`, so a non-URL value such as `<script>…</script>` is reflected and stored.
- **Missing controls:** no SSRF allow-list / internal-address denial; no output escaping of `$content`.

**Required conditions:** the plugin active; `allow_url_fopen` enabled (PHP default on); an account able
to author shortcodes (Contributor and above by default). The SSRF fires whenever the stored `[bc]`
content is rendered.

---

## 4. Impact (C/I/A)

- **Confidentiality (Low):** the server can be driven to request internal-only URLs and cloud metadata
  (e.g. `http://169.254.169.254/latest/meta-data/`). Response bodies are not generally reflected (the
  code only extracts a Brightcove `<object>`), so this is primarily a **blind** SSRF with an error/timing
  oracle; direct data return is limited.
- **Integrity (Low):** the server issues attacker-directed requests to third-party/internal systems
  (scope change), which can trigger state-changing GET endpoints reachable only from inside the network.
- **Availability (None assessed):** no direct availability impact (though large/looping fetches are
  possible).

Scope is **Changed**: the vulnerable component causes effects on systems beyond the web application
(internal services the WordPress host can reach). The secondary XSS executes in the security context of
a different user (reviewer/admin) than the low-privileged author.

---

## 5. Classification

- **CWE:** CWE-918 — Server-Side Request Forgery (primary); CWE-79 — Stored XSS (secondary)
- **CAPEC:** CAPEC-664 — Server Side Request Forgery; CAPEC-592 — Stored XSS
- **CVSS v3.1 (base):** **6.4 (Medium)**
  `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:L/I:L/A:N`
  - *Scoring note:* `PR:L` reflects the default Contributor+ capability to author shortcodes; Scope
    **Changed** because the server reaches other (internal) systems; `C:L/I:L` for a blind SSRF with an
    error/timing oracle and attacker-directed internal requests. This matches the scoring of comparable
    shortcode-SSRF CVEs that fetch a user-supplied URL (e.g. Code Embed CVE-2024-10814, Embed Any
    Document CVE-2025-1043). The secondary stored XSS is independently CVSS 6.4
    (`AV:N/AC:L/PR:L/UI:N/S:C/C:L/I:L/A:N`). CVSS reflects the defect, not the plugin's install base —
    see §14.

---

## 6. Exploitation scenario

A Contributor publishes a post containing `[bc]http://169.254.169.254/latest/meta-data/iam/security-credentials/[/bc]`
(or an internal address such as `http://127.0.0.1:8080/` or `http://10.0.0.5/admin`). When the post is
rendered, the WordPress server performs `file_get_contents()` against that URL from inside the network
perimeter — reaching services and metadata endpoints the attacker cannot reach directly. In parallel,
`[bc]<img src=x onerror=PAYLOAD>[/bc]` fails URL validation and is echoed unescaped into the page,
executing `PAYLOAD` in the viewer's session.

---

## 7. Technical evidence

- **Affected component:** `src/brightcove-wordpress-simple.php` — `BC_Shortcode::handle_shortcode()` (the `file_get_contents($content)` SSRF sink and the two unescaped `$content` error returns); `add_shortcode('bc', ...)` in `BC_Shortcode::init()`.
- **Data flow:**
  - *Source:* `[bc]...[/bc]` enclosed content.
  - *Missing sanitization:* only `FILTER_VALIDATE_URL` + `http` prefix; no host allow-list / internal-IP denial; no `esc_html`/`esc_url` on the error output.
  - *Sink:* `file_get_contents($content)` (SSRF); concatenation of `$content` into returned HTML (XSS).

**7.1. Confirmed by source review**
- `handle_shortcode()` passes `$content` straight to `file_get_contents()` after only a syntactic URL check; there is no restriction to Brightcove hosts and no block of loopback/private/link-local/metadata ranges.
- Redirects are honored: the code inspects `$http_response_header` for a `Location:` header and re-parses it, so a permissive external URL can bounce the fetch to an internal target.
- The two error branches return `'<p>"' . $content . '" is not a URL.</p>'` and `'...<a href="' . $content . '">' . $content . '</a>...'` with no escaping.

**7.2. Dynamic validation (benign, pending per-run)**
Not performed in this pass. Benign lab confirmation: stand up a lab-only HTTP listener on the WordPress
host's network (e.g. `http://127.0.0.1:8000/SSRF-LAB-MARKER`), publish `[bc]http://127.0.0.1:8000/SSRF-LAB-MARKER[/bc]`,
render the post, and observe the inbound request with the marker in the listener's log. For the XSS,
publish `[bc]<img src=x onerror=console.log('BC-XSS-MARKER')>[/bc]` and observe the marker in the
browser console. Lab-controlled hosts only; no third-party or cloud-metadata targets.

---

## 8. Proof of concept (PoC)

In an authorized lab only:

1. Install WordPress with Simple Brightcove Player Embed 0.8 active; start a lab HTTP listener on a host the WordPress server can reach (e.g. `127.0.0.1:8000`).
2. As a Contributor, create a post containing:
   ```
   [bc]http://127.0.0.1:8000/SSRF-LAB-MARKER[/bc]
   ```
3. View/preview the post.
4. **Verification (SSRF):** the lab listener logs an inbound GET for `/SSRF-LAB-MARKER`, proving the server fetched an attacker-chosen internal URL.
5. **Verification (XSS):** publishing `[bc]<img src=x onerror=console.log('BC-XSS-MARKER')>[/bc]` prints `BC-XSS-MARKER` in the browser console when the post renders.

**PoC limitations:** lab only; benign markers only; the SSRF target is a lab-controlled loopback listener, never a third-party or real cloud-metadata endpoint.

---

## 9. Reproduction steps

1. Deploy WordPress with the plugin active and a lab listener reachable from the server.
2. As a Contributor, store `[bc]http://127.0.0.1:8000/SSRF-LAB-MARKER[/bc]`.
3. Render the post and confirm the server-side request reaches the listener.
4. Confirm no host allow-list / internal-range block exists, and that `$content` is unescaped on error.

---

## 10. Mitigation

- Restrict the fetch to the intended Brightcove hosts with an explicit allow-list (e.g. `bcove.me`,
  `*.brightcove.com`, `players.brightcove.net`) checked against the resolved host.
- Before fetching, resolve the host and reject loopback, RFC1918, link-local (169.254/16, incl.
  169.254.169.254), CGNAT and reserved ranges; disable or refuse redirects; prefer `https`.
- Use the WordPress HTTP API (`wp_safe_remote_get()`), which honors the server-side request allow-list,
  instead of `file_get_contents()`.
- Escape all output: `esc_html()` / `esc_url()` for any reflection of `$content` in error messages.

---

## 11. Fix

```php
$url = trim( (string) $content );
$allowed = array( 'bcove.me', 'players.brightcove.net', 'link.brightcove.com' );
$host = wp_parse_url( $url, PHP_URL_HOST );
if ( ! $host || ! in_array( strtolower( $host ), $allowed, true ) ) {
    return '<p>' . esc_html__( 'Unsupported Brightcove URL.', 'simple-brightcove-player-embed' ) . '</p>';
}
$response = wp_safe_remote_get( $url, array( 'redirection' => 0, 'timeout' => 10 ) );
if ( is_wp_error( $response ) ) {
    return '<p>' . esc_html( $response->get_error_message() ) . '</p>';
}
$html = wp_remote_retrieve_body( $response );
// ...parse $html as before...
```

---

## 12. Detection and indicators

- Stored `[bc]` shortcodes whose URL points at loopback/private/link-local/metadata addresses, or whose content contains `<`, `>`, `onerror`, `script`.
- Outbound requests from the web server to `169.254.169.254` or internal hosts correlated with post rendering.

---

## 13. Disclosure timeline

| Date | Event |
|------|-------|
| 2026-12-25 | Source identification, static analysis, CVE-absence check |
| 2026-12-25 | SSRF sink and unescaped error reflection confirmed by source review |
| 2026-12-25 | Advisory drafting |
| _pending_ | Vendor contact |
| _pending_ | Vendor confirmation |
| _pending_ | Fix availability |
| _pending_ | Public disclosure |

---

## 14. Vendor communication

- **Vendor:** mister-ben
- **Intended channel:** GitHub issue on the project repository (the plugin ships no security.txt or SECURITY.md).
- **Status:** pending opening.

> Footprint note: a small single-file hobby plugin (version 0.8, last changed ~2014), also distributed
> on wordpress.org as `simple-brightcove-player-embed`. No existing CVE found for this plugin. Reported
> as an original, previously undocumented finding, **distinct** from Brightcove's official "Brightcove
> Video Connect" plugin.

---

## 15. Credits

The vulnerability was identified and reported by:

- **Researcher:** Kembolle Amilkar
- **Contact:** contato@kembolle.com.br
- **Profile:** https://github.com/Kembolle

---

## 16. References

- CWE-918: https://cwe.mitre.org/data/definitions/918.html
- CWE-79: https://cwe.mitre.org/data/definitions/79.html
- CAPEC-664: https://capec.mitre.org/data/definitions/664.html
- CVSS v3.1 calculator: https://www.first.org/cvss/calculator/3.1
- WordPress HTTP API (wp_safe_remote_get): https://developer.wordpress.org/reference/functions/wp_safe_remote_get/
- Project: https://github.com/mister-ben/Brightcove-Wordpress-Simple

---

## 17. Revision history

| Version | Date | Change |
|---------|------|--------|
| 1.0 | 2026-12-25 | Initial version (static analysis; SSRF via `[bc]` shortcode + secondary stored XSS) |

---

## 18. Legal notice

This advisory is for **educational and defensive** purposes. Any testing must be performed only in
an authorized, controlled lab environment against hosts the tester owns. It must not be used to
access systems or third-party data without explicit authorization.

---

## 19. Contact

- **Researcher:** Kembolle Amilkar / kembolle.com.br
