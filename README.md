# 🛡️ Security Advisories

**Vulnerability research by [Kembolle Amilkar](https://github.com/Kembolle)**

Security flaws found in open source web applications. Each advisory covers the root cause in the source code, impact, CWE and CVSS classification, a suggested fix and how to detect exploitation.

> 🇧🇷 Pesquisa de vulnerabilidades em aplicações web de código aberto. Cada advisory traz a causa raiz no código, o impacto, a correção sugerida e como detectar a exploração.

## Published CVEs

| CVE | Product | Vulnerability | CVSS 3.1 | Fix | Advisory |
|:--|:--|:--|:-:|:--|:-:|
| [CVE-2026-154851](https://www.cve.org/CVERecord?id=CVE-2026-154851) | modified eCommerce Shopsoftware | SQL injection | 4.7 | ✅ Fixed in [3.3.1](https://github.com/modified-shop/modified-shop/releases/tag/v3.3.1) | [Read](advisory_stats_campaigns_sqli_EN.md) |
| [CVE-2026-154852](https://www.cve.org/CVERecord?id=CVE-2026-154852) | modified eCommerce Shopsoftware | Stored XSS | 2.4 | ✅ Fixed in [3.3.1](https://github.com/modified-shop/modified-shop/releases/tag/v3.3.1) | [Read](advisory_geo_zones_stored_xss_EN.md) |
| [CVE-2026-154853](https://www.cve.org/CVERecord?id=CVE-2026-154853) | modified eCommerce Shopsoftware | Path traversal | 2.7 | ✅ Fixed in [3.3.1](https://github.com/modified-shop/modified-shop/releases/tag/v3.3.1) | [Read](advisory_backup_path_traversal_EN.md) |
| [CVE-2026-154866](https://www.cve.org/CVERecord?id=CVE-2026-154866) | Scriptor | File upload to RCE | 6.3 | ✅ Fixed in [2.2.1](https://github.com/bigin/Scriptor/releases/tag/v2.2.1) | [Read](2026/scriptor/RS-ADV-2026-015-scriptor-upload-rce.md) |
| [CVE-2026-154867](https://www.cve.org/CVERecord?id=CVE-2026-154867) | Scriptor | Brute-force protection bypass | 3.7 | ✅ Fixed in [2.2.1](https://github.com/bigin/Scriptor/releases/tag/v2.2.1) | [Read](2026/scriptor/RS-ADV-2026-016-scriptor-bruteforce-bypass.md) |
| [CVE-2026-156202](https://www.cve.org/CVERecord?id=CVE-2026-156202) | AGcms | File upload to RCE | 6.3 | ❌ Vendor says it is a feature ([issue](https://github.com/AJenbo/agcms/issues/97)) | [Read](2026/AGCMS/RS-ADV-2026-017-agcms-upload-rce_2026.md) |
| [CVE-2026-156516](https://www.cve.org/CVERecord?id=CVE-2026-156516) | php-basic-photo-cms | Unauthenticated SQL injection | 7.3 | No reply yet ([issue](https://github.com/dahaltn/php-basic-photo-cms/issues/1)) | [Read](2026/php-basic-photo-cms/SQLI/RS-ADV-2026-018-photocms-sqli-unauth.md) |
| [CVE-2026-156517](https://www.cve.org/CVERecord?id=CVE-2026-156517) | php-basic-photo-cms | File upload to RCE | 4.7 | No reply yet ([issue](https://github.com/dahaltn/php-basic-photo-cms/issues/1)) | [Read](2026/php-basic-photo-cms/RCE/RS-ADV-2026-019-photocms-upload-rce.md) |
| [CVE-2026-159346](https://vuldb.com/vuln/464976) | CorelyPHP | File upload to RCE | 4.7 | No reply yet ([issue](https://github.com/Dominik-developer/CorelyPHP/issues/16)) | [Read](2026/CorelyPHP/RCE_UPLOAD/RS-ADV-2026-018-corelyphp-upload-rce.md) |
| [CVE-2026-159347](https://vuldb.com/vuln/464977) | CorelyPHP | Stored XSS | 2.4 | No reply yet ([issue](https://github.com/Dominik-developer/CorelyPHP/issues/17)) | [Read](2026/CorelyPHP/XSS/RS-ADV-2026-019-corelyphp-stored-xss.md) |

CVSS scores are the ones assigned by the CNA (VulDB) and may differ from the estimate in each advisory.

Other findings are still under analysis and will be listed here once a CVE is published.

## How I work

1. **Find:** source code review of the affected component
2. **Confirm:** reproduction in an isolated lab, with harmless test payloads
3. **Report:** contact with the maintainer and CVE request
4. **Publish:** advisory with the suggested fix

## Are you a maintainer?

If your project is mentioned here and you have a question, a fix to announce or a correction to request, write to [contato@kembolle.com.br](mailto:contato@kembolle.com.br) or open an [issue](https://github.com/Kembolle/Advisory/issues).

Writing your own advisory? Feel free to use the [template](ADVISORY_TEMPLATE_OFICIAL_EN.md).

## Legal notice

This material is for educational and defensive purposes. Do not test systems without explicit authorization.

[Website](https://www.kembolle.com.br) · [VulDB](https://vuldb.com/user/103028) · [LinkedIn](https://www.linkedin.com/in/kembolle/)
