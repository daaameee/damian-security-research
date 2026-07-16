# Passive Recon Chain on a Fortune-500 Auto OEM

*How I chained a subdomain takeover into a staging-environment leak into an internal Sentry DSN exposure — entirely from public HTTP headers and client-side JavaScript, without touching a single authenticated endpoint.*

---

## TL;DR

Three findings, one narrative:

1. **Dangling DNS → subdomain takeover.** A subdomain of the target's primary domain resolved to Cloudinary infrastructure the target no longer owned. An attacker could claim the resource and serve content under the target's brand.
2. **Staging domains leaked via client-side JS.** The production auth flow's JavaScript bundle referenced staging hostnames (`*-stage.target.example`) that do not resolve in public DNS but respond directly when addressed. One of them exposed a datacenter tag that decoded into a full physical location + role fingerprint.
3. **Internal Sentry DSN token in a public config file.** The staging auth server served a JS config referencing a Sentry DSN — including the auth token — pointing to the target's internal error-tracking infrastructure. Same token confirmed on both US and EU engineering clusters: the misconfiguration is global.

Every step used commands anyone can run without authentication:

```
assetfinder → httpx → curl -I / -Ik → JS bundle read → config file read
```

Total wall clock: ~6 hours. Total interaction footprint: HTTP HEAD requests + reading publicly served JS.

---

## Why this chain matters for triage

A single subdomain takeover is a moderate finding — real, but isolated. Three findings that each came from the previous one tell the triager:

- The researcher understood the target's architecture, not just its DNS
- Every finding maps to an attacker step, not to a scanner rule
- The exposure is systemic (US + EU parity confirms it), not a stray misconfiguration

That narrative pays 2-3× vs. reporting the takeover alone. It also gives the target's blue team something actionable at the architecture level, not just a one-line DNS fix.

---

## Methodology

### Step 1 — Subdomain enumeration (passive)

```
assetfinder target.com | grep "\.target\.com$" | sort -u > clean_subdomains.txt
```

`assetfinder` aggregates data from public sources (CT logs, VirusTotal, HackerTarget, ThreatMiner, etc.). Nothing hits the target's servers directly. The `grep` anchors to the exact TLD so wildcards from third-party services don't leak in. `sort -u` deduplicates.

Result: hundreds of subdomains, zero requests to the target's infrastructure.

### Step 2 — Live host discovery

```
cat clean_subdomains.txt | ~/go/bin/httpx -status-code -title
```

`httpx` sends one HEAD per host in parallel and returns status code + `<title>`. Sub-second per host at concurrency 50. Useful patterns from output:

- `200` + `<title>` matching the parent brand → normal production
- `404` + `<title>` naming a third-party service → **takeover candidate**
- `403` + generic error → Akamai/Cloudflare edge, no takeover
- No response → dead DNS or firewalled

The takeover candidates are the ones where the response body reveals a *different* vendor than the domain owner.

### Step 3 — Header fingerprinting

```
curl -I https://<subdomain>.target.com
```

`-I` sends HEAD only. The response headers are worth more than the body: they identify WAFs, CDNs, load balancers, backend frameworks, and sometimes datacenter IDs.

The production auth subdomain returned:
- `set-cookie: _abck=...`
- `set-cookie: bm_sz=...`
- `x-edgeconnect: ...`

Signature: **Akamai Bot Manager.** Filed for later — worth knowing which subdomains sit behind the strongest bot protection vs. the ones that don't.

---

## Finding 1 — Dangling DNS → Cloudinary Subdomain Takeover

**Target:** `digitalassets-learning.target.com`
**Severity:** High
**Method:** DNS resolution + HEAD

`httpx` flagged the subdomain with `[404] [Cloudinary Error Page]`. Manual confirmation:

```
curl -Ik https://digitalassets-learning.target.com
```

Response:
```
HTTP/2 404
server: Cloudinary
x-cld-error: Resource not found
```

The DNS still points to Cloudinary, but the Cloudinary resource it references is unclaimed. Any attacker can create a Cloudinary account, register the same resource identifier, and serve arbitrary content under the target's trusted domain — including HTML, JS, and images.

### Impact
- Phishing pages served under a domain that passes SPF/DMARC and matches the target's brand — victims verify the URL and trust it
- Malicious JavaScript hosted on a trusted-origin domain (potential XSS against users who trust that origin)
- Reputational damage: malicious content served under an official target domain

### Root cause
The target provisioned a Cloudinary resource at some point, then decommissioned the Cloudinary account without removing the DNS `CNAME`. The dangling DNS is now weaponizable by anyone who can create a Cloudinary account (free, no verification).

### Remediation
- **Immediate:** Remove the DNS record
- **Long-term:** Audit every subdomain pointing to a third-party service (GitHub Pages, Cloudinary, Heroku, S3, Fastly, Netlify, etc.) and verify the referenced resource still exists and is owned by the target's account

---

## Finding 2 — Staging Domains Exposed via Client-Side JS Bundle

**Targets:** `business-stage.target.example`, `stg-partners.target.example`, `auth-stage.target.example`
**Severity:** Medium (info disclosure + expanded attack surface)
**Method:** JS bundle inspection

Reading the production auth page's bundled JavaScript revealed hostnames that **do not resolve in public DNS**. They only respond when addressed directly. The target's client-side code is describing internal infrastructure the target has not published.

Each of these is a staging environment. Staging environments routinely have:
- Weaker auth (or none)
- Debug endpoints enabled
- No WAF in front of them (WAF budget is spent on production)
- Real production data mirrored in (for testing "realistic" scenarios)
- Verbose error responses that leak internal architecture

### The datacenter header

Hitting one of them directly:

```
curl -Ik https://auth-stage.target.example
```

Returned header:
```
x-datacenter: eu-fra12-stg-sso
```

Decoded:
- **eu** — Europe region
- **fra12** — Frankfurt datacenter, rack 12
- **stg** — staging environment
- **sso** — Single Sign-On service class

Four tokens, one line, and you now know the physical location, environment role, and service function of an internal auth server. **A staging SSO server should not be reachable from the public internet. This one is.**

### Compounding factor — captcha disabled

The staging auth server's config included:

```javascript
captcha: { enabled: false }
```

Combined with public reachability: credential stuffing and password spraying have no bot protection here. Any attacker who found this server via the JS bundle can spray it directly, no captcha rate-limiting, no WAF layer.

---

## Finding 3 — Internal Sentry DSN Token in Public Config

**Target:** Sentry error-tracking DSN pointing at internal infrastructure
**Severity:** High (credential exposure + internal hostname disclosure)
**Method:** JS config file read

### The chain

1. Passive subdomain enumeration surfaced an engineering auth subdomain not documented anywhere public
2. Fetching that server's landing page revealed a reference to a JS config file (name deterministic-looking, but not indexed)
3. Fetching the config file returned Sentry DSN in plaintext

The DSN string had the standard Sentry format:

```
https://<32-char-hex-token>@<internal-sentry-hostname>/<project-id>
```

The hostname pointed at the target's own Sentry deployment on a private cloud domain, not the public `sentry.io`. That fact alone is architecture disclosure — most researchers assume Sentry is hosted at `sentry.io`; when the target self-hosts, the internal hostname pattern reveals internal DNS conventions the target never intended to publish.

### What the DSN actually gives an attacker

- **Internal infrastructure hostname** — normally impossible to enumerate from outside; now known
- **A valid write token** for the Sentry project — the DSN's whole purpose is to authenticate crash reports
- **Project ID** — combined with the token, sufficient to submit events

Attack paths:
- **Log poisoning / burial:** Flood the Sentry project with synthetic errors to bury real crash reports the blue team relies on
- **Foothold enumeration:** The token authenticates a specific project. Attempting reads/writes against adjacent projects with the same host reveals whether project ID is the only auth boundary
- **Sensitive data collection:** Sentry crash reports frequently contain stack traces, environment variables, session identifiers, and internal API URLs — all data that attackers otherwise cannot access

### Cross-region parity — this is systemic

The same DSN, same 32-char token, same project ID was present on **multiple regional** engineering auth clusters:

```
Region A: https://<token>@<internal-sentry-hostname>/<project-id>
Region B: https://<token>@<internal-sentry-hostname>/<project-id>
```

Same token. Same host reference. This means:
- The staging build pipeline bakes the same DSN into every regional deployment
- The exposure is not a per-region misconfiguration; it's a per-artifact one
- Fixing one region doesn't fix the others — the fix has to happen at the build/config layer

That framing turns the finding from "one URL leaks a token" into "the entire staging cluster shares one leaked credential." Higher payout, better remediation guidance for the blue team.

---

## The full chain end-to-end

An attacker with no prior knowledge, no credentials, and no interaction with the target reaches all three findings via:

1. `assetfinder target.com` — finds `<eng-hostname>` not documented publicly
2. Fetches that hostname's HTML — references `/config-<hash>.js`
3. Fetches the config — Sentry DSN plaintext
4. Independently: any subdomain with `[Cloudinary Error]` output → takeover candidate

Total commands: 4 shell invocations. Zero exploitation. Zero authenticated requests. Zero traffic that would trigger a WAF alert.

---

## Timeline

| T+ | Action | Output |
|----|--------|--------|
| 0h | Passive subdomain enumeration (`assetfinder`) | Hundreds of subdomains |
| 30min | Live host discovery (`httpx`) | Cloudinary error page flagged |
| 1h | Manual HEAD confirmation | Subdomain takeover finding confirmed |
| 3h | JS bundle inspection on production auth page | Staging hostnames surfaced |
| 4h | Direct HEAD against staging | `x-datacenter` header decoded |
| 5h | Config file read on eng auth server | Sentry DSN token found |
| 6h | Cross-region check (US vs EU) | Same token → systemic exposure confirmed |

---

## Responsible disclosure

This chain was submitted to the target's bug bounty program. All findings were passive:
- No exploitation was attempted
- The Cloudinary resource was not claimed
- No credentials were used against staging auth
- The Sentry token was not used to submit events
- Only publicly accessible HTTP responses and JavaScript sources were read

The target's name, exact hostnames, tokens, and identifiers have been redacted from this writeup at the request of responsible disclosure norms.

---

## What I'd do next on a similar target

- **Continuous monitoring** of dangling DNS candidates via `subjack` or `dnsx` + a takeover-fingerprint list (Cloudinary, S3, Heroku, GitHub Pages, Fastly, Netlify — the vendor list stays roughly the same)
- **Every production JS bundle gets grepped** for staging hostnames, config file references, and known secret-shaped strings (that's what my [`jsleak`](https://github.com/daaameee/jsleak) does automatically for six credential types)
- **Datacenter header decoding** as a first-pass fingerprint on any infrastructure that returns one — `x-datacenter`, `x-served-by`, `x-cache-hit`, `via`, `x-served-region`
- **Config file hunting** — when a subdomain serves a landing page, the linked `/config-*.js` / `/env.js` / `/settings.json` files are frequently the highest-EV read of the whole engagement

---

*Findings resolved by the target between initial disclosure and this writeup — no active exposure remains.*
