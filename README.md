# damian-security-research

Public methodology writeups from my independent security research — chained findings, recon techniques, and how attackers actually reach the endpoints defenders forget about.

All targets in these writeups are **anonymized** by design. Findings were reported through responsible-disclosure channels and resolved before publication.

---

## Writeups

| Date | Title | Focus |
|------|-------|-------|
| 2026 | [Passive Recon Chain on a Fortune-500 Auto OEM](writeups/2026-passive-recon-chain-auto-oem.md) | Subdomain takeover → staging leak → internal Sentry DSN, chained end-to-end from public HTTP data |

More writeups shipping regularly. Follow the repo to catch new ones.

---

## Related work

- [`jsleak`](https://github.com/daaameee/jsleak) — Python CLI + library for scanning JavaScript bundles for leaked API keys and secrets (Sentry DSN, AWS, Stripe, Mapbox, Google, GitHub PAT).

---

## About me

Independent security researcher focused on:

- Passive reconnaissance chains — turning public data into actionable attack surface maps
- LLM and agent security — prompt injection, tool-call abuse, output handling
- Web application penetration testing — access control, IDOR, business logic

Open to consulting work on LLM app audits and web app pentests. Reach out at the email in my GitHub profile.

---

## License

Writeups are © the author, released under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/) — you can quote, adapt, and build on them as long as you credit the source.
