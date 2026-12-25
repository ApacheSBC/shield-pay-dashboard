# Security scope and threat model

ShieldPay is a loopback-only simulation using seeded fictional records. The browser, Express API, SQLite storage and optional webhook boundary are distinct trust boundaries. No real payment authorisation occurs.

| Threat | Existing or added mitigation | Verification / limits |
|---|---|---|
| Unauthenticated or tampered tokens | RS256 verification, session version checks | HTTP rejection tests; source checks |
| Merchant accesses another merchant's data | Parameterised ownership queries | HTTP cross-merchant read, update and payment denial tests |
| Merchant invokes admin API | Server-side role check | HTTP role test |
| Exposure of card data | AES-GCM storage and masked response/export | HTTP export and payment response tests; encryption is field-level |
| Invalid input | Zod and expiry validation, safe integer payment amount and card/customer match | HTTP invalid expiry test; not exhaustive |
| Server-side request forgery | Destination filtering, optional allowlist, outbound disabled by default, redirects rejected | Helper tests; DNS rebinding is not fully mitigated when delivery enabled |
| Forged inbound event | Shared token, HMAC and timestamp window | HTTP missing token, modified body and valid synthetic event tests; no replay cache |
| Vulnerable dependencies | Locked dependency updates and high/critical advisory gate | npm audit report is point-in-time; not a full supply-chain assessment |
| Secret leakage | Ignored local configuration and database files, masked response fields, sanitized errors/logs | Source checks and tracked-database gate; historical blobs not erased |

## Explicit residual risks

- Synthetic PAN/CVV are retained in encrypted form for the original exercise. Real CVV must not be stored after authorisation, even encrypted; never enter genuine payment details. This is not PCI DSS compliance.
- Demo credentials are intentionally public and must never be reused. Local HTTP, development session storage and seeded defaults are not for production.
- No live deployment, production key management, penetration test, independent security audit or payment processor integration is claimed.
- The outbound webhook implementation is illustrative; do not enable it without an explicitly authorised local-lab scenario, controlled egress and independent review. Registration may perform DNS lookups; automated tests do not send external webhooks.
- SQLite runtime sidecars were tracked in the original repository. Removal from the current revision and ignore rules do not erase Git history or prove historical contents safe. Historical files may contain data remnants; their contents have not been verified. Treat any real credentials used in earlier revisions as exposed. History review and any rotation/purge are separate from this change.
- Existing course instructions and constraints apply to course submissions. The portfolio checks are not a claim of course completion or Arko findings.
