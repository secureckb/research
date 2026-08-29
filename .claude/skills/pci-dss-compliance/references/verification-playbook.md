# Verification Playbook

Per-requirement detail for the evidence-gathering step: what to look for, what counts as
evidence, and the false positives each check reliably produces.

Read this alongside `pci_query.py signals --req N`, which emits the ripgrep commands.
The commands find candidates. This file tells you how to read them.

**A grep hit is not a finding.** Every check below produces false positives. Open the
file, read the surrounding code, and decide what it actually demonstrates.

---

## Requirement 1 & 7 — Network and access control

**Look for:** Terraform, CloudFormation, Kubernetes NetworkPolicy, security group rules,
IAM policies.

| Signal | What it may indicate | Common false positive |
| --- | --- | --- |
| `0.0.0.0/0` or `::/0` on ingress | 1.3.1 gap — unrestricted inbound | Port 443 on a public load balancer is expected and fine; the finding is 0.0.0.0/0 on SSH, RDP, or a database port |
| `publicly_accessible = true` on a data store | 1.4.4 gap | Sometimes set on a non-CDE analytics replica — check what data it holds |
| `"Action": "*"` with `"Resource": "*"` | 7.2.2 least-privilege gap | Bootstrap/admin roles used only by a break-glass path; check who can assume it |
| No egress rules defined | 1.3.2 gap — unrestricted outbound | Cloud defaults allow all egress; absence of a rule *is* the finding, not evidence of one |
| `cluster-admin`, `roles/owner`, `AdministratorAccess` | 7.2.2 | Terraform state or CI roles often legitimately need broad scope — check the assume-role conditions |

**What closes it:** default-deny rulesets with documented business justification per
service, protocol, and port (1.2.5), plus the six-monthly ruleset review (1.2.7) which is
a records question, not a code question.

**Blindness:** the repository shows intended configuration, not the running network. Drift
between IaC and production is invisible here. Say so.

---

## Requirement 2 — Secure configuration

**Look for:** Dockerfiles, base images, Ansible/Chef/Puppet, cloud provider config.

- **2.2.2 vendor defaults** — search for default credential pairs. A hit inside a
  `docker-compose.yml` used only for local development is still worth listing, because it
  is how default credentials reach production by accident, but rank it below one in a
  deployment manifest.
- **2.2.4 unnecessary services** — read `EXPOSE` directives and container port lists. A
  container exposing a debug port, a metrics port bound to `0.0.0.0`, or an SSH daemon
  inside an application image is the finding.
- **2.2.5 insecure services** — `telnet`, `ftp://`, `rsh`, `tftp`, SNMPv1/v2c, SMBv1.
  False positive: the string `ftp` inside `sftp` — check the match, `sftp` is fine.
- **2.2.7 non-console admin encrypted** — an `http://` scheme on an admin or management
  endpoint. False positive: `http://localhost` in tests, and `http://` inside XML
  namespace URIs, which are identifiers and never fetched.

---

## Requirement 3 — Stored account data

**This is where an automated check earns the most.** Run `pan_scan.py` first.

- **3.2.1 / 3.3.1** — a `live-pan` or `live-pan-in-test-data` finding is the strongest
  single result this agent can produce. Confirm each by reading the file: a Luhn-valid
  16-digit number is occasionally an order ID or an account number in a non-card sense.
- **3.3.1.2 CVV** — any schema column, model field, log statement, or serializer carrying
  a `cvv`/`cvc`/`cid` name. **Storing this after authorization is prohibited outright,
  with no compensating control and no customized approach available.** It is the single
  most serious finding in this requirement. Handling it in memory during authorization is
  permitted; persisting it is not — so establish which is happening.
- **3.4.1 masking** — read the serializers, API responses, admin views, and log
  formatters. Look for where a PAN field is rendered without a mask. Absence of a masking
  helper anywhere in a codebase that handles PANs is itself the finding.
- **3.5.1 rendered unreadable** — the distinction that matters: **cloud provider volume
  encryption (encrypted EBS, encrypted RDS storage) does not satisfy 3.5.1** for
  non-removable media. Per 3.5.1.2, disk-level encryption is only sufficient on removable
  media; otherwise PAN needs field-level protection as well. Teams frequently believe
  "the database is encrypted" closes this. It does not. Check for column-level
  encryption, application-side encryption, or tokenization.
- **3.5.1.1 keyed hashes** — if hashing is used, it must be keyed. Plain `sha256(pan)` is
  a gap; `hmac_sha256(pan, key)` with managed key material is not.
- **3.6 / 3.7 key management** — look for KMS/HSM usage versus keys in source, config,
  or environment files. `enable_key_rotation` and rotation schedules evidence 3.7.4.

---

## Requirement 4 — Transmission security

- **Disabled certificate validation is the highest-value check here.** `verify=False`
  (Python requests), `rejectUnauthorized: false` (Node), `InsecureSkipVerify: true` (Go),
  `CURLOPT_SSL_VERIFYPEER` set to 0, `NODE_TLS_REJECT_UNAUTHORIZED=0`. Each is a direct
  4.2.1 gap when on a path that carries PAN. False positive: test suites hitting a local
  server with a self-signed certificate — still worth listing, because the pattern gets
  copied into production code.
- **Weak protocol versions** — TLS 1.0/1.1, SSLv3. Check load balancer policies, nginx
  `ssl_protocols`, and application-level TLS configuration.
- **Weak ciphers** — RC4, DES, 3DES, MD5, NULL, EXPORT, anonymous suites. False positive:
  `DES` matching inside `DESCRIPTION`, `descriptor`, or `3DES` in a comment explaining
  its removal. Read the match.
- **4.2.2 messaging** — trace whether any email, SMS, chat, or webhook payload can carry
  a PAN. Receipt templates and support-ticket integrations are the usual culprits.

---

## Requirement 5 — Malware

Largely not determinable from a repository. The exception is **5.4.1 anti-phishing**,
where DNS records (SPF, DKIM, DMARC with `p=reject` or `p=quarantine`) may be defined in
IaC and are checkable. Endpoint anti-malware coverage is a fleet question — mark it
"requires manual evidence" and name what would close it: the agent coverage report.

---

## Requirement 6 — Secure development

- **6.2.4** is the broadest technical check. Work through the attack classes it names:
  - *Injection* — SQL built by string concatenation or f-string interpolation into
    `execute()`. False positive: parameterized queries where the concatenation builds a
    static table name. Read it.
  - *XSS* — `dangerouslySetInnerHTML`, `innerHTML =`, `v-html`, `document.write`,
    template auto-escaping disabled.
  - *Unsafe deserialization* — `pickle.loads`, `yaml.load` without `SafeLoader`,
    `ObjectInputStream`, PHP `unserialize` on untrusted input.
  - *Cryptography misuse* — ECB mode, static or zero IVs, MD5/SHA-1 for security
    purposes, `Math.random()` or `random.random()` for tokens or keys.
  - *Access control* — authorization decided client-side, or an endpoint with no
    server-side check. This one needs reading, not grepping.
  - *CSRF* — protection globally disabled or exempted on state-changing endpoints.
- **6.2.3 code review** — branch protection requiring a non-author approver, plus
  CODEOWNERS. Check the *settings*, not just the presence of a workflow file. A CI job
  named `security` that runs nothing proves nothing.
- **6.3.2 inventory** — committed lockfiles give a resolvable component list; an SBOM
  artifact is stronger. Uncommitted lockfiles are a genuine 6.3.2 gap.
- **6.3.3 patching** — check dependency advisories and their age against the one-month
  window for critical and high. `FROM image:latest` in a Dockerfile defeats reproducible
  patching; pinned digests with a documented update cadence is what good looks like.
- **6.4.2 WAF** — must be *blocking or alerting with immediate investigation*, and
  actively running. A WAF in count-only mode does not meet 6.4.2. Check the mode.
- **6.4.3 payment page scripts** — enumerate every `<script src=>` on a payment page.
  Each needs authorization (a decision record), integrity assurance (SRI hash or an
  equivalent mechanism), and an inventory entry with written justification. Third-party
  tag managers are the common failure: they load arbitrary further scripts, which the
  entity must still account for.
- **6.5.5 live PANs in pre-production** — `pan_scan.py` classifies this as `critical`.
  Also check data-refresh pipelines that copy production data into lower environments.
- **6.5.3 environment separation** — separate cloud accounts or projects is strong
  evidence; a shared account distinguished only by a tag or a name prefix is weak.

---

## Requirement 8 — Identity and authentication

- **8.3.2 credential storage** — bcrypt, scrypt, Argon2, or PBKDF2 with a sufficient work
  factor. MD5, SHA-1, unsalted hashes, reversible encryption, or plaintext are gaps.
  Check the *work factor*, not just the algorithm name.
- **8.3.6 password length** — the minimum is now **12** characters (8 only where the
  system genuinely cannot support 12). A validator still set to 7 or 8 is a gap against
  the raised, now-in-force threshold.
- **8.3.4 lockout** — no more than 10 invalid attempts, minimum 30-minute lockout or
  admin unlock. Rate limiting is not the same control as lockout; note the difference if
  only rate limiting is present.
- **8.2.8 idle timeout** — 15 minutes or less. Check session cookie max-age and the
  server-side idle timeout separately; a long cookie lifetime with a short server-side
  idle window is fine, the reverse is not.
- **8.4.2 MFA for all CDE access** — the highest-impact future-dated requirement. It now
  covers *all* access into the CDE, not only administrative access. Look for MFA
  exclusion groups, `remember this device` windows, and service accounts exempted from
  conditional access. **Blindness:** MFA is usually enforced at an identity provider
  outside the repository. Absence of MFA configuration in code is not evidence of absence
  of MFA — mark this "requires manual evidence" unless you can see the IdP policy.
- **8.5.1 MFA not bypassable** — a break-glass account excluded from MFA needs
  documented, time-limited, management-approved justification. A permanent blanket
  exclusion group is a gap.
- **8.6.2 hardcoded credentials** — check the working tree *and the git history*
  (`git log -p -S<pattern>`). A secret removed in a later commit is still in history and
  still compromised. If you find one, report the location, never the value, and flag that
  rotation is required regardless of whether the code still uses it.

---

## Requirement 9 — Physical

Not determinable from a repository. Mark the whole requirement "requires manual evidence"
unless the user described the physical environment. Do not omit it silently — an
assessment that quietly drops Requirement 9 reads as if it passed.

---

## Requirement 10 — Logging and monitoring

- **10.2.1.x coverage** — walk the seven event categories and check each is actually
  logged: user access to CHD, administrative actions, access to audit logs, invalid access
  attempts, credential changes, log start/stop, system-object create/delete. Most
  applications cover two or three and miss the rest.
- **10.2.2 record contents** — six fields required: user ID, event type, date and time,
  success/failure, origination, and affected data or resource identity. Structured logging
  makes this checkable; free-text logging usually fails it.
- **PAN and SAD in logs** is the cross-cutting failure to check here — it breaches 3.4.1
  and potentially 3.3.1. Look at log statements on payment paths and at exception
  handlers that dump request bodies.
- **10.3.x protection** — immutable or append-only log storage (object lock, WORM
  retention), restricted read access, central aggregation off the originating host.
- **10.5.1 retention** — 12 months total, 3 months immediately available. A retention
  setting of 30 or 90 days is a clear gap; check both the hot store and the archive.
- **10.4.1.1 automated review** — now mandatory. Manual daily log review no longer meets
  it. Look for SIEM correlation and detection rules, not just log shipping.
- **10.6 time sync** — NTP configuration and consistent UTC timestamps.
- **10.7.2 control failure detection** — now applies to all entities. Check for health
  monitoring on each named critical security control system, including the logging
  pipeline itself. "Who alerts when the log shipper dies" is the question.

---

## Requirement 11 — Testing

Mostly records-based. What is checkable from a repository:

- **11.5.2 file integrity monitoring** — presence and configuration of a FIM tool
  (Wazuh, OSSEC, Tripwire, AIDE, Falco), including which paths it watches and its
  comparison frequency (at least weekly).
- **11.6.1 payment page tamper detection** — now mandatory. Look for client-side script
  and header monitoring, and for CSP with a `report-uri`/`report-to` that is actually
  collected and triaged. A CSP header with nobody reading the reports does not meet it.
- Scan and penetration test evidence (11.3, 11.4) is documentary. Mark it "requires
  manual evidence" and name what closes it: the quarterly ASV attestations and the annual
  penetration test report with retest results.
- **11.3.1.2 authenticated internal scanning** is now mandatory — unauthenticated
  internal scans no longer satisfy it. Ask specifically whether scans run credentialed.

---

## Requirement 12 — Policy and programme

Almost entirely documentary. The value the agent adds here is naming precisely which
documents are needed, so the user can gather them:

| Control | Document that closes it |
| --- | --- |
| 12.1.1 | Information security policy, reviewed within 12 months |
| 12.3.1 | One targeted risk analysis per flexible-frequency requirement, senior-management approved |
| 12.3.3 | Cryptographic inventory: algorithms, key sizes, protocols, purposes, locations |
| 12.3.4 | Technology inventory with vendor support status and EOL dates |
| 12.5.1 | System component inventory |
| 12.5.2 | Annual scope confirmation with current data-flow diagrams |
| 12.6.x | Awareness training content and completion records |
| 12.8.5 | Responsibility matrix per third-party service provider |
| 12.10.1 | Incident response plan, tested within 12 months |
| 12.10.7 | Procedure for responding to PAN found where it is not expected |

**12.3.1 is the one to flag hardest.** Every requirement with a flexible frequency now
needs its own documented, management-approved targeted risk analysis. Entities routinely
miss that this is a per-requirement obligation, not a single document.

**12.8.5** matters for any environment using a payment gateway, a hosting provider, or a
cloud platform: the split of requirement ownership must be written down. Cloud shared
responsibility models are not a substitute for the entity's own matrix.
