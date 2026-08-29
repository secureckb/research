# Assessment Report Template

The skeleton for a gap assessment. Drop sections that don't apply; don't invent content
to fill a heading. Sections 2, 4, and 6 are mandatory and must never be omitted —
together they are what keeps the report honest about what it does and does not show.

```markdown
# PCI DSS v4.0.1 Gap Assessment — <scope>

**Prepared:** YYYY-MM-DD
**Standard:** PCI DSS v4.0.1 (the only active version; all future-dated requirements in force since 2025-03-31)
**Entity role:** <merchant | service provider> — <e-commerce | card-present | MOTO | mixed>
**Assessed:** <what was actually examined — repository, IaC, described environment>
**Assessed by:** Automated analysis, unvalidated

> This is a gap assessment, not a compliance validation. It is not a Report on
> Compliance, not an Attestation of Compliance, and not a Self-Assessment
> Questionnaire. Only a QSA, an ISA, or a properly completed SAQ establishes PCI DSS
> compliance. Findings below are evidence and gaps, not a compliance determination.

---

## 1. Summary

What is wrong and how serious, in the first 150 words. Lead with the most severe gap.
State the count of gaps by severity and the count of controls that could not be assessed
from the available evidence. No throat-clearing.

## 2. Scope and Limits of This Assessment

**What was examined:** be specific — paths, repositories, configuration files.

**What was NOT examined, and therefore cannot be concluded on:**

- The running production environment, and any drift from the configuration in code
- Identity provider policy enforced outside this repository (bears directly on 8.4.x)
- Databases, object storage, log stores, backups, and memory (bears on 3.2.1, 3.5.1)
- Physical facilities and media handling (all of Requirement 9)
- Personnel practices, training records, and policy documents (most of Requirement 12)
- Third-party service provider control implementation

**Derived CDE boundary:** where account data was observed to enter, flow, and rest, and
which components that places in scope. State the confidence in this boundary.

## 3. Findings by Severity

Ranked by risk to account data, not by requirement number.

| # | Req | Control | Status | Finding | Location |
| --- | --- | --- | --- | --- | --- |
| 1 | 3 | 3.3.1.2 | Gap identified | CVV persisted after authorization | `src/pay.py:88` |

Status vocabulary: Evidence observed · Gap identified · Partial · Requires manual
evidence · Not applicable.

## 4. Detail by Requirement

One `###` per principal requirement in scope. For each: what was checked, what was
found, and what closes it. **Do not omit a requirement because nothing was checkable** —
say that nothing was checkable and what evidence would be needed.

### Requirement N — <title>

**Checked:** the specific controls examined and how.
**Found:** observations, with `file:line` for each.
**Gaps:** each with the control ID and what would close it.
**Not determinable here:** which controls need manual evidence, and precisely which
document or record would settle each.

## 5. Stored Account Data Scan

Results of `pan_scan.py`. Card numbers appear redacted to the last four digits — never
record a full PAN in this report.

| Severity | Classification | Location | Requirements |
| --- | --- | --- | --- |

If the scan was clean, state plainly that a clean scan of a working tree is not evidence
that account data is absent from the environment, and name what a real data discovery
exercise would need to cover.

## 6. Controls Requiring Manual Evidence

Everything that could not be determined from the artifacts, with the specific document,
record, or observation that would close each. This is the user's evidence-gathering list
— make it actionable, grouped by who would produce it.

| Control | Evidence needed | Who holds it |
| --- | --- | --- |

## 7. Remediation Priorities

Ordered by risk to account data, with effort noted where it is knowable. Prohibited
practices — storing SAD after authorization above all — come first regardless of effort,
because no compensating control or customized approach is available for them.

| Priority | Control | Action | Effort |
| --- | --- | --- | --- |

## 8. Next Steps Toward Validation

What this assessment does not do and what would come next: the applicable SAQ type or a
RoC, the ASV scanning and penetration testing obligations, and the evidence set a QSA
would ask for. Point at the official document library for the normative text.

## 9. References

| # | Source | Publisher | Date | Link |
| --- | --- | --- | --- | --- |
| 1 | PCI DSS v4.0.1 | PCI Security Standards Council | 2024-06 | https://www.pcisecuritystandards.org/document_library/ |
```
