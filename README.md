# research

Research reports and compliance tooling, driven by Claude Code skills.

## Skills

| Skill | What it does |
| --- | --- |
| `/research-report <topic>` | Researches a topic and writes a sourced report to `reports/` |
| `/pci-dss-compliance` | Queries PCI DSS v4.0.1 requirements and runs compliance gap assessments |

---

## PCI DSS compliance agent

Queries the PCI DSS v4.0.1 requirements and verifies a codebase or environment against
them. Two ways in:

```
/pci-dss-compliance                          # skill, in the current session
```

or as a subagent, when you want the assessment to run with its own context:

```
Use the pci-dss-auditor agent to check this repo against PCI DSS
```

Or just ask — "what does requirement 8.4.2 say", "run a PCI gap analysis on this repo",
"scan for stored card data".

### What it produces

Evidence and gap findings with file locations — **never a compliance verdict**. Only a
QSA, an ISA, or a properly completed SAQ establishes PCI DSS compliance, recorded in a
Report on Compliance and an Attestation of Compliance. This tool does not produce any of
those, and says so in everything it writes.

### The tools

**`pci_query.py`** — a catalog of 174 controls covering all 12 requirements plus
Appendices A1–A3. Each carries a paraphrased summary, what evidence to look for, whether
it is technically assessable, and for 63 of them, concrete detection patterns.

```bash
scripts/pci_query.py show 8.4.2                      # full detail for a control
scripts/pci_query.py show 8.4                        # prefix match: 8.4.1, 8.4.2, 8.4.3
scripts/pci_query.py search "payment page"           # full-text search
scripts/pci_query.py list --req 6 --future-dated     # filter and compose
scripts/pci_query.py list --evidence-type technical --format checklist
scripts/pci_query.py signals --req 3                 # ready-to-run ripgrep commands
scripts/pci_query.py stats                           # coverage by requirement
```

Formats: `text`, `json`, `checklist`, `signals`.

**`pan_scan.py`** — finds stored account data: card numbers validated by Luhn and IIN
range, and sensitive authentication data indicators including track-data payloads.
Evidence for Requirements 3.2.1, 3.3.1, 6.5.5, and 12.10.7.

```bash
scripts/pan_scan.py .                     # scan a tree
scripts/pan_scan.py . --format json
scripts/pan_scan.py . --sad-only
scripts/pan_scan.py . --fail-on live-pan  # exit 2, for CI gating
```

Findings are **always redacted to the last four digits**, in every output format,
including the PAN embedded inside a matched track payload. Findings are classified as
`test-pan` (a published test card — informational), `live-pan` (high), or
`live-pan-in-test-data` (critical — the Requirement 6.5.5 violation).

It reads text files in a working tree. It cannot see databases, object storage, logs,
backups, or memory, and a clean scan is not evidence of compliance. It skips `.git`,
`node_modules`, `.claude`, build output, and binaries by default; pass a path explicitly
to scan a directory that is otherwise skipped.

### Version handling

The tooling is pinned to **PCI DSS v4.0.1**, the only active version — v3.2.1 retired
2024-03-31. All 51 future-dated v4.x requirements became mandatory on **2025-03-31** and
are treated as in force, with no grace period remaining.

The requirement summaries are **paraphrases for triage and evidence-gathering, not the
normative text**. Requirement text, testing procedures, and applicability notes are
copyright PCI SSC — read them from the
[official document library](https://www.pcisecuritystandards.org/document_library/).

### Layout

```
.claude/agents/pci-dss-auditor.md         subagent definition
.claude/skills/pci-dss-compliance/
  SKILL.md                                the workflow
  references/requirements-4_0_1.json      the 174-control catalog
  references/verification-playbook.md     per-requirement: what to check, what false-positives
  references/assessment-template.md       the gap assessment report structure
  scripts/pci_query.py                    requirement query CLI
  scripts/pan_scan.py                     account data scanner
```

---

## Research reports

```
/research-report <topic>
```

Or just ask — "research X for me", "do a deep dive on Y", "brief me on Z".

1. **Clarify first.** Before any searching, the workflow asks three questions: how wide
   and deep the **scope** should be, who the **audience** is, and which **specific
   questions** you want answered. Your picks become the report's section headers.
2. **Research.** Multiple search angles — the topic, its criticisms, its alternatives,
   and the primary sources. Contested claims are reported as contested, not silently
   resolved.
3. **Write.** A structured report: findings-first executive summary, key takeaways,
   one section per question you asked, analysis with inference marked explicitly, an
   honest account of what couldn't be determined, and a sourced bibliography.
4. **Deposit.** Written to `reports/YYYY-MM-DD-<slug>.md`, committed, and pushed. You
   also get the headline findings in chat.

### Layout

```
.claude/skills/research-report/
  SKILL.md                        the workflow
  references/report-template.md   the report structure
reports/                          generated reports, one file per topic
```

To change how reports are structured, edit `references/report-template.md`. To change
how the research is conducted, edit `SKILL.md`.
