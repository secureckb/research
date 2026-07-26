# research

Research reports, generated and stored via a Claude Code workflow.

## Usage

From a Claude Code session in this repo:

```
/research-report <topic>
```

Or just ask — "research X for me", "do a deep dive on Y", "brief me on Z".

## How it works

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
   also get the headline findings in chat, so you don't have to open the file to learn
   what came back.

## Layout

```
.claude/skills/research-report/
  SKILL.md                        the workflow
  references/report-template.md   the report structure
reports/                          generated reports, one file per topic
```

To change how reports are structured, edit `references/report-template.md`. To change
how the research is conducted, edit `SKILL.md`.
