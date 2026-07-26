---
name: research-report
description: Research any topic thoroughly and produce a structured markdown report committed to the repo. Use when the user asks to research, investigate, do a deep dive on, brief them on, or write a report about a topic — including bare topic handoffs like "/research-report quantum-safe cryptography" or "research PCI DSS 4.0 SAQ-A changes for me".
---

# Research Report

Turn a topic into a well-sourced, well-organized markdown report that lands in this
repository under `reports/`.

The defining rule of this workflow: **scope before search.** Never start researching
on assumptions. A report answering the wrong question thoroughly is worse than no
report.

## Step 1 — Get the topic

If the user invoked this skill with a topic, use it. If they invoked it with nothing
("I want a research report"), ask what topic — one question, no preamble.

Do not proceed past this step without a topic.

## Step 2 — Ask clarifying questions (required)

Before any searching, use `AskUserQuestion` to pin down scope. Ask **3 questions in a
single call** so the user answers them all at once:

1. **Scope** — how wide and how deep. Options should be concrete for *this* topic, not
   generic. Vary them by what the topic actually admits: time window (last 12 months vs.
   full history), breadth (one vendor vs. landscape survey), angle (technical
   implementation vs. market/commercial vs. regulatory).
2. **Audience** — who reads this and at what level. e.g. "engineers implementing it",
   "compliance/audit reviewers", "executive decision-makers", "me, learning it from
   scratch". This drives vocabulary, how much is assumed, and report length.
3. **Key questions** — what they specifically want answered. Offer 3–4 plausible focal
   questions drawn from the topic, `multiSelect: true`, so they can pick several. Their
   picks become the report's section headers.

Write the options as real, topic-specific choices — a user should be able to answer by
clicking, not by typing "Other" every time.

If the user's opening message already answers one of these clearly, don't re-ask it —
ask only what's genuinely open, and say what you inferred.

After the answers come back, restate the brief in 2–3 lines ("Researching X, scoped to
Y, for audience Z, answering these questions: ...") and start immediately. Don't ask a
second round of questions unless something is truly contradictory.

## Step 3 — Research

Use `WebSearch` and `WebFetch`. Guidelines:

- Run **several searches from different angles**, not one. Query the topic, the topic's
  criticisms, the topic's alternatives, and the primary sources (standards bodies,
  vendor docs, papers, filings) as appropriate.
- **Prefer primary sources.** Official specs, standards text, documentation, and
  original research beat blog summaries. Fetch the actual page rather than trusting a
  search snippet when a claim matters.
- **Note publication dates.** For anything fast-moving, say how current the information
  is and flag when the best available source is stale.
- **Triangulate contested claims.** If sources disagree, report the disagreement rather
  than silently picking one.
- Track every source's title, URL, and date as you go — you need them for the
  references section, and reconstructing them at the end wastes effort.

Scale the effort to the scope answer: a narrow "just the basics" brief may need 4–6
sources; a landscape survey may need 15+.

Do not pad the report with material that doesn't serve the user's key questions.

## Step 4 — Write the report

Follow the structure in `references/report-template.md`.

Writing standards:

- **Lead with the answer.** The executive summary states findings, not what the report
  will cover. A reader should get the substance from the first 150 words.
- **Cite inline.** Attach `[source](url)` to specific factual claims, not just a
  bibliography dump at the bottom.
- **Separate fact from inference.** When you're drawing a conclusion the sources don't
  state outright, say so.
- **Be honest about gaps.** An explicit "what I couldn't determine" section is more
  useful than a confident-sounding report with quiet holes.
- Use tables for comparisons, prose for reasoning. Avoid bullet lists where a paragraph
  reads better.
- Match length to audience: an exec brief is 1–2 pages; an engineering deep dive can run
  long.

## Step 5 — Deposit in the repo

1. Create `reports/` at the repo root if it doesn't exist.
2. Write to `reports/YYYY-MM-DD-<kebab-case-slug>.md` using today's date and a short
   slug from the topic.
3. Commit on the current working branch with a message like
   `Add research report: <topic>`. Do not switch branches.
4. Push with `git push -u origin <current-branch>`.
5. Tell the user the file path and give a 3–5 line summary of the headline findings in
   chat — don't make them open the file to learn what you found.

Do not open a pull request unless the user asks for one.
