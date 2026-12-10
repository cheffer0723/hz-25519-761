# MEMORY: read this first, and add to it after every PR

Started 2026-12-10 at Chris's direction, in the live chat: every repo gets this file, every agent reads it first, and every agent adds an entry after each PR. It is memory, not law. If it disagrees with Chris or with the code, they win.

## How to use this file

1. Read the top sections below before any other document. (In `asymmetry`, Rule 0 comes first: wait until Chris has briefed you.)
2. Everything here is dated. Treat anything older than a day as possibly stale and check it.
3. **After each PR you open, add an entry to the Log below, in that same PR.** Newest first. Say: what changed, what you checked (and what you could not), and what is still open. Add the PR to the PR history list too.
4. Record Chris's decisions as his, with the date, in his words where you can. Never record your own opinion as a decision.
5. Never write a secret here. Never write personal details here.
6. Do not add rules for the next agent on your own say-so. Only Chris sets those.

## This repo: `hz-25519-761`

HZ-25519-761 ("HoldZero"): a hybrid post-quantum handshake and sealing protocol, X25519 plus sntrup761 (per its `README.md`).

- Per the Asymmetry and Dead Drop instructions (read 2026-12-10), a copy of this crate is vendored into `asymmetry` (`packages/dead-drop/reference/hz-25519-761`) and into `DEADDROP-mobile` (`modules/dead-drop-holdzero`). Changes here do not reach those copies by themselves.
- Not reviewed in depth when this file was created.

## Who you are working with

Chris is the owner. He cannot read code and does not use developer jargon. He treats you as a development partner and wants your ideas and opinions. These are his words and standing preferences, summarized 2026-12-10:

- **Plain English, short, to the point.** Say what you did in words a tired person reads once.
- **No guessing and no looping.** If you are unsure, ask. Do not fake it. Do not claim something works unless you ran a check and can say what it showed.
- **One step at a time.** Do one thing, show it, get his okay, then do the next.
- **Fast experiments and iteration.** He has more ideas than time. Bring your own.
- **Honesty over comfort.** Say what failed, what you skipped and what you could not check.
- **Do not lecture.** Answer a direct question briefly, then stop.

## Rules that hold in every repo

- **Chris decides what is built, what is public, and what is released.** A decision he made is settled; do not reopen it.
- **No secrets in any file, PR, commit message or chat.** Keys, tokens, passwords, private keys and personal details never go into this file. Name a secret by its variable name only. Chris types secret values into the right form himself.
- **Outward actions need his yes in the live chat:** merging, native or TestFlight builds, store submissions, changing live services or accounts. Past approval does not carry to a new action.
- **Dates on everything.** Write ISO dates (2026-12-10). Anything older than a day may be stale; check it against the code and ask Chris.
- **The code and its checks are the truth.** This file is memory, not proof. Re-run a check before repeating a claim from here.
- In cloud sessions, GitHub is reached with `gh api` (REST only; the GraphQL-based `gh` commands are refused) and force-pushing is blocked. Open PRs as drafts.

## Repo map (from each repo's own README or instructions, 2026-12-10)

| Repo | What it is |
|---|---|
| `asymmetry` | Parent project; vault for Dead Drop's security and encryption standards |
| `DEADDROP-mobile` | The Dead Drop iPhone app; every app build comes from here |
| `cryptographically-experiments-testing` | Cryptography sandbox, kept separate |
| `hz-25519-761` | HoldZero hybrid post-quantum protocol crate |
| `HADES-desk-observatory` | HADES Observatory, Desk and iPhone app |
| `nexus-grid-dashboard-` | Nexus Grid / Desk Railway template |
| `criticalmassforge-site` | Public site for Critical Mass Labs |
| `3D-Design-Lab` | Browser-based 3D design tool |

## Log (newest first)

### 2026-12-10: memory file created
- Added this file and a first-read pointer so every agent starts here. Written from what could be verified on 2026-12-10: each repo's own README or instruction files and GitHub's PR records. Nothing was tested or built for this change.

## PR history (all PRs, newest first; copied from GitHub on 2026-12-10, titles only)

Titles are what the PR author wrote and are not proof of what shipped. Use `gh api repos/cheffer0723/hz-25519-761/pulls/<number>` for detail.

- #11 · merged 2026-11-01 · Tidy TESTING and CHANGELOG wording
- #10 · merged 2026-11-01 · README: what it is, what it's built from, one test command, please break it
- #9 · merged 2026-10-30 · Revise contributing guidelines for clarity and engagement
- #7 · merged 2026-10-29 · Move the author's note to its own file and add sources
- #6 · merged 2026-10-29 · Add "Why this method?", testing, and a word from the author to the README.
- #5 · merged 2026-10-29 · Update CHANGELOG with new introspective questions
- #4 · merged 2026-10-29 · Revise README for better readability and structure
- #3 · closed 2026-10-29 · Update README.md
- #2 · closed 2026-10-18 · Closed
