# Factory

A three-seat factory in Band Desktop: a lead, an implementer and a reviewer, all running Muse Code. This file and `mandates/` are meant to be enough for another team to stand the factory up, and to show what its design choices cost.

## Summary of the submitted run

- One room (called "Exposure"), one result repository, one run. Four dispatches, one per stage, each sent after the previous stage's final report. The room holds no other message from a human.
- All four stages were accepted by the reviewer. The harness reported `claimed stage: 4` on the shipped checks, with stage 4 passing 6 of 6 of its shipped checks.
- Time from the first to the last message a seat sent in the room: 1 h 53 min 46 s (19:07:50 to 21:01:36 UTC on 20 December 2026).
- One rejection: the reviewer failed stage 2 at its first commit with two specific defects, and the implementer's fix passed review about three minutes later.
- Accepted commits: stage 1 `8ded60250511948c6b5e8287473f6b064afd9357`; stage 2 `5f7630dc7f8289c19a0598a30e38a3897bc5506c` plus the fix `4071413487d1efe8999d6727b6eefe69a7dd0258`; stage 3 `8f37895e707a5b5ca8b0a79788e17ee62d0ae52f`; stage 4 `2d2658188be20537881785c82d97fc2824f6f522`.

## Seats

| Seat | Handle | Harness | Model | Effort |
|---|---|---|---|---|
| lead | oluwaseunlasisi1/lead | muse | muse-ember-1.0 | high |
| implementer | oluwaseunlasisi1/implementer | muse | muse-ember-1.0 | high |
| reviewer | oluwaseunlasisi1/reviewer | muse | muse-ember-1.0 | high |

Each seat is a local agent in Band Desktop whose runtime is a custom command: the Muse Code executable with the single argument `acp`.

Effort is a Muse setting, not a Band one: Band Desktop's Runtime tab has no effort field for these seats, and Muse applies whatever effort is set in its own settings. Each mandate states `Effort: high`, and that is the level the seats were meant to run at. The room log records the mandate line but not the setting Muse actually used, so the value above is marked until it is checked against Muse's settings.

- **lead** coordinates and never writes or reviews code. It takes the dispatched specification as the source of truth, hands the work to the implementer in one room message that contains the complete specification, waits without polling, and acts again only on a verdict, a blocker or a question. After the reviewer approves it runs the harness command named in the dispatch on the accepted commit, and posts one final report tagging only the human owner.
- **implementer** builds one piece of work from the specification in the lead's handoff, checks that it builds and starts the way its own `RUN.md` says, commits under its own Git identity, and sends the reviewer one message with the full commit ID, what changed, the checks it ran, any assumptions and the complete requirements.
- **reviewer** verifies the exact commit independently. It builds and runs it from a clean checkout, derives its own cases from the requirements instead of relying on the provided checks, and posts a verdict: approval goes to the lead, a rejection goes to the implementer with each failure, the requirement it breaks and how to reproduce it. A review is complete only when the verdict is posted.

The three mandates are generic. They say how a seat works, hands off and rejects, and name nothing about the track.

### How the work was distributed

The room log records these tool calls per seat: lead 337, implementer 278, reviewer 185. The implementer's time went to building each stage, the reviewer's to rebuilding and probing each commit, and the lead's to handoffs, the final harness check of each stage and the final reports.

## Standing up the factory

Requirements: Python 3.12 or newer, Git, Docker Desktop running, a Band Desktop account, Muse Code with its own model access. On Windows, run isolated-mode harness checks inside WSL2 (Ubuntu) with Docker's WSL integration switched on. The harness builds Linux container paths, and isolated mode failed on plain Windows PowerShell for that reason.

1. Clone the kickoff repository and create a virtual environment inside it. Install `harness/requirements.txt` and Playwright's Chromium as the kickoff guide says.
2. Create an empty result repository with its own `git init`. Set a Git name and email once with `git config --global`.
3. Copy `mandates/` and `AGENTS.md` into it and commit them before any seat runs, so the history shows the mandates existed first.
4. In Band Desktop, create three local agents named lead, implementer and reviewer. For each: set the runtime to a custom command, point it at the Muse Code executable, give it the argument `acp`, and set the working directory to the absolute path of the result repository. Seats resolve relative paths from that directory, so a wrong working directory makes them read the wrong mandates.
5. Band's Instructions tab states that the Muse runtime cannot receive instructions. For that reason each seat's mandate is delivered through `AGENTS.md` at the repository root, which Muse loads when a session starts. It contains no rules of its own and only tells each seat to read the file in `mandates/` that matches its name.
6. Run Muse Code once inside the result repository and accept its folder-trust prompt, then restart the three seats. Without trust, `AGENTS.md` was not loaded.
7. Check, in a fresh room before any real work, that each seat can name its mandate and reach the others by `@handle`. Do not do this in the room you will submit.
8. Set permissions so that no seat stops to ask a human, and switch off Band grants a build does not need, such as posting as the owner.
9. Open a fresh room, add all three seats and send the dispatch for stage 1. Send nothing else. When the lead posts its final report for the stage, send the next dispatch.
10. At the end, download the room with Download, then Download full session, save it unchanged as `room.json`, and run `harness usage`, `harness check` and an isolated run of every stage.

### Dispatch used for each stage

Stage 1 started from an empty `stage-1/` folder:

```
@lead You are the lead seat for our factory. Build stage 1 of the exposure track, then stop.

Workspace root: <WORKSPACE>
Working folder: <WORKSPACE>\starfield-buildathon-2026
Track: exposure
Result repository: <WORKSPACE>\band-work\result

Stage 1 goes in stage-1/ of the result repository, which starts empty. The spec is
<WORKSPACE>\starfield-buildathon-2026\challenges\exposure\spec\stage-1.md
Read only this spec. Do not open the specs for stages 2 to 4, or any simulator file,
during this stage.

The folder needs its own source files, Dockerfile and RUN.md, must build and serve from
a clean container by following RUN.md, and must hold no Git repository of its own.
Commit only in the result repository. Build to the specification, not to the sample
tests. Resolve questions among yourselves; do not ask me for approval or clarification.

The reviewer must run, from the working folder, the harness command for this stage with
a new --out name for each run. The stage is complete only when it says "claimed stage: 1".
Run one check at a time. When the stage is approved and committed, post one final report
and stop.
```

Stages 2 to 4 used the same text with these changes: the stage number; "Copy stage-(N-1)/ to stage-N/ and extend the copy, and do not change earlier folders"; permission to open that stage's own spec and simulator file; "earlier behaviour must keep working"; and one extra line, "The interface must be clear, polished and responsive in every state the specification names." Stage 4 asked for a final report naming the accepted commits of all four stages.

## Design choices and what they cost

1. **Three seats that split author, coordinator and verifier.** The seat that wrote the code is never the only judge of it. Cost: every piece needs a handoff and a full review. Reviews took about 31 minutes in total across the four stages.
2. **The lead never writes code and waits after a handoff.** Early practice runs showed a lead that kept messaging the implementer while it worked. The mandate now tells it to end its turn after a handoff and act only on a report. Cost: if a seat goes silent the lead cannot nudge it, so the other mandates must guarantee a message.
3. **The full specification is pasted verbatim into every handoff.** The kickoff guide requires complete handoffs. Cost: handoff messages ran from about 8,000 to 17,000 characters. The lead builds them with a script that reads the spec file, rather than retyping the text, which keeps them verbatim and avoids the line-break errors that Band's send command had when a seat typed a long message by hand.
4. **A review is complete only when its verdict is posted, and approval applies to one commit.** This came from a practice-run failure described below. Cost: a re-tagged reviewer wakes and has to decide whether it already reviewed that commit.
5. **Seats end a turn with a no-reply action instead of replying to acknowledgments.** This stopped an acknowledgment loop between two seats seen in a practice room. Cost: Band still wakes the other seat, which reads its context and declines.
6. **Coordination happens in room messages, not on Band's Work board.** A board update was refused for the reviewer in a practice run, and a spec that lives on a board does not count as a complete handoff. Cost: none measured.
7. **Each stage was handed to the implementer as one piece.** An earlier practice run split stage 1 into three pieces; I did not measure which is faster. Cost of one piece: one large review per stage, which is why the stage 4 review took 12 minutes.
8. **A cheaper model, `muse-ember-1.0`, on all three seats, at the effort level set in Muse (high, per the mandates).** I chose the cheaper model to stretch my Muse credits, and the effort level is the same for every seat. I did not compare either choice with a stronger model or a lower effort on this task, so I cannot say what they saved or cost in quality or time.
9. **A router `AGENTS.md` plus generic mandates.** Band's Instructions field cannot reach a Muse seat, so the router is the only way mandates reach it. Cost: it depends on Muse trusting the working directory.

## What I tried that failed

All of these happened in practice runs in other rooms and were fixed before the submitted run.

- **Instructions pasted into Band never reached the Muse seats.** The Instructions tab says the runtime cannot receive them. Fixed with `AGENTS.md` pointing to `mandates/`.
- **Seats read old mandates.** In one practice room the seats' working directory still pointed at a different repository, so they loaded old copies and my edited mandates were never tested. Fixed by setting each seat's working directory to the repository under test and restarting.
- **Acknowledgment loop.** Two seats answered each other with "Received" dozens of times. Fixed with "tag a seat only when it needs to act; do not reply to acknowledgments" and the no-reply ending.
- **The lead polled and did not delegate.** In one practice stage the lead kept tagging the implementer to report unfinished work, and in another it stopped without handing off. Fixed with the first-message and wait rules in `lead.md`.
- **A silent reviewer deadlocked the run for about 19 minutes.** A rule saying not to redo work it had already reviewed made the reviewer stay silent after a full review, and the lead waited for a verdict that was never posted. The reviewer then waited for a new commit while the lead waited for the reviewer. Fixed by making the posted verdict the thing that completes a review, with the silence rule applying only after it has been posted.
- **A credential reached a room log.** In a toy practice room the lead listed environment variables while debugging, and the output went into the room. That room was not submitted. I rotated the affected credentials [CONFIRM before committing] and added a rule to every mandate never to print environment variables, credentials or tokens. No credential appears in the submitted room.
- **Band tags the sender onto a seat's reply.** Band posts a seat's final reply automatically and adds a mention of whoever just spoke to it, so seats sometimes tag two seats although the mandate says one. I measured the cost as a few extra wake-ups per stage, each declined with the no-reply action. I considered having seats post with Band's send command instead, and decided against it because of the extra tool calls and the risk of failed sends.
- **Isolated mode fails on plain Windows PowerShell.** The harness passed Windows-style paths into its Linux runner. Fixed by running isolated checks from WSL2.

## How the factory catches and recovers from bad work

The reviewer does not accept the implementer's word or the provided checks. For each commit it builds the image from a clean checkout of that exact commit, follows `RUN.md`, starts the service, writes its own cases from the specification (boundaries, invalid input, repeated and state-changing requests, restart behaviour), checks that earlier stages still behave, and looks for committed secrets and unrelated files. It runs the harness only as part of that. It posts the verdict either way, and approval applies only to the commit it names.

**Stage 2 is the example from the submitted run.** The implementer's first commit built, started and returned a healthy response. The reviewer still failed it at 19:54:16 UTC with two findings:

1. Plain version numbers were not validated. Texts such as `01.2.3`, `1.2` and `1.2.3.4` were accepted and stored instead of rejected, which was also a regression of stage 1, where those had been rejected.
2. `stage-2/RUN.md` still named the stage 1 image.

The verdict listed what was expected, what happened and how to reproduce each failure. The implementer fixed both and posted a recheck handoff at 19:56:11, and the reviewer passed the new commit at 19:57:26. The same review had verified many other behaviours that did pass, so the rejection changed the work without discarding it. The lead then ran the harness on the accepted commit and reported.

If a seat cannot proceed, the lead records the blocker and its evidence in the room instead of asking a human.

## Measured time and spend

Times are from the room log. The stage clock runs from the lead's handoff to its final report for that stage.

| Stage | Build | Review | Close-out | Stage total |
|---|---|---|---|---|
| 1 | 6 min 10 s | 8 min 45 s | 3 min 26 s | 18 min 21 s |
| 2 | 20 min 35 s | 6 min 31 s (includes the rejection and recheck) | 1 min 45 s | 28 min 51 s |
| 3 | 12 min 28 s | 3 min 25 s | 1 min 48 s | 17 min 41 s |
| 4 | 21 min 42 s | 12 min 11 s | 5 min 21 s | 39 min 14 s |
| Total | 60 min 55 s | 30 min 52 s | 12 min 20 s | 104 min 07 s |

Build runs from the lead's handoff to the implementer's handoff to the reviewer. Review runs from that handoff to the reviewer's last verdict. Close-out runs from the verdict to the lead's final report.

The waits between stages (3 min 37 s, 3 min 4 s and 2 min 26 s) were the time to send the next dispatch. With the 32 seconds before the first handoff, they make up the rest of the 1 h 53 min 46 s total.

**Model usage.** The seats are local agents running Muse Code through a custom ACP command. `harness usage` reads only Claude Code and Codex logs, so these seats do not appear in `usage.json`. Band's Usage tab shows no token count and no cost estimate for them (both read "—"), and its counters accumulate across every room an agent has been in, practice rooms included.

The figures below come from Muse Code's own session logs on my machine (`.local/share/muse/sessions`). Muse records each model call there with its token counts and a timestamp. I summed every call between 19:04 and 21:03 UTC on 20 December 2026, the span of the submitted room, across the three seats together. They are not an official report from Band or Meta, and I did not split them by seat.

| Field, as Muse names it | Tokens |
|---|---|
| model calls in the window | 3,102 |
| input_tokens | 415,503,818 |
| of which cached_tokens | 410,154,888 (98.7%) |
| output_tokens | 847,344 |
| reasoning_tokens | 281,774 |

| Hour (UTC) | Lagos time (UTC+1) | input_tokens | output_tokens |
|---|---|---|---|
| 19:00 to 20:00 | 8 to 9 pm | 147,259,678 | 459,167 |
| 20:00 to 21:00 | 9 to 10 pm | 263,713,433 | 384,423 |
| 21:00 to 22:00 (to 21:03 only) | 10 to 10:03 pm | 4,530,707 | 3,754 |

Notes on reading these. `cached_tokens` is smaller than `input_tokens` in total, so it appears to be part of the input (I compared totals, not each record), which leaves about 5.35 million new input tokens. I do not know whether `output_tokens` already includes `reasoning_tokens`, so I report them separately and do not add them. A further field, `cache_read_tokens` (194,332,272), is recorded on only some calls and is not added. Fourteen calls had no timestamp and three fell just outside the window; I left them out.

Nearly all of the input is earlier conversation resent on each model call. The cost of this factory came mostly from long contexts being replayed, not from new text, and the full specification pasted into every handoff adds to every later call.

Cost in money: not computed. I do not know how my Muse plan bills these tokens, and I did not note my credit balance before and after the run.

Activity per seat in the submitted room, from the room log:

| Seat | Tool calls | Messages posted | Characters posted |
|---|---|---|---|
| lead | 337 | 9 | 55,226 |
| implementer | 278 | 7 | 57,316 |
| reviewer | 185 | 5 | 14,224 |

These count events in the submitted room only. They are a measure of activity, not of tokens or money, and the handoff messages (8,000 to 17,000 characters each) account for most of the characters.

Where the time went: building took 59% of stage time, review 30% and close-out 12%. The close-out step, where the lead runs the harness and writes the report after the reviewer has already approved, is the clearest place to save time in a later version.

## Disclosures

- **The dispatches reached the lead as Band tasks.** The room log holds no human message; the four task texts appear in the lead's tool results. I sent nothing else in the room during the run.
- **Memory.** I searched the result repository, Muse's configuration folder and my user profile for `MEMORY.md` files before the run and found none [CONFIRM the last search printed nothing]. I also checked Muse's local session logs: no session that began before the run (19:04 UTC on 20 December 2026) has records inside the run, so no earlier Muse session was carried on into it. The submitted room and result repository were both new. I could not find documentation of where Muse stores personal memory, so none of this rules out memory kept elsewhere.
- **Effort.** All three mandates state `Effort: high`. Muse applies the effort level set in its own settings, and Band does not show or change it for these seats. I set the level in Muse to [CONFIRM: the value actually set, and that it was set before the run]. The room log does not record it, so this line rests on my settings, not on the log. The mandates are unchanged from the run.
- **`mandates/reviewer.md` was committed after the run.** After my setup commit (`9f01416`) and before the first dispatch, I edited `mandates/reviewer.md` [CONFIRM: it was my edit] and did not commit it. The lead's first `git status` in the room log (19:05:51 UTC, before any seat acted) already shows it as modified. The seats read the working-tree file, so the text the reviewer followed is the edited one, and the room log holds that text in full. No seat edited any mandate during the run, and no mandate changed between the first dispatch and the last message. After the run I committed the file unchanged, in its own commit, so `git log -- mandates/reviewer.md` shows the late commit. I verified that the committed text is identical to the text the reviewer read in the room. I did not amend or rewrite any earlier commit.
- **The lead sent a test message before its first handoff.** The mandate said not to, and the implementer replied. It cost about 30 seconds.
- **The implementer read `harness/check.py`** at the start of stage 1 to see how submissions are checked. It did not read any stage's held tests.
- **Practice rooms.** The factory was developed over several practice rooms on the toy track and on Exposure, and those are not submitted. The submitted room and result repository started fresh.
- **The harness results above are from the shipped checks.** The isolated-mode result is in `README.md`.
