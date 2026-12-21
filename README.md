# Exposure track: a three-seat Muse factory

Team: Builder_AI
Track: Exposure
Stages completed: 1, 2, 3 and 4

Video: (https://youtu.be/7Y5EUMNOz4M)

## What this is

A software factory built in Band Desktop from three seats (lead, implementer, reviewer), all running Muse Code. The lead coordinates, the implementer writes and commits the code, and the reviewer independently verifies each commit and posts a verdict. The factory was given the four Exposure specs one stage at a time, in one room, and built every stage folder. No code in `stage-N/` was written by hand.

`FACTORY.md` explains how to stand the factory up, why it is designed this way, what failed along the way, what it cost, and how it catches bad work.

## How to read this repository

```
README.md        this file
FACTORY.md       the factory: seats, setup, design choices, failures, costs, recovery
AGENTS.md        a router file that points each seat at its own mandate
mandates/        one generic mandate per seat: lead.md, implementer.md, reviewer.md
room.json        the Band room, downloaded as a full session and left unchanged
usage.json       output of `harness usage` (it does not cover Muse seats; see FACTORY.md)
stage-1/         a complete service for stage 1: Dockerfile, RUN.md, source
stage-2/         stage 1 carried forward and extended
stage-3/         stage 2 carried forward and extended
stage-4/         stage 3 carried forward and extended
```

## Results to check

During the run, the harness reported `claimed stage: 4` on the shipped checks, with stage 4 passing 6 of 6 of its shipped checks. These are only a small sample of the judging tests.

Isolated-mode result on a fresh clone:
report: /mnt/c/Users/LENOVO/Videos/hackatons/band-work/checks/exp-all-iso/stage-4/report.json
  stage-1/: claims stage 1 on the shipped checks
  stage-2/: claims stage 2 on the shipped checks
  stage-3/: claims stage 3 on the shipped checks
  stage-4/: claims stage 4 on the shipped checks
summary: /mnt/c/Users/LENOVO/Videos/hackatons/band-work/checks/exp-all-iso/summary.json
NOTE: this run only includes a portion of the full tests that are applied before judging; this is meant to provide directional feedback, and ultimately you may not pass the stage with the full set of tests.

To check this repository, from a checkout of the kickoff repository:

```
python -m harness check <path-to-this-repo> --track exposure
python -m harness run --track exposure --repo <path-to-this-repo> --all --mode isolated
```

Each stage folder can also be run by hand: follow `stage-N/RUN.md`.

## Where the evidence is

Collaboration is read from `room.json` and the Git history. The room log holds four dispatches, one per stage, and no other message from a human. The implementer committed the code, the reviewer posted a verdict on each commit, and the stage 2 reviewer rejection and fix are in the log. `FACTORY.md` lists, in its disclosures section, everything about the run that a reader of the log might otherwise find surprising.
