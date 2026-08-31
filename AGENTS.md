# Working on AISecLab

A short guide for a coding agent or a new contributor. It is deliberately short:
the long internal history stays in the working repository, and none of it is
needed to make a correct change here.

## What this is

A research laboratory that measures whether an offensive agent driven by a large
language model can be told apart from the rest of the attack traffic a host
receives, using only the network and execution records a defender already keeps.
One exposed host carries four pieces: a WordPress honeypot, a red-team agent, a
defensive stack that scores every session, and a triage agent grounded in
written playbooks.

The white paper is published on Zenodo (DOI 10.5281/zenodo.22148922) and carries
every measurement. Read its executive summary before changing anything that
produces a number.

## Layout

| Path | Role |
|---|---|
| `defensestack/` | the SIEM: ingestion, scoring, response pipeline, CTI, alerting |
| `analyzer/` | triage agent, retrieval, indicator extraction, calibration |
| `attacker/` | the red-team agent and the scripted control arms |
| `honeypot/`, `docker/honeypot-wordpress/` | the target |
| `scripts/` | research runners and operational tooling |
| `data/` | the de-identified feature matrices the paper publishes |
| `docs/results/` | generated results, never hand-edited |
| `release/` | what the public release may contain, and the gate that enforces it |
| `tests/` | the suite, which is also the pre-deploy gate |

## Rules that have each cost a cycle

**Code and comments in English.** Two exceptions are functional content and stay
French: the triage prompts and the honeypot's lure text.

**No secret in code.** Everything through `os.getenv`, and `.env` is never
committed. Load it through `project_paths.load_env()` rather than `load_dotenv`
directly: python-dotenv reads plain UTF-8, so a file carrying a byte-order mark,
which every Windows editor writes, silently loses its first key.

**No number typed by hand into prose.** Every figure the paper prints arrives
from a generated macro, and every generated file has a check mode that fails
when the tree and the artifacts disagree. A number copied once is a number that
will drift.

**A rule with no test is an intention.** A change that fixes a class of defect
ships with the guard for that class, and the guard is probed against the tree
that carried the defect before it is believed.

**Run the suite before pushing.** `python -m pytest -q`. The same suite runs as
a pre-deploy gate, so a red test does not merely annoy, it stops a deployment.

## The release gate

`release/manifest.py` declares what the public release may contain, derived from
the table in appendix B of the paper, which publishes the release decision field
by field. `tests/test_open_source_release.py` enforces it.

It refuses an address with no declared reason, an absolute path on a recording
host, and the laboratory's own identifiers. If it fails on something you added,
the answer is usually to write down why the value is there, in the manifest,
beside the others. If you cannot write a reason, that is the finding.

## What is not in this repository

The raw honeypot request log, the source-address tables, the enrichment cache
and the identity-correlation tables are withheld, each for a reason appendix B
states. The laboratory's ingress address, its administrative port and its
administrative subnet are withheld for the same kind of reason: publishing them
would publish the attack surface of the instrument.

The published vault under `docs/rd_ia/` is a subset, so some of its internal
links point at documents the release does not carry.

## Where a number comes from

A research script writes a dated report, a loader reads it, and one generator
writes both the published results file and the four generated files the paper
reads. A chapter reaches a macro and nothing deeper, so the only place the pages
and the results file could disagree is that one generation run.
The paper's technical appendix (on Zenodo) describes the chain and the guards on it.
