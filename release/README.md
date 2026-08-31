# Preparing the open-source release

The white paper already published the release decision. Appendix B carries a
table, field by field, of what is released and what is withheld, and says of it
that "a claim that something was withheld is worth what the reason behind it is
worth". So the release is not a judgement call any more: publishing a tree that
carries what that table withholds would make a published table false.

`manifest.py` is that table turned into something a test reads, and
`tests/test_open_source_release.py` is the gate.

## What the gate checks

| Check | Rule |
|---|---|
| `test_the_manifest_has_no_dead_entry` | every declared path matches a tracked file |
| `test_nothing_is_both_published_and_pending` | an area is clean or it is not |
| `test_the_public_surface_carries_no_unexplained_address` | every public address in the release names a third party on purpose |
| `test_the_public_surface_carries_no_recording_host_path` | no `/home/<user>` or `C:\Users\<user>` |
| `test_the_public_surface_hides_the_laboratory_identifiers` | the exact-literal pass, armed locally |
| `test_every_artifact_the_paper_cites_is_published_or_pending` | the paper may not send a reader to a file the release drops |

The gate was probed against a deliberate leak before it was trusted: a file
carrying the ingress address, the administrative port, a host path and an
unexplained third-party address turns three of the six checks red at once.

## The gate holds no copy of the withheld values

A test that grepped for the laboratory's address would have to contain the
laboratory's address, and the gate would become the leak it exists to prevent.
So the tracked checks are structural: any public address with no declared
reason, any absolute path on a recording host.

The exact literals live in `release/withheld.local.txt`, which is untracked and
gitignored. One value per line, `#` for comments: the ingress address, the
administrative port, and the administrative subnet prefix, written out in full.

This paragraph used to carry them as a worked example, and the gate turned red
on its own documentation the first time it ran. It has now done so twice: the
second time on the paragraphs below, which quoted a private range and a fixture
address while explaining them. That is the check doing its job, and the reason
every example in this file is a description rather than a listing.

A public clone has no laboratory to protect and no copy of that file, so the
exact-literal check skips there and says why. On the maintainer's machine it is
armed. Create the file before packaging a release.

## Where the gate may go quiet, and where it may not

The file list has to come from `git ls-files`. A walk of the filesystem would
read the untracked runtime artifacts in `data/` on the recording host, which hold
real attacker addresses and which no release would ever publish: the gate would
go red for a correct reason about the wrong files.

git is not usable everywhere. The pre-deploy gate builds its candidate worktree
as root and then drops privileges to the service account, so git refuses the
repository as dubiously owned and exits 128. That cost one refused deploy before
it was understood, and production was left untouched, which is the gate chain
working.

So the escape is bounded rather than general. Where git cannot list the tree the
checks skip **and say why**. On the machine that packages the release, marked by
the presence of the untracked literals file, the same failure is a hard failure:
a guard that can go quiet everywhere is a guard that is quiet where it matters.
Both branches were exercised by breaking git through the environment before the
fix was believed.

## The surface is a ratchet

`PUBLIC_SURFACE` lists the areas that pass today. Every entry was measured clean
before it was written there. `PENDING` lists the areas the paper cites that are
not clean yet, each with the lot that will clean it, and it may only lose
entries: a release that ends with anything left in `PENDING` is a release that
breaks a citation.

## What the second pass found, and why the lots were reordered

Lot 2 was designed and then adversarially verified before anything was applied.
**Ten of the eleven proposed changes were refuted**, each on a measured ground,
and one root cause runs through most of them: every functional fix wanted to
read a configuration key, `AISEC_SIEM_PORT`, that **exists nowhere in the
repository**. Deploy ships code, not `.env`, so the day such a change merged the
watchdog would derive an empty probe URL and raise a critical alert every hour,
in the channel that was separated in August precisely so that critical alerts
are not drowned.

So the ordering is now: **the configuration key comes first**, and the code that
reads it follows. What was lot 2's functional half is lot 3.

Three other refutations are worth keeping, because each names a trap rather than
a preference. Removing the default policy from `redaction.py` without touching
its third call site raises `NameError` **while evaluating a signature**, so the
module fails at import and takes the whole pre-deploy gate with it. The systemd
unit is deliberately excluded from automatic install, so adding a line to it
changes nothing on the box until a human copies it, while firing a drift alert
on every deploy. And `scripts/deploy_status_check.py` has no `sys.path`
bootstrap and runs from the repository root, so importing `project_paths` there
would break the deploy while the gate stayed green.

## Two holes the sweep found in the gate itself

Both were confirmed by running the module, not by reading it.

**The administrative subnet had no detector at all.** `_explained` answered True
for every private address, and the subnet appendix B withholds is private. The
fix is to declare the private ranges that are innocent and leave the whole
ten-dot space out of that list, which gives the subnet a structural detector
**that names it nowhere**. It
paid for itself immediately: it found the subnet inside `tests/`, where nothing
had been looking.

**A withheld value must be matched at its own boundaries.** The service account
is a five-letter word, so a substring search for it matched inside *available*
in a dozen analyser modules. The administrative port is five digits, and
`defensestack/redaction.py` already carries the same lesson for the same value:
a longer digit run around it is a different number.

The exact pass is also armed more widely now. It reads the withheld values back
out of `deploy/`, the area the release excludes, so a complete clone arms it
without any of those values entering the surface.

## A substitution can be load-bearing

Replacing the laboratory address in four test fixtures with an RFC 5737
documentation address turned three tests red. `198.51.100.10` is `is_private`
under Python's `ipaddress`, so the code under test took its container branch.
The property the fixture carried was *being publicly routable*, not *being an
address*. The replacement is the documented address of example.com,
which is genuinely public.

## The lots

1. **Done.** The gate, the manifest, this file.
2. **Done.** The declarations: the sixteen research-scanner ranges, the private
   ranges, and the test fixtures whose digits carry a test's intent. The
   laboratory address is out of `tests/`, and `docs/phase1_findings.md` is in
   the surface.
3. **Configuration first, then the code that reads it.** The key, its default,
   its `.env.example` entry and its systemd wiring, then `defensestack/` (five
   files), `scripts/` (thirteen) and the one remaining test. **This lot needs an
   operator step in the middle**, see below.
4. **Done.** The research plan is clean and in the surface: a firewall runbook
   that named the administrative port, a bug note that named the ingress
   address, a review note that quoted a real attacker address, and two mentions
   of the service account. `docs/rd_ia/09_SOC_Playbooks/` was already clean.
5. **Started.** `scripts/build_public_release.py` builds the tree from the
   manifest and re-checks its own output rather than trusting the gate that ran
   on the source. `scripts/emit_prespecification_record.py` writes the record
   below. `README.md` is clean and in the surface. The threat model is written
   in `SECURITY.md` and public CI ships in `.github/workflows/ci.yml` (the full
   suite on every pull request, nothing attached to production). What remains is
   operator-only: creating the public repository and building the snapshot from
   the manifest.
4. **Knowledge base.** The paper cites four paths under
   `docs/rd_ia/05_Recherche_Scientifique/`. Those plus `09_SOC_Playbooks/`, the
   corpus the retrieval agent reads at runtime, are the declared scope. The
   operations journal stays private: it is where the instrument's incidents,
   paths and exposure windows are written down, which is what appendix B says to
   withhold.
5. **Packaging.** Entry README, a start-up path that needs no VPS, a threat
   model in `SECURITY.md`, public CI, and the script that builds the public tree
   from the manifest.

## Two decisions already taken

**A fresh public repository, not a history rewrite.** The ingress address
appears in 28 commits of this repository's history, so flipping its visibility
would publish it whatever the working tree looks like. Rewriting 731 commits
would change every SHA and break the deploy chain for one benefit. The public
release is therefore built from a cleaned snapshot, and this repository stays
the working one.

That has a consequence worth stating rather than hiding: chapter 1 offers the
commit history as the evidence that the four questions were pre-specified, "a
commit rather than an assertion". A snapshot carries no commit dates, so lot 5
has to publish that evidence another way, through a dated and hashed export of
the research plan.

**The knowledge base ships at its useful minimum**, as lot 4 describes.
Consequence to state in the release notes: the retrieval figures of chapter 6
will not reproduce exactly against a trimmed corpus.

## The evidence a snapshot cannot carry

Chapter 1 offers the commit history as the evidence that the four questions were
fixed before the measurements, "a commit rather than a claim". A snapshot has no
commit dates, so that sentence would arrive in the release with nothing behind
it. `docs/results/PRESPECIFICATION.md` is what stands in its place: for each
document that fixes a question, the first commit that carried it, that commit's
date, and the digest of the document then and now.

It is weaker than the history and says so. A reader can recompute the current
digest from the release, which establishes that the document they hold is the
one the record describes; the date is an attestation from the working
repository. The footnote in chapter 1 now says exactly that, in both editions,
so the release does not quietly offer an assertion where the paper promised a
commit.

## What is deliberately kept out, beyond the withheld table

Appendix B says what must not be published. This section says what simply has no
business being there, which is a different question and an operator decision.

**The agent guide ships short.** `CLAUDE.md` is the working memory of this
repository: sixteen hundred lines of ranked backlogs, incident post-mortems and
operational detail, and it carries the withheld identifiers in eight places. It
stays private. `AGENTS.md` is the public form, and it is deliberately about a
hundred lines: what the project is, the layout, the rules that have each cost a
cycle, and how the release gate behaves when it refuses something you added.

**The governance record stays private, and the public form is already written.**
`LEGAL_AND_DATA_GOVERNANCE.md` is the documented legitimate-interest assessment.
Its value is that it is honest, which is exactly why it is not published: it
names, in one place, that the database is copied off-host every six hours, that
some per-address tables have no retention rule, that no per-address erasure path
exists, that neither the disk nor the database is encrypted at rest, and that the
administrative interface speaks plain HTTP inside a VPN tunnel. That is a map of
where to push. An external reviewer raised it on 2026-08-28 and he was right.

It is withheld by construction rather than by a rule, because the manifest is an
allowlist and the file was never declared: `in_surface` answers False for it
today. That is the correct behaviour and it is also easy to undo by accident, so
the reason is recorded here and pinned by
`test_the_governance_record_is_not_in_the_public_surface`.

The public form is the *Personal data in the recorded corpus* section of
`SECURITY.md`, which states the basis, what is collected, what leaves the
machine in the published artifacts, the retention, and how to make a request. It
carries the commitments without carrying the attack surface.

**Placeholders are not content.** `.gitkeep` files exist so git carries an empty
directory. Measured before removing them: the application creates its data
directory itself, and the ingester returns early when the log directory is
absent, so neither placeholder does any work in a release.

**The behavioural-analysis notes came out.** They had been added to the surface
because they measured clean, not because anybody decided to publish them, and
they are prospective metric sketches rather than anything the paper rests on.
Removing them also lowered the number of vault links pointing at documents the
release does not carry, from fifty-two to forty-nine, since that area cited the
private operations journal more than it was cited.

**The release is a byte-identical subset.** The packaging step copies and does
not transform. The temptation is to rewrite the inert vault links on the way
out, and it is a trap: the digests in the pre-specification record are taken on
the working tree, so a touched-up copy would fail its own record. The count of
inert links is reported in the release README instead.

## The operator step lot 3 needs

Nothing in lot 3 can ship as one change, and the reason is the one this project
has already paid for twice. The code that reads the configuration key cannot
merge before the key exists in the production environment, or the watchdog
derives an empty probe URL and raises a critical alert every hour. The order is:

1. add the key to the production environment, through the allowlisted settings
   writer rather than by editing the file by hand;
2. verify the running service reports it;
3. only then merge the code that reads it and drop the literal.

Step 1 is an operator action. Shipping is not arming.
