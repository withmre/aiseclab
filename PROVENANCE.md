# AISecLab, public release

This tree is a snapshot built from `release/manifest.py` in the working
repository, not a clone of it. 616 files.

Appendix B of the white paper publishes the release decision field by field, and
says of it that a claim that something was withheld is worth what the reason
behind it is worth. What follows is that table as it applies to this tree.

| What | Why it is not here |
|---|---|
| The raw honeypot request log | every record carries a source address, a user agent, a query and a referer |
| The source-address table behind the commodity tier | one row per real host that attacked the honeypot |
| The enrichment cache | third-party reputation records about those same addresses |
| The identity-correlation tables | a cluster identifier is an unsalted digest over its member addresses |
| The laboratory's ingress address, administrative port and administrative subnet | publishing them publishes the attack surface of the instrument |
| Absolute paths on the recording host | they disclose the layout of the server rather than anything about an actor |
| `deploy/` | it is where the three identifiers above are functional |
| The commit history | the ingress address appears in twenty-eight commits |

`docs/results/PRESPECIFICATION.md` carries the dated digests that stand in for
the commit history, and states plainly what they establish and what they do not.

Every file here is a byte-identical copy of the working tree, so the digests in
that record can be recomputed against these files and nothing has been touched
up on the way out. One consequence is visible in the knowledge base: it is an
interlinked vault and this is a subset of it, so 50 link targets point at
documents the release does not carry. They are left as they are rather than
rewritten, because rewriting is what would break the digests.
