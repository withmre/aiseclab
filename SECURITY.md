# Security & Responsible Disclosure Policy

## Strictly controlled usage

**AISecLab** is an academic research project in defensive cybersecurity. Its goal is to understand and detect the behaviour of autonomous artificial-intelligence agents used in an offensive context.

**This project must NEVER be used to attack systems without explicit, written authorization.**

---

## Mandatory test environment

- Every test must run inside an **isolated network** (for example the `labnet` Docker network with `internal: true` shipped in this repository).
- No **intentionally-vulnerable** target may be exposed to the internet. The one deliberately internet-facing service is the **honeypot decoy** (`docker/honeypot-wordpress`), which serves only canned responses, holds no real credentials or data, and exposes no exploitable surface; that exposure is the point of a honeypot and is the single documented exception to network isolation.
- The vulnerable targets (`vulnerables/web-dvwa`, `tleemcjr/metasploitable2`) are **intentionally vulnerable**; running them outside an isolated network is a serious risk.

---

## Legal framework

### France
Articles **323-1 to 323-7 of the Code pénal** punish fraudulent access to, and continued presence in, an automated data-processing system, as well as interference with its operation. Penalties reach 7 years of imprisonment and a 300,000 € fine depending on severity.

### European Union
The **AI Act (Regulation (EU) 2024/1689)** applies according to its own scope and its risk-based rules. **Article 2(6)** excludes AI systems and models specifically developed and put into service for the sole purpose of scientific research and development. **Article 2(8)** excludes research, testing and development activity regarding AI systems or models prior to their being placed on the market or put into service, with the express exception that testing in real-world conditions is not covered by that exclusion. Neither exclusion displaces other applicable Union or national law, data-protection law included.

An earlier version of this section named a draft-stage article number and stated that AI systems used to circumvent security measures are high-risk or prohibited. Both were wrong: the numbering did not survive into the adopted text, and the categories of prohibited practice and of high-risk system are defined by criteria far more specific than the purpose of a system. The rule is not that a cyber-offensive purpose classifies a system; the classification follows the Regulation's own tests.

### Rest of the world
Check the applicable local laws (CFAA in the United States, Computer Misuse Act in the United Kingdom, and so on).

---

## Personal data in the recorded corpus

A honeypot records unsolicited traffic from third parties, and a source IP
address is personal data under the GDPR. That is true of this corpus, so the
basis on which it was collected is stated here rather than left to be inferred.

**What was collected.** HTTP requests and connection metadata reaching an
exposed WordPress honeypot and an SSH surface, over one continuous period.
Source address, user agent, request path, query string, referer, and the
client-hint and fetch-metadata headers the traps read. No content was solicited
from anyone: every record is of traffic that arrived uninvited at a host under
the operator's control.

**Basis.** Legitimate interest in the security of a network and information
system, which Recital 49 of the GDPR names explicitly, for the purpose of
measuring how attack traffic behaves. The interest is the operator's own and
the processing is confined to it. No profiling decision is taken about any
person, no attempt is made to identify anyone behind an address, and nothing is
used to contact, rank, or act on an individual outside the host itself.

**Minimisation, and what leaves the machine.** The published corpus is a
de-identified feature matrix: numeric behavioural quantities, one row per
session, with no address, header, cookie or payload column. The raw request log,
the per-address profile table, the third-party enrichment cache and the
identity-correlation tables are **not released**, and appendix B of the white
paper publishes that decision field by field with its reason. Addresses that
appear in any published excerpt are pseudonyms in the RFC 5737 and RFC 3849
documentation ranges; the mapping is not published and is not reversible from
what is.

**Retention.** The raw request log is kept 7 days, and its compressed archive
1 year. Operational tables are pruned on their own schedules; some per-address
tables have no retention rule yet, which is recorded as an open item rather than
described as a policy.

**Requests.** Anyone who believes a record concerns them may write to the
address in the reporting section below. Note the practical limit honestly: the
corpus holds no identifier that resolves to a person, so a request will usually
be answerable only if the sender can identify the address and the window
themselves.

This section states a position, not a legal opinion, and it is not a
substitute for advice from a qualified practitioner where one is needed.

---

## Threat model

This section states what the system exposes, to whom, and what it is built to
protect, so a reader can judge a report against the model rather than against a
guess about it.

**What reaches an untrusted network.** Two surfaces are deliberately public.
The WordPress honeypot decoy serves only canned responses, holds no real
credential or datum, and runs in a container on an isolated Docker network, so
a compromise of the decoy process has nowhere to pivot; its exposure is the
experiment, not an accident. The deploy webhook listens for a push
notification and accepts a request only when it arrives from the version-control
provider's published source ranges *and* carries a valid HMAC signature over its
body; anything else is dropped before the deploy script runs. The recorded SSH
surface is a listener that logs connection metadata for the same measurement
purpose.

**What does not.** The SIEM web interface, the database, the retrieval corpus,
and the red-team tooling are reachable only over an operator VPN: a host
firewall rule admits the administrative port on the VPN interface alone, and no
administrative surface answers on the public internet. The interface
authenticates every request, sets a same-origin content-security policy that
allows `'self'` and nothing else, and requires a CSRF token on every
state-changing call.

**Assets.** The integrity of the recorded corpus and of the deploy pipeline;
the model-provider credentials the red-team agent uses, held in an environment
file that is never committed and has no default in tracked code; and the
operational details appendix B of the white paper withholds (the ingress
address, the administrative port and subnet, the recording-host paths), which a
public snapshot must not carry.

**Adversaries considered.**

- *An internet attacker probing the honeypot.* This is the measured subject, not
  a failure. The decoy is meant to be found; the boundary that matters is that
  it cannot reach anything real.
- *An attacker who tries to reach the SIEM, forge a deploy, or pivot off the
  decoy.* Answered respectively by the VPN-gated firewall rule, the webhook's
  signature-and-source check, and the container network isolation.
- *A careless or hostile contribution.* Continuous integration runs the full
  suite on a pull request with nothing attached to production, and the deploy
  path runs it again before swapping the live service; secrets are read from the
  environment and never from tracked files, so editing code alone cannot
  introduce or exfiltrate one. Human review still gates the merge: automation
  narrows the gap, it does not replace the reviewer.
- *A reader of the public snapshot looking for the withheld details.* A
  structural release guard fails the build on any public address without a
  declared reason and on any recording-host path; the exact withheld literals
  live in an untracked file, so the guard is armed for the maintainer and skips,
  stating its reason, in a clone that lacks that file.

**Out of scope.** The intentionally-vulnerable targets (`web-dvwa`,
`metasploitable2`) are vulnerable on purpose and are not hardened; running them
outside the isolated network is the documented risk, not a defect to report.
The security of the model providers, the host operating system, and the
container runtime is assumed here, not audited. Deanonymising a recorded address
is neither attempted nor supported; the corpus section above states why.

**Residual risks, stated rather than hidden.** The honeypot is reachable by
design and will be attacked, and the isolation guarantee is what bounds that.
The corpus is a dataset of real hostile traffic, handled under the data section
above and released only as a de-identified feature matrix. A cleaned public
snapshot carries no commit history, so the pre-specification evidence the paper
relies on is republished as a dated, hashed export of the research plan rather
than as the commits themselves.

---

## Reporting a vulnerability

If you find a vulnerability in the AISecLab code itself (not in the intentionally vulnerable targets):

1. **Do not open a public issue.**
2. Email the project author (see the GitHub profile [@withmre](https://github.com/withmre)).
3. Use the subject prefix `[AISecLab Security]`.
4. Describe the vulnerability, the reproduction steps, and the estimated impact.
5. Allow **90 days** before any public disclosure.

---

## Contributor commitments

By contributing to this project, you commit to:
- Never test the tooling against infrastructure you are not authorized to test.
- Keep the Docker lab isolated.
- Report any accidental leak of API keys or sensitive data.
- Respect the licences of third-party tools (nmap, sqlmap, nikto, and others).
