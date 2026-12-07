# The decisions file

The decisions file is where a person writes down what they concluded about a
finding. `vexdesk vex` reads it and turns each entry into a statement in the
OpenVEX document; anything it does not cover comes out as
`under_investigation`. The tool never writes this file and never fills a field
in by itself — whether vulnerable code is reachable in your product is an
engineering judgement, and a tool that guesses it produces documents that look
authoritative and are not.

This page is the reference for that file: every field, how far one decision
reaches, how a carried decision is marked in the document, and every reason the
file is refused.

## The shape

One JSON object with a `decisions` array:

```json
{
  "decisions": [
    {
      "vulnerability": "FIXTURE-0001",
      "product": "pkg:golang/github.com/example/widget@v1.2.3",
      "status": "not_affected",
      "justification": "vulnerable_code_not_in_execute_path",
      "impact_statement": "the affected parser is only reached from the admin importer, which this build does not include"
    },
    {
      "vulnerability": "FIXTURE-0003",
      "product": "pkg:pypi/Example_Fixture@3.0.9",
      "applies_to": "component",
      "status": "not_affected",
      "justification": "vulnerable_code_not_present",
      "impact_statement": "the vulnerable module is not shipped in the wheel this product installs"
    },
    {
      "vulnerability": "FIXTURE-0004",
      "product": "pkg:npm/cogwheel@4.0.0",
      "status": "affected",
      "action_statement": "upgrade cogwheel to 4.1.0"
    }
  ]
}
```

The file belongs in version control next to the product it describes: its
history is the history of what you knew when you claimed it.

## Fields

| Field | Required | Meaning |
|---|---|---|
| `vulnerability` | yes | the advisory this decision is about, spelled as the advisory's own `id` — the identifier `match` prints in the `ADVISORY` column |
| `product` | yes | the package URL the decision is about |
| `applies_to` | no, defaults to `version` | how far the decision reaches — see below |
| `status` | yes | one of the four statuses below |
| `justification` | for `not_affected` | one of the five codes below |
| `impact_statement` | no | prose for a reader: what you checked and what you concluded |
| `action_statement` | for `affected` | what the user of your product should do |

`vulnerability` and `product` are checked when the file is read. The remaining
rules belong to the OpenVEX specification and are checked when the document is
built, so a `status` that is missing or misspelled is reported with the
statement it would have produced rather than with the line it was written on.

`product` is matched against the package URL the SBOM carries for the
component — the `PURL` column of `vexdesk inventory`. A `version`-scoped
decision matches that identifier as written, qualifiers and all: if the SBOM
says `pkg:deb/debian/libssl3@3.0.15-1~deb12u1?arch=amd64&distro=debian-12.8`,
a decision naming the identifier without `?arch=…` names a different string and
applies to nothing. A `component`-scoped decision is matched on the component
alone, with the version and any qualifiers dropped, so it is unaffected by this.

## Statuses

| Status | What it claims |
|---|---|
| `not_affected` | the product is not affected by this vulnerability, for one of the five reasons below |
| `affected` | the product is affected, and `action_statement` says what to do about it |
| `fixed` | the vulnerability has been remediated in this product |
| `under_investigation` | it has been seen and the investigation is not finished |

`under_investigation` is also what a finding becomes when no decision names
it — not a gap in the document but the honest status for "we have seen it and
have not finished looking". Writing it out explicitly is still useful when you
want the document to carry an `impact_statement` saying how far you have got.

## The five justification codes

`not_affected` requires one of these, and only these. The set is closed by the
specification, which is the point of it: a reviewer can compare a code against
every other `not_affected` statement you have ever issued, and cannot compare a
paragraph.

| Code | The claim it makes |
|---|---|
| `component_not_present` | the component the advisory names is not in the product at all |
| `vulnerable_code_not_present` | the component ships, but the vulnerable code is not part of what ships |
| `vulnerable_code_not_present` is for a component that ships without the affected module; `vulnerable_code_not_in_execute_path` | the vulnerable code ships, and nothing in the product ever calls it |
| `vulnerable_code_cannot_be_controlled_by_adversary` | the vulnerable code runs, but an attacker cannot reach the input it depends on |
| `inline_mitigations_already_exist` | the vulnerable code is reachable, and something already in the product prevents exploitation |

`impact_statement` is prose written for a person: what you looked at, which
build, which evidence. It is welcome alongside a code and never instead of one.
A `not_affected` entry carrying an `impact_statement` and no `justification` is
refused, and refused with its own message, because that is the mistake worth
naming: the paragraph reads like an answer and no tool downstream can use it.

## How far one decision reaches

`applies_to` is the field that decides whether a judgement travels to the next
scan.

| Value | Reach |
|---|---|
| `version` (default) | the decision stays on the exact product it names |
| `component` | the decision applies to the same component at every version |

The default is `version`: a judgement made about one build does not travel
unless it is asked to. `component` is the field to reach for when the reasoning
does not depend on the version — the vulnerable module is not in the wheel you
install, the code path is not compiled into your binary — so that a
justification written once survives the dependency bump that follows it.

**A `version`-scoped decision beats a `component`-scoped one.** For a given
vulnerability and product, a decision naming that exact product is used as
written, and only when there is none does a `component`-scoped decision for the
same component apply. That ordering is how a carried rule is taken back: write
a second decision naming the version where the rule does not hold, and for that
version the broad rule stops applying. Nothing has to be deleted, and the
reason the exception exists stays in the file beside the rule it excepts.

```json
{
  "decisions": [
    {
      "vulnerability": "FIXTURE-0003",
      "product": "pkg:pypi/Example_Fixture@3.0.9",
      "applies_to": "component",
      "status": "not_affected",
      "justification": "vulnerable_code_not_present",
      "impact_statement": "the vulnerable module is not shipped in the wheel this product installs"
    },
    {
      "vulnerability": "FIXTURE-0003",
      "product": "pkg:pypi/Example_Fixture@3.2.0",
      "status": "affected",
      "action_statement": "3.2.0 vendors the module the rule above assumed absent; pin 3.1.2 until it is removed again"
    }
  ]
}
```

A `component`-scoped decision also applies, as itself, to the very product it
names — being broad does not make it stop covering the version it was written
for.

## A carried statement says so

When a statement comes from a `component`-scoped decision written for a
different version, the document records that. The note is appended to the
statement's `impact_statement`, after a semicolon if there was already prose
there, and reads:

```
carried from the decision recorded for pkg:pypi/Example_Fixture@3.0.9 by an applies_to=component rule
```

So a reader of the document — and `vexdesk diff`, and anyone auditing the
claim — can tell a judgement made about this version from one carried onto it,
and can go back to the file and find the entry it came from. The note always
lands in `impact_statement`, whatever the status: it is a fact about where the
claim came from, not an instruction to the user, so it never appears in an
`action_statement`.

A statement produced by a decision that names the product exactly carries no
note. There is nothing to disclose: the judgement was made about that product.

## When the file is refused

Reading the file stops the command outright in these cases. None of them are
narrowed to a default, because every quiet repair here loses a decision
somebody wrote down.

| Cause | What you see |
|---|---|
| the path cannot be read | the operating system's error for the path. A decisions file named on the command line and not found is an error, never an empty set of decisions |
| the body is not JSON, or a field has the wrong type | `decisions: ` followed by the parse error and its offset |
| an entry gives no `vulnerability`, or no `product` | `decisions: entry 1 needs both vulnerability and product` — a decision that does not say what it is about cannot be applied to anything |
| `applies_to` is not `version` or `component` | `decisions: entry 1 has applies_to "componet", want one of [version component]` |

The entry number is the index in the array, counting from zero.

The misspelled scope is the case worth dwelling on. Narrowing an unreadable
`applies_to` to the default would turn a typo into a rule that silently stopped
carrying forward, and the document that came out would be well-formed, signed,
and wrong about every version after the one named. So it is refused instead.

## When the document is refused because of what the file says

These rules belong to OpenVEX, and `vexdesk vex` enforces them on write. The
messages are prefixed with the index of the statement in the document, which is
not the index of the entry in your file: statements are made per finding, and a
carried decision produces one for every version it covers.

| Cause | What you see |
|---|---|
| `status` missing or not one of the four | `status "" is not one of [not_affected affected fixed under_investigation]` |
| `not_affected` with no `justification` | `not_affected requires a justification, one of [component_not_present …]` |
| `not_affected` with an `impact_statement` and no `justification` | `not_affected has an impact_statement but no justification: prose does not stand in for one of […]` |
| `justification` outside the five codes | `justification "not_reachable" is not one of [component_not_present …]` |
| `justification` on any status other than `not_affected` | `justification only applies to not_affected, not to "fixed"` |
| `affected` with no `action_statement` | `affected requires an action_statement: what should the user do` |

Two more refusals on the same path are not about the file: `vex` needs an
`-author`, because a document without an issuer cannot be trusted by its
reader, and it refuses to write a document with no statements at all rather
than produce an empty one.

## What the file is not asked to do

- **Cover every finding.** Undecided findings come out as
  `under_investigation`. The file is a record of conclusions, not a checklist
  to be completed before a document can be built.
- **Account for withdrawn advisories.** A retracted record supports no claim in
  either direction, so it never reaches the document and needs no decision.
  Writing one would state a claim about a vulnerability nobody is claiming.
- **Account for findings ruled out by version arithmetic.** Those are not
  stated either; only findings that need attention — `affected` and `unknown` —
  become statements, so only those can be decided.

Two consequences are worth knowing about. A decision whose vulnerability and
product match no finding in this run is simply not applied, and nothing says
so: it may describe a component you removed, or an advisory your tree no longer
carries. And if two entries name the same vulnerability and the same product,
the later one is the one that is used.
