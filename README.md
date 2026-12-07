# vexdesk

From a bill of materials to a VEX document.

Scanners tell you that a component in your product has a known vulnerability.
They cannot tell you whether *your* product is affected by it, and from
11 September 2026 the EU Cyber Resilience Act expects manufacturers to answer
that question quickly, in writing, for every product they ship. vexdesk is the
bench between the two: it reads what your tools already produce, works out which
advisories could touch your components, and turns your decisions into a
machine-readable OpenVEX document.

## What it does not do

- **It does not generate SBOMs.** syft, trivy and cdxgen do that well. vexdesk
  reads what they write.
- **It does not scan for vulnerabilities** and ships no vulnerability database.
  It consumes OSV advisories you already have on disk.
- **It does not decide for you.** Whether vulnerable code is reachable in your
  product is an engineering judgement. Undecided findings come out as
  `under_investigation`, not as `not_affected`.
- **It is not compliance advice.** It prepares documents; a person signs them.

## Install

```bash
go install github.com/polycratia/vexdesk/cmd/vexdesk@latest
```

Go 1.24 or newer. No dependencies outside the standard library.

## Use

```console
$ vexdesk inventory sbom.cyclonedx.json
CycloneDX 1.6 — example-service 2.1.0
5 components, 3 direct, 4 identifiable by package URL

COMPONENT        VERSION  SCOPE       PURL
widget           1.2.3    direct      pkg:golang/github.com/example/widget@v1.2.3
sprocket         0.9.0    transitive  pkg:golang/github.com/example/sprocket@v0.9.0
cogwheel         4.0.0    direct      pkg:npm/cogwheel@4.0.0
Example_Fixture  3.1.2    transitive  pkg:pypi/Example_Fixture@3.1.2
vendored-blob    unknown  direct      -

1 component(s) carry no package URL and cannot be looked up.
```

```console
$ vexdesk match -sbom sbom.cyclonedx.json -advisories ./advisories
4 component(s) compared against the advisory set

STATUS    ADVISORY      COMPONENT        VERSION  REASON
affected  FIXTURE-0001  widget           1.2.3    version falls inside the advisory's affected range
affected  FIXTURE-0004  cogwheel         4.0.0    version is in the advisory's affected version list
unknown   FIXTURE-0003  Example_Fixture  3.1.2    ECOSYSTEM range for PyPI needs that ecosystem's own version ordering, which is not implemented

Not checked (1):
  vendored-blob  no package URL: nothing to look up
```

An advisory can also be taken back after publication — wrong package, duplicate,
mistaken report — and the OSV schema says so with a date in `withdrawn` while
leaving the affected ranges where they were. Such a record still names your
component, so the finding is still made and printed in its own `Withdrawn`
block, with the retraction date as the reason. It is not an affected claim and
it never reaches the document; it also does not quietly disappear from a report
where it stood last week.

## Named by nothing is not the same as clear

A component can be measured against the whole advisory set and named by none of
it. No finding is made for it, so nothing in the table mentions it and it reads
as looked at and cleared. It is counted on its own line instead, and `-all`
lists each one:

```console
$ vexdesk match -sbom sbom.cyclonedx.json -advisories ./advisories
...
2 component(s) were compared and no advisory in the set names them; -all lists them.
```

```console
$ vexdesk match -sbom sbom.cyclonedx.json -advisories ./advisories -all
...
Named by no advisory (2):
  rack     2.2.8  pkg:gem/rack@2.2.8
  sprocket 0.9.0  pkg:golang/github.com/example/sprocket@v0.9.0
```

The count is printed always and the list only on request, because on a real
advisory tree it is most of the inventory and would bury the findings. Either
way it is a statement about the records that were read, not a verdict about the
component: an advisory tree a day out of date, or narrower than the ecosystems
you ship, produces exactly this line. The full list travels into `-json` as
`unmatched` regardless.

## Exploited is a fact with a date

That a vulnerability has been exploited is not a score to be inferred: it is
something an authority wrote down, on a date, in a document. Hand that document
to `match` and the findings it lists are reported first, with the date it
recorded:

```console
$ vexdesk match -sbom sbom.cyclonedx.json -advisories ./advisories -kev kev.json
4 component(s) compared against the advisory set

Known exploited (2):
  FIXTURE-0001  widget    CISA Catalog of Known Exploited Vulnerabilities  added 2026-05-04
  FIXTURE-0004  cogwheel  CISA Catalog of Known Exploited Vulnerabilities  added 2026-07-18

STATUS    ADVISORY      COMPONENT        VERSION  REASON
affected  FIXTURE-0001  widget           1.2.3    version falls inside the advisory's affected range
affected  FIXTURE-0004  cogwheel         4.0.0    version is in the advisory's affected version list
unknown   FIXTURE-0003  Example_Fixture  3.1.2    ECOSYSTEM range for PyPI needs that ecosystem's own version ordering, which is not implemented

Not checked (1):
  vendored-blob  no package URL: nothing to look up
```

A listing is found by the advisory's own id or by any of its aliases — catalogs
index by CVE and advisory feeds often do not — and the catalog's name together
with its `dateAdded` travels into `-json` as `exploited` on the finding. The
verdict itself is untouched: exploitation is a fact about the world, not a
conclusion about your product, so it orders the work rather than deciding it.

A catalog that cannot be read stops the command instead of leaving every finding
unlisted, which would read as "nothing here is known to be exploited" — a claim
the file never made. With no `-kev` at all nothing is listed and nothing is
inferred from that: "not in the catalog" is never read as "not exploited".

`match` exits 1 when anything needs attention, so it can gate a pipeline. Record
what you concluded in a decisions file:

```json
{
  "decisions": [
    {
      "vulnerability": "FIXTURE-0001",
      "product": "pkg:golang/github.com/example/widget@v1.2.3",
      "status": "not_affected",
      "justification": "vulnerable_code_not_in_execute_path",
      "impact_statement": "the affected parser is only reached from the admin importer, which this build does not include"
    }
  ]
}
```

Every field the file accepts, how far one decision reaches and how to take that
reach back, how a carried judgement is marked in the document, and each reason
the file is refused are written out in
[docs/decisions.md](docs/decisions.md).

```bash
vexdesk vex -sbom sbom.cyclonedx.json -advisories ./advisories \
            -decisions decisions.json -author "Example Ltd" -o vex.json
```

The whole path — from the SBOM a scanner writes to a signed document published
beside a release, what the tool decides, what a person must decide, and where
each command lands in a release script — is written out in
[docs/cra-workflow.md](docs/cra-workflow.md).

## What changed since the last release

The question a customer asks on receiving a new document is not what it
contains but what is different since the one before it:

```console
$ vexdesk diff released/vex-2.0.0.json vex.json
3 change(s), 4 claim(s) unchanged

CHANGE       ADVISORY      PRODUCT                                      DETAIL
new          FIXTURE-0005  pkg:npm/cogwheel@4.1.0                       under_investigation
restated     FIXTURE-0004  pkg:npm/cogwheel@4.1.0                       affected → fixed
rejustified  FIXTURE-0001  pkg:golang/github.com/example/widget@v1.2.3  justification vulnerable_code_not_in_execute_path → component_not_present

Needs attention (1):
  FIXTURE-0005  pkg:npm/cogwheel@4.1.0  under_investigation
```

The comparison is made claim by claim — one vulnerability against one product —
not line by line. Reordered statements are a serialisation detail and are not
reported; a changed justification on a `not_affected` claim is reported on its
own, because a conclusion that held for a new reason is exactly what a reviewer
has to re-read. An upgraded dependency reads as one move rather than a finding
vanishing and an unrelated one arriving, and only when the pairing is
unambiguous: two candidates on either side are reported as they stand instead of
guessed at.

`diff` exits 1 when the current document opens work — a claim that is `affected`
or `under_investigation` now and was not before — so a release can be gated on
it. Documents already issued are read leniently, including ones that break the
rules this tool enforces on write: refusing them would hide the statements
someone needs to fix.

## Saying "unknown" out loud

Every part of the tool is built around one rule: **what cannot be determined is
reported, never quietly cleared.**

A component with no package URL cannot be looked up in any advisory database.
A `GIT` range cannot be compared against a version string. A PyPI `ECOSYSTEM`
range needs PEP 440 ordering, which this tool does not implement. In each case
you get an `unknown` finding with the reason, or a line under "not checked" —
because those are exactly the items a person has to look at, and they can only
do that if the tool admits they exist.

The same rule shapes version parsing. `2023-08-01` is not read as "major version
2023"; it is refused, because a date that silently outranks every real version
produces a confident wrong answer.

A withdrawn advisory is the mirror image of the same rule: the record cannot
support a claim, so it is not stated as one, and it cannot be unseen either, so
it is reported as withdrawn rather than dropped. A component no advisory names
is the quietest case of all — it produces no line anywhere unless the tool makes
one — so it is counted and, on request, listed.

## What the document says

vexdesk enforces the OpenVEX rules rather than emitting whatever it is given:

- `not_affected` requires one of the five justification codes
  (`component_not_present`, `vulnerable_code_not_present`,
  `vulnerable_code_not_in_execute_path`,
  `vulnerable_code_cannot_be_controlled_by_adversary`,
  `inline_mitigations_already_exist`). A written `impact_statement` is welcome
  alongside the code and the document refuses to build without one — a reviewer
  will ask why, and only the code answers that in a form they can compare
  against every other statement;
- `affected` requires an action statement: what should the user do;
- the document id is derived from the statements, so an unchanged set of
  decisions rebuilds to the same id instead of looking newly issued on every
  run.

## Status

Early. Working end to end on the path described above; the parts below are not
built yet, and the tool says so rather than pretending otherwise.

| | |
|---|---|
| SBOM formats | CycloneDX JSON 1.4–1.6 |
| Advisories | OSV records from a directory tree, including withdrawn ones |
| Version ranges | `SEMVER`; `ECOSYSTEM` for Go, npm and crates.io; explicit version lists |
| Ecosystems | Go, npm, crates.io, PyPI, Maven, RubyGems, NuGet, Packagist, Hex, Pub |
| Known exploited | a catalog read from disk, in the shape CISA publishes |
| Output | OpenVEX v0.2.0, and a claim-by-claim diff of two of them |
| Not yet | SPDX input, CSAF output, reachability analysis, EPSS scores, the reporting clock |

## Development

```bash
make test    # go vet + go test ./...
make demo    # run the whole path over the fixtures in testdata/
make golden  # re-record the documents in testdata/golden/
```

`testdata/scanners/` holds CycloneDX in the shapes syft and trivy actually
write — bom-refs carrying package-id qualifiers, operating-system components,
purl types no advisory ecosystem covers — and `testdata/golden/` holds the
documents they produce, compared byte for byte. Format drift then shows up as a
diff in review rather than as a surprise in someone else's parser.

## License

MIT

---

Maintained by [polycratia](https://polycratia.com).
