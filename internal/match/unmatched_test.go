package match

import (
	"testing"

	"github.com/polycratia/vexdesk/internal/advisory/osv"
	"github.com/polycratia/vexdesk/internal/inventory"
)

func widgetAdvisory() osv.Advisory {
	return osv.Advisory{
		ID: "FIXTURE-0001",
		Affected: []osv.Affected{{
			Package: osv.Package{Ecosystem: "Go", Name: "github.com/example/widget"},
			Ranges: []osv.Range{{Type: osv.RangeSemver, Events: []osv.Event{
				{Introduced: "1.0.0"}, {Fixed: "1.3.0"},
			}}},
		}},
	}
}

func TestRunAdmitsComponentsNoAdvisoryNames(t *testing.T) {
	inv := &inventory.Inventory{Components: []inventory.Component{
		{Name: "widget", Version: "1.2.3", PURL: "pkg:golang/github.com/example/widget@v1.2.3"},
		{Name: "rack", Version: "2.2.8", PURL: "pkg:gem/rack@2.2.8"},
		{Name: "vendored-blob"},
	}}

	res := Run(inv, []osv.Advisory{widgetAdvisory()})
	if res.Checked != 2 {
		t.Fatalf("checked = %d, want 2: the component with no purl is not comparable", res.Checked)
	}
	if len(res.Findings) != 1 || res.Findings[0].Component.Name != "widget" {
		t.Fatalf("findings = %+v, want one, for widget", res.Findings)
	}
	if len(res.Unmatched) != 1 || res.Unmatched[0].Name != "rack" {
		t.Errorf("unmatched = %+v, want rack: a component the advisory set never names is admitted, not dropped",
			res.Unmatched)
	}
	if len(res.Skipped) != 1 || res.Skipped[0].Component.Name != "vendored-blob" {
		t.Errorf("skipped = %+v, want vendored-blob: it could not be looked up at all", res.Skipped)
	}
}

// A component an advisory names and rules out by version is not unmatched: a
// record did look at it, and the two cases say different things to a reader.
func TestRunSeparatesRuledOutFromNeverNamed(t *testing.T) {
	inv := &inventory.Inventory{Components: []inventory.Component{
		{Name: "widget", Version: "1.9.0", PURL: "pkg:golang/github.com/example/widget@v1.9.0"},
	}}

	res := Run(inv, []osv.Advisory{widgetAdvisory()})
	if len(res.Findings) != 1 || res.Findings[0].Status != NotAffected {
		t.Fatalf("findings = %+v, want one not_affected finding", res.Findings)
	}
	if len(res.Unmatched) != 0 {
		t.Errorf("unmatched = %+v, want none: the advisory named this component", res.Unmatched)
	}
}

func TestRunWithdrawnRecordStillCountsAsNamed(t *testing.T) {
	a := widgetAdvisory()
	a.Withdrawn = "2026-09-01T00:00:00Z"
	inv := &inventory.Inventory{Components: []inventory.Component{
		{Name: "widget", Version: "1.2.3", PURL: "pkg:golang/github.com/example/widget@v1.2.3"},
	}}

	res := Run(inv, []osv.Advisory{a})
	if len(res.WithdrawnFindings()) != 1 {
		t.Fatalf("withdrawn findings = %+v, want one", res.WithdrawnFindings())
	}
	if len(res.Unmatched) != 0 {
		t.Errorf("unmatched = %+v, want none: a retracted record still named the component, and the finding says so",
			res.Unmatched)
	}
}
