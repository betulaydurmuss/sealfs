package attack

import (
	"slices"
	"testing"
)

func TestLookupAndURL(t *testing.T) {
	tech, ok := Lookup("T1505.003")
	if !ok || tech.Tactic != Persistence {
		t.Fatalf("%+v %v", tech, ok)
	}
	if tech.URL() != "https://attack.mitre.org/techniques/T1505/003/" {
		t.Fatal(tech.URL())
	}
	if MustLookup("T1554").URL() != "https://attack.mitre.org/techniques/T1554/" {
		t.Fatal("parent technique url")
	}
	if _, ok := Lookup("T0000"); ok {
		t.Fatal("unknown id resolved")
	}
}

func TestTacticsCoverCatalog(t *testing.T) {
	for _, tech := range All() {
		if !slices.Contains(Tactics, tech.Tactic) {
			t.Errorf("%s: tactic %q not listed", tech.ID, tech.Tactic)
		}
	}
}
