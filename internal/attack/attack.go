// Package attack holds the MITRE ATT&CK techniques that file changes can
// give evidence for.
package attack

import "strings"

// Tactic names, in matrix order.
const (
	Persistence         = "Persistence"
	PrivilegeEscalation = "Privilege Escalation"
	DefenseEvasion      = "Defense Evasion"
	Impact              = "Impact"
)

// Tactics lists every tactic the catalog uses, in matrix order.
var Tactics = []string{Persistence, PrivilegeEscalation, DefenseEvasion, Impact}

// Technique is one ATT&CK technique or sub-technique.
type Technique struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	Tactic string `json:"tactic"`
}

// URL links to the technique page on attack.mitre.org.
func (t Technique) URL() string {
	return "https://attack.mitre.org/techniques/" + strings.ReplaceAll(t.ID, ".", "/") + "/"
}

var catalog = []Technique{
	{"T1505.003", "Server Software Component: Web Shell", Persistence},
	{"T1098.004", "Account Manipulation: SSH Authorized Keys", Persistence},
	{"T1053.003", "Scheduled Task/Job: Cron", Persistence},
	{"T1543.002", "Create or Modify System Process: Systemd Service", Persistence},
	{"T1136.001", "Create Account: Local Account", Persistence},
	{"T1554", "Compromise Host Software Binary", Persistence},
	{"T1548.001", "Abuse Elevation Control Mechanism: Setuid and Setgid", PrivilegeEscalation},
	{"T1548.003", "Abuse Elevation Control Mechanism: Sudo and Sudo Caching", PrivilegeEscalation},
	{"T1070.004", "Indicator Removal: File Deletion", DefenseEvasion},
	{"T1222.002", "File and Directory Permissions Modification: Linux and Mac", DefenseEvasion},
	{"T1565.001", "Data Manipulation: Stored Data Manipulation", Impact},
}

// All returns the catalog in matrix order.
func All() []Technique {
	out := make([]Technique, len(catalog))
	copy(out, catalog)
	return out
}

// Lookup returns the technique with the given ID.
func Lookup(id string) (Technique, bool) {
	for _, t := range catalog {
		if t.ID == id {
			return t, true
		}
	}
	return Technique{}, false
}

// MustLookup is Lookup for IDs known at compile time.
func MustLookup(id string) Technique {
	t, ok := Lookup(id)
	if !ok {
		panic("attack: unknown technique " + id)
	}
	return t
}
