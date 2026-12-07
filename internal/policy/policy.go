// Package policy grades file changes: which ones are routine churn and
// which look like persistence, privilege escalation or cover-up, each
// mapped to an ATT&CK technique.
package policy

import (
	"io/fs"
	"slices"

	"github.com/betulaydurmuss/sealfs/internal/attack"
	"github.com/betulaydurmuss/sealfs/internal/snapshot"
)

// Rule grades changes to matching paths. Rules are tried in order and the
// first whose kinds and paths match wins.
type Rule struct {
	Name      string          `json:"name"`
	Title     string          `json:"title"`
	Kinds     []snapshot.Kind `json:"kinds,omitempty"`
	Paths     []string        `json:"paths"`
	Severity  Severity        `json:"severity"`
	Technique string          `json:"technique,omitempty"`
	Describe  string          `json:"describe"`
}

var (
	anyKind   []snapshot.Kind
	written   = []snapshot.Kind{snapshot.Added, snapshot.Modified, snapshot.Relinked}
	changed   = []snapshot.Kind{snapshot.Modified, snapshot.Relinked}
	added     = []snapshot.Kind{snapshot.Added}
	removed   = []snapshot.Kind{snapshot.Removed}
	binDirs   = []string{"bin/**", "sbin/**", "usr/bin/**", "usr/sbin/**", "usr/local/bin/**", "usr/local/sbin/**", "lib/**/*.so*", "usr/lib/**/*.so*"}
	webDirs   = scripts("var/www/**", "srv/www/**", "usr/share/nginx/**")
	logFiles  = []string{"var/log/**", "**/*.log", "**/*.log.*"}
	cronFiles = []string{"etc/crontab", "etc/cron.*/**", "var/spool/cron/**"}
)

func scripts(roots ...string) []string {
	var out []string
	for _, r := range roots {
		for _, ext := range []string{"php", "phtml", "jsp", "jspx", "asp", "aspx", "cgi", "pl", "py", "sh"} {
			out = append(out, r+"/*."+ext)
		}
	}
	return out
}

// Rules is the built-in policy in evaluation order.
var Rules = []Rule{
	{"log-removed", "Log file deleted", removed, logFiles, High, "T1070.004", "A log file disappears, which is how intruders cover tracks."},
	{"churn", "Expected churn", anyKind, append([]string{"var/cache/**", "tmp/**", "var/tmp/**", "**/*.tmp", "**/*.swp"}, logFiles...), Info, "", "Logs, caches and temp files change all the time."},
	{"ssh-keys", "SSH key planted", anyKind, []string{"**/.ssh/authorized_keys", "**/.ssh/authorized_keys2"}, Critical, "T1098.004", "An authorized_keys file changes, granting someone a way back in."},
	{"sudoers", "Sudo rights changed", anyKind, []string{"etc/sudoers", "etc/sudoers.d/**"}, Critical, "T1548.003", "The sudo policy changes."},
	{"accounts", "Account database changed", written, []string{"etc/passwd", "etc/shadow", "etc/group", "etc/gshadow"}, High, "T1136.001", "Local users or groups were added or edited."},
	{"cron", "Scheduled job changed", written, cronFiles, High, "T1053.003", "A cron table or job script is added or edited."},
	{"systemd", "Service unit changed", written, []string{"etc/systemd/system/**", "lib/systemd/system/**", "usr/lib/systemd/system/**"}, High, "T1543.002", "A systemd unit is added or edited, which survives reboots."},
	{"web-shell", "Script dropped in web root", added, webDirs, Critical, "T1505.003", "A new server-side script appears where the web server can run it."},
	{"web-script", "Web script edited", changed, webDirs, High, "T1505.003", "An existing server-side script in a web root changes."},
	{"binary-replaced", "System binary replaced", changed, binDirs, Critical, "T1554", "A program or library in a system path changes."},
	{"binary-added", "System binary added", added, binDirs, High, "T1554", "A new program or library appears in a system path."},
	{"binary-removed", "System binary removed", removed, binDirs, Medium, "T1554", "A program or library disappears from a system path."},
	{"config", "Configuration changed", anyKind, []string{"etc/**"}, Medium, "T1565.001", "Anything else under etc changes."},
	{"other", "Unclassified change", anyKind, []string{"**"}, Low, "", "A change no other rule covers."},
}

// Verdict is the grade of one change.
type Verdict struct {
	Severity  Severity          `json:"severity"`
	Rule      string            `json:"rule"`
	Title     string            `json:"title"`
	Technique *attack.Technique `json:"technique,omitempty"`
	Reasons   []string          `json:"reasons"`
}

// Classify grades a change by its path and, for permission changes, by
// what the new mode allows. The worse of the two wins.
func Classify(c snapshot.Change) Verdict {
	v := byPath(c)
	if m, ok := byMode(c); ok {
		if m.Severity > v.Severity || (m.Severity == v.Severity && (v.Rule == "other" || v.Rule == "directory")) {
			m.Reasons = append(m.Reasons, v.Reasons...)
			return m
		}
		v.Reasons = append(v.Reasons, m.Reasons...)
	}
	return v
}

func byPath(c snapshot.Change) Verdict {
	// Path rules describe files. A directory appearing or going away is
	// recorded, but its weight comes from what lands inside it.
	if (c.New != nil && c.New.IsDir()) || (c.Old != nil && c.Old.IsDir()) {
		return verdict(Low, "directory", "Directory created or removed", "", "A directory appeared or went away; files inside it are graded on their own.")
	}
	for _, r := range Rules {
		if len(r.Kinds) > 0 && !slices.Contains(r.Kinds, c.Kind) {
			continue
		}
		for _, p := range r.Paths {
			if snapshot.Match(p, c.Path) {
				return verdict(r.Severity, r.Name, r.Title, r.Technique, r.Describe)
			}
		}
	}
	return verdict(Low, "other", "Unclassified change", "", "")
}

const worldWrite fs.FileMode = 0o002

func byMode(c snapshot.Change) (Verdict, bool) {
	if c.New == nil || c.New.Mode&fs.ModeSymlink != 0 {
		return Verdict{}, false
	}
	var old fs.FileMode
	if c.Old != nil {
		old = c.Old.Mode
	}
	now := c.New.Mode
	gained := now &^ old
	switch {
	case gained&(fs.ModeSetuid|fs.ModeSetgid) != 0:
		return verdict(Critical, "setuid", "Setuid or setgid bit set", "T1548.001", "The file now runs with its owner's or group's rights."), true
	case gained&worldWrite != 0 && (!now.IsDir() || now&fs.ModeSticky == 0):
		return verdict(High, "world-writable", "Made world-writable", "T1222.002", "Any local user can now change it."), true
	case c.Kind == snapshot.Perms:
		return verdict(Low, "perms", "Permissions changed", "T1222.002", "Mode bits changed."), true
	}
	return Verdict{}, false
}

func verdict(s Severity, rule, title, tech, why string) Verdict {
	v := Verdict{Severity: s, Rule: rule, Title: title}
	if tech != "" {
		t := attack.MustLookup(tech)
		v.Technique = &t
	}
	if why != "" {
		v.Reasons = []string{why}
	}
	return v
}
