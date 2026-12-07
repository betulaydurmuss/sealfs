package demo

import (
	"context"
	"fmt"
	"io/fs"
	"math/rand/v2"
	"time"

	"github.com/betulaydurmuss/sealfs/internal/monitor"
	"github.com/betulaydurmuss/sealfs/internal/snapshot"
)

// Root is the pretend path of the demo tree.
const Root = "/srv/demo-host"

// Scenario is a demo tree plus a script of what happens to it.
type Scenario struct {
	FS    *MemFS
	Clock *Clock
	rng   *rand.Rand
	tick  int
}

// New builds the initial tree. The same seed gives the same tree and the
// same journal.
func New(seed uint64) *Scenario {
	c := &Clock{}
	c.Set(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC))                                  // install time of the pretend host
	s := &Scenario{Clock: c, rng: rand.New(rand.NewPCG(seed, seed^0x2545f4914f6cdd1d))} // #nosec G404 -- synthetic demo data
	s.FS = NewMemFS(Root, c.Now)
	f := s.FS
	text := func(p, body string, mode fs.FileMode) { f.Write(p, []byte(body), mode) }
	text("etc/hostname", "web-01\n", 0o644)
	text("etc/hosts", "127.0.0.1 localhost\n192.0.2.10 web-01\n", 0o644)
	text("etc/passwd", "root:x:0:0:root:/root:/bin/bash\ndeploy:x:1000:1000::/home/deploy:/bin/bash\nalice:x:1001:1001::/home/alice:/bin/bash\n", 0o644)
	text("etc/shadow", "root:*:19700:0:99999:7:::\ndeploy:*:19700:0:99999:7:::\nalice:*:19700:0:99999:7:::\n", 0o640)
	text("etc/group", "root:x:0:\nsudo:x:27:alice\n", 0o644)
	text("etc/sudoers", "root ALL=(ALL:ALL) ALL\n%sudo ALL=(ALL:ALL) ALL\n#includedir /etc/sudoers.d\n", 0o440)
	text("etc/sudoers.d/README", "# drop-in sudo rules\n", 0o440)
	text("etc/ssh/sshd_config", "Port 22\nPermitRootLogin no\nPasswordAuthentication no\n", 0o644)
	text("etc/crontab", "17 * * * * root cd / && run-parts --report /etc/cron.hourly\n", 0o644)
	text("etc/cron.d/logrotate", "25 6 * * * root /usr/sbin/logrotate /etc/logrotate.conf\n", 0o644)
	text("etc/nginx/nginx.conf", "worker_processes auto;\nevents { worker_connections 768; }\n", 0o644)
	text("etc/systemd/system/nginx.service", "[Service]\nExecStart=/usr/sbin/nginx\n", 0o644)
	for _, b := range []string{"usr/bin/ls", "usr/bin/ps", "usr/bin/find", "usr/bin/curl", "usr/bin/ssh", "usr/bin/top", "usr/sbin/sshd", "usr/sbin/nginx"} {
		f.Write(b, s.blob(4096+s.rng.IntN(60000)), 0o755)
	}
	f.Write("usr/bin/sudo", s.blob(40000), fs.ModeSetuid|0o755)
	f.Write("usr/lib/x86_64-linux-gnu/libc.so.6", s.blob(90000), 0o755)
	f.Symlink("usr/bin/vi", "/usr/bin/vim.basic")
	text("var/www/html/index.php", "<?php include 'header.php'; ?>\n<h1>Welcome</h1>\n", 0o644)
	text("var/www/html/header.php", "<?php /* layout */ ?>\n", 0o644)
	text("var/www/html/login.php", "<?php /* login form */ ?>\n", 0o644)
	text("var/www/html/assets/app.js", "console.log('ready');\n", 0o644)
	text("var/www/html/assets/site.css", "body{margin:0}\n", 0o644)
	text("var/www/html/uploads/.keep", "", 0o644)
	text("home/deploy/.ssh/authorized_keys", "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIDeployKeyExample deploy@ci\n", 0o600)
	text("home/alice/.bashrc", "export PS1='\\u@\\h:\\w$ '\n", 0o644)
	text("home/alice/notes.txt", "rotate certs before friday\n", 0o644)
	text("var/log/auth.log", "", 0o640)
	text("var/log/syslog", "", 0o640)
	text("var/log/nginx/access.log", "", 0o640)
	text("tmp/.keep", "", 0o644)
	return s
}

func (s *Scenario) blob(n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(s.rng.IntN(256))
	}
	return b
}

// Baseline snapshots the tree as it is now, at the given time.
func (s *Scenario) Baseline(at time.Time) snapshot.Baseline {
	s.Clock.Set(at)
	st, _ := s.FS.Snapshot(context.Background())
	return snapshot.NewBaseline(Root, st, at)
}

type step struct {
	at time.Duration
	do func(f *MemFS)
}

// script is the scripted story, relative to the baseline time: a quiet
// day of admin work, then an intrusion in the small hours of day two,
// then partial clean-up and more routine work.
func (s *Scenario) script() []step {
	h := time.Hour
	m := time.Minute
	return []step{
		{1*h + 15*m, func(f *MemFS) { s.churn() }},
		{5*h + 30*m, func(f *MemFS) {
			f.Write("etc/nginx/nginx.conf", []byte("worker_processes auto;\nevents { worker_connections 2048; }\n"), 0)
		}},
		{7*h + 5*m, func(f *MemFS) { f.Append("home/alice/notes.txt", []byte("certs rotated\n")) }},
		{9 * h, func(f *MemFS) { s.churn() }},
		{14 * h, func(f *MemFS) { s.churn() }},
		{18*h + 12*m, func(f *MemFS) {
			f.Write("var/www/html/uploads/thumb.php", []byte("<?php /* placeholder for an uploaded script */ ?>\n"), 0o644)
			s.churn()
		}},
		{18*h + 14*m, func(f *MemFS) {
			f.Append("home/deploy/.ssh/authorized_keys", []byte("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIUnknownKeyExample nobody@203.0.113.66\n"))
		}},
		{18*h + 20*m, func(f *MemFS) {
			f.Write("etc/cron.d/sync", []byte("*/5 * * * * root /usr/local/bin/sync-agent\n"), 0o644)
			f.Write("usr/local/bin/sync-agent", s.blob(18000), 0o755)
		}},
		{18*h + 22*m, func(f *MemFS) {
			f.Write("usr/bin/ps", s.blob(30000), 0)
			f.Chmod("usr/bin/find", fs.ModeSetuid|0o755)
		}},
		{18*h + 25*m, func(f *MemFS) {
			f.Write("etc/sudoers.d/90-deploy", []byte("deploy ALL=(ALL) NOPASSWD:ALL\n"), 0o440)
		}},
		{18*h + 31*m, func(f *MemFS) { f.Remove("var/log/auth.log") }},
		{19*h + 40*m, func(f *MemFS) {
			f.Write("etc/systemd/system/sync-agent.service", []byte("[Service]\nExecStart=/usr/local/bin/sync-agent\nRestart=always\n"), 0o644)
		}},
		{24*h + 40*m, func(f *MemFS) {
			f.Write("var/log/auth.log", []byte("log reopened\n"), 0o640)
			s.churn()
		}},
		{26 * h, func(f *MemFS) {
			f.Write("var/www/html/index.php", []byte("<?php include 'header.php'; ?>\n<h1>Welcome back</h1>\n"), 0)
		}},
		{29 * h, func(f *MemFS) { f.Chmod("home/alice/notes.txt", 0o600) }},
		{33*h + 30*m, func(f *MemFS) {
			f.Write("etc/passwd", []byte("root:x:0:0:root:/root:/bin/bash\ndeploy:x:1000:1000::/home/deploy:/bin/bash\nalice:x:1001:1001::/home/alice:/bin/bash\nsvc-sync:x:0:0::/var/lib/sync:/bin/bash\n"), 0)
		}},
		{38 * h, func(f *MemFS) { s.churn() }},
		{44*h + 10*m, func(f *MemFS) { f.Write("tmp/build.tmp", s.blob(900), 0o644) }},
		{47 * h, func(f *MemFS) { s.churn() }},
		{52*h + 20*m, func(f *MemFS) { f.Chmod("var/www/html/uploads/.keep", 0o666) }},
		{56 * h, func(f *MemFS) { s.churn() }},
		{61 * h, func(f *MemFS) { f.Remove("tmp/build.tmp") }},
	}
}

func (s *Scenario) churn() {
	t := s.Clock.Now().Format(time.Stamp)
	s.FS.Append("var/log/syslog", []byte(fmt.Sprintf("%s web-01 systemd[1]: Started session.\n", t)))
	s.FS.Append("var/log/nginx/access.log", []byte(fmt.Sprintf("192.0.2.%d - - [%s] \"GET / HTTP/1.1\" 200 512\n", 2+s.rng.IntN(250), t)))
}

// History plays the script from start, scanning after every step at the
// step's time, then leaves the clock on real time.
func (s *Scenario) History(ctx context.Context, m *monitor.Monitor, start, until time.Time) error {
	for _, st := range s.script() {
		at := start.Add(st.at)
		if at.After(until) {
			break
		}
		s.Clock.Set(at)
		st.do(s.FS)
		if _, err := m.Scan(ctx); err != nil {
			return err
		}
	}
	s.Clock.Real()
	return nil
}

var dropNames = []string{"img", "cache", "thumbs", "wp-load", "upload-check", "tmp-render"}

// Tick makes one live change. Most ticks are log churn; some are routine
// edits; now and then an intruder comes back.
func (s *Scenario) Tick() {
	s.tick++
	switch r := s.rng.IntN(100); {
	case r < 55:
		s.churn()
	case r < 70:
		s.FS.Append("home/alice/notes.txt", []byte(fmt.Sprintf("todo %d\n", s.tick)))
	case r < 78:
		s.FS.Write("etc/nginx/nginx.conf", []byte(fmt.Sprintf("worker_processes auto;\nevents { worker_connections %d; }\n", 1024*(1+s.rng.IntN(4)))), 0)
	case r < 84:
		s.FS.Write(fmt.Sprintf("var/www/html/uploads/%s-%d.php", dropNames[s.rng.IntN(len(dropNames))], s.tick), []byte("<?php /* placeholder */ ?>\n"), 0o644)
	case r < 88:
		s.FS.Append("home/deploy/.ssh/authorized_keys", []byte(fmt.Sprintf("ssh-ed25519 AAAAexample%d visitor@198.51.100.%d\n", s.tick, 2+s.rng.IntN(250))))
	case r < 92:
		s.FS.Write("tmp/session.tmp", s.blob(200), 0o644)
	default:
		if s.FS.Has("tmp/session.tmp") {
			s.FS.Remove("tmp/session.tmp")
		} else {
			s.churn()
		}
	}
}
