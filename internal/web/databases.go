package web

import (
	"cmp"
	"context"
	"errors"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/jlrickert/airlock/internal/access"
	"github.com/jlrickert/airlock/internal/store"
	"github.com/jlrickert/airlock/internal/wire"
)

// The Databases, Policies, Jobs and Backups pages are one part of the rail;
// these are their tabs. Each has an address of its own, so that no
// server's name can be mistaken for one.
func databaseAreas(current string, running int) []tabItem {
	out := []tabItem{{Title: "Servers", URL: "/databases"}, {Title: "Policies", URL: "/policies"},
		{Title: "Jobs", URL: "/jobs", Count: running}, {Title: "Backups", URL: "/backups"}}
	for i := range out {
		out[i].Current = out[i].URL == current
	}
	return out
}

// databaseURL is the page of a database written SERVER/DATABASE. Its name
// may hold anything, so it goes in the query.
func databaseURL(ref string) string {
	r, err := store.ParseDatabaseRef(ref)
	if err != nil {
		return "/databases"
	}
	return "/databases/" + url.PathEscape(r.Server) + "/database?name=" + url.QueryEscape(r.Name)
}

// asOwner is the signed-in owner, as package database takes them.
func asOwner(r *http.Request) access.Principal { return access.Principal{Actor: who(r)} }

// runningJobs counts the jobs that have yet to end.
func (s *Server) runningJobs(r *http.Request) int {
	n := 0
	for _, j := range s.cfg.Owner.Databases.Jobs(asOwner(r)) {
		if j.Running() {
			n++
		}
	}
	return n
}

type dbserversData struct {
	Servers []store.DatabaseServer
	Areas   []tabItem
}

func (s *Server) dbserversPage(w http.ResponseWriter, r *http.Request) {
	list, err := s.cfg.Owner.Store.ListDatabaseServers()
	if err != nil {
		s.fail(w, r, err)
		return
	}
	s.show(w, r, "databases", "Database servers", "/databases",
		dbserversData{Servers: list, Areas: databaseAreas("/databases", s.runningJobs(r))}, http.StatusOK)
}

// ---- the form ----

// dbserverForm is a database server's record as the owner filled it in.
type dbserverForm struct {
	New    bool
	Server store.DatabaseServer
	// Via is how the server is reached, viaDirect or viaSSH.
	Via                           string
	Port, NewTags                 string
	Connections, TLSModes         []option
	TagPick                       tagPick
	Problems                      []string
	NameError, PortError, TagErr  string
	HostError, ConnError, CAError string
}

// The ways to reach a database server, as the form sends them.
const (
	viaDirect = "direct"
	viaSSH    = "ssh"
)

func formOfServer(d store.DatabaseServer) dbserverForm {
	f := dbserverForm{Server: d, Via: viaDirect}
	if !d.Direct() {
		f.Via = viaSSH
	}
	if d.Port > 0 {
		f.Port = strconv.Itoa(d.Port)
	}
	return f
}

// fillServer fills the form's choices from what exists.
func (s *Server) fillServer(f *dbserverForm) error {
	conns, err := s.cfg.Owner.Store.ListConnections()
	if err != nil {
		return err
	}
	f.Connections = nil
	for _, c := range conns {
		f.Connections = append(f.Connections, option{Value: c.Name, Label: c.Name})
	}
	f.TLSModes = nil
	for _, m := range store.TLSModes() {
		f.TLSModes = append(f.TLSModes, option{Value: m, Label: tlsTitle(m)})
	}
	servers, err := s.cfg.Owner.Store.ListDatabaseServers()
	if err != nil {
		return err
	}
	var inUse []string
	for _, d := range servers {
		inUse = append(inUse, d.Tags...)
	}
	f.TagPick = makeTagPick("db", inUse, f.Server.Tags, f.NewTags, f.TagErr)
	return nil
}

// tlsTitle is a TLS mode for people.
func tlsTitle(m string) string {
	switch m {
	case store.TLSVerify:
		return "Checked: the certificate must be valid"
	case store.TLSUnverified:
		return "Unchecked: any certificate"
	case store.TLSPlain:
		return "None: not encrypted"
	}
	return m
}

// engineTitle is an engine's name for people.
func engineTitle(e string) string {
	switch e {
	case store.EnginePostgreSQL:
		return "PostgreSQL"
	case store.EngineMariaDB:
		return "MariaDB or MySQL"
	}
	return e
}

// lines reads a field with one item per line. Commas stay: a pattern may
// have one.
func lines(text string) []string {
	var out []string
	for l := range strings.Lines(text) {
		if l = strings.TrimSpace(l); l != "" {
			out = append(out, l)
		}
	}
	return out
}

func dbserverFromForm(r *http.Request) dbserverForm {
	_ = r.ParseForm()
	get := func(k string) string { return strings.TrimSpace(r.PostFormValue(k)) }
	f := dbserverForm{Port: get("port"), Via: get("via")}
	f.Server = store.DatabaseServer{Name: get("name"), Description: get("description"), Engine: get("engine"),
		Host: get("host"), User: get("user"), ReadOnly: r.PostFormValue("read_only") != ""}
	f.Server.Tags, f.NewTags = readTags(r.PostForm)
	if f.TagErr = tagProblem(f.Server.Tags); f.TagErr != "" {
		f.Problems = append(f.Problems, f.TagErr)
	}
	// The fields that go with a choice not made are not looked at: they may
	// have been filled in before it was changed.
	if f.Server.Engine == store.EngineMariaDB {
		f.Server.Compress = r.PostFormValue("compress") != ""
	}
	if f.Via == viaSSH {
		if f.Server.Connection = get("connection"); f.Server.Connection == "" {
			f.ConnError = "Choose the connection to go through."
			f.Problems = append(f.Problems, f.ConnError)
		}
	} else {
		f.Via, f.Server.TLS, f.Server.CA = viaDirect, get("tls"), get("ca")
		if f.Server.Host == "" {
			f.HostError = "Say which host the database server is on."
			f.Problems = append(f.Problems, f.HostError)
		}
		if f.Server.CA != "" && f.Server.TLS != "" && f.Server.TLS != store.TLSVerify {
			f.CAError = "A certificate authority is of use only when the certificate is checked."
			f.Problems = append(f.Problems, f.CAError)
		} else if err := store.CheckCA(f.Server.CA); err != nil {
			f.CAError = strings.TrimPrefix(err.Error(), store.ErrInvalid.Error()+": ")
			f.Problems = append(f.Problems, f.CAError)
		}
	}
	if f.Port != "" {
		n, err := strconv.Atoi(f.Port)
		if err != nil || n < 1 || n > 65535 {
			f.PortError = "A port is a number from 1 to 65535."
			f.Problems = append(f.Problems, f.PortError)
		}
		f.Server.Port = n
	}
	return f
}

func (s *Server) renderNewServer(w http.ResponseWriter, r *http.Request, f dbserverForm, code int) {
	f.New = true
	if err := s.fillServer(&f); err != nil {
		s.fail(w, r, err)
		return
	}
	s.show(w, r, "dbserver-new", "New database server", "/databases", f, code)
}

func (s *Server) newDBServerPage(w http.ResponseWriter, r *http.Request) {
	s.renderNewServer(w, r, formOfServer(store.DatabaseServer{Connection: r.URL.Query().Get("connection")}), http.StatusOK)
}

func (s *Server) createDBServer(w http.ResponseWriter, r *http.Request) {
	f := dbserverFromForm(r)
	if !store.NameRe.MatchString(f.Server.Name) {
		f.NameError = "A name is lowercase letters, digits, - and _, starting with a letter."
		f.Problems = append(f.Problems, f.NameError)
	}
	if f.Problems != nil {
		s.renderNewServer(w, r, f, http.StatusUnprocessableEntity)
		return
	}
	password := []byte(r.PostFormValue("password"))
	defer clear(password)
	d, err := s.cfg.Owner.CreateDatabaseServer(who(r), f.Server, password)
	if err != nil {
		problems, code, ok := refusal(err, "database server", f.Server.Name)
		if !ok {
			s.fail(w, r, err)
			return
		}
		f.Problems = problems
		s.renderNewServer(w, r, f, code)
		return
	}
	redirectNotice(w, r, dbserverTabs.url(d.Name, "databases"), "dbserver-saved")
}

// ---- one server ----

var dbserverTabs = tabSet{Base: "/databases/{name}", Tabs: []tabDef{
	{"databases", "Databases"}, {"about", "About"}, {"settings", "Settings"},
}, Post: map[string]string{"": "settings", "password": "settings", "create": "databases", "test": "about"}}

// useRow is what an agent token may do with a database, or with those of
// a server, as a table shows it. Name is the token, or on a token's own
// page the server.
type useRow struct {
	Name, URL    string
	May, Refused []string
	Limited      bool
	Around       []string
}

func useRowOf(u wire.DatabaseUse) useRow {
	out := useRow{Name: u.Token, URL: tokenTabs.url(u.Token, "databases"), Refused: u.Refused, Limited: u.Limited, Around: u.Around}
	if len(u.Actions) > 0 {
		out.May = []string{strings.Join(u.Actions, ", ")}
	}
	for _, o := range u.Offers {
		out.May = append(out.May, o.String())
	}
	return out
}

// ruleData are the policies about a database or a server, and the tokens
// that may use it.
type ruleData struct {
	Policies []policyRow
	Uses     []useRow
	// Backups are those kept of it.
	Backups []wire.Backup
}

func (s *Server) ruleData(r *http.Request, ref store.DatabaseRef) (ruleData, error) {
	var out ruleData
	rules, err := s.cfg.Owner.DatabaseRules(ref)
	if err != nil {
		return out, err
	}
	out.Policies = policyRows(rules.Policies)
	for _, u := range rules.Uses {
		out.Uses = append(out.Uses, useRowOf(u))
	}
	backups, err := s.cfg.Owner.Databases.Backups(asOwner(r))
	if err != nil {
		return out, err
	}
	for _, b := range backups.Backups {
		of, err := store.ParseDatabaseRef(b.Database)
		if err == nil && !b.Gone && of.Server == ref.Server && (ref.Name == "" || of.Name == ref.Name) {
			out.Backups = append(out.Backups, b)
		}
	}
	return out, nil
}

type dbserverData struct {
	Server store.DatabaseServer
	Tab    string
	Tabs   []tabItem
	Form   dbserverForm
	ruleData
	// Tested or TestError is the result of a login just tried.
	Tested    *wire.DatabaseTest
	TestError string
	// Databases are those on it, or ListError why they are not known. The
	// databases tab asks the server.
	Databases []databaseRow
	Version   string
	ListError string
	// NewName and NewError are the new database's, when it was refused, and
	// PasswordError why the password dialog's form was.
	NewName       string
	NewError      []string
	PasswordError []string
}

// databaseRow is a database in its server's list.
type databaseRow struct {
	Name, Ref, URL string
	Bytes          int64
}

// EngineTitle is the engine's name for people.
func (d dbserverData) EngineTitle() string { return engineTitle(d.Server.Engine) }

// Address is where the database server is, as its connection or airlockd
// sees it.
func (d dbserverData) Address() string {
	return net.JoinHostPort(d.Server.Host, strconv.Itoa(d.Server.Port))
}

// TLSTitle is how airlockd speaks to a server it connects to itself.
func (d dbserverData) TLSTitle() string { return tlsTitle(d.Server.TLS) }

func (s *Server) loadDBServer(w http.ResponseWriter, r *http.Request) (dbserverData, bool) {
	d, err := s.cfg.Owner.Store.GetDatabaseServer(r.PathValue("name"))
	if err != nil {
		s.storeError(w, r, err)
		return dbserverData{}, false
	}
	out := dbserverData{Server: d, Tab: dbserverTabs.of(r), Form: formOfServer(d)}
	if out.ruleData, err = s.ruleData(r, store.DatabaseRef{Server: d.Name}); err != nil {
		s.fail(w, r, err)
		return dbserverData{}, false
	}
	return out, true
}

func (s *Server) showDBServer(w http.ResponseWriter, r *http.Request, d dbserverData, code int) {
	if err := s.fillServer(&d.Form); err != nil {
		s.fail(w, r, err)
		return
	}
	if d.Tab == "databases" {
		got, err := s.cfg.Owner.Databases.List(r.Context(), asOwner(r), d.Server.Name)
		if err != nil {
			d.ListError = s.actionError(r, err, "listing its databases")
		}
		d.Version = got.Version
		for _, db := range got.Databases {
			ref := store.DatabaseRef{Server: d.Server.Name, Name: db.Name}.String()
			d.Databases = append(d.Databases, databaseRow{Name: db.Name, Ref: ref, URL: databaseURL(ref), Bytes: db.Bytes})
		}
	}
	d.Tabs = dbserverTabs.items(d.Server.Name, d.Tab, nil)
	s.show(w, r, "dbserver", d.Server.Name, "/databases", d, code)
}

func (s *Server) dbserverPage(w http.ResponseWriter, r *http.Request) {
	if d, ok := s.loadDBServer(w, r); ok {
		s.showDBServer(w, r, d, http.StatusOK)
	}
}

func (s *Server) updateDBServer(w http.ResponseWriter, r *http.Request) {
	d, ok := s.loadDBServer(w, r)
	if !ok {
		return
	}
	f := dbserverFromForm(r)
	f.Server.Name = d.Server.Name
	d.Form = f
	if f.Problems != nil {
		s.showDBServer(w, r, d, http.StatusUnprocessableEntity)
		return
	}
	_, err := s.cfg.Owner.UpdateDatabaseServer(who(r), d.Server.Name, func(old *store.DatabaseServer) error {
		*old = f.Server
		return nil
	})
	if err != nil {
		problems, code, ok := refusal(err, "database server", d.Server.Name)
		if !ok {
			s.fail(w, r, err)
			return
		}
		d.Form.Problems = problems
		s.showDBServer(w, r, d, code)
		return
	}
	redirectNotice(w, r, dbserverTabs.url(d.Server.Name, "settings"), "dbserver-saved")
}

func (s *Server) setDatabasePassword(w http.ResponseWriter, r *http.Request) {
	d, ok := s.loadDBServer(w, r)
	if !ok {
		return
	}
	password := []byte(r.PostFormValue("password"))
	defer clear(password)
	refuse := func(code int, problems ...string) {
		d.PasswordError = problems
		s.showDBServer(w, r, d, code)
	}
	if len(password) == 0 && r.PostFormValue("remove") == "" {
		refuse(http.StatusUnprocessableEntity, "Give the password, or tick Remove it.")
		return
	}
	if len(password) > 0 && r.PostFormValue("remove") != "" {
		refuse(http.StatusUnprocessableEntity, "Give a password or remove it, not both.")
		return
	}
	if _, err := s.cfg.Owner.SetDatabasePassword(who(r), d.Server.Name, password); err != nil {
		problems, code, ok := refusal(err, "database server", d.Server.Name)
		if !ok {
			s.fail(w, r, err)
			return
		}
		refuse(code, problems...)
		return
	}
	redirectNotice(w, r, dbserverTabs.url(d.Server.Name, "settings"), "database-password")
}

func (s *Server) testDBServer(w http.ResponseWriter, r *http.Request) {
	d, ok := s.loadDBServer(w, r)
	if !ok {
		return
	}
	got, err := s.cfg.Owner.Databases.Test(r.Context(), asOwner(r), d.Server.Name)
	if err != nil {
		d.TestError = s.actionError(r, err, "the test")
	} else {
		d.Tested = &got
	}
	s.showDBServer(w, r, d, http.StatusOK)
}

func (s *Server) deleteDBServer(w http.ResponseWriter, r *http.Request) {
	if err := s.cfg.Owner.DeleteDatabaseServer(who(r), r.PathValue("name")); err != nil {
		s.storeError(w, r, err)
		return
	}
	redirectNotice(w, r, "/databases", "dbserver-deleted")
}

// problemOf is why a request about a database was refused, and the status
// that goes with it.
func (s *Server) problemOf(r *http.Request, err error, what string) (string, int) {
	_, code, ok := userError(err)
	if !ok {
		code = http.StatusInternalServerError
	}
	return s.actionError(r, err, what), code
}

func (s *Server) createDatabase(w http.ResponseWriter, r *http.Request) {
	d, ok := s.loadDBServer(w, r)
	if !ok {
		return
	}
	d.NewName = strings.TrimSpace(r.PostFormValue("database"))
	ref := store.DatabaseRef{Server: d.Server.Name, Name: d.NewName}.String()
	if d.NewName == "" {
		d.NewError = []string{"Give the database a name."}
		s.showDBServer(w, r, d, http.StatusUnprocessableEntity)
		return
	}
	if err := s.cfg.Owner.Databases.Create(r.Context(), asOwner(r), ref); err != nil {
		problem, code := s.problemOf(r, err, "making the database")
		d.NewError = []string{problem}
		s.showDBServer(w, r, d, code)
		return
	}
	redirectNotice(w, r, databaseURL(ref), "database-made")
}

// ---- one database ----

type databaseData struct {
	Server store.DatabaseServer
	Name   string
	ruleData
	// Contents or LookError is what it holds.
	Contents  *wire.DatabaseContents
	LookError string
	// DropError is why the drop dialog's form was refused.
	DropError []string
}

// Ref is the database as the CLI and the job form write it.
func (d databaseData) Ref() string {
	return store.DatabaseRef{Server: d.Server.Name, Name: d.Name}.String()
}

func (s *Server) loadDatabase(w http.ResponseWriter, r *http.Request, name string) (databaseData, bool) {
	d, err := s.cfg.Owner.Store.GetDatabaseServer(r.PathValue("name"))
	if err != nil {
		s.storeError(w, r, err)
		return databaseData{}, false
	}
	// The name of a server's own database, or of none, has no page.
	if store.CheckDatabaseName(d.Engine, name) != nil {
		s.notFound(w, r)
		return databaseData{}, false
	}
	out := databaseData{Server: d, Name: name}
	if out.ruleData, err = s.ruleData(r, store.DatabaseRef{Server: d.Name, Name: name}); err != nil {
		s.fail(w, r, err)
		return databaseData{}, false
	}
	return out, true
}

func (s *Server) showDatabase(w http.ResponseWriter, r *http.Request, d databaseData, code int) {
	got, err := s.cfg.Owner.Databases.Inspect(r.Context(), asOwner(r), d.Ref())
	if err != nil {
		d.LookError = s.actionError(r, err, "listing what it holds")
	} else {
		d.Contents = &got
	}
	s.show(w, r, "database", d.Name, "/databases", d, code)
}

func (s *Server) databasePage(w http.ResponseWriter, r *http.Request) {
	if d, ok := s.loadDatabase(w, r, r.URL.Query().Get("name")); ok {
		s.showDatabase(w, r, d, http.StatusOK)
	}
}

// dropDatabase starts dropping a database whose name was typed again.
func (s *Server) dropDatabase(w http.ResponseWriter, r *http.Request) {
	d, ok := s.loadDatabase(w, r, r.PostFormValue("database"))
	if !ok {
		return
	}
	if strings.TrimSpace(r.PostFormValue("confirm")) != d.Name {
		d.DropError = []string{"That is not the database's name."}
		s.showDatabase(w, r, d, http.StatusUnprocessableEntity)
		return
	}
	out, err := s.cfg.Owner.Databases.Drop(r.Context(), asOwner(r), wire.DatabaseDrop{Database: d.Ref(), NoRecovery: r.PostFormValue("no_recovery") != ""})
	if err != nil {
		problem, code := s.problemOf(r, err, "dropping the database")
		d.DropError = []string{problem}
		s.showDatabase(w, r, d, code)
		return
	}
	redirectNotice(w, r, "/jobs/"+url.PathEscape(out.Job.ID), "job-started")
}

// ---- jobs ----

// jobPage is one job, as its page and the page's refreshes show it.
type jobData struct {
	CSRF string
	wire.DatabaseJob
}

// Title is what the job does: "Transfer test/shop to dev/shop".
func (j jobData) Title() string { return jobTitle(j.DatabaseJob) }

// Took is how long the job ran, or has run so far.
func (j jobData) Took(now time.Time) string {
	return limitText(cmp.Or(j.Ended, now).Sub(j.Started).Round(time.Second))
}

func jobTitle(j wire.DatabaseJob) string {
	switch j.Kind {
	case wire.JobTransfer:
		return "Transfer " + j.From + " to " + j.To
	case wire.JobRestore:
		return "Restore " + j.From + " into " + j.To
	case wire.JobDrop:
		return "Drop " + j.To
	}
	return "Back up " + j.From
}

// jobRow is a job in the list.
type jobRow struct {
	wire.DatabaseJob
	Title, Took string
}

type jobsData struct {
	Jobs  []jobRow
	Areas []tabItem
}

func (s *Server) jobsData(r *http.Request) jobsData {
	d := jobsData{Areas: databaseAreas("/jobs", s.runningJobs(r))}
	for _, j := range s.cfg.Owner.Databases.Jobs(asOwner(r)) {
		d.Jobs = append(d.Jobs, jobRow{DatabaseJob: j, Title: jobTitle(j), Took: jobData{DatabaseJob: j}.Took(s.cfg.Now())})
	}
	return d
}

func (s *Server) jobsPage(w http.ResponseWriter, r *http.Request) {
	s.show(w, r, "jobs", "Jobs", "/databases", s.jobsData(r), http.StatusOK)
}

func (s *Server) jobsList(w http.ResponseWriter, r *http.Request) {
	s.renderFragment(w, "jobs", "job-list", s.jobsData(r), http.StatusOK)
}

type jobView struct {
	Job  jobData
	Took string
}

// loadJob is the job a request names.
func (s *Server) loadJob(w http.ResponseWriter, r *http.Request) (jobView, bool) {
	j, err := s.cfg.Owner.Databases.Job(r.Context(), asOwner(r), r.PathValue("id"), 0)
	if err != nil {
		s.databaseError(w, r, err)
		return jobView{}, false
	}
	d := jobData{CSRF: csrfOf(r), DatabaseJob: j}
	return jobView{Job: d, Took: d.Took(s.cfg.Now())}, true
}

// databaseError answers a request for a job or a backup that is not there.
func (s *Server) databaseError(w http.ResponseWriter, r *http.Request, err error) {
	if _, code, ok := userError(err); ok && code == http.StatusNotFound {
		s.notFound(w, r)
		return
	}
	s.fail(w, r, err)
}

func (s *Server) jobPage(w http.ResponseWriter, r *http.Request) {
	if j, ok := s.loadJob(w, r); ok {
		s.show(w, r, "job", j.Job.Title(), "/databases", j, http.StatusOK)
	}
}

// jobState is the part of a job's page that changes while it runs.
func (s *Server) jobState(w http.ResponseWriter, r *http.Request) {
	if j, ok := s.loadJob(w, r); ok {
		s.renderFragment(w, "job", "job-state", j, http.StatusOK)
	}
}

func (s *Server) stopJob(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if _, err := s.cfg.Owner.Databases.Stop(r.Context(), asOwner(r), id); err != nil {
		s.databaseError(w, r, err)
		return
	}
	redirectNotice(w, r, "/jobs/"+url.PathEscape(id), "job-stopped")
}

// ---- starting a job ----

// place is a database in the form: the server chosen, and the name typed.
type place struct{ Server, Name string }

func (p place) ref() string { return store.DatabaseRef{Server: p.Server, Name: p.Name}.String() }

// placeOf reads SERVER/DATABASE, or a server alone.
func placeOf(s string) place {
	server, name, _ := strings.Cut(s, "/")
	return place{Server: server, Name: name}
}

// jobForm is a transfer, a backup or a restore as the owner filled it in.
type jobForm struct {
	Kind, Backup                string
	From, To                    place
	Content                     string
	Tables, Exclude             string
	Limit, TimeColumn           string
	Since, Until                string
	Snapshot, Create, NoRecover bool
	Replace                     bool

	Servers, Backups, Contents []option
	Problems                   []string
	// Plan is what a preview says it would do.
	Plan *wire.JobPlan
}

// Heading is the page's title.
func (f jobForm) Heading() string {
	switch f.Kind {
	case wire.JobBackup:
		return "Back up a database"
	case wire.JobRestore:
		return "Restore a backup"
	}
	return "Transfer a database"
}

// Verb is the button that starts it.
func (f jobForm) Verb() string {
	switch f.Kind {
	case wire.JobBackup:
		return "Back up"
	case wire.JobRestore:
		return "Restore"
	}
	return "Transfer"
}

// Narrowed reports whether the form takes less than everything, so the
// page opens on what does.
func (f jobForm) Narrowed() bool {
	return f.Tables+f.Exclude+f.Limit+f.TimeColumn+f.Since+f.Until != "" || f.Snapshot
}

func (s *Server) renderJobForm(w http.ResponseWriter, r *http.Request, f jobForm, code int) {
	servers, err := s.cfg.Owner.Store.ListDatabaseServers()
	if err != nil {
		s.fail(w, r, err)
		return
	}
	for _, d := range servers {
		label := d.Name + " (" + engineTitle(d.Engine) + ")"
		if d.ReadOnly {
			label += ", read-only"
		}
		f.Servers = append(f.Servers, option{Value: d.Name, Label: label})
	}
	if f.Kind == wire.JobRestore {
		l, err := s.cfg.Owner.Databases.Backups(asOwner(r))
		if err != nil {
			s.fail(w, r, err)
			return
		}
		for _, b := range l.Backups {
			f.Backups = append(f.Backups, option{Value: b.ID, Label: b.Database + ", " + b.Created.UTC().Format(timeLayout) + " (" + b.ID + ")"})
		}
	}
	f.Contents = []option{
		{Value: wire.ContentAll, Label: "Tables with their rows", Small: "replaces tables of the same names"},
		{Value: wire.ContentStructure, Label: "Definitions only", Small: "replaces tables of the same names with empty ones"},
		{Value: wire.ContentReplace, Label: "Rows only, replacing", Small: "clears the destination's tables first"},
		{Value: wire.ContentAppend, Label: "Rows only, adding", Small: "keeps what is there"},
	}
	s.show(w, r, "job-new", f.Heading(), "/databases", f, code)
}

func jobKind(kind string) string {
	if slices.Contains([]string{wire.JobBackup, wire.JobRestore}, kind) {
		return kind
	}
	return wire.JobTransfer
}

func (s *Server) newJobPage(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	s.renderJobForm(w, r, jobForm{Kind: jobKind(q.Get("kind")), From: placeOf(q.Get("from")), To: placeOf(q.Get("to")), Backup: q.Get("backup"),
		Content: wire.ContentAll}, http.StatusOK)
}

// databaseNames answers the form's database fields with the names on the
// server just chosen, to pick from. A server that does not answer offers
// none: starting the job says why.
func (s *Server) databaseNames(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	var names []string
	if server := cmp.Or(q.Get("from_server"), q.Get("to_server")); server != "" {
		if got, err := s.cfg.Owner.Databases.List(r.Context(), asOwner(r), server); err == nil {
			for _, d := range got.Databases {
				names = append(names, d.Name)
			}
		}
	}
	s.renderFragment(w, "job-new", "database-names", names, http.StatusOK)
}

// formTime is how a date and time field sends its value. The form says
// that it is in UTC, as every time in the GUI is.
const formTime = "2006-01-02T15:04"

// parts reads what the form narrows the job to.
func (f *jobForm) parts() (sel wire.DatabaseSelection, rows wire.DatabaseRows) {
	sel = wire.DatabaseSelection{Tables: lines(f.Tables), Exclude: lines(f.Exclude)}
	if f.Limit != "" {
		n, err := strconv.Atoi(f.Limit)
		if err != nil || n < 1 {
			f.Problems = append(f.Problems, "The most rows of each table is a whole number, from 1.")
		}
		rows.Limit = n
	}
	rows.TimeColumn = f.TimeColumn
	for _, t := range []struct {
		text string
		to   *time.Time
	}{{f.Since, &rows.Since}, {f.Until, &rows.Until}} {
		if t.text == "" {
			continue
		}
		at, err := time.Parse(formTime, t.text)
		if err != nil {
			f.Problems = append(f.Problems, "A time is written as 2026-12-31T23:59, in UTC.")
			continue
		}
		*t.to = at
	}
	return sel, rows
}

// startJob previews the job the form describes, or starts it.
func (s *Server) startJob(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	get := func(k string) string { return strings.TrimSpace(r.PostFormValue(k)) }
	on := func(k string) bool { return r.PostFormValue(k) != "" }
	f := jobForm{Kind: jobKind(get("kind")), Backup: get("backup"),
		From: place{get("from_server"), get("from_name")}, To: place{get("to_server"), get("to_name")},
		Content: get("content"), Tables: r.PostFormValue("tables"), Exclude: r.PostFormValue("exclude"),
		Limit: get("limit"), TimeColumn: get("time_column"), Since: get("since"), Until: get("until"),
		Snapshot: on("snapshot"), Create: on("create_database"), NoRecover: on("no_recovery"), Replace: on("replace")}
	dry := get("do") != "run"
	sel, rows := f.parts()
	if f.Kind != wire.JobRestore && (f.From.Server == "" || f.From.Name == "") {
		f.Problems = append(f.Problems, "Choose the server to read from, and give the database's name.")
	}
	if f.Kind != wire.JobBackup && (f.To.Server == "" || f.To.Name == "") {
		f.Problems = append(f.Problems, "Choose the server to write to, and give the database's name.")
	}
	if f.Problems != nil {
		s.renderJobForm(w, r, f, http.StatusUnprocessableEntity)
		return
	}
	out, err := s.askJob(r.Context(), asOwner(r), f, sel, rows, dry)
	if err != nil {
		problem, code := s.problemOf(r, err, "the job")
		f.Problems = []string{problem}
		s.renderJobForm(w, r, f, code)
		return
	}
	if dry {
		f.Plan = out.Plan
		s.renderJobForm(w, r, f, http.StatusOK)
		return
	}
	redirectNotice(w, r, "/jobs/"+url.PathEscape(out.Job.ID), "job-started")
}

func (s *Server) askJob(ctx context.Context, who access.Principal, f jobForm, sel wire.DatabaseSelection, rows wire.DatabaseRows, dry bool) (wire.JobStart, error) {
	dbs := s.cfg.Owner.Databases
	switch f.Kind {
	case wire.JobBackup:
		return dbs.Backup(ctx, who, wire.DatabaseBackup{Database: f.From.ref(), DatabaseSelection: sel, DatabaseRows: rows,
			Snapshot: f.Snapshot, DryRun: dry})
	case wire.JobRestore:
		return dbs.Restore(ctx, who, wire.DatabaseRestore{Backup: f.Backup, To: f.To.ref(), DatabaseSelection: sel, Replace: f.Replace,
			CreateDatabase: f.Create, NoRecovery: f.NoRecover, DryRun: dry})
	}
	return dbs.Transfer(ctx, who, wire.DatabaseTransfer{From: f.From.ref(), To: f.To.ref(), Content: f.Content, DatabaseSelection: sel,
		DatabaseRows: rows, Snapshot: f.Snapshot, CreateDatabase: f.Create, NoRecovery: f.NoRecover, DryRun: dry})
}

// ---- backups ----

type backupsData struct {
	wire.BackupList
	Areas []tabItem
}

func (s *Server) backupsPage(w http.ResponseWriter, r *http.Request) {
	l, err := s.cfg.Owner.Databases.Backups(asOwner(r))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	s.show(w, r, "backups", "Backups", "/databases", backupsData{BackupList: l, Areas: databaseAreas("/backups", s.runningJobs(r))}, http.StatusOK)
}

func (s *Server) backupPage(w http.ResponseWriter, r *http.Request) {
	b, err := s.cfg.Owner.Databases.Kept(asOwner(r), r.PathValue("id"))
	if err != nil {
		s.databaseError(w, r, err)
		return
	}
	s.show(w, r, "backup", b.ID, "/databases", b, http.StatusOK)
}

func (s *Server) deleteBackup(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	err := s.cfg.Owner.Databases.DeleteBackup(asOwner(r), id)
	if err == nil {
		redirectNotice(w, r, "/backups", "backup-deleted")
		return
	}
	msg, code, ok := userError(err)
	if !ok || code == http.StatusNotFound {
		s.databaseError(w, r, err)
		return
	}
	// A job reads it, so it stays.
	b, kerr := s.cfg.Owner.Databases.Kept(asOwner(r), id)
	if kerr != nil {
		s.databaseError(w, r, errors.Join(err, kerr))
		return
	}
	v := s.newView(r, b.ID, "/databases")
	v.Data, v.Error = b, upperFirst(msg)+"."
	s.render(w, "backup", v, code)
}
