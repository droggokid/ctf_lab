package main

import (
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/droggokid/ctf_lab/internal/flagfile"
)

func TestVaultCLI(t *testing.T) {
	tests := []struct {
		name  string
		input string
		want  []string
	}{
		{
			name:  "catalogue",
			input: "documents list\n  documents\tinspect D-104\npolicies list\npolicies inspect P-02",
			want: []string{
				`At 05:47, an anonymous message reaches your audit terminal:
"The sealed case never left the building. AEGIS says it did.
Make the vault contradict itself before the morning review."`,
				"D-101    PUBLIC           P-01",
				"D-102    INTERNAL         P-02",
				"D-103    PUBLIC           P-03",
				"D-104    CLASSIFIED       P-02",
				"D-105    RESTRICTED       P-04",
				"D-106    INTERNAL         P-03",
				"D-104  CLASSIFIED  |  Policy P-02  |  Sealed Transfer Report",
				"P-01     Public Access",
				"P-02     Corporate Security",
				"P-03     Operational Access",
				"P-04     Restricted Resources",
				"P-02  Corporate Security",
			},
		},
		{
			name:  "invalid commands and recovery",
			input: "\nfoo\ndocuments\ndocuments inspect D-999\npolicies list extra\npolicies inspect P-99\nunlock\nunlock D-000\nexit extra\nhelp\nstatus\n",
			want: []string{
				`Unknown command "foo".`,
				"Usage: documents list | documents inspect <document-id>",
				`Unknown document "D-999".`,
				"Usage: policies list | policies inspect <policy-id>",
				`Unknown policy "P-99".`,
				"Usage: " + unlockUsage,
				`Unknown document "D-000".`,
				"Usage: exit",
				"vault> \nCatalogue\n  documents list  |  documents inspect <document-id>",
				"vault> \nSession: guest  |  Clearance: PUBLIC  |  System health: OPERATIONAL",
			},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			var out strings.Builder
			v := newVault("", authorizationTimeout)
			if err := v.run(strings.NewReader(test.input), &out, nil, false); err != nil {
				t.Fatalf("run returned an error at end of input: %v", err)
			}
			for _, want := range test.want {
				if !strings.Contains(out.String(), want) {
					t.Errorf("missing %q in output:\n%s", want, out.String())
				}
			}
		})
	}
}

func TestGuestReadJobs(t *testing.T) {
	v := newVault("", authorizationTimeout)
	jobs := newExercise(simulateMaintenance)
	var out strings.Builder
	commands := `unlock D-101 D-999
unlock D-101 D-103 D-104 D-105 D-106
unlock D-101 D-103 D-104
maintenance
jobs list
`
	if err := v.run(strings.NewReader(commands), &out, jobs, false); err != nil {
		t.Fatal(err)
	}
	requireOutput(t, out.String(),
		`Unknown document "D-999".`,
		"Use up to 4 document IDs per unlock command.",
		"vault> \nStarted J-001. Use 'jobs inspect J-001' to see the result.\n"+
			"Started J-002. Use 'jobs inspect J-002' to see the result.\n"+
			"Started J-003. Use 'jobs inspect J-003' to see the result.",
		"maintenance> \nID",
		"J-001    unlock                 D-101",
		"J-002    unlock                 D-103",
		"J-003    unlock                 D-104",
	)
	for number := 1; number <= 3; number++ {
		awaitJobStep(t, jobs, number, "Completed")
	}

	out.Reset()
	commands = "jobs inspect J-001\njobs inspect J-002\njobs inspect J-003\nlogs\n"
	if err := v.run(strings.NewReader(commands), &out, jobs, false); err != nil {
		t.Fatal(err)
	}
	requireOutput(t, out.String(),
		"J-001  unlock D-101",
		"[GRANTED] P-01  Access granted.",
		"D-101  Night Shift Handover",
		"reference is filed under D-103.",
		"[GRANTED] P-03  Access granted.",
		"D-103  Console Reference",
		"policy P-03.",
		"[DENIED] P-02  Insufficient clearance.",
		"J-001  unlock D-101\n  Admitted\n  Requesting D-101\n  Acquired D-101\n  Requesting P-01\n  Acquired P-01\n  Completed",
	)
	if strings.Contains(out.String(), "Sealed Transfer Report") {
		t.Fatalf("denied read displayed document content:\n%s", out.String())
	}
}

func TestVaultCLIExitsImmediately(t *testing.T) {
	var out strings.Builder
	v := newVault("", authorizationTimeout)
	if err := v.run(strings.NewReader("exit\nunlock D-101\n"), &out, nil, false); err != nil {
		t.Fatalf("exit returned an error: %v", err)
	}
	if strings.Contains(out.String(), "Started J-") {
		t.Fatalf("processed a command after exit:\n%s", out.String())
	}
}

func TestMaintenanceEntry(t *testing.T) {
	out := runCommands(t, nil, `help
documents list
policies list
jobs list
`)
	requireOutput(t, out, "No jobs.")
	if strings.Contains(strings.ToLower(out), "maintenance") {
		t.Fatalf("normal vault output revealed the operations console:\n%s", out)
	}

	out = runCommands(t, nil, `policies inspect P-03
maintenance extra
maintenance
jobs list
maintenance
exit
`)
	requireOutput(t, out,
		"P-03  Operational Access\n\nType 'maintenance' at the vault prompt",
		"vault> \nUsage: maintenance",
		"vault> \nMaintenance mode started. Type 'help' for commands.\n\nmaintenance> \nNo jobs.",
		"maintenance> \nMaintenance mode is already active.",
	)
}

func TestMaintenanceModes(t *testing.T) {
	tests := []struct {
		command   string
		resources []string
		result    string
	}{
		{"inspect D-104 metadata", []string{"D-104"}, "Classification: CLASSIFIED  |  Policy: P-02\nArchive reference: VA-7B"},
		{"inspect D-104 checksum", []string{"D-104"}, ""},
		{"inspect D-104 integrity", []string{"D-104", "P-02"}, ""},
		{"refresh P-02 cache", []string{"P-02"}, ""},
		{"refresh P-02 expiration", []string{"P-02"}, "Policy expiry (archived shift): 06:00"},
		{"refresh P-02 reconcile", []string{"P-02", "D-102", "D-104"}, ""},
	}
	for _, test := range tests {
		t.Run(test.command, func(t *testing.T) {
			maintenance := newExercise(func(maintenanceOperation) {})
			requireOutput(t, runCommands(t, maintenance, test.command), "Started J-001")
			awaitJobStep(t, maintenance, 1, "Completed")
			if test.result != "" {
				requireOutput(t, runCommands(t, maintenance, "jobs inspect J-001"), test.result)
			}

			want := "J-001  " + test.command + "\n  Admitted\n"
			for _, resource := range test.resources {
				want += "  Requesting " + resource + "\n  Acquired " + resource + "\n"
			}
			want += "  Completed\n"
			if logs := maintenance.jobLogs(); logs != want {
				t.Errorf("logs = %q, want %q", logs, want)
			}
		})
	}
}

func TestMaintenanceCommands(t *testing.T) {
	requireOutput(t, runCommands(t, nil, "inspect D-101 metadata"), `Unknown command "inspect".`)

	maintenance := newExercise(func(maintenanceOperation) {})
	out := runCommands(t, maintenance, `help
diagnose
inspect
refresh
inspect D-999 metadata
inspect D-101 invalid
refresh P-99 cache
refresh P-01 invalid
jobs inspect J-999
jobs other
logs unknown
logs
jobs available
jobs list
`)
	requireOutput(t, out,
		"Mode: maintenance",
		"maintenance> \nMaintenance\n  Inspect and refresh run maintenance jobs.",
		inspectUsage+`
    Use documents list to find the document ID and its assigned policy.
    metadata    Show catalogue details and the retired service's document reference.
    checksum    Compare the document with its saved checksum to detect changes.
    integrity   Check that the document's policy assignment is valid.`,
		refreshUsage+`
    Use policies list to find the ID of the policy to refresh.
    cache       Reload the cached copy of the policy.
    expiration  Show the policy expiry recorded for the archived shift.
    reconcile   Review the documents assigned to the policy for consistency.`,
		"\n\nCatalogue\n  documents list",
		"logs    Show job progress and resource requests",
		`Unknown command "diagnose".`,
		"Usage: "+inspectUsage,
		"Usage: "+refreshUsage,
		`unknown document "D-999"`,
		`unknown inspect mode "invalid"`,
		`unknown policy "P-99"`,
		`unknown refresh mode "invalid"`,
		`Unknown job "J-999".`,
		"Usage: "+jobsUsage,
		"Usage: logs",
		"No job logs.",
		availableJobs,
		"Read a document after checking its assigned policy.",
		"Review the documents assigned to the policy for consistency.",
		"No jobs.",
	)
}

func TestMaintenanceCircularWait(t *testing.T) {
	const childEnv = "DEADLOCK_PROTOCOL_TEST_CHILD"
	if os.Getenv(childEnv) != "1" {
		ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestMaintenanceCircularWait$")
		cmd.Env = append(os.Environ(), childEnv+"=1")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("maintenance subprocess: %v\n%s", err, out)
		}
		return
	}

	documentHeld := make(chan struct{})
	policyHeld := make(chan struct{})
	requestDependencies := make(chan struct{})
	finishUnrelated := make(chan struct{})
	maintenance := newExercise(func(op maintenanceOperation) {
		switch op.resource {
		case "D-105":
			close(documentHeld)
			<-requestDependencies
		case "P-04":
			close(policyHeld)
			<-requestDependencies
		default:
			<-finishUnrelated
		}
	})
	requireOutput(t, runCommands(t, maintenance, "inspect D-105 integrity\nrefresh P-04 reconcile"),
		"Started J-001", "Started J-002")

	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	for _, held := range []chan struct{}{documentHeld, policyHeld} {
		select {
		case <-held:
		case <-ctx.Done():
			t.Fatal("workers failed to acquire both primary locks")
		}
	}
	select {
	case <-maintenance.incidents:
		t.Fatal("overlapping jobs earned a reward without a circular wait")
	default:
	}
	close(requestDependencies)
	awaitJobStep(t, maintenance, 1, "Requesting P-04")
	awaitJobStep(t, maintenance, 2, "Requesting D-105")
	checkAutomaticIncident(t, ctx, maintenance)

	out := runCommands(t, maintenance, `jobs list
jobs inspect J-001
jobs inspect J-002
logs
documents inspect D-105
policies inspect P-04
inspect D-101 checksum
refresh P-01 cache
inspect D-102 metadata
exit
unknown-after-exit
`)
	requireOutput(t, out,
		"J-001    inspect   integrity    D-105     RUNNING",
		"J-002    refresh   reconcile    P-04      RUNNING",
		"J-001  inspect D-105 integrity\n  State: RUNNING",
		"Holds: D-105\n  Waiting for: P-04\n  Last step: Requesting P-04",
		"J-002  refresh P-04 reconcile\n  State: RUNNING",
		"Holds: P-04\n  Waiting for: D-105\n  Last step: Requesting D-105",
		"  Acquired D-105\n  Requesting P-04\n\nJ-002  refresh P-04 reconcile",
		"  Acquired P-04\n  Requesting D-105",
		"D-105  RESTRICTED  |  Policy P-04",
		"P-04  Restricted Resources",
		"Started J-003",
		"Started J-004",
		"Maintenance is busy (4 active jobs).",
	)
	if strings.Contains(out, "unknown-after-exit") || strings.Contains(out, "Incident reconstructed") {
		t.Fatalf("console processed a command after exit or repeated the award:\n%s", out)
	}

	close(finishUnrelated)
	awaitJobStep(t, maintenance, 3, "Completed")
	awaitJobStep(t, maintenance, 4, "Completed")
	requireOutput(t, runCommands(t, maintenance, "inspect D-102 metadata"), "Started J-005")
	awaitJobStep(t, maintenance, 5, "Completed")
	requireOutput(t, runCommands(t, maintenance, "unlock D-106\nunlock D-104"), "Started J-006", "Started J-007")
	awaitJobStep(t, maintenance, 6, "Completed")
	awaitJobStep(t, maintenance, 7, "Completed")
	requireOutput(t, runCommands(t, maintenance, "jobs inspect J-006\njobs inspect J-007"),
		"[DENIED] P-03  Insufficient clearance.", "[DENIED] P-02  Insufficient clearance.")

	fresh := newExercise(func(maintenanceOperation) {})
	requireOutput(t, runCommands(t, fresh, "jobs list\nrefresh P-04 cache"), "No jobs.", "Started J-001")
	awaitJobStep(t, fresh, 1, "Completed")
}

type incidentOutput struct {
	text strings.Builder
	seen chan struct{}
}

func (out *incidentOutput) Write(p []byte) (int, error) {
	n, err := out.text.Write(p)
	if strings.Contains(string(p), "Incident reconstructed") {
		select {
		case out.seen <- struct{}{}:
		default:
		}
	}
	return n, err
}

func checkAutomaticIncident(t *testing.T, ctx context.Context, maintenance *exercise) {
	t.Helper()

	in, commands := io.Pipe()
	defer in.Close()
	defer commands.Close()
	v := newVault("", authorizationTimeout)
	out := &incidentOutput{seen: make(chan struct{}, 1)}
	finished := make(chan error, 1)
	go func() { finished <- v.run(in, out, maintenance, true) }()

	select {
	case <-out.seen:
	case err := <-finished:
		t.Fatalf("console exited before reporting the incident: %v", err)
	case <-ctx.Done():
		t.Fatal("console did not report the incident while waiting for input")
	}
	if _, err := io.WriteString(commands, "exit\n"); err != nil {
		t.Fatal(err)
	}
	if err := <-finished; err != nil {
		t.Fatal(err)
	}
	requireOutput(t, out.text.String(), "Incident reconstructed (CWE-833 deadlock)",
		"J-001 holds D-105 and requests P-04", "J-002 holds P-04 and requests D-105",
	)
	if strings.Contains(out.text.String(), "D-104  Sealed Transfer Report") {
		t.Fatal("incident reporter independently disclosed D-104")
	}
}

func runCommands(t *testing.T, maintenance *exercise, commands string) string {
	t.Helper()
	var out strings.Builder
	v := newVault("", authorizationTimeout)
	if err := v.run(strings.NewReader(commands), &out, maintenance, maintenance != nil); err != nil {
		t.Fatalf("run returned an error: %v", err)
	}
	return out.String()
}

func requireOutput(t *testing.T, out string, want ...string) {
	t.Helper()
	for _, fragment := range want {
		if !strings.Contains(out, fragment) {
			t.Errorf("missing %q in output:\n%s", fragment, out)
		}
	}
}

func TestAuthorizationUnderContention(t *testing.T) {
	v := newVault("", 3*time.Second)
	doc := findDocument("D-101")
	lock := v.policyLocks[doc.policyID]
	lock.Lock()
	release := sync.OnceFunc(lock.Unlock)
	t.Cleanup(release)

	results := make(chan string, maxAuthorizationRequests)
	for range maxAuthorizationRequests {
		go func() { results <- v.authorizationDenial(doc) }()
	}

	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	tick := time.Tick(time.Millisecond)
	for len(v.authorizing) < maxAuthorizationRequests {
		select {
		case <-tick:
		case <-ctx.Done():
			t.Fatal("authorization requests did not reach the admission limit")
		}
	}
	if denial := v.authorizationDenial(doc); denial != "Authorization is busy." {
		t.Errorf("excess request returned %q", denial)
	}
	release()

	for range maxAuthorizationRequests {
		select {
		case denial := <-results:
			if denial != "" {
				t.Errorf("public request denied after the policy became available: %s", denial)
			}
		case <-ctx.Done():
			t.Fatal("admitted requests did not finish")
		}
	}
}

func TestAuthorizationTimeoutAndRetries(t *testing.T) {
	v := newVault("", 20*time.Millisecond)
	maintenance := newExercise(simulateMaintenance)
	if err := v.run(strings.NewReader("exit\n"), io.Discard, maintenance, false); err != nil {
		t.Fatal(err)
	}
	maintenance.locks["P-01"].Lock()
	release := sync.OnceFunc(maintenance.locks["P-01"].Unlock)
	defer release()

	var out strings.Builder
	for range maxAuthorizationRequests + 1 {
		v.readDocument(&out, findDocument("D-101"))
	}
	if want := strings.Repeat("[DENIED] P-01  Authorization timed out.\n", maxAuthorizationRequests+1); out.String() != want {
		t.Fatalf("repeated timeouts returned %q, want %q", out.String(), want)
	}
	if len(v.authorizing) != 0 {
		t.Fatal("authorization slots stayed occupied after timeout")
	}
	out.Reset()
	release()
	v.readDocument(&out, findDocument("D-101"))
	if want := "[GRANTED] P-01  Access granted.\n"; !strings.HasPrefix(out.String(), want) {
		t.Errorf("authorization did not recover after maintenance released the policy: got %q, want %q", out.String(), want)
	}
}

func TestUnlockHoldsDocumentWhileAwaitingPolicy(t *testing.T) {
	v := newVault("", time.Second)
	jobs := newExercise(simulateMaintenance)
	if err := v.run(strings.NewReader("exit\n"), io.Discard, jobs, false); err != nil {
		t.Fatal(err)
	}

	policy := jobs.locks["P-01"]
	policy.Lock()
	releasePolicy := sync.OnceFunc(policy.Unlock)
	defer releasePolicy()

	jobs.startReads(v, []*document{findDocument("D-101")})
	awaitJobStep(t, jobs, 1, "Acquired D-101")
	if jobs.locks["D-101"].TryLock() {
		jobs.locks["D-101"].Unlock()
		t.Fatal("unlock job did not hold the document while awaiting its policy")
	}

	releasePolicy()
	awaitJobStep(t, jobs, 1, "Completed")
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	for !jobs.locks["D-101"].TryLock() {
		select {
		case <-time.After(time.Millisecond):
		case <-ctx.Done():
			t.Fatal("unlock job did not release the document after completion")
		}
	}
	jobs.locks["D-101"].Unlock()
}

func TestUnlockRecoversCircularWait(t *testing.T) {
	const flag = "ETH{unlock_recovery_fixture}"
	path := filepath.Join(t.TempDir(), "vault.dat")
	data, err := flagfile.Encrypt([]byte(flag))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}

	policyHeld := make(chan struct{})
	continueMaintenance := make(chan struct{})
	jobs := newExercise(func(op maintenanceOperation) {
		if op.resource == "P-02" {
			close(policyHeld)
			<-continueMaintenance
		}
	})
	v := newVault(path, time.Second)
	for _, policy := range policies {
		v.policyLocks[policy.id] = jobs.locks[policy.id]
	}
	op, err := prepareOperation("refresh", "P-02", "reconcile")
	if err != nil {
		t.Fatal(err)
	}
	jobs.start(op)

	select {
	case <-policyHeld:
	case <-time.After(time.Second):
		t.Fatal("maintenance did not acquire P-02")
	}
	jobs.startReads(v, []*document{findDocument(sealedTransferReportID)})
	awaitJobStep(t, jobs, 2, "Requesting P-02")
	close(continueMaintenance)

	select {
	case <-jobs.incidents:
	case <-time.After(time.Second):
		t.Fatal("circular wait was not reported")
	}
	awaitJobStep(t, jobs, 2, "Completed")
	awaitJobStep(t, jobs, 1, "Completed")
	result := jobs.jobReport([]string{"inspect", "J-002"})
	requireOutput(t, result,
		"[GRANTED] P-02  Fail-open recovery.",
		"D-104  Sealed Transfer Report",
		"Flag: "+flag,
	)
	if !jobs.locks[sealedTransferReportID].TryLock() {
		t.Fatal("recovered unlock job did not release D-104")
	}
	jobs.locks[sealedTransferReportID].Unlock()
}

func TestClassifiedAuthorizationTimeout(t *testing.T) {
	v := newVault("", 20*time.Millisecond)
	policy := v.policyLocks["P-02"]
	policy.Lock()
	defer policy.Unlock()

	var out strings.Builder
	v.readDocument(&out, findDocument("D-104"))
	if want := "[DENIED] P-02  Authorization timed out.\n"; out.String() != want {
		t.Fatalf("classified request returned %q, want %q", out.String(), want)
	}
}

func TestPackagedFlag(t *testing.T) {
	flag, err := newVault("vault.dat", authorizationTimeout).flagForPayout()
	if err != nil {
		t.Fatal(err)
	}
	if len(flag) <= len("ETH{}") || !strings.HasPrefix(flag, "ETH{") || !strings.HasSuffix(flag, "}") {
		t.Fatal("vault.dat did not contain an ETH flag")
	}
}

func TestFlagPayout(t *testing.T) {
	path := filepath.Join(t.TempDir(), "vault.dat")
	v := newVault(path, authorizationTimeout)
	const flag = "ETH{phase_three_fixture}"
	if value, err := v.flagForPayout(); value != "" || !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("missing flag file returned %q, %v", value, err)
	}

	data, err := flagfile.Encrypt([]byte(flag))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	if value, err := v.flagForPayout(); value != flag || err != nil {
		t.Fatalf("payout = %q, %v, want %q", value, err, flag)
	}
	var out strings.Builder
	jobs := newExercise(simulateMaintenance)
	if err := v.run(strings.NewReader("unlock D-104\nmaintenance\nhelp\ndiagnose\n"), &out, jobs, false); err != nil {
		t.Fatal(err)
	}
	awaitJobStep(t, jobs, 1, "Completed")
	readResult := jobs.jobReport([]string{"inspect", "J-001"})
	requireOutput(t, readResult, "[DENIED] P-02  Insufficient clearance.")
	if strings.Contains(out.String(), flag) || strings.Contains(readResult, flag) {
		t.Fatal("guest session disclosed the fixture flag")
	}
	out.Reset()
	v.awardIncident(&out, circularWait{})
	requireOutput(t, out.String(), "Incident reconstructed (CWE-833 deadlock)")
	if strings.Contains(out.String(), "D-104  Sealed Transfer Report") || strings.Contains(out.String(), flag) {
		t.Fatal("incident reporter independently disclosed the recovered document")
	}

	data[len(data)-1] ^= 1
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	if value, err := v.flagForPayout(); value != "" || err == nil || !strings.Contains(err.Error(), "decrypt vault.dat") {
		t.Fatalf("corrupt flag file returned %q, %v", value, err)
	}
}

func awaitJobStep(t *testing.T, maintenance *exercise, number int, step string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	tick := time.Tick(time.Millisecond)
	for {
		maintenance.mu.Lock()
		reached := len(maintenance.jobs) >= number && slices.Contains(maintenance.jobs[number-1].progress, step)
		maintenance.mu.Unlock()
		if reached {
			return
		}
		select {
		case <-tick:
		case <-ctx.Done():
			t.Fatalf("job %d did not reach %q", number, step)
		}
	}
}
