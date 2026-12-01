package main

import (
	"cmp"
	"fmt"
	"io"
	"slices"
	"strings"
	"sync"
	"time"
)

const (
	maxActiveJobs = 4
	unlockUsage   = "unlock <document-id> [<document-id> ...]"
	inspectUsage  = "inspect <document-id> <metadata|checksum|integrity>"
	refreshUsage  = "refresh <policy-id> <cache|expiration|reconcile>"
	replayUsage   = "replay <archive-reference>"
	jobsUsage     = "jobs available | jobs list | jobs inspect <job-id>"
)

const availableJobs = `Available jobs

unlock <document-id>
  Read a document after checking its assigned policy.
  Reserves: document  |  Then requests: assigned policy

inspect <document-id> metadata
  Show catalogue details and the retired service's document reference.
  Reserves: document  |  Then requests: none

inspect <document-id> checksum
  Compare the document with its saved checksum to detect changes.
  Reserves: document  |  Then requests: none

inspect <document-id> integrity
  Check that the document's policy assignment is valid.
  Reserves: document  |  Then requests: assigned policy

refresh <policy-id> cache
  Reload the cached copy of the policy.
  Reserves: policy  |  Then requests: none

refresh <policy-id> expiration
  Show the policy expiry recorded for the archived shift.
  Reserves: policy  |  Then requests: none

refresh <policy-id> reconcile
  Current workflow: review document assignments without opening the documents.
  Reserves: policy  |  Then requests: none`

const replayJob = `

replay <archive-reference>
  Reconstruct an archived transfer authorization.
  Reserves: assigned policy  |  Then requests: document`

const replayReveal = `
Resource-order inversion confirmed.
Legacy job restored: replay <archive-reference>
Use 'jobs available' for details.
`

const maintenanceHelp = `Maintenance
  Inspect and refresh run maintenance jobs. Use jobs inspect for results or logs for progress.
  Jobs reserve their primary resource until completion. Some operations request related resources
  while running; jobs inspect shows the resources currently held and awaited.

  ` + inspectUsage + `
    Use documents list to find the document ID and its assigned policy.
    metadata    Show catalogue details and the retired service's document reference.
    checksum    Compare the document with its saved checksum to detect changes.
    integrity   Check that the document's policy assignment is valid.

  ` + refreshUsage + `
    Use policies list to find the ID of the policy to refresh.
    cache       Reload the cached copy of the policy.
    expiration  Show the policy expiry recorded for the archived shift.
    reconcile   Current workflow reviews assignments without opening documents.`

type maintenanceOperation struct {
	worker          string
	mode            string
	resource        string
	displayResource string
	dependencies    []string
}

type job struct {
	id       string
	worker   string
	resource string
	mode     string
	started  time.Time
	finished time.Time
	progress []string
	waiting  string
	result   string
	cancel   chan struct{}
}

func (j job) state() string {
	if j.finished.IsZero() {
		return "RUNNING"
	}
	return "COMPLETED"
}

func (j job) lastStep() string {
	return j.progress[len(j.progress)-1]
}

func (j job) description() string {
	return strings.TrimSpace(j.worker + " " + j.resource + " " + j.mode)
}

type exercise struct {
	locks     map[string]*sync.Mutex
	work      func(maintenanceOperation)
	incidents chan circularWait

	mu          sync.Mutex
	jobs        []job
	active      int
	activeReads int
	owners      map[string]int
	reported    bool

	integrityObserved  bool
	reconcileObserved  bool
	replayAvailable    bool
}

func newExercise(work func(maintenanceOperation)) *exercise {
	locks := make(map[string]*sync.Mutex, len(documents)+len(policies))
	for _, doc := range documents {
		locks[doc.id] = new(sync.Mutex)
	}
	for _, p := range policies {
		locks[p.id] = new(sync.Mutex)
	}
	return &exercise{
		locks: locks, work: work, incidents: make(chan circularWait, 1), owners: make(map[string]int),
	}
}

func simulateMaintenance(op maintenanceOperation) {
	if len(op.dependencies) > 0 {
		time.Sleep(3 * time.Second)
		return
	}
	time.Sleep(100 * time.Millisecond)
}

func prepareOperation(worker, resource, mode string) (maintenanceOperation, error) {
	op := maintenanceOperation{worker: worker, resource: resource, mode: mode}
	if worker == "replay" {
		doc := findDocument(sealedTransferReportID)
		if resource != doc.archiveRef {
			return op, fmt.Errorf("unknown archive reference %q", resource)
		}
		op.resource = doc.policyID
		op.displayResource = resource
		op.dependencies = []string{doc.id}
		return op, nil
	}
	if worker == "inspect" {
		doc := findDocument(resource)
		if doc == nil {
			return op, fmt.Errorf("unknown document %q", resource)
		}
		switch mode {
		case "metadata", "checksum":
		case "integrity":
			op.dependencies = []string{doc.policyID}
		default:
			return op, fmt.Errorf("unknown inspect mode %q", mode)
		}
		return op, nil
	}

	if findPolicy(resource) == nil {
		return op, fmt.Errorf("unknown policy %q", resource)
	}
	switch mode {
	case "cache", "expiration":
	case "reconcile":
	default:
		return op, fmt.Errorf("unknown refresh mode %q", mode)
	}
	return op, nil
}

func (e *exercise) start(op maintenanceOperation) string {
	e.mu.Lock()
	if e.active == maxActiveJobs {
		e.mu.Unlock()
		return ""
	}

	index, id := e.addJobLocked(op.worker, cmp.Or(op.displayResource, op.resource), op.mode)
	e.active++
	e.mu.Unlock()

	go e.execute(index, op)
	return id
}

func (e *exercise) startReads(v *vault, docs []*document) []string {
	e.mu.Lock()
	if len(docs) > maxAuthorizationRequests-e.activeReads {
		e.mu.Unlock()
		return nil
	}
	first := len(e.jobs)
	ids := make([]string, len(docs))
	for i, doc := range docs {
		index, id := e.addJobLocked("unlock", doc.id, "")
		e.jobs[index].cancel = make(chan struct{})
		ids[i] = id
	}
	e.activeReads += len(docs)
	e.mu.Unlock()

	for i, doc := range docs {
		go e.executeRead(v, first+i, doc)
	}
	return ids
}

func (e *exercise) executeRead(v *vault, index int, doc *document) {
	e.acquire(index, doc.id)
	defer e.release(doc.id)

	var result strings.Builder
	v.readDocumentWith(&result, doc, func(policyID string, deadline time.Time) (policyAcquisition, func()) {
		return e.acquirePolicy(index, policyID, deadline)
	})

	e.mu.Lock()
	e.jobs[index].result = result.String()
	e.completeJobLocked(index)
	e.activeReads--
	e.mu.Unlock()
}

func (e *exercise) addJobLocked(worker, resource, mode string) (int, string) {
	index := len(e.jobs)
	id := fmt.Sprintf("J-%03d", index+1)
	e.jobs = append(e.jobs, job{
		id:       id,
		worker:   worker,
		resource: resource,
		mode:     mode,
		started:  time.Now(),
		progress: []string{"Admitted"},
	})
	return index, id
}

func (e *exercise) execute(index int, op maintenanceOperation) {
	e.acquire(index, op.resource)
	if op.worker == "replay" {
		e.mu.Lock()
		e.jobs[index].progress = append(e.jobs[index].progress, "Reconciling assigned records...")
		e.mu.Unlock()
	}
	e.work(op)
	for _, dependency := range op.dependencies {
		e.acquire(index, dependency)
		e.release(dependency)
	}
	e.release(op.resource)

	result := op.result()
	e.mu.Lock()
	if e.revealReplayLocked(op) {
		result += replayReveal
	}
	e.jobs[index].result = result
	e.completeJobLocked(index)
	e.active--
	e.mu.Unlock()
}

func (op maintenanceOperation) result() string {
	if op.worker == "replay" {
		return "Archived transfer authorization replay completed.\n"
	}
	switch op.mode {
	case "metadata":
		doc := findDocument(op.resource)
		return fmt.Sprintf("%s  %s\nClassification: %s  |  Policy: %s\nArchive reference: %s\n",
			doc.id, doc.title, doc.classification, doc.policyID, cmp.Or(doc.archiveRef, "none recorded"))
	case "expiration":
		policy := findPolicy(op.resource)
		return fmt.Sprintf("%s  %s\nPolicy expiry (archived shift): %s\n",
			policy.id, policy.name, cmp.Or(policy.archiveExpiry, "none recorded"))
	case "integrity":
		return "Policy assignment: valid.\nWorkflow: document inspection reserves the document before requesting its assigned policy.\n"
	case "reconcile":
		return "Document assignments: consistent.\nCurrent workflow: policy reconciliation reserves the policy and requests no documents.\nArchived workflow: policy reconciliation reserves the policy before checking its assigned documents.\n"
	default:
		return ""
	}
}

// The caller must hold e.mu.
func (e *exercise) revealReplayLocked(op maintenanceOperation) bool {
	switch {
	case op.worker == "inspect" && op.resource == sealedTransferReportID && op.mode == "integrity":
		e.integrityObserved = true
	case op.worker == "refresh" && op.resource == "P-02" && op.mode == "reconcile":
		e.reconcileObserved = true
	}
	if e.replayAvailable || !e.integrityObserved || !e.reconcileObserved {
		return false
	}
	e.replayAvailable = true
	return true
}

func (e *exercise) completeJobLocked(index int) {
	e.jobs[index].finished = time.Now()
	e.jobs[index].progress = append(e.jobs[index].progress, "Completed")
}

func (e *exercise) acquire(index int, resource string) {
	e.mu.Lock()
	e.jobs[index].waiting = resource
	e.jobs[index].progress = append(e.jobs[index].progress, "Requesting "+resourceLabel(resource))
	if _, held := e.owners[resource]; held {
		e.jobs[index].progress = append(e.jobs[index].progress, "Waiting for "+resourceKind(resource)+" owner...")
	}
	e.reportCircularWaitLocked(index)
	e.mu.Unlock()

	e.locks[resource].Lock()

	e.mu.Lock()
	e.jobs[index].waiting = ""
	e.owners[resource] = index
	e.jobs[index].progress = append(e.jobs[index].progress, "Reserved "+resourceLabel(resource))
	e.mu.Unlock()
}

func (e *exercise) acquirePolicy(index int, resource string, deadline time.Time) (policyAcquisition, func()) {
	e.mu.Lock()
	e.jobs[index].waiting = resource
	e.jobs[index].progress = append(e.jobs[index].progress, "Requesting "+resourceLabel(resource))
	if _, held := e.owners[resource]; held {
		e.jobs[index].progress = append(e.jobs[index].progress, "Waiting for "+resourceKind(resource)+" owner...")
	}
	e.reportCircularWaitLocked(index)
	cancel := e.jobs[index].cancel
	e.mu.Unlock()

	for time.Now().Before(deadline) {
		select {
		case <-cancel:
			e.clearWait(index)
			return policyCancelled, nil
		default:
		}
		if e.locks[resource].TryLock() {
			e.mu.Lock()
			e.jobs[index].waiting = ""
			e.owners[resource] = index
			e.jobs[index].progress = append(e.jobs[index].progress, "Reserved "+resourceLabel(resource))
			e.mu.Unlock()
			return policyAcquired, func() { e.release(resource) }
		}
		time.Sleep(min(authorizationRetry, time.Until(deadline)))
	}
	e.clearWait(index)
	return policyTimedOut, nil
}

func resourceKind(resource string) string {
	if strings.HasPrefix(resource, "P-") {
		return "policy"
	}
	return "document"
}

func resourceLabel(resource string) string {
	return resourceKind(resource) + " " + resource
}

func (e *exercise) clearWait(index int) {
	e.mu.Lock()
	e.jobs[index].waiting = ""
	e.mu.Unlock()
}

func (e *exercise) release(resource string) {
	e.mu.Lock()
	delete(e.owners, resource)
	e.locks[resource].Unlock()
	e.mu.Unlock()
}

type circularWait struct {
	firstJob, firstRequest   string
	secondJob, secondRequest string
}

// A cycle forms when a worker requests a lock held by another waiting worker.
// The current maintenance operations can only form two-worker cycles.
func (e *exercise) reportCircularWaitLocked(index int) {
	if e.reported {
		return
	}
	first := &e.jobs[index]
	other, held := e.owners[first.waiting]
	if !held || other == index {
		return
	}
	second := &e.jobs[other]
	owner, held := e.owners[second.waiting]
	if !held || owner != index {
		return
	}

	e.reported = true
	e.incidents <- circularWait{
		firstJob: first.id, firstRequest: first.waiting,
		secondJob: second.id, secondRequest: second.waiting,
	}
	for _, candidate := range []int{index, other} {
		if victim := &e.jobs[candidate]; victim.worker == "unlock" && victim.cancel != nil {
			close(victim.cancel)
			break
		}
	}
}

func (e *exercise) readCommand(out io.Writer, v *vault, documentIDs []string) {
	if len(documentIDs) == 0 {
		fmt.Fprintln(out, "Usage:", unlockUsage)
		return
	}
	if len(documentIDs) > maxAuthorizationRequests {
		fmt.Fprintf(out, "Use up to %d document IDs per unlock command.\n", maxAuthorizationRequests)
		return
	}
	docs := make([]*document, 0, len(documentIDs))
	for _, id := range documentIDs {
		doc := findDocument(id)
		if doc == nil {
			fmt.Fprintf(out, "Unknown document %q.\n", id)
			return
		}
		docs = append(docs, doc)
	}
	ids := e.startReads(v, docs)
	if len(ids) == 0 {
		fmt.Fprintln(out, "Not enough free read slots. Try again when more jobs finish.")
		return
	}
	for _, id := range ids {
		fmt.Fprintf(out, "Started %s. Use 'jobs inspect %s' to see the result.\n", id, id)
	}
}

func (e *exercise) maintenanceCommand(out io.Writer, args []string) {
	if args[0] == "replay" {
		e.mu.Lock()
		available := e.replayAvailable
		e.mu.Unlock()
		if !available {
			fmt.Fprintln(out, `Unknown command "replay".`)
			return
		}
		if len(args) != 2 {
			fmt.Fprintln(out, "Usage:", replayUsage)
			return
		}
		op, err := prepareOperation("replay", args[1], "")
		if err != nil {
			fmt.Fprintln(out, err)
			return
		}
		id := e.start(op)
		if id == "" {
			fmt.Fprintf(out, "Maintenance is busy (%d active jobs).\n", maxActiveJobs)
			return
		}
		fmt.Fprintln(out, "Started", id)
		return
	}
	if len(args) != 3 {
		usage := inspectUsage
		if args[0] == "refresh" {
			usage = refreshUsage
		}
		fmt.Fprintln(out, "Usage:", usage)
		return
	}
	op, err := prepareOperation(args[0], args[1], args[2])
	if err != nil {
		fmt.Fprintln(out, err)
		return
	}
	id := e.start(op)
	if id == "" {
		fmt.Fprintf(out, "Maintenance is busy (%d active jobs).\n", maxActiveJobs)
		return
	}
	fmt.Fprintln(out, "Started", id)
}

func (e *exercise) jobReport(args []string) string {
	e.mu.Lock()
	defer e.mu.Unlock()
	switch {
	case len(args) == 1 && args[0] == "available":
		if e.replayAvailable {
			return availableJobs + replayJob + "\n"
		}
		return availableJobs + "\n"
	case len(args) == 1 && args[0] == "list":
		if len(e.jobs) == 0 {
			return "No jobs.\n"
		}
		var out strings.Builder
		const row = "%-8s %-9s %-12s %-9s %s\n"
		fmt.Fprintf(&out, row, "ID", "WORKER", "MODE", "RESOURCE", "STATE")
		for _, j := range e.jobs {
			fmt.Fprintf(&out, row, j.id, j.worker, j.mode, j.resource, j.state())
		}
		return out.String()
	case len(args) == 2 && args[0] == "inspect":
		j := e.findJobLocked(args[1])
		if j == nil {
			return fmt.Sprintf("Unknown job %q.\n", args[1])
		}
		holds := make([]string, 0, 2)
		for resource, owner := range e.owners {
			if &e.jobs[owner] == j {
				holds = append(holds, resource)
			}
		}
		slices.Sort(holds)
		finished := j.finished
		if finished.IsZero() {
			finished = time.Now()
		}
		return fmt.Sprintf(
			"%s  %s\n  State: %s  |  Elapsed: %s  |  Started: %s\n  Holds: %s\n  Waiting for: %s\n  Last step: %s\n%s",
			j.id, j.description(), j.state(),
			finished.Sub(j.started).Round(time.Millisecond), j.started.Format(time.RFC3339),
			cmp.Or(strings.Join(holds, ", "), "none"), cmp.Or(j.waiting, "none"), j.lastStep(), j.result,
		)
	default:
		return "Usage: " + jobsUsage + "\n"
	}
}

// The caller must hold e.mu while using the returned job.
func (e *exercise) findJobLocked(id string) *job {
	for index := range e.jobs {
		if e.jobs[index].id == id {
			return &e.jobs[index]
		}
	}
	return nil
}

func (e *exercise) jobLogs() string {
	e.mu.Lock()
	defer e.mu.Unlock()

	if len(e.jobs) == 0 {
		return "No job logs.\n"
	}
	var out strings.Builder
	for index, j := range e.jobs {
		if index > 0 {
			fmt.Fprintln(&out)
		}
		fmt.Fprintf(&out, "%s  %s\n", j.id, j.description())
		for _, step := range j.progress {
			fmt.Fprintln(&out, "  "+step)
		}
	}
	return out.String()
}
