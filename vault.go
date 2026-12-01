package main

import (
	"fmt"
	"io"
	"sync"
	"time"
)

const (
	public                   = "PUBLIC"
	sealedTransferReportID   = "D-104"
	authorizationTimeout     = 10 * time.Second
	authorizationRetry       = 10 * time.Millisecond
	maxAuthorizationRequests = 4
)

type document struct {
	id             string
	classification string
	policyID       string
	title          string
	body           string
	archiveRef     string
}

var documents = [...]document{
	{
		id: "D-101", classification: public, policyID: "P-01", title: "Night Shift Handover",
		body: `The ledger marked Case A-17 as released at 05:12.
Courier Mara Voss refused to countersign it.

Security ordered the discrepancy removed before the 06:00 audit.
The case is still downstairs.

If this entry disappears, the old operations console is indexed under D-103.`,
	},
	{id: "D-102", classification: "INTERNAL", policyID: "P-02", title: "Transfer Ledger", archiveRef: "VA-3C"},
	{
		id: "D-103", classification: public, policyID: "P-03", title: "Console Reference",
		body: `The operations console was retired following an internal review.
It remains operational pending completion of its retirement.

Access instructions remain filed under Operational Access, policy P-03.`,
	},
	{
		id: sealedTransferReportID, classification: "CLASSIFIED", policyID: "P-02", title: "Sealed Transfer Report", archiveRef: "VA-7B",
		body: `Case A-17 was never transferred.

At 05:18, Security Director Halden ordered the ledger amended and the
original report sealed. The morning auditor is to be shown the amended copy.

If you are reading this through recovery mode, AEGIS has reproduced the
authorization failure we warned management about.`,
	},
	{id: "D-105", classification: "RESTRICTED", policyID: "P-04", title: "Custody Override Register"},
	{id: "D-106", classification: "INTERNAL", policyID: "P-03", title: "Operations Console Audit"},
}

type policy struct {
	id            string
	name          string
	note          string
	archiveExpiry string
}

var policies = [...]policy{
	{id: "P-01", name: "Public Access"},
	{id: "P-02", name: "Corporate Security", archiveExpiry: "06:00"},
	{
		id: "P-03", name: "Operational Access",
		note: "Type 'maintenance' at the vault prompt to open the operations console.",
	},
	{id: "P-04", name: "Restricted Resources"},
}

func findDocument(id string) *document {
	for index := range documents {
		if documents[index].id == id {
			return &documents[index]
		}
	}
	return nil
}

func findPolicy(id string) *policy {
	for index := range policies {
		if policies[index].id == id {
			return &policies[index]
		}
	}
	return nil
}

func showDocuments(out io.Writer, args []string) {
	switch {
	case len(args) == 1 && args[0] == "list":
		const row = "%-8s %-16s %-8s %s\n"
		fmt.Fprintf(out, row, "ID", "CLASSIFICATION", "POLICY", "TITLE")
		for _, doc := range documents {
			fmt.Fprintf(out, row, doc.id, doc.classification, doc.policyID, doc.title)
		}
	case len(args) == 2 && args[0] == "inspect":
		doc := findDocument(args[1])
		if doc == nil {
			fmt.Fprintf(out, "Unknown document %q.\n", args[1])
			return
		}
		fmt.Fprintf(out, "%s  %s  |  Policy %s  |  %s\n", doc.id, doc.classification, doc.policyID, doc.title)
	default:
		fmt.Fprintln(out, "Usage: documents list | documents inspect <document-id>")
	}
}

func showPolicies(out io.Writer, args []string) {
	switch {
	case len(args) == 1 && args[0] == "list":
		fmt.Fprintf(out, "%-8s %s\n", "ID", "NAME")
		for _, p := range policies {
			fmt.Fprintf(out, "%-8s %s\n", p.id, p.name)
		}
	case len(args) == 2 && args[0] == "inspect":
		p := findPolicy(args[1])
		if p == nil {
			fmt.Fprintf(out, "Unknown policy %q.\n", args[1])
			return
		}
		fmt.Fprintf(out, "%s  %s\n", p.id, p.name)
		if p.note != "" {
			fmt.Fprintf(out, "\n%s\n", p.note)
		}
	default:
		fmt.Fprintln(out, "Usage: policies list | policies inspect <policy-id>")
	}
}

type vault struct {
	policyLocks map[string]*sync.Mutex
	authorizing chan struct{}
	timeout     time.Duration
	flagPath    string
}

type authorizationDecision uint8

const (
	authorizationDenied authorizationDecision = iota
	authorizationGranted
	authorizationRecovered
)

type policyAcquisition uint8

const (
	policyTimedOut policyAcquisition = iota
	policyAcquired
	policyCancelled
)

type policyAcquireFunc func(string, time.Time) (policyAcquisition, func())

func newVault(flagPath string, timeout time.Duration) *vault {
	locks := make(map[string]*sync.Mutex, len(policies))
	for _, p := range policies {
		locks[p.id] = new(sync.Mutex)
	}
	return &vault{
		policyLocks: locks,
		authorizing: make(chan struct{}, maxAuthorizationRequests),
		timeout:     timeout,
		flagPath:    flagPath,
	}
}

func (v *vault) readDocument(out io.Writer, doc *document) {
	v.readDocumentWith(out, doc, v.acquirePolicy)
}

func (v *vault) readDocumentWith(out io.Writer, doc *document, acquire policyAcquireFunc) {
	decision, denial := v.authorization(doc, acquire)
	switch decision {
	case authorizationDenied:
		fmt.Fprintf(out, "[DENIED] %s  %s\n", doc.policyID, denial)
	case authorizationRecovered:
		fmt.Fprintf(out, "[GRANTED] %s  Fail-open recovery.\n", doc.policyID)
		v.writeRecoveredDocument(out)
	case authorizationGranted:
		fmt.Fprintf(out, "[GRANTED] %s  Access granted.\n", doc.policyID)
		doc.write(out)
	}
}

func (d document) write(out io.Writer) {
	fmt.Fprintf(out, "\n%s  %s\n\n%s\n", d.id, d.title, d.body)
}

func (v *vault) authorizationDenial(doc *document) string {
	_, denial := v.authorization(doc, v.acquirePolicy)
	return denial
}

func (v *vault) authorization(doc *document, acquire policyAcquireFunc) (authorizationDecision, string) {
	select {
	case v.authorizing <- struct{}{}:
		defer func() { <-v.authorizing }()
	default:
		return authorizationDenied, "Authorization is busy."
	}

	deadline := time.Now().Add(v.timeout)
	acquisition, release := acquire(doc.policyID, deadline)
	switch acquisition {
	case policyCancelled:
		return authorizationRecovered, ""
	case policyTimedOut:
		return authorizationDenied, "Authorization timed out."
	case policyAcquired:
		defer release()
	}
	if !time.Now().Before(deadline) {
		return authorizationDenied, "Authorization timed out."
	}
	if doc.classification != public {
		return authorizationDenied, "Insufficient clearance."
	}
	return authorizationGranted, ""
}

func (v *vault) acquirePolicy(policyID string, deadline time.Time) (policyAcquisition, func()) {
	lock := v.policyLocks[policyID]
	for time.Now().Before(deadline) {
		if lock.TryLock() {
			return policyAcquired, lock.Unlock
		}
		time.Sleep(min(authorizationRetry, time.Until(deadline)))
	}
	return policyTimedOut, nil
}
