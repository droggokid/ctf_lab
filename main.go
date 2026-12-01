package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
)

const banner = `========================================
       AEGIS SECURE VAULT v2.4.1
========================================
`

const sessionStatus = `Session: guest
Clearance: PUBLIC
System health: OPERATIONAL
Outstanding internal incidents: 0`

const incidentSessionStatus = `Session: guest
Clearance: PUBLIC
System health: OPERATIONAL*
Outstanding internal incidents: 1
*This assessment is generated automatically.`

const briefing = `At 05:47, an anonymous message reaches your audit terminal:
"The sealed case never left the building. AEGIS says it did.
Make the vault contradict itself before the morning review."`

const help = `Catalogue
  documents list  |  documents inspect <document-id>
  policies list   |  policies inspect <policy-id>
  ` + unlockUsage + `    Start document read jobs

Jobs
  ` + jobsUsage + `
  logs    Show job progress and resource requests

Session
  status  |  help  |  exit`

func main() {
	if len(os.Args) > 1 {
		fmt.Fprintln(os.Stderr, "Launch without arguments, then type 'help' at the vault prompt.")
		os.Exit(2)
	}

	v := newVault("vault.dat", authorizationTimeout)
	var err error
	if interactiveTerminal(os.Stdin, os.Stdout) {
		jobs := newExercise(simulateMaintenance)
		err = v.runConsole(newReadlineConsole(jobs), os.Stdout, jobs, false)
	} else {
		err = v.run(os.Stdin, os.Stdout, nil, false)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "Error reading command:", err)
		os.Exit(1)
	}
}

func (v *vault) run(in io.Reader, out io.Writer, jobs *exercise, maintenance bool) error {
	return v.runConsole(newScannerConsole(in, out), out, jobs, maintenance)
}

func (v *vault) runConsole(console commandConsole, out io.Writer, jobs *exercise, maintenance bool) error {
	if jobs == nil {
		jobs = newExercise(simulateMaintenance)
	}
	for _, policy := range policies {
		v.policyLocks[policy.id] = jobs.locks[policy.id]
	}
	fmt.Fprint(out, banner, "\n")
	fmt.Fprintln(out, jobs.statusReport())
	fmt.Fprintln(out, "\n"+briefing)
	if maintenance {
		fmt.Fprintln(out, "Mode: maintenance")
	}
	fmt.Fprintln(out, "\nType 'help' for commands.")

	type readResult struct {
		line string
		err  error
	}
	readRequests := make(chan string)
	readResults := make(chan readResult)
	go func() {
		for prompt := range readRequests {
			line, err := console.ReadLine(prompt)
			readResults <- readResult{line: line, err: err}
		}
	}()
	defer close(readRequests)

	var incidents <-chan circularWait
	if maintenance {
		incidents = jobs.incidents
	}
	for {
		prompt := "vault> "
		if !maintenance {
			prompt = "vault> "
		} else {
			prompt = "maintenance> "
		}
		readRequests <- prompt
		var line string
	waitForInput:
		for {
			select {
			case incident := <-incidents:
				var alert strings.Builder
				v.awardIncident(&alert, incident)
				if err := console.PrintAbove(prompt, alert.String()); err != nil {
					return err
				}
			case result := <-readResults:
				if errors.Is(result.err, io.EOF) {
					fmt.Fprintln(out)
					return nil
				}
				if result.err != nil {
					return result.err
				}
				line = result.line
				break waitForInput
			}
		}

		args := strings.Fields(line)
		if len(args) == 0 {
			continue
		}
		fmt.Fprintln(out)

		switch command := args[0]; command {
		case "documents":
			showDocuments(out, args[1:])
		case "policies":
			showPolicies(out, args[1:])
		case "unlock":
			jobs.readCommand(out, v, args[1:])
		case "jobs":
			fmt.Fprint(out, jobs.jobReport(args[1:]))
		case "logs":
			if len(args) != 1 {
				fmt.Fprintln(out, "Usage: logs")
				continue
			}
			fmt.Fprint(out, jobs.jobLogs())
		case "maintenance", "help", "status", "exit":
			if len(args) != 1 {
				fmt.Fprintln(out, "Usage:", command)
				continue
			}
			switch command {
			case "maintenance":
				if maintenance {
					fmt.Fprintln(out, "Maintenance mode is already active.")
					continue
				}
				maintenance = true
				incidents = jobs.incidents
				fmt.Fprintln(out, `Maintenance mode started.

ARCHIVED AUDIT QUEUE — CASE A-17
Morning review deadline: 06:00

  D-104  Metadata review: PENDING
         Policy integrity review: PENDING
  P-02   Document reconciliation: PENDING

Use 'jobs available' to review supported operations.`)
			case "help":
				if maintenance {
					fmt.Fprintln(out, maintenanceHelp)
					fmt.Fprintln(out)
				}
				fmt.Fprintln(out, help)
			case "status":
				fmt.Fprintln(out, jobs.statusReport())
			case "exit":
				return nil
			}
		case "inspect", "refresh", "replay":
			if maintenance {
				jobs.maintenanceCommand(out, args)
				continue
			}
			fallthrough
		default:
			fmt.Fprintf(out, "Unknown command %q. Type 'help' for available commands.\n", command)
		}
	}
}

func (e *exercise) statusReport() string {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.reported {
		return incidentSessionStatus
	}
	return sessionStatus
}
