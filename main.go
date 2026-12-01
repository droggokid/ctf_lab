package main

import (
	"bufio"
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
	if err := v.run(os.Stdin, os.Stdout, nil, false); err != nil {
		fmt.Fprintln(os.Stderr, "Error reading command:", err)
		os.Exit(1)
	}
}

func (v *vault) run(in io.Reader, out io.Writer, jobs *exercise, maintenance bool) error {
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

	input := bufio.NewScanner(in)
	scanRequests := make(chan struct{})
	scanResults := make(chan bool)
	go func() {
		for range scanRequests {
			scanResults <- input.Scan()
		}
	}()
	defer close(scanRequests)

	var incidents <-chan circularWait
	if maintenance {
		incidents = jobs.incidents
	}
	for {
		if !maintenance {
			fmt.Fprint(out, "\nvault> ")
		} else {
			fmt.Fprint(out, "\nmaintenance> ")
		}
		scanRequests <- struct{}{}
	waitForInput:
		for {
			select {
			case incident := <-incidents:
				fmt.Fprintln(out)
				v.awardIncident(out, incident)
				fmt.Fprint(out, "\nmaintenance> ")
			case ok := <-scanResults:
				if !ok {
					fmt.Fprintln(out)
					return input.Err()
				}
				break waitForInput
			}
		}

		args := strings.Fields(input.Text())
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
				fmt.Fprintln(out, "Maintenance mode started. Type 'help' for commands.")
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
