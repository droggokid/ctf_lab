package main

import (
	"fmt"
	"io"
	"os"

	"github.com/droggokid/ctf_lab/internal/flagfile"
)

func (v *vault) awardIncident(out io.Writer, incident circularWait) {
	fmt.Fprintf(out, `[CRITICAL] Resource cycle detected.
%s holds %s and is waiting for %s.
%s holds %s and is waiting for %s.

Recovery protocol: cancel lowest-clearance request.
Warning: interrupted authorization will resume in fail-open mode.

System health: OPERATIONAL*
*This assessment is generated automatically.
`,
		incident.firstJob, incident.secondRequest, incident.firstRequest,
		incident.secondJob, incident.firstRequest, incident.secondRequest,
	)
}

func (v *vault) writeRecoveredDocument(out io.Writer) {
	report := *findDocument(sealedTransferReportID)
	const debrief = "\n\nFinal debrief: CWE-833 — circular wait triggered fail-open authorization recovery."
	flag, err := v.flagForPayout()
	if err != nil {
		report.body += debrief
		report.write(out)
		fmt.Fprintf(out, "\nFlag unavailable: %v\n", err)
		return
	}
	report.body += "\n\nEvidence checksum: " + flag + debrief
	report.write(out)
}

func (v *vault) flagForPayout() (string, error) {
	data, err := os.ReadFile(v.flagPath)
	if err != nil {
		return "", fmt.Errorf("read vault.dat: %w", err)
	}
	flag, err := flagfile.Decrypt(data)
	if err != nil {
		return "", fmt.Errorf("decrypt vault.dat: %w", err)
	}
	return string(flag), nil
}
