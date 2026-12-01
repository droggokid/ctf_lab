package main

import (
	"fmt"
	"io"
	"os"

	"github.com/droggokid/ctf_lab/internal/flagfile"
)

func (v *vault) awardIncident(out io.Writer, incident circularWait) {
	fmt.Fprintf(out, "Incident reconstructed (CWE-833 deadlock). %s holds %s and requests %s. %s holds %s and requests %s.\n",
		incident.firstJob, incident.secondRequest, incident.firstRequest,
		incident.secondJob, incident.firstRequest, incident.secondRequest,
	)
}

func (v *vault) writeRecoveredDocument(out io.Writer) {
	report := *findDocument(sealedTransferReportID)
	flag, err := v.flagForPayout()
	if err != nil {
		report.write(out)
		fmt.Fprintf(out, "\nFlag unavailable: %v\n", err)
		return
	}
	report.body += "\n\nFlag: " + flag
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
