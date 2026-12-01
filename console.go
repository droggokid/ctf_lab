package main

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/reeflective/readline"
)

type commandConsole interface {
	ReadLine(prompt string) (string, error)
	PrintAbove(prompt, text string) error
}

type scannerConsole struct {
	scanner *bufio.Scanner
	out     io.Writer
}

func newScannerConsole(in io.Reader, out io.Writer) *scannerConsole {
	return &scannerConsole{scanner: bufio.NewScanner(in), out: out}
}

func (c *scannerConsole) ReadLine(prompt string) (string, error) {
	if _, err := fmt.Fprint(c.out, "\n", prompt); err != nil {
		return "", err
	}
	if !c.scanner.Scan() {
		if err := c.scanner.Err(); err != nil {
			return "", err
		}
		return "", io.EOF
	}
	return c.scanner.Text(), nil
}

func (c *scannerConsole) PrintAbove(prompt, text string) error {
	_, err := fmt.Fprint(c.out, "\n", text, "\n", prompt)
	return err
}

type readlineConsole struct {
	shell       *readline.Shell
	jobs        *exercise
	maintenance bool
}

func newReadlineConsole(jobs *exercise) *readlineConsole {
	c := &readlineConsole{shell: readline.NewShell(), jobs: jobs}
	c.shell.Completer = c.complete
	return c
}

func (c *readlineConsole) ReadLine(prompt string) (string, error) {
	c.maintenance = prompt == "maintenance> "
	c.shell.Prompt.Primary(func() string { return "\n" + prompt })
	line, err := c.shell.Readline()
	if errors.Is(err, readline.ErrInterrupt) {
		return "", nil
	}
	return line, err
}

func (c *readlineConsole) PrintAbove(_ string, text string) error {
	_, err := c.shell.Printf("%s", strings.TrimSuffix(text, "\n"))
	return err
}

func (c *readlineConsole) complete(_ []rune, _ int) readline.Completions {
	values := []string{
		"documents", "policies", "unlock", "jobs", "logs", "maintenance", "help", "status", "exit",
		"list", "inspect", "available", "metadata", "checksum", "integrity", "cache", "expiration", "reconcile",
	}
	for _, doc := range documents {
		values = append(values, doc.id)
	}
	for _, policy := range policies {
		values = append(values, policy.id)
	}

	c.jobs.mu.Lock()
	if c.maintenance {
		values = append(values, "refresh")
		if c.jobs.replayAvailable {
			values = append(values, "replay", findDocument(sealedTransferReportID).archiveRef)
		}
	}
	for _, job := range c.jobs.jobs {
		values = append(values, job.id)
	}
	c.jobs.mu.Unlock()

	return readline.CompleteValues(values...)
}

func interactiveTerminal(files ...*os.File) bool {
	for _, file := range files {
		info, err := file.Stat()
		if err != nil || info.Mode()&os.ModeCharDevice == 0 {
			return false
		}
	}
	return true
}
