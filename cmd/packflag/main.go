package main

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/droggokid/ctf_lab/internal/flagfile"
)

func main() {
	if err := packFlag(os.Stdin, os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "packflag:", err)
		os.Exit(1)
	}
}

func packFlag(in io.Reader, out io.Writer) error {
	input := bufio.NewScanner(in)
	if !input.Scan() {
		if err := input.Err(); err != nil {
			return err
		}
		return errors.New("provide a flag on stdin")
	}
	flag := input.Text()
	if len(flag) <= len("ETH{}") || !strings.HasPrefix(flag, "ETH{") || !strings.HasSuffix(flag, "}") {
		return errors.New("expected a flag in ETH{...} format")
	}

	data, err := flagfile.Encrypt([]byte(flag))
	if err != nil {
		return err
	}
	_, err = out.Write(data)
	return err
}
