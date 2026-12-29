package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// normalizeSetting turns "-agh-url=x" (NextDNS CLI style) and "agh_url=x" into
// the same pair.
func normalizeSetting(arg string) (key, val string, err error) {
	key, val, ok := strings.Cut(strings.TrimLeft(arg, "-"), "=")
	if !ok || key == "" || strings.ContainsAny(val, "\r\n") {
		return "", "", fmt.Errorf("%q: expected key=value", arg)
	}
	return currentName(strings.ReplaceAll(key, "-", "_")), val, nil
}

// currentName maps the names of older versions to the current ones.
func currentName(key string) string {
	if key == "agh_ip" {
		return "agh_connect_ip"
	}
	return key
}

// updateSettings changes values in the config text and keeps comments.
func updateSettings(text string, args []string) (string, error) {
	lines := strings.Split(strings.TrimRight(text, "\n"), "\n")
	for _, a := range args {
		key, val, err := normalizeSetting(a)
		if err != nil {
			return "", err
		}
		found := false
		for i, l := range lines {
			if k, _, ok := strings.Cut(l, ":"); ok && currentName(strings.TrimSpace(k)) == key {
				lines[i], found = key+": "+val, true
			}
		}
		if !found {
			lines = append(lines, key+": "+val)
		}
	}
	text = strings.TrimLeft(strings.Join(lines, "\n")+"\n", "\n")
	_, err := parseConfig(strings.NewReader(text))
	return text, err
}

func setConfig(path string, args []string) error {
	b, err := os.ReadFile(path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	text, err := updateSettings(string(b), args)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	tmp := path + ".new"
	if err := os.WriteFile(tmp, []byte(text), 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func configCommand(path string, args []string, out io.Writer) error {
	sub := "list"
	if len(args) > 0 {
		sub, args = args[0], args[1:]
	}
	const hint = "Saved. To apply: adguard restart"
	switch sub {
	case "list":
		c, err := loadConfig(path)
		if err != nil {
			return err
		}
		fmt.Fprint(out, c)
		return nil
	case "set":
		if len(args) == 0 {
			return errors.New("usage: adguard config set key=value ...")
		}
		if err := setConfig(path, args); err != nil {
			return err
		}
	case "edit":
		editor := os.Getenv("EDITOR")
		if editor == "" {
			editor = "vi"
		}
		cmd := exec.Command(editor, path)
		cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
		if err := cmd.Run(); err != nil {
			return err
		}
		if _, err := loadConfig(path); err != nil {
			return err
		}
	default:
		return errors.New("usage: adguard config [list | set key=value ... | edit]")
	}
	fmt.Fprintln(out, hint)
	return nil
}
