package source

import (
	"bufio"
	"fmt"
	"os"
	"strings"

	"github.com/evolv/oauth-sniper/internal/hackerone"
)

type URLSource interface {
	GetURLs() ([]string, error)
}

type FileSource struct {
	filepath string
}

func NewFileSource(filepath string) *FileSource {
	return &FileSource{filepath: filepath}
}

func (f *FileSource) GetURLs() ([]string, error) {
	file, err := os.Open(f.filepath)
	if err != nil {
		return nil, fmt.Errorf("failed to open file: %w", err)
	}
	defer file.Close()

	urls := []string{}
	scanner := bufio.NewScanner(file)
	seen := make(map[string]bool)

	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}

		if !strings.HasPrefix(line, "http://") && !strings.HasPrefix(line, "https://") {
			line = "https://" + line
		}

		if !seen[line] {
			urls = append(urls, line)
			seen[line] = true
		}
	}

	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("error reading file: %w", err)
	}

	return urls, nil
}

type HackerOneSource struct {
	apiKey     string
	username   string
	verbose    bool
	maxPrograms int
}

func NewHackerOneSource(apiKey, username string, verbose bool, maxPrograms int) *HackerOneSource {
	return &HackerOneSource{
		apiKey:      apiKey,
		username:    username,
		verbose:     verbose,
		maxPrograms: maxPrograms,
	}
}

func (h *HackerOneSource) GetURLs() ([]string, error) {
	client := hackerone.NewClient(h.apiKey, h.username, h.verbose)
	return client.GetAllScopeTargets(h.maxPrograms)
}

