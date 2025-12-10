package oauth

import "net/http"

type DetectionResult struct {
	Provider    string
	Detected    bool
	Evidence    []string
	Confidence  string
	DebugInfo   *DebugInfo
}

type DebugInfo struct {
	CrawledEndpoints []string
	Reason          string
}

type Provider interface {
	Name() string
	Detect(client *http.Client, url string, verbose bool) (*DetectionResult, error)
	CheckLoginExists(client *http.Client, url string, verbose bool) (bool, []string, error)
}

