package crawler

import (
	"fmt"
	"math/rand"
	"net/http"
	"sync"
	"time"

	"github.com/evolv/oauth-sniper/internal/oauth"
)

type Crawler struct {
	providers []oauth.Provider
	client    *http.Client
	verbose   bool
}

type DebugInfo struct {
	CrawledEndpoints []string
	Reason          string
}

type CrawlResult struct {
	URL           string
	HasLogin      bool
	Detections    []*oauth.DetectionResult
	Error         error
	DebugInfo     *DebugInfo
}

func NewCrawler(providers []oauth.Provider, verbose bool) *Crawler {
	return &Crawler{
		providers: providers,
		verbose:   verbose,
		client: &http.Client{
			Timeout: 30 * time.Second,
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}
}

func resolveRedirects(targetURL string, verbose bool) string {
	redirectClient := &http.Client{
		Timeout: 10 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 10 {
				return fmt.Errorf("stopped after 10 redirects")
			}
			return nil
		},
	}

	resp, err := redirectClient.Get(targetURL)
	if err != nil {
		if verbose {
			fmt.Printf("[REDIRECT] Error resolving redirects for %s: %v\n", targetURL, err)
		}
		return targetURL
	}
	defer resp.Body.Close()

	finalURL := resp.Request.URL.String()
	
	if finalURL != targetURL {
		if verbose {
			fmt.Printf("[REDIRECT] %s -> %s\n", targetURL, finalURL)
		}
	}

	return finalURL
}

func (c *Crawler) CrawlURLs(urls []string, resultChan chan<- *CrawlResult, wg *sync.WaitGroup) {
	defer wg.Done()

	shuffled := make([]string, len(urls))
	copy(shuffled, urls)
	rand.Seed(time.Now().UnixNano())
	rand.Shuffle(len(shuffled), func(i, j int) {
		shuffled[i], shuffled[j] = shuffled[j], shuffled[i]
	})

	for _, url := range shuffled {
		result := c.CrawlURL(url)
		resultChan <- result
	}
}

func (c *Crawler) CrawlURL(targetURL string) *CrawlResult {
	finalURL := resolveRedirects(targetURL, c.verbose)
	
	result := &CrawlResult{
		URL:        finalURL,
		HasLogin:   false,
		Detections: []*oauth.DetectionResult{},
		DebugInfo:  &DebugInfo{},
	}

	if len(c.providers) == 0 {
		result.Error = fmt.Errorf("no OAuth providers configured")
		return result
	}

	provider := c.providers[0]
	hasLogin, crawledEndpoints, err := provider.CheckLoginExists(c.client, finalURL, c.verbose)
	if err != nil {
		result.Error = err
		return result
	}

	result.HasLogin = hasLogin
	seenEndpoints := make(map[string]bool)
	result.DebugInfo.CrawledEndpoints = []string{}
	
	for _, ep := range crawledEndpoints {
		if !seenEndpoints[ep] {
			result.DebugInfo.CrawledEndpoints = append(result.DebugInfo.CrawledEndpoints, ep)
			seenEndpoints[ep] = true
		}
	}

	if !hasLogin {
		result.DebugInfo.Reason = "No login functionality detected on main page or common login paths"
		return result
	}

	if hasLogin {
		for _, provider := range c.providers {
			detection, err := provider.Detect(c.client, finalURL, c.verbose)
			if err != nil {
				if c.verbose {
					result.DebugInfo.Reason += fmt.Sprintf("Error detecting %s: %v. ", provider.Name(), err)
				}
				continue
			}
			if detection.Detected {
				result.Detections = append(result.Detections, detection)
				if detection.DebugInfo != nil {
					for _, ep := range detection.DebugInfo.CrawledEndpoints {
						if !seenEndpoints[ep] {
							result.DebugInfo.CrawledEndpoints = append(result.DebugInfo.CrawledEndpoints, ep)
							seenEndpoints[ep] = true
						}
					}
				}
			} else {
				if c.verbose && detection.DebugInfo != nil {
					if detection.DebugInfo.Reason != "" {
						result.DebugInfo.Reason += fmt.Sprintf("%s: %s. ", provider.Name(), detection.DebugInfo.Reason)
					}
					for _, ep := range detection.DebugInfo.CrawledEndpoints {
						if !seenEndpoints[ep] {
							result.DebugInfo.CrawledEndpoints = append(result.DebugInfo.CrawledEndpoints, ep)
							seenEndpoints[ep] = true
						}
					}
				}
			}
		}
		
		if len(result.Detections) == 0 && c.verbose {
			if result.DebugInfo.Reason == "" {
				result.DebugInfo.Reason = "Login functionality found but no OAuth provider patterns detected"
			}
		}
	}

	return result
}

