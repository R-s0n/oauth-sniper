package main

import (
	"flag"
	"fmt"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/evolv/oauth-sniper/internal/crawler"
	"github.com/evolv/oauth-sniper/internal/oauth"
	"github.com/evolv/oauth-sniper/internal/output"
	"github.com/evolv/oauth-sniper/internal/source"
	"github.com/evolv/oauth-sniper/internal/webhook"
)

func main() {
	var (
		urlFile          = flag.String("file", "", "Path to file containing URLs to scan (one per line)")
		singleURL        = flag.String("url", "", "Single URL to scan (for testing)")
		webhookURL       = flag.String("webhook", "", "Webhook URL to notify when OAuth provider is detected")
		verbose          = flag.Bool("v", false, "Enable verbose output")
		stopOnFinding    = flag.Bool("stop-on-finding", false, "Stop scanning when an OAuth provider is detected")
		stopOnConfidence = flag.String("stop-on-confidence", "medium", "Minimum confidence level to stop on (low, medium, high). Default: medium")
		debug            = flag.Bool("debug", false, "Enable debug mode (limits to 10 programs for testing)")
		maxPrograms      = flag.Int("max-programs", 0, "Maximum number of programs to process from HackerOne (0 = all). Default: 0")
		useBrowser       = flag.Bool("use-browser", false, "Use headless browser for SPA detection (slower but more thorough)")
		browserTimeout   = flag.Int("browser-timeout", 15, "Browser timeout in seconds (default: 15)")
	)
	flag.Parse()

	var urls []string

	if *singleURL != "" {
		url := strings.TrimSpace(*singleURL)
		if !strings.HasPrefix(url, "http://") && !strings.HasPrefix(url, "https://") {
			url = "https://" + url
		}
		urls = []string{url}
		if *verbose {
			fmt.Printf("Single URL mode: %s\n", url)
		}
	} else {
		var urlSource source.URLSource

		if *urlFile != "" {
			urlSource = source.NewFileSource(*urlFile)
			if *verbose {
				fmt.Println("Using file source:", *urlFile)
			}
		} else {
			apiKey := os.Getenv("HACKERONE_API_KEY")
			username := os.Getenv("HACKERONE_USERNAME")

			if apiKey == "" || username == "" {
				fmt.Fprintf(os.Stderr, "Error: HACKERONE_API_KEY and HACKERONE_USERNAME environment variables must be set when not using -file or -url flag\n")
				os.Exit(1)
			}

			if *verbose {
				fmt.Println("Using HackerOne API source")
			}

			maxProgs := *maxPrograms
			if *debug && maxProgs == 0 {
				maxProgs = 10
			}
			urlSource = source.NewHackerOneSource(apiKey, username, *verbose, maxProgs)
		}

		if *verbose {
			fmt.Println("Fetching URLs...")
		}

		var err error
		urls, err = urlSource.GetURLs()
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error getting URLs: %v\n", err)
			os.Exit(1)
		}
	}

	if len(urls) == 0 {
		fmt.Println("No URLs to scan")
		os.Exit(0)
	}

	fmt.Printf("Found %d URLs to scan\n", len(urls))

	var b2cDetector oauth.Provider
	if *useBrowser {
		b2cDetector = oauth.NewB2CDetectorWithBrowser(time.Duration(*browserTimeout) * time.Second)
		if *verbose {
			fmt.Printf("Headless browser mode enabled (timeout: %ds)\n", *browserTimeout)
		}
	} else {
		b2cDetector = oauth.NewB2CDetector()
	}

	providers := []oauth.Provider{
		b2cDetector,
	}

	c := crawler.NewCrawler(providers, *verbose)

	var webhookNotifier *webhook.Webhook
	if *webhookURL != "" {
		webhookNotifier = webhook.NewWebhook(*webhookURL)
		fmt.Println("Webhook notifications enabled:", *webhookURL)
	}

	resultChan := make(chan *crawler.CrawlResult, len(urls))
	var wg sync.WaitGroup

	wg.Add(1)
	go c.CrawlURLs(urls, resultChan, &wg)

	go func() {
		wg.Wait()
		close(resultChan)
	}()

	confidenceLevel := strings.ToLower(*stopOnConfidence)
	if confidenceLevel != "low" && confidenceLevel != "medium" && confidenceLevel != "high" {
		fmt.Fprintf(os.Stderr, "Error: --stop-on-confidence must be 'low', 'medium', or 'high'. Got: %s\n", *stopOnConfidence)
		os.Exit(1)
	}

	for result := range resultChan {
		output.WriteResultToStdout(result, *stopOnFinding)

		if webhookNotifier != nil && len(result.Detections) > 0 {
			if err := webhookNotifier.Notify(result); err != nil {
				fmt.Printf("Warning: Failed to send webhook notification: %v\n", err)
			}
		}

		if *stopOnFinding && len(result.Detections) > 0 {
			shouldStop := false
			for _, detection := range result.Detections {
				if meetsConfidenceThreshold(detection.Confidence, confidenceLevel) {
					shouldStop = true
					break
				}
			}
			if shouldStop {
				fmt.Printf("\n*** STOPPING: OAuth provider detected with confidence '%s' or higher (--stop-on-finding flag set) ***\n", confidenceLevel)
				break
			}
		}
	}

	fmt.Printf("\nScan complete.\n")
}

func meetsConfidenceThreshold(confidence, threshold string) bool {
	confidenceLower := strings.ToLower(confidence)
	thresholdLower := strings.ToLower(threshold)

	confidenceLevels := map[string]int{
		"none":   0,
		"low":    1,
		"medium": 2,
		"high":   3,
	}

	confLevel := confidenceLevels[confidenceLower]
	thresholdLevel := confidenceLevels[thresholdLower]

	return confLevel >= thresholdLevel
}

