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
		urlFile       = flag.String("file", "", "Path to file containing URLs to scan (one per line)")
		singleURL     = flag.String("url", "", "Single URL to scan (for testing)")
		webhookURL    = flag.String("webhook", "", "Webhook URL to notify when OAuth provider is detected")
		verbose       = flag.Bool("v", false, "Enable verbose output")
		stopOnFinding = flag.Bool("stop-on-finding", false, "Stop scanning when an OAuth provider is detected")
		debug         = flag.Bool("debug", false, "Enable debug mode (limits to 10 programs for testing)")
		useBrowser    = flag.Bool("use-browser", false, "Use headless browser for SPA detection (slower but more thorough)")
		browserTimeout = flag.Int("browser-timeout", 15, "Browser timeout in seconds (default: 15)")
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

			urlSource = source.NewHackerOneSource(apiKey, username, *verbose, *debug)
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

	for result := range resultChan {
		output.WriteResultToStdout(result, *verbose)

		if webhookNotifier != nil && len(result.Detections) > 0 {
			if err := webhookNotifier.Notify(result); err != nil {
				fmt.Printf("Warning: Failed to send webhook notification: %v\n", err)
			}
		}

		if *stopOnFinding && len(result.Detections) > 0 {
			fmt.Printf("\n*** STOPPING: OAuth provider detected (--stop-on-finding flag set) ***\n")
			break
		}
	}

	fmt.Printf("\nScan complete.\n")
}

