package oauth

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/chromedp/chromedp"
)

type BrowserDetector struct {
	timeout time.Duration
}

func NewBrowserDetector(timeout time.Duration) *BrowserDetector {
	return &BrowserDetector{
		timeout: timeout,
	}
}

type BrowserScanResult struct {
	HTMLContent    string
	NetworkRequests []string
	Redirects      []string
	Errors         []error
}

func (b *BrowserDetector) ScanURL(url string, verbose bool) (*BrowserScanResult, error) {
	result := &BrowserScanResult{
		NetworkRequests: []string{},
		Redirects:       []string{},
		Errors:          []error{},
	}

	opts := append(chromedp.DefaultExecAllocatorOptions[:],
		chromedp.Flag("headless", true),
		chromedp.Flag("disable-gpu", true),
		chromedp.Flag("disable-dev-shm-usage", true),
		chromedp.Flag("no-sandbox", true),
		chromedp.Flag("disable-setuid-sandbox", true),
		chromedp.Flag("disable-web-security", true),
		chromedp.Flag("disable-features", "VizDisplayCompositor"),
		chromedp.UserAgent("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"),
	)

	allocCtx, cancel := chromedp.NewExecAllocator(context.Background(), opts...)
	defer cancel()

	ctx, cancel := chromedp.NewContext(allocCtx, chromedp.WithLogf(func(format string, v ...interface{}) {
		if verbose {
			fmt.Printf("[BROWSER] %s\n", fmt.Sprintf(format, v...))
		}
	}))
	defer cancel()

	ctx, cancel = context.WithTimeout(ctx, b.timeout)
	defer cancel()

	var htmlContent string

	err := chromedp.Run(ctx,
		chromedp.Navigate(url),
		chromedp.WaitVisible("body", chromedp.ByQuery),
		chromedp.Sleep(2*time.Second),
		chromedp.Sleep(3*time.Second),
		chromedp.OuterHTML("html", &htmlContent),
	)

	if err != nil {
		result.Errors = append(result.Errors, err)
		if verbose {
			fmt.Printf("[BROWSER] Error during scan: %v\n", err)
		}
		return result, err
	}

	result.HTMLContent = htmlContent

	if verbose {
		fmt.Printf("[BROWSER] Scanned %s: %d network requests, %d bytes HTML\n", url, len(result.NetworkRequests), len(htmlContent))
	}

	return result, nil
}

func (b *BrowserDetector) FindB2CPatterns(result *BrowserScanResult, sourceURL string) []string {
	evidence := []string{}

	allContent := result.HTMLContent
	for _, req := range result.NetworkRequests {
		allContent += " " + req
	}

	contentLower := strings.ToLower(allContent)

	if strings.Contains(contentLower, "b2clogin.com") {
		evidence = append(evidence, "b2clogin.com found in browser-rendered content or network requests")
	}

	if strings.Contains(contentLower, "b2c_1") || strings.Contains(contentLower, "b2c_1a") {
		evidence = append(evidence, "B2C_1 policy pattern found in browser-rendered content or network requests")
	}

	if strings.Contains(contentLower, "oauth2/v2.0/authorize") && (strings.Contains(contentLower, "b2c_1") || strings.Contains(contentLower, "b2c_1a")) {
		evidence = append(evidence, "Strong B2C indicator: oauth2/v2.0/authorize with B2C_1 policy in browser content")
	}

	for _, req := range result.NetworkRequests {
		reqLower := strings.ToLower(req)
		if strings.Contains(reqLower, "b2clogin.com") {
			evidence = append(evidence, fmt.Sprintf("B2C endpoint in network request: %s", req))
		}
		if strings.Contains(reqLower, "oauth2/v2.0/authorize") && (strings.Contains(reqLower, "b2c_1") || strings.Contains(reqLower, "b2c_1a")) {
			evidence = append(evidence, fmt.Sprintf("B2C OAuth authorize endpoint in network request: %s", req))
		}
		if strings.Contains(reqLower, ".onmicrosoft.com") && strings.Contains(reqLower, "oauth2") {
			evidence = append(evidence, fmt.Sprintf("B2C onmicrosoft.com OAuth endpoint in network request: %s", req))
		}
	}

	detector := NewB2CDetector()
	htmlEvidence := detector.scanContent(result.HTMLContent, sourceURL)
	evidence = append(evidence, htmlEvidence...)

	return evidence
}

