package output

import (
	"fmt"
	"os"
	"sync"
	"time"

	"github.com/evolv/oauth-sniper/internal/crawler"
)

type Output struct {
	file     *os.File
	filepath string
	mu       sync.Mutex
}

func NewOutput(filepath string) (*Output, error) {
	dir := filepath
	if lastSlash := len(filepath) - 1; lastSlash >= 0 {
		for i := lastSlash; i >= 0; i-- {
			if filepath[i] == '/' || filepath[i] == '\\' {
				dir = filepath[:i]
				break
			}
		}
	}

	if dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0755); err != nil {
			return nil, fmt.Errorf("failed to create output directory: %w", err)
		}
	}

	file, err := os.OpenFile(filepath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0644)
	if err != nil {
		return nil, fmt.Errorf("failed to create output file: %w", err)
	}

	return &Output{
		file:     file,
		filepath: filepath,
	}, nil
}

func (o *Output) WriteResult(result *crawler.CrawlResult) {
	o.mu.Lock()
	defer o.mu.Unlock()

	timestamp := time.Now().Format("2006-01-02 15:04:05")
	
	fmt.Printf("[%s] %s\n", timestamp, result.URL)
	
	if result.Error != nil {
		errorMsg := fmt.Sprintf("  Error: %v\n", result.Error)
		fmt.Print(errorMsg)
		o.file.WriteString(fmt.Sprintf("[%s] %s - Error: %v\n", timestamp, result.URL, result.Error))
		return
	}

	if !result.HasLogin {
		noLoginMsg := "  No login functionality detected\n"
		fmt.Print(noLoginMsg)
		o.file.WriteString(fmt.Sprintf("[%s] %s - No login functionality detected\n", timestamp, result.URL))
		return
	}

	loginMsg := "  Login functionality detected\n"
	fmt.Print(loginMsg)
	o.file.WriteString(fmt.Sprintf("[%s] %s - Login functionality detected\n", timestamp, result.URL))

	if len(result.Detections) == 0 {
		noOAuthMsg := "  No OAuth provider detected\n"
		fmt.Print(noOAuthMsg)
		o.file.WriteString(fmt.Sprintf("[%s] %s - No OAuth provider detected\n", timestamp, result.URL))
	} else {
		for _, detection := range result.Detections {
			detectionMsg := fmt.Sprintf("  ✓ %s detected (confidence: %s)\n", detection.Provider, detection.Confidence)
			fmt.Print(detectionMsg)
			o.file.WriteString(fmt.Sprintf("[%s] %s - %s detected (confidence: %s)\n", timestamp, result.URL, detection.Provider, detection.Confidence))
			
			for _, evidence := range detection.Evidence {
				evidenceMsg := fmt.Sprintf("    - %s\n", evidence)
				fmt.Print(evidenceMsg)
				o.file.WriteString(fmt.Sprintf("[%s] %s - Evidence: %s\n", timestamp, result.URL, evidence))
			}
		}
	}

	o.file.Sync()
}

func (o *Output) Close() error {
	return o.file.Close()
}

func WriteResultToStdout(result *crawler.CrawlResult, verbose bool) {
	timestamp := time.Now().Format("2006-01-02 15:04:05")
	
	fmt.Printf("[%s] %s\n", timestamp, result.URL)
	
	if result.Error != nil {
		fmt.Printf("  Error: %v\n", result.Error)
		return
	}

	if !result.HasLogin {
		fmt.Printf("  No login functionality detected\n")
		if verbose && result.DebugInfo != nil {
			if len(result.DebugInfo.CrawledEndpoints) > 0 {
				fmt.Printf("  [DEBUG] Crawled endpoints:\n")
				for _, endpoint := range result.DebugInfo.CrawledEndpoints {
					fmt.Printf("    - %s\n", endpoint)
				}
			}
			if result.DebugInfo.Reason != "" {
				fmt.Printf("  [DEBUG] Reason: %s\n", result.DebugInfo.Reason)
			}
		}
		return
	}

	fmt.Printf("  Login functionality detected\n")

	if len(result.Detections) == 0 {
		fmt.Printf("  No OAuth provider detected\n")
		if verbose && result.DebugInfo != nil {
			if len(result.DebugInfo.CrawledEndpoints) > 0 {
				fmt.Printf("  [DEBUG] Crawled endpoints:\n")
				for _, endpoint := range result.DebugInfo.CrawledEndpoints {
					fmt.Printf("    - %s\n", endpoint)
				}
			}
			if result.DebugInfo.Reason != "" {
				fmt.Printf("  [DEBUG] Reason: %s\n", result.DebugInfo.Reason)
			}
		}
	} else {
		fmt.Printf("\n")
		fmt.Printf("═══════════════════════════════════════════════════════════════\n")
		fmt.Printf("                    ⚠️  OAUTH PROVIDER FOUND ⚠️\n")
		fmt.Printf("═══════════════════════════════════════════════════════════════\n")
		fmt.Printf("\n")
		
		for _, detection := range result.Detections {
			fmt.Printf("  🎯 PROVIDER: %s\n", detection.Provider)
			fmt.Printf("  📊 CONFIDENCE: %s\n", detection.Confidence)
			fmt.Printf("  🔗 URL: %s\n", result.URL)
			fmt.Printf("\n")
			fmt.Printf("  📝 EVIDENCE:\n")
			
			for _, evidence := range detection.Evidence {
				fmt.Printf("     • %s\n", evidence)
			}
		}
		
		if verbose && result.DebugInfo != nil && len(result.DebugInfo.CrawledEndpoints) > 0 {
			fmt.Printf("\n")
			fmt.Printf("  [DEBUG] Crawled endpoints:\n")
			for _, endpoint := range result.DebugInfo.CrawledEndpoints {
				fmt.Printf("     - %s\n", endpoint)
			}
		}
		
		fmt.Printf("\n")
		fmt.Printf("═══════════════════════════════════════════════════════════════\n")
		fmt.Printf("\n")
	}
}

