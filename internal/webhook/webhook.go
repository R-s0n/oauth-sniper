package webhook

import (
	"fmt"
	"net/http"
	"net/url"
	"time"

	"github.com/evolv/oauth-sniper/internal/crawler"
)

type Webhook struct {
	url    string
	client *http.Client
}

func NewWebhook(webhookURL string) *Webhook {
	return &Webhook{
		url: webhookURL,
		client: &http.Client{
			Timeout: 10 * time.Second,
		},
	}
}

func (w *Webhook) Notify(result *crawler.CrawlResult) error {
	if len(result.Detections) == 0 {
		return nil
	}

	parsedURL, err := url.Parse(w.url)
	if err != nil {
		return fmt.Errorf("invalid webhook URL: %w", err)
	}

	query := parsedURL.Query()
	query.Set("url", result.URL)
	query.Set("has_login", fmt.Sprintf("%t", result.HasLogin))
	
	for i, detection := range result.Detections {
		query.Set(fmt.Sprintf("provider_%d", i), detection.Provider)
		query.Set(fmt.Sprintf("confidence_%d", i), detection.Confidence)
	}

	parsedURL.RawQuery = query.Encode()

	resp, err := w.client.Get(parsedURL.String())
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("webhook returned status code: %d", resp.StatusCode)
	}

	return nil
}

