package hackerone

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"
)

type Client struct {
	apiKey     string
	username   string
	token      string
	baseURL    string
	httpClient *http.Client
	verbose    bool
}

type Program struct {
	ID         string `json:"id"`
	Attributes struct {
		Name   string `json:"name"`
		Handle string `json:"handle"`
	} `json:"attributes"`
}

type Scope struct {
	ID         string `json:"id"`
	Attributes struct {
		AssetType              string `json:"asset_type"`
		AssetIdentifier        string `json:"asset_identifier"`
		EligibleForSubmission  bool   `json:"eligible_for_submission"`
	} `json:"attributes"`
}

type ProgramsResponse struct {
	Data []Program `json:"data"`
}

type ScopesResponse struct {
	Data []Scope `json:"data"`
}

type ProgramWithScopes struct {
	Program Program `json:"program"`
	Scopes  []Scope `json:"scopes"`
}

type HackerOneData struct {
	Programs []ProgramWithScopes `json:"programs"`
}

func NewClient(apiKey, username string, verbose bool) *Client {
	return &Client{
		username: username,
		token:    apiKey,
		baseURL:  "https://api.hackerone.com/v1",
		httpClient: &http.Client{
			Timeout: 30 * time.Second,
		},
		verbose: verbose,
	}
}

func (c *Client) GetPublicPrograms() ([]Program, error) {
	if c.verbose {
		fmt.Println("[HackerOne] Fetching programs...")
	}

	allPrograms := []Program{}
	page := 1
	pageSize := 100

	for {
		url := fmt.Sprintf("%s/hackers/programs", c.baseURL)
		req, err := http.NewRequest("GET", url, nil)
		if err != nil {
			return nil, err
		}

		req.SetBasicAuth(c.username, c.token)
		req.Header.Set("Accept", "application/json")

		q := req.URL.Query()
		q.Set("page[number]", fmt.Sprintf("%d", page))
		q.Set("page[size]", fmt.Sprintf("%d", pageSize))
		req.URL.RawQuery = q.Encode()

		if c.verbose {
			fmt.Printf("[HackerOne] Fetching page %d...\n", page)
		}

		resp, err := c.httpClient.Do(req)
		if err != nil {
			if c.verbose {
				fmt.Printf("[HackerOne] Error making request: %v\n", err)
			}
			return nil, err
		}

		bodyBytes, _ := io.ReadAll(resp.Body)
		resp.Body.Close()

		if resp.StatusCode != http.StatusOK {
			bodyText := string(bodyBytes)
			if len(bodyText) > 500 {
				bodyText = bodyText[:500]
			}
			if c.verbose {
				fmt.Printf("[HackerOne] API error: %d\n", resp.StatusCode)
				fmt.Printf("[HackerOne] Response: %s\n", bodyText)
			}
			if page == 1 {
				return nil, fmt.Errorf("API error: %d - %s. Make sure your API key format is: identifier:token", resp.StatusCode, bodyText)
			}
			break
		}

		var programsResp ProgramsResponse
		if err := json.Unmarshal(bodyBytes, &programsResp); err != nil {
			if c.verbose {
				fmt.Printf("[HackerOne] Error parsing JSON: %v\n", err)
			}
			if page == 1 {
				return nil, err
			}
			break
		}

		if len(programsResp.Data) == 0 {
			if c.verbose {
				fmt.Printf("[HackerOne] No more programs on page %d\n", page)
			}
			break
		}

		if c.verbose {
			fmt.Printf("[HackerOne] Found %d programs on page %d\n", len(programsResp.Data), page)
		}

		allPrograms = append(allPrograms, programsResp.Data...)

		if len(programsResp.Data) < pageSize {
			break
		}

		page++
		time.Sleep(2 * time.Second)
	}

	if c.verbose {
		fmt.Printf("[HackerOne] Total programs found: %d\n", len(allPrograms))
	}

	return allPrograms, nil
}

func (c *Client) GetProgramScopes(handle string) ([]Scope, error) {
	url := fmt.Sprintf("%s/hackers/programs/%s/structured_scopes", c.baseURL, handle)
	req, err := http.NewRequest("GET", url, nil)
	if err != nil {
		return nil, err
	}

	req.SetBasicAuth(c.username, c.token)
	req.Header.Set("Accept", "application/json")

	q := req.URL.Query()
	q.Set("page[size]", "100")
	req.URL.RawQuery = q.Encode()

	if c.verbose {
		fmt.Printf("[HackerOne] Fetching scopes for program: %s\n", handle)
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		if c.verbose {
			fmt.Printf("[HackerOne] Error fetching scopes for %s: %v\n", handle, err)
		}
		return nil, err
	}
	defer resp.Body.Close()

	bodyBytes, _ := io.ReadAll(resp.Body)

	if resp.StatusCode != http.StatusOK {
		bodyText := string(bodyBytes)
		if len(bodyText) > 500 {
			bodyText = bodyText[:500]
		}
		if c.verbose {
			fmt.Printf("[HackerOne] Error fetching scopes for %s: %d - %s\n", handle, resp.StatusCode, bodyText)
		}
		return nil, fmt.Errorf("API error: %d - %s", resp.StatusCode, bodyText)
	}

	var scopesResponse struct {
		Data []Scope `json:"data"`
	}

	allScopes := []Scope{}
	page := 1
	pageSize := 100

	for {
		url := fmt.Sprintf("%s/hackers/programs/%s/structured_scopes", c.baseURL, handle)
		req, err := http.NewRequest("GET", url, nil)
		if err != nil {
			return nil, err
		}

		req.SetBasicAuth(c.username, c.token)
		req.Header.Set("Accept", "application/json")

		q := req.URL.Query()
		q.Set("page[number]", fmt.Sprintf("%d", page))
		q.Set("page[size]", fmt.Sprintf("%d", pageSize))
		req.URL.RawQuery = q.Encode()

		if c.verbose && page == 1 {
			fmt.Printf("[HackerOne] Fetching scopes for program: %s\n", handle)
		}

		resp, err := c.httpClient.Do(req)
		if err != nil {
			if c.verbose {
				fmt.Printf("[HackerOne] Error fetching scopes for %s: %v\n", handle, err)
			}
			if page == 1 {
				return nil, err
			}
			break
		}

		bodyBytes, _ := io.ReadAll(resp.Body)
		resp.Body.Close()

		if resp.StatusCode != http.StatusOK {
			bodyText := string(bodyBytes)
			if len(bodyText) > 500 {
				bodyText = bodyText[:500]
			}
			if c.verbose {
				fmt.Printf("[HackerOne] Error fetching scopes for %s: %d - %s\n", handle, resp.StatusCode, bodyText)
			}
			if page == 1 {
				return nil, fmt.Errorf("API error: %d - %s", resp.StatusCode, bodyText)
			}
			break
		}

		if err := json.Unmarshal(bodyBytes, &scopesResponse); err != nil {
			if c.verbose {
				fmt.Printf("[HackerOne] Error parsing scopes for %s: %v\n", handle, err)
				fmt.Printf("[HackerOne] Response body (first 500 chars): %s\n", string(bodyBytes[:min(500, len(bodyBytes))]))
			}
			if page == 1 {
				return nil, err
			}
			break
		}

		if len(scopesResponse.Data) == 0 {
			break
		}

		allScopes = append(allScopes, scopesResponse.Data...)

		if len(scopesResponse.Data) < pageSize {
			break
		}

		page++
		time.Sleep(1 * time.Second)
	}

	scopes := allScopes

	if c.verbose {
		fmt.Printf("[HackerOne] Found %d total scopes for %s\n", len(scopes), handle)
	}

	filteredScopes := []Scope{}
	for _, scope := range scopes {
		if !scope.Attributes.EligibleForSubmission {
			if c.verbose {
				fmt.Printf("[HackerOne] Skipping scope %s (not eligible for submission)\n", scope.Attributes.AssetIdentifier)
			}
			continue
		}
		filteredScopes = append(filteredScopes, scope)
	}

	if c.verbose {
		fmt.Printf("[HackerOne] Found %d eligible scopes for %s\n", len(filteredScopes), handle)
	}

	time.Sleep(1 * time.Second)

	return filteredScopes, nil
}

func (c *Client) GetAllProgramScopes(handle string) ([]Scope, error) {
	var scopesResponse struct {
		Data []Scope `json:"data"`
	}

	allScopes := []Scope{}
	page := 1
	pageSize := 100

	for {
		url := fmt.Sprintf("%s/hackers/programs/%s/structured_scopes", c.baseURL, handle)
		req, err := http.NewRequest("GET", url, nil)
		if err != nil {
			return nil, err
		}

		req.SetBasicAuth(c.username, c.token)
		req.Header.Set("Accept", "application/json")

		q := req.URL.Query()
		q.Set("page[number]", fmt.Sprintf("%d", page))
		q.Set("page[size]", fmt.Sprintf("%d", pageSize))
		req.URL.RawQuery = q.Encode()

		if c.verbose && page == 1 {
			fmt.Printf("[HackerOne] Fetching all scopes for program: %s\n", handle)
		}

		resp, err := c.httpClient.Do(req)
		if err != nil {
			if c.verbose {
				fmt.Printf("[HackerOne] Error fetching scopes for %s: %v\n", handle, err)
			}
			if page == 1 {
				return nil, err
			}
			break
		}

		bodyBytes, _ := io.ReadAll(resp.Body)
		resp.Body.Close()

		if resp.StatusCode != http.StatusOK {
			bodyText := string(bodyBytes)
			if len(bodyText) > 500 {
				bodyText = bodyText[:500]
			}
			if c.verbose {
				fmt.Printf("[HackerOne] Error fetching scopes for %s: %d - %s\n", handle, resp.StatusCode, bodyText)
			}
			if page == 1 {
				return nil, fmt.Errorf("API error: %d - %s", resp.StatusCode, bodyText)
			}
			break
		}

		if err := json.Unmarshal(bodyBytes, &scopesResponse); err != nil {
			if c.verbose {
				fmt.Printf("[HackerOne] Error parsing scopes for %s: %v\n", handle, err)
				fmt.Printf("[HackerOne] Response body (first 500 chars): %s\n", string(bodyBytes[:min(500, len(bodyBytes))]))
			}
			if page == 1 {
				return nil, err
			}
			break
		}

		if len(scopesResponse.Data) == 0 {
			break
		}

		allScopes = append(allScopes, scopesResponse.Data...)

		if len(scopesResponse.Data) < pageSize {
			break
		}

		page++
		time.Sleep(1 * time.Second)
	}

	if c.verbose {
		fmt.Printf("[HackerOne] Found %d total scopes (all) for %s\n", len(allScopes), handle)
	}

	time.Sleep(1 * time.Second)

	return allScopes, nil
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}

func (c *Client) GetAllScopeTargets(maxPrograms int) ([]string, error) {
	programs, err := c.GetPublicPrograms()
	if err != nil {
		return nil, err
	}

	if maxPrograms > 0 && len(programs) > maxPrograms {
		if c.verbose {
			fmt.Printf("[HackerOne] Limiting to first %d programs (total: %d)\n", maxPrograms, len(programs))
		}
		programs = programs[:maxPrograms]
	}

	if c.verbose {
		fmt.Printf("[HackerOne] Processing %d programs to extract scope targets...\n", len(programs))
	}

	urls := []string{}
	seen := make(map[string]bool)
	programsWithScopes := []ProgramWithScopes{}

	for i, program := range programs {
		if c.verbose {
			fmt.Printf("[HackerOne] Processing program %d/%d: %s (%s)\n", i+1, len(programs), program.Attributes.Name, program.Attributes.Handle)
		}

		if program.Attributes.Handle == "" {
			if c.verbose {
				fmt.Printf("[HackerOne] Skipping program %s: no handle\n", program.Attributes.Name)
			}
			continue
		}

		allScopes, err := c.GetAllProgramScopes(program.Attributes.Handle)
		if err != nil {
			if c.verbose {
				fmt.Printf("[HackerOne] Warning: Failed to get scopes for %s: %v\n", program.Attributes.Handle, err)
			}
			programsWithScopes = append(programsWithScopes, ProgramWithScopes{
				Program: program,
				Scopes:  []Scope{},
			})
			continue
		}

		programsWithScopes = append(programsWithScopes, ProgramWithScopes{
			Program: program,
			Scopes:  allScopes,
		})

		filteredScopes := []Scope{}
		for _, scope := range allScopes {
			if scope.Attributes.EligibleForSubmission {
				filteredScopes = append(filteredScopes, scope)
			}
		}

		for _, scope := range filteredScopes {
			assetType := scope.Attributes.AssetType
			assetIdentifier := strings.TrimSpace(scope.Attributes.AssetIdentifier)

			if assetType == "URL" {
				if assetIdentifier != "" && !seen[assetIdentifier] {
					if !strings.HasPrefix(assetIdentifier, "http://") && !strings.HasPrefix(assetIdentifier, "https://") {
						assetIdentifier = "https://" + assetIdentifier
					}
					urls = append(urls, assetIdentifier)
					seen[assetIdentifier] = true
					if c.verbose {
						fmt.Printf("[HackerOne] Added URL scope: %s\n", assetIdentifier)
					}
				}
			} else if assetType == "WILDCARD" {
				if assetIdentifier != "" && !seen[assetIdentifier] {
					cleanDomain := strings.TrimPrefix(assetIdentifier, "*.")
					if cleanDomain != "" {
						var url string
						if strings.HasPrefix(cleanDomain, "http://") || strings.HasPrefix(cleanDomain, "https://") {
							url = cleanDomain
						} else {
							url = "https://" + cleanDomain
						}
						urls = append(urls, url)
						seen[assetIdentifier] = true
						if c.verbose {
							fmt.Printf("[HackerOne] Added WILDCARD scope: %s -> %s\n", assetIdentifier, url)
						}
					}
				}
			}
		}
	}

	data := HackerOneData{
		Programs: programsWithScopes,
	}

	jsonData, err := json.MarshalIndent(data, "", "  ")
	if err != nil {
		if c.verbose {
			fmt.Printf("[HackerOne] Warning: Failed to marshal data to JSON: %v\n", err)
		}
	} else {
		err = os.WriteFile("h1-data.json", jsonData, 0644)
		if err != nil {
			if c.verbose {
				fmt.Printf("[HackerOne] Warning: Failed to write h1-data.json: %v\n", err)
			}
		} else {
			if c.verbose {
				fmt.Printf("[HackerOne] Saved data to h1-data.json (%d programs)\n", len(programsWithScopes))
			}
		}
	}

	if c.verbose {
		fmt.Printf("[HackerOne] Total unique URLs extracted: %d\n", len(urls))
	}

	return urls, nil
}

func convertWildcardToURL(wildcard string) string {
	wildcard = strings.TrimSpace(wildcard)
	if wildcard == "" {
		return ""
	}

	wildcard = strings.TrimPrefix(wildcard, "*.")
	if wildcard == "" {
		return ""
	}

	if !strings.HasPrefix(wildcard, "http://") && !strings.HasPrefix(wildcard, "https://") {
		return "https://" + wildcard
	}

	return wildcard
}


