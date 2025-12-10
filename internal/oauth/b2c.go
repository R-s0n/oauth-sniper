package oauth

import (
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
)

type B2CDetector struct {
	useBrowser bool
	browserTimeout time.Duration
}

func NewB2CDetector() *B2CDetector {
	return &B2CDetector{
		useBrowser: false,
		browserTimeout: 15 * time.Second,
	}
}

func NewB2CDetectorWithBrowser(timeout time.Duration) *B2CDetector {
	return &B2CDetector{
		useBrowser: true,
		browserTimeout: timeout,
	}
}

func (d *B2CDetector) Name() string {
	return "Azure AD B2C"
}

func (d *B2CDetector) CheckLoginExists(client *http.Client, targetURL string, verbose bool) (bool, []string, error) {
	crawledEndpoints := []string{targetURL}
	resp, err := client.Get(targetURL)
	if err != nil {
		return false, crawledEndpoints, err
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return false, crawledEndpoints, err
	}

	htmlContent := strings.ToLower(string(body))
	loginKeywords := []string{
		"login", "sign in", "signin", "log in", "account", "authenticate",
		"auth", "sign up", "register", "create account",
	}

	for _, keyword := range loginKeywords {
		if strings.Contains(htmlContent, keyword) {
			return true, crawledEndpoints, nil
		}
	}

	doc, err := parseHTML(string(body))
	if err == nil {
		isSPA := doc.isSPA()
		if isSPA {
			scripts := doc.findScripts()
			for _, script := range scripts {
				if !strings.HasPrefix(script, "EXTERNAL:") {
					scriptLower := strings.ToLower(script)
					for _, keyword := range loginKeywords {
						if strings.Contains(scriptLower, keyword) {
							return true, crawledEndpoints, nil
						}
					}
				}
			}
		}
		
		links := doc.findLinks()
		for _, link := range links {
			linkLower := strings.ToLower(link)
			for _, keyword := range loginKeywords {
				if strings.Contains(linkLower, keyword) {
					return true, crawledEndpoints, nil
				}
			}
		}

		buttons := doc.findButtons()
		for _, button := range buttons {
			buttonLower := strings.ToLower(button)
			for _, keyword := range loginKeywords {
				if strings.Contains(buttonLower, keyword) {
					return true, crawledEndpoints, nil
				}
			}
		}
		
		handlers := doc.findJavaScriptHandlers()
		for _, handler := range handlers {
			handlerLower := strings.ToLower(handler)
			for _, keyword := range loginKeywords {
				if strings.Contains(handlerLower, keyword) {
					return true, crawledEndpoints, nil
				}
			}
		}
	}

	baseURL, err := url.Parse(targetURL)
	if err == nil {
		commonPaths := []string{"/login", "/signin", "/account/login", "/account/signin", "/auth/login"}
		for _, path := range commonPaths {
			testURL := baseURL.Scheme + "://" + baseURL.Host + path
			testResp, err := client.Get(testURL)
			if err == nil {
				testResp.Body.Close()
				if testResp.StatusCode < 500 {
					crawledEndpoints = append(crawledEndpoints, testURL)
					return true, crawledEndpoints, nil
				}
			}
		}
	}

	return false, crawledEndpoints, nil
}

func (d *B2CDetector) Detect(client *http.Client, targetURL string, verbose bool) (*DetectionResult, error) {
	result := &DetectionResult{
		Provider:   d.Name(),
		Detected:   false,
		Evidence:   []string{},
		Confidence: "none",
		DebugInfo:  &DebugInfo{},
	}
	result.DebugInfo.CrawledEndpoints = []string{targetURL}

	resp, err := client.Get(targetURL)
	if err != nil {
		return result, err
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return result, err
	}

	htmlContent := string(body)
	
	doc, err := parseHTML(htmlContent)
	if err == nil {
		isSPA := doc.isSPA()
		if verbose && isSPA {
			fmt.Printf("[B2C DEBUG] Detected SPA (React/Angular/Vue)\n")
		}
		
		scripts := doc.findScripts()
		if verbose {
			if isSPA {
				fmt.Printf("[B2C DEBUG] Found %d script tags (inline + external) - scanning all JavaScript for SPA\n", len(scripts))
			} else {
				fmt.Printf("[B2C DEBUG] Found %d script tags (inline + external) - scanning all JavaScript\n", len(scripts))
			}
		}
		
		externalCount := 0
		maxExternalScripts := 10
		
		for _, script := range scripts {
			if strings.HasPrefix(script, "EXTERNAL:") {
				if externalCount >= maxExternalScripts {
					if verbose {
						fmt.Printf("[B2C DEBUG] Limiting external JS file scanning to %d files\n", maxExternalScripts)
					}
					break
				}
				externalCount++
				scriptURL := strings.TrimPrefix(script, "EXTERNAL:")
				base, err := url.Parse(targetURL)
				if err == nil {
					absoluteURL, err := base.Parse(scriptURL)
					if err == nil {
						result.DebugInfo.CrawledEndpoints = append(result.DebugInfo.CrawledEndpoints, absoluteURL.String())
						jsEvidence := d.scanJavaScriptFile(client, absoluteURL.String(), verbose)
						if len(jsEvidence) > 0 {
							result.Evidence = append(result.Evidence, jsEvidence...)
						}
					}
				}
			} else {
				jsEvidence := d.scanJavaScriptContent(script, targetURL)
				if len(jsEvidence) > 0 {
					result.Evidence = append(result.Evidence, jsEvidence...)
				}
			}
		}
	}

	evidence := d.scanContent(htmlContent, targetURL)
	if len(evidence) > 0 {
		result.Evidence = append(result.Evidence, evidence...)
	}

	loginLinks, err := d.findLoginLinks(htmlContent, targetURL)
	if err == nil {
		for _, loginLink := range loginLinks {
			result.DebugInfo.CrawledEndpoints = append(result.DebugInfo.CrawledEndpoints, loginLink)
			redirectEvidence := d.checkRedirect(client, loginLink, verbose)
			if len(redirectEvidence) > 0 {
				result.Evidence = append(result.Evidence, redirectEvidence...)
			}
		}
	}

	// Calculate confidence and only set Detected if we have sufficient evidence
	if len(result.Evidence) > 0 {
		result.Confidence = d.calculateConfidence(result.Evidence)
		// Only mark as detected if confidence is not "none"
		// This requires multiple objective indicators
		if result.Confidence != "none" {
			result.Detected = true
		}
		return result, nil
	}

	if d.useBrowser {
		if verbose {
			fmt.Printf("[B2C DEBUG] No patterns found in static analysis, trying headless browser...\n")
		}
		
		browserDetector := NewBrowserDetector(d.browserTimeout)
		browserResult, err := browserDetector.ScanURL(targetURL, verbose)
		if err == nil {
			browserEvidence := browserDetector.FindB2CPatterns(browserResult, targetURL)
			if len(browserEvidence) > 0 {
				result.Evidence = append(result.Evidence, browserEvidence...)
				result.Confidence = d.calculateConfidence(result.Evidence)
				// Only mark as detected if confidence is not "none"
				if result.Confidence != "none" {
					result.Detected = true
				}
				if verbose {
					if result.Detected {
						fmt.Printf("[B2C DEBUG] ✓ Found B2C patterns using headless browser\n")
					} else {
						fmt.Printf("[B2C DEBUG] Found patterns but insufficient evidence for detection\n")
					}
				}
				return result, nil
			}
		} else if verbose {
			fmt.Printf("[B2C DEBUG] Browser scan error: %v\n", err)
		}
	}

	if verbose {
		result.DebugInfo.Reason = "No B2C patterns found in page content, scripts, login redirects"
		if d.useBrowser {
			result.DebugInfo.Reason += ", or browser-rendered content"
		}
	}

	return result, nil
}

func (d *B2CDetector) scanContent(htmlContent, sourceURL string) []string {
	evidence := []string{}

	patterns := []struct {
		pattern string
		desc    string
	}{
		// Core B2C domains
		{`b2clogin\.com`, "b2clogin.com domain found"},
		{`\.b2clogin\.com`, "B2C subdomain found"},
		{`login\.microsoftonline\.com.*onmicrosoft\.com`, "login.microsoftonline.com with onmicrosoft.com"},
		{`\.onmicrosoft\.com.*oauth2`, "onmicrosoft.com with oauth2 endpoint"},
		{`\.onmicrosoft\.com.*B2C`, "onmicrosoft.com with B2C reference"},
		
		// Policy patterns
		{`B2C_1[A-Za-z0-9_-]+`, "B2C policy name found"},
		{`/tfp/`, "Trust Framework Policy endpoint found"},
		{`SignUpSignIn`, "B2C SignUpSignIn policy found"},
		{`PasswordReset`, "B2C PasswordReset policy found"},
		{`ProfileEdit`, "B2C ProfileEdit policy found"},
		
		// OAuth endpoints
		{`oauth2/v2\.0/authorize`, "OAuth2 v2.0 authorize endpoint found"},
		{`oauth2/v2\.0/token`, "OAuth2 v2.0 token endpoint found"},
		{`\.well-known/openid-configuration`, "OpenID configuration endpoint found"},
		
		// MSAL library patterns (only specific ones, not generic "msal")
		{`@azure/msal`, "Azure MSAL package found"},
		{`msal-browser`, "MSAL browser package found"},
		{`msal-react`, "MSAL React package found"},
		{`msal-angular`, "MSAL Angular package found"},
		{`msalConfig`, "MSAL configuration object found"},
		{`msalInstance`, "MSAL instance found"},
		{`PublicClientApplication`, "MSAL PublicClientApplication found"},
		{`UserAgentApplication`, "MSAL UserAgentApplication found"},
		
		// Configuration patterns (only when combined with B2C indicators)
		{`authority.*b2clogin`, "Authority with b2clogin found"},
		{`authority.*onmicrosoft`, "Authority with onmicrosoft found"},
		{`signUpSignInPolicyId`, "SignUpSignIn policy ID found"},
		{`resetPasswordPolicyId`, "Reset password policy ID found"},
		{`editProfilePolicyId`, "Edit profile policy ID found"},
		
		// B2C identifiers
		{`USE_AZURE_AD_B2C`, "Azure AD B2C usage flag found"},
		{`use_azure_ad_b2c`, "Azure AD B2C usage flag (lowercase) found"},
		{`azureAdB2C`, "Azure AD B2C identifier (camelCase) found"},
		{`azure_ad_b2c`, "Azure AD B2C identifier (snake_case) found"},
		{`azureB2C`, "Azure B2C identifier found"},
		{`b2cTenant`, "B2C tenant identifier found"},
		{`b2c_tenant`, "B2C tenant identifier (snake_case) found"},
		{`azure-ad-b2c`, "Azure AD B2C identifier (kebab-case) found"},
		{`ADB2C`, "Azure AD B2C abbreviation found"},
		{`AADB2C`, "Azure AD B2C abbreviation found"},
	}

	for _, p := range patterns {
		matched, _ := regexp.MatchString(p.pattern, htmlContent)
		if matched {
			evidence = append(evidence, fmt.Sprintf("%s in %s", p.desc, sourceURL))
		}
	}

	// Strong indicators
	if strings.Contains(htmlContent, "b2clogin.com") {
		evidence = append(evidence, "Strong B2C indicator: b2clogin.com domain found")
	}

	if strings.Contains(htmlContent, "B2C_1") || strings.Contains(htmlContent, "B2C_1A") {
		evidence = append(evidence, "Strong B2C indicator: B2C policy identifier found")
	}

	if strings.Contains(htmlContent, ".onmicrosoft.com") && strings.Contains(htmlContent, "oauth2") {
		evidence = append(evidence, "Strong B2C indicator: onmicrosoft.com with OAuth found")
	}

	if strings.Contains(htmlContent, "oauth2/v2.0/authorize") && strings.Contains(htmlContent, "onmicrosoft") {
		evidence = append(evidence, "Strong B2C indicator: OAuth v2.0 authorize with onmicrosoft found")
	}

	if strings.Contains(htmlContent, "USE_AZURE_AD_B2C") || strings.Contains(htmlContent, "use_azure_ad_b2c") || strings.Contains(htmlContent, "azureAdB2C") {
		evidence = append(evidence, "Strong B2C indicator: Azure AD B2C usage flag/identifier found")
	}

	if strings.Contains(htmlContent, "/tfp/") {
		evidence = append(evidence, "Strong B2C indicator: Trust Framework Policy endpoint found")
	}

	if (strings.Contains(htmlContent, "msal") || strings.Contains(htmlContent, "MSAL")) && 
	   (strings.Contains(htmlContent, "b2c") || strings.Contains(htmlContent, "B2C") || strings.Contains(htmlContent, "onmicrosoft")) {
		evidence = append(evidence, "Strong B2C indicator: MSAL with B2C references found")
	}

	return evidence
}

func (d *B2CDetector) findLoginLinks(htmlContent, baseURL string) ([]string, error) {
	seen := make(map[string]bool)
	links := []string{}

	doc, err := parseHTML(htmlContent)
	if err != nil {
		return links, err
	}

	base, err := url.Parse(baseURL)
	if err != nil {
		return links, err
	}

	allLinks := doc.findLinks()
	loginKeywords := []string{"login", "signin", "sign-in", "account", "auth", "authenticate"}

	for _, link := range allLinks {
		linkLower := strings.ToLower(link)
		for _, keyword := range loginKeywords {
			if strings.Contains(linkLower, keyword) {
				absoluteURL, err := base.Parse(link)
				if err == nil && !seen[absoluteURL.String()] {
					links = append(links, absoluteURL.String())
					seen[absoluteURL.String()] = true
					break
				}
			}
		}
	}

	hasLoginButton := false
	buttons := doc.findButtons()
	for _, button := range buttons {
		buttonLower := strings.ToLower(button)
		for _, keyword := range loginKeywords {
			if strings.Contains(buttonLower, keyword) {
				hasLoginButton = true
				break
			}
		}
		if hasLoginButton {
			break
		}
	}

	if hasLoginButton && len(links) == 0 {
		commonPaths := []string{"/login", "/signin", "/account/login", "/account/signin", "/auth/login"}
		for _, path := range commonPaths {
			testURL := base.Scheme + "://" + base.Host + path
			if !seen[testURL] {
				links = append(links, testURL)
				seen[testURL] = true
			}
		}
	}

	return links, nil
}

func (d *B2CDetector) checkRedirect(client *http.Client, loginURL string, verbose bool) []string {
	evidence := []string{}

	resp, err := client.Get(loginURL)
	if err != nil {
		if verbose {
			fmt.Printf("[B2C DEBUG] Error checking %s: %v\n", loginURL, err)
		}
		return evidence
	}
	defer resp.Body.Close()

	if verbose {
		fmt.Printf("[B2C DEBUG] Checking %s - Status: %d\n", loginURL, resp.StatusCode)
	}

	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		location := resp.Header.Get("Location")
		if verbose {
			fmt.Printf("[B2C DEBUG] Redirect detected: %s -> %s\n", loginURL, location)
		}
		if location != "" {
			if d.isB2CRedirect(location) {
				evidence = append(evidence, fmt.Sprintf("Redirect to B2C endpoint detected: %s", location))
				if verbose {
					fmt.Printf("[B2C DEBUG] ✓ B2C redirect pattern matched!\n")
				}
			} else if verbose {
				fmt.Printf("[B2C DEBUG] ✗ Not a B2C redirect pattern\n")
			}
		}
	}

	if resp.StatusCode == 200 {
		body, err := io.ReadAll(resp.Body)
		if err == nil {
			bodyEvidence := d.scanContent(string(body), loginURL)
			if len(bodyEvidence) > 0 {
				evidence = append(evidence, bodyEvidence...)
				if verbose {
					fmt.Printf("[B2C DEBUG] ✓ B2C patterns found in page content\n")
				}
			}
		}
	}

	return evidence
}

func (d *B2CDetector) isB2CRedirect(redirectURL string) bool {
	redirectLower := strings.ToLower(redirectURL)

	// B2C login domains
	if strings.Contains(redirectLower, "b2clogin.com") {
		return true
	}

	// Microsoft online with B2C indicators
	if strings.Contains(redirectLower, "login.microsoftonline.com") {
		if strings.Contains(redirectLower, "onmicrosoft.com") ||
			strings.Contains(redirectLower, "b2c_1") ||
			strings.Contains(redirectLower, "/tfp/") {
			return true
		}
	}

	// onmicrosoft.com with OAuth or B2C policy
	if strings.Contains(redirectLower, ".onmicrosoft.com") &&
		(strings.Contains(redirectLower, "oauth2") || 
		 strings.Contains(redirectLower, "b2c_1") ||
		 strings.Contains(redirectLower, "/tfp/")) {
		return true
	}

	// OAuth v2.0 endpoints with B2C policy
	if strings.Contains(redirectLower, "oauth2/v2.0/") &&
		(strings.Contains(redirectLower, "b2c_1") ||
		 strings.Contains(redirectLower, "b2c_1a") ||
		 strings.Contains(redirectLower, "onmicrosoft")) {
		return true
	}

	// B2C policy in path
	if strings.Contains(redirectLower, "/b2c_1") || 
	   strings.Contains(redirectLower, "/b2c_1a") {
		return true
	}

	// Trust Framework Policy
	if strings.Contains(redirectLower, "/tfp/") {
		return true
	}

	// B2C policy with OAuth
	if strings.Contains(redirectLower, "b2c_1") && strings.Contains(redirectLower, "oauth2") {
		return true
	}

	// SignUpSignIn policy
	if strings.Contains(redirectLower, "signupsignin") ||
	   strings.Contains(redirectLower, "passwordreset") ||
	   strings.Contains(redirectLower, "profileedit") {
		return true
	}

	return false
}

func (d *B2CDetector) scanJavaScriptContent(jsContent, sourceURL string) []string {
	evidence := []string{}
	
	patterns := []struct {
		pattern string
		desc    string
	}{
		// Core B2C domains
		{`b2clogin\.com`, "b2clogin.com domain in JavaScript"},
		{`\.b2clogin\.com`, "B2C subdomain in JavaScript"},
		{`login\.microsoftonline\.com`, "login.microsoftonline.com in JavaScript"},
		{`\.onmicrosoft\.com`, "onmicrosoft.com domain in JavaScript"},
		
		// Policy patterns
		{`B2C_1[A-Za-z0-9_-]+`, "B2C policy name in JavaScript"},
		{`/tfp/`, "Trust Framework Policy endpoint in JavaScript"},
		{`SignUpSignIn`, "SignUpSignIn policy in JavaScript"},
		{`PasswordReset`, "PasswordReset policy in JavaScript"},
		{`ProfileEdit`, "ProfileEdit policy in JavaScript"},
		{`signInFlow`, "Sign-in flow reference in JavaScript"},
		{`signUpFlow`, "Sign-up flow reference in JavaScript"},
		
		// OAuth endpoints
		{`oauth2/v2\.0/authorize`, "OAuth2 v2.0 authorize in JavaScript"},
		{`oauth2/v2\.0/token`, "OAuth2 v2.0 token in JavaScript"},
		{`\.well-known/openid-configuration`, "OpenID configuration in JavaScript"},
		
		// MSAL patterns (only specific ones, not generic "msal")
		{`@azure/msal`, "Azure MSAL package in JavaScript"},
		{`msal-browser`, "MSAL browser package in JavaScript"},
		{`msal-react`, "MSAL React package in JavaScript"},
		{`msal-angular`, "MSAL Angular package in JavaScript"},
		{`PublicClientApplication`, "PublicClientApplication in JavaScript"},
		{`UserAgentApplication`, "UserAgentApplication in JavaScript"},
		{`msalConfig`, "msalConfig in JavaScript"},
		{`msalInstance`, "msalInstance in JavaScript"},
		{`acquireToken`, "MSAL acquireToken in JavaScript"},
		{`loginPopup`, "MSAL loginPopup in JavaScript"},
		{`loginRedirect`, "MSAL loginRedirect in JavaScript"},
		
		// Configuration patterns (only when combined with B2C indicators)
		{`signUpSignInPolicyId`, "SignUpSignIn policy ID in JavaScript"},
		{`resetPasswordPolicyId`, "Reset password policy ID in JavaScript"},
		{`editProfilePolicyId`, "Edit profile policy ID in JavaScript"},
		
		// B2C identifiers
		{`USE_AZURE_AD_B2C`, "USE_AZURE_AD_B2C flag in JavaScript"},
		{`use_azure_ad_b2c`, "use_azure_ad_b2c flag in JavaScript"},
		{`azureAdB2C`, "azureAdB2C identifier in JavaScript"},
		{`azure_ad_b2c`, "azure_ad_b2c identifier in JavaScript"},
		{`azureB2C`, "azureB2C identifier in JavaScript"},
		{`AzureB2C`, "AzureB2C identifier in JavaScript"},
		{`b2cTenant`, "b2cTenant identifier in JavaScript"},
		{`b2c_tenant`, "b2c_tenant identifier in JavaScript"},
		{`B2CTenant`, "B2CTenant identifier in JavaScript"},
		{`azure-ad-b2c`, "azure-ad-b2c identifier in JavaScript"},
		{`ADB2C`, "ADB2C abbreviation in JavaScript"},
		{`AADB2C`, "AADB2C abbreviation in JavaScript"},
		{`adb2c`, "adb2c (lowercase) in JavaScript"},
		{`aadb2c`, "aadb2c (lowercase) in JavaScript"},
		
		// Auth flow patterns (removed - too generic, can match high entropy strings)
	}
	
	for _, p := range patterns {
		matched, _ := regexp.MatchString(p.pattern, jsContent)
		if matched {
			evidence = append(evidence, fmt.Sprintf("%s in %s", p.desc, sourceURL))
		}
	}
	
	// Strong indicators
	if strings.Contains(jsContent, "b2clogin.com") {
		evidence = append(evidence, "Strong B2C indicator: b2clogin.com domain in JavaScript")
	}
	
	if strings.Contains(jsContent, "B2C_1") || strings.Contains(jsContent, "B2C_1A") {
		evidence = append(evidence, "Strong B2C indicator: B2C policy identifier in JavaScript")
	}
	
	if strings.Contains(jsContent, "oauth2/v2.0/authorize") && strings.Contains(jsContent, "onmicrosoft") {
		evidence = append(evidence, "Strong B2C indicator: OAuth v2.0 with onmicrosoft in JavaScript")
	}
	
	if strings.Contains(jsContent, "USE_AZURE_AD_B2C") || strings.Contains(jsContent, "use_azure_ad_b2c") || strings.Contains(jsContent, "azureAdB2C") {
		evidence = append(evidence, "Strong B2C indicator: Azure AD B2C usage flag/identifier in JavaScript")
	}
	
	if strings.Contains(jsContent, "/tfp/") {
		evidence = append(evidence, "Strong B2C indicator: Trust Framework Policy endpoint in JavaScript")
	}
	
	if (strings.Contains(jsContent, "msal") || strings.Contains(jsContent, "MSAL")) && 
	   (strings.Contains(jsContent, "b2c") || strings.Contains(jsContent, "B2C") || strings.Contains(jsContent, "onmicrosoft")) {
		evidence = append(evidence, "Strong B2C indicator: MSAL with B2C references in JavaScript")
	}
	
	msalConfigPattern := regexp.MustCompile(`(?:msalConfig|auth|config)\s*[:=]\s*\{[^}]*authority\s*[:=]\s*["']([^"']+)["']`)
	matches := msalConfigPattern.FindAllStringSubmatch(jsContent, -1)
	for _, match := range matches {
		if len(match) > 1 {
			authority := match[1]
			if strings.Contains(authority, "b2clogin.com") || strings.Contains(authority, "B2C_1") {
				evidence = append(evidence, fmt.Sprintf("MSAL config authority found: %s", authority))
			}
		}
	}
	
	return evidence
}

func (d *B2CDetector) scanJavaScriptFile(client *http.Client, jsURL string, verbose bool) []string {
	evidence := []string{}
	
	resp, err := client.Get(jsURL)
	if err != nil {
		if verbose {
			fmt.Printf("[B2C DEBUG] Error fetching JS file %s: %v\n", jsURL, err)
		}
		return evidence
	}
	defer resp.Body.Close()
	
	if resp.StatusCode != 200 {
		return evidence
	}
	
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return evidence
	}
	
	jsContent := string(body)
	if verbose {
		fmt.Printf("[B2C DEBUG] Scanning JS file %s (%d bytes)\n", jsURL, len(jsContent))
	}
	
	evidence = d.scanJavaScriptContent(jsContent, jsURL)
	if len(evidence) > 0 && verbose {
		fmt.Printf("[B2C DEBUG] ✓ Found B2C patterns in JS file %s\n", jsURL)
	}
	
	return evidence
}

func (d *B2CDetector) calculateConfidence(evidence []string) string {
	if len(evidence) == 0 {
		return "none"
	}

	// Classify evidence into strong vs weak
	strongIndicators := 0
	weakIndicators := 0
	
	for _, e := range evidence {
		eLower := strings.ToLower(e)
		// Strong indicators: domains, redirects, policy names, specific MSAL configs
		if strings.Contains(eLower, "strong") ||
			strings.Contains(eLower, "redirect") ||
			strings.Contains(eLower, "b2clogin.com") ||
			strings.Contains(eLower, "b2c_1") ||
			strings.Contains(eLower, "/tfp/") ||
			strings.Contains(eLower, "onmicrosoft.com") ||
			strings.Contains(eLower, "oauth2/v2.0/") ||
			strings.Contains(eLower, "use_azure_ad_b2c") ||
			strings.Contains(eLower, "azureadb2c") ||
			strings.Contains(eLower, "msal config authority") {
			strongIndicators++
		} else {
			// Weak indicators: generic patterns that could be false positives
			weakIndicators++
		}
	}

	// Require multiple strong indicators or strong + weak combination
	// This reduces false positives from high entropy strings
	if strongIndicators >= 2 {
		return "high"
	} else if strongIndicators >= 1 && (weakIndicators >= 1 || len(evidence) >= 2) {
		return "medium"
	} else if strongIndicators >= 1 {
		// Single strong indicator - only if it's a redirect or domain
		for _, e := range evidence {
			eLower := strings.ToLower(e)
			if strings.Contains(eLower, "redirect") || strings.Contains(eLower, "b2clogin.com") {
				return "medium"
			}
		}
		return "low"
	} else if len(evidence) >= 3 {
		// Multiple weak indicators might still be valid
		return "low"
	}
	return "none"
}

