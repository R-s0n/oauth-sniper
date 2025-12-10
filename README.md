# OAuth Sniper

A Docker-based modular tool for detecting OAuth identity provider usage in websites. Currently supports Azure AD B2C detection, with an extensible architecture for adding additional OAuth providers.

## Features

- **Modular OAuth Provider Detection**: Easy to extend with new OAuth providers
- **Dual URL Source Modes**:
  - File-based: Read URLs from a local file
  - HackerOne API: Automatically fetch public programs and scope targets
- **Smart Crawling**: Randomly selects URLs to avoid patterns, detects login functionality
- **Comprehensive Detection**: Multiple detection methods for Azure AD B2C:
  - Static HTML/JavaScript analysis
  - Endpoint pattern matching (b2clogin.com, login.microsoftonline.com)
  - MSAL configuration detection
  - Redirect analysis
  - Policy name detection (B2C_1_*)
  - **Headless Browser Support**: Optional browser-based detection for SPAs
- **SPA Detection**: Automatically detects React, Angular, Vue applications and scans JavaScript
- **Output**: Real-time console output with detailed debugging
- **Webhook Notifications**: Optional webhook support for detected targets

## Requirements

- Docker or docker-compose
- HackerOne API credentials (for default mode)
- Network access to target URLs

## Installation

Build the Docker image:

```bash
docker build -t oauth-sniper .
```

Or use docker-compose:

```bash
docker-compose build
```

## Usage

### Using HackerOne API (Default Mode)

**With docker run:**

```bash
docker run --rm \
  -e HACKERONE_API_KEY="your-api-token" \
  -e HACKERONE_USERNAME="your-username" \
  oauth-sniper
```

**With docker-compose:**

Create a `.env` file:
```
HACKERONE_API_KEY=your-api-key
HACKERONE_USERNAME=your-username
```

Then run:
```bash
docker-compose run --rm oauth-sniper
```

### Using a File of URLs

**With docker run:**

```bash
docker run --rm \
  -v ${PWD}/urls.txt:/root/urls.txt:ro \
  oauth-sniper -file /root/urls.txt
```

**With docker-compose:**

Create `urls.txt` in the current directory, then:
```bash
docker-compose run --rm oauth-sniper -file /root/urls.txt
```

Example `urls.txt`:
```
https://example.com
https://another-site.com
example.org
```

### Single URL Mode (Testing)

Scan a single URL for quick testing:

```bash
docker run --rm oauth-sniper -url https://example.com -v
```

Or with browser mode:
```bash
docker run --rm oauth-sniper -url https://example.com -v --use-browser
```

The URL will be automatically prefixed with `https://` if no protocol is specified.

### Flags

- `-v` / `--verbose`: Enable verbose output (shows detailed debugging information)
- `-url <url>`: Scan a single URL (for testing, overrides file and HackerOne API)
- `-file <path>`: Read URLs from a file instead of HackerOne API
- `-webhook <url>`: Send GET request to webhook URL when OAuth provider is detected
- `--stop-on-finding`: Stop scanning after the first OAuth provider is detected
- `--stop-on-confidence <level>`: Minimum confidence level to stop on when using `--stop-on-finding` (low, medium, high). Default: medium
- `--max-programs <number>`: Maximum number of programs to process from HackerOne (0 = all). Default: 0
- `--debug`: Enable debug mode (limits to 10 programs for testing, same as `--max-programs 10`)
- `--use-browser`: Use headless browser for SPA detection (slower but more thorough)
- `--browser-timeout <seconds>`: Browser timeout in seconds (default: 15)

### Verbose Mode

Add the `-v` flag to see detailed output:

```bash
docker run --rm \
  -e HACKERONE_API_KEY="your-api-token" \
  -e HACKERONE_USERNAME="your-username" \
  oauth-sniper -v
```

This shows:
- HackerOne API calls and responses
- Crawled endpoints for each target
- Reasons why targets weren't detected
- JavaScript scanning details
- Browser-based detection progress (if enabled)

### Headless Browser Mode

For better detection of Single Page Applications (SPAs) like React, Angular, or Vue apps:

```bash
docker run --rm \
  -e HACKERONE_API_KEY="your-api-token" \
  -e HACKERONE_USERNAME="your-username" \
  oauth-sniper -v --use-browser
```

This mode:
- Executes JavaScript and renders the page
- Captures network requests
- Detects dynamically loaded OAuth configurations
- More thorough but slower (~15 seconds per page)

### Limiting Programs Processed

Limit the number of HackerOne programs to process:

```bash
docker run --rm \
  -e HACKERONE_API_KEY="your-api-token" \
  -e HACKERONE_USERNAME="your-username" \
  oauth-sniper --max-programs 150
```

This will process only the first 150 programs and then start scanning. Useful for testing or focused scans.

### Stop on Finding with Confidence Level

Stop scanning when a finding is detected, but only if it meets a minimum confidence level:

```bash
docker run --rm \
  -e HACKERONE_API_KEY="your-api-token" \
  -e HACKERONE_USERNAME="your-username" \
  oauth-sniper --stop-on-finding --stop-on-confidence high
```

Confidence levels:
- `low`: Stop on any detection (low, medium, or high confidence)
- `medium`: Stop only on medium or high confidence (default)
- `high`: Stop only on high confidence detections

### With Webhook Notifications

```bash
docker run --rm \
  -e HACKERONE_API_KEY="your-api-key" \
  -e HACKERONE_USERNAME="your-username" \
  oauth-sniper -webhook https://your-webhook-url.com/notify
```

The webhook will receive a GET request with query parameters:
- `url`: The detected URL
- `has_login`: Whether login functionality was found
- `provider_0`: First detected provider name
- `confidence_0`: Confidence level (high/medium/low)

### How It Works

The tool will:
1. Query HackerOne API for all public programs (or read from file)
2. Extract URL and Wildcard scope targets
3. Convert wildcards to URLs (e.g., `*.example.com` → `https://example.com`)
4. Randomly crawl each URL to detect OAuth providers
5. For each target:
   - Detect login functionality
   - Scan HTML and JavaScript for OAuth patterns
   - Follow login redirects
   - Optionally use headless browser for SPAs

## Output

Results are displayed in real-time on the console (stdout). Each result includes:

- URL scanned
- Login functionality detection
- OAuth provider detection (if any)
- Confidence level
- Evidence found

Example output:
```
[2024-01-15 10:30:45] https://example.com
  Login functionality detected
  ✓ Azure AD B2C detected (confidence: high)
    - b2clogin.com domain found in https://example.com
    - Redirect to B2C endpoint detected: https://tenant.b2clogin.com/...
```

## Architecture

The tool is designed with modularity in mind:

- `internal/oauth/`: OAuth provider interface and implementations
  - `provider.go`: Core interface for OAuth providers
  - `b2c.go`: Azure AD B2C detector implementation
  - `html_parser.go`: HTML parsing utilities
  - `browser.go`: Headless browser detection (chromedp)
- `internal/hackerone/`: HackerOne API client
- `internal/source/`: URL source handlers (file and HackerOne)
- `internal/crawler/`: URL crawling and detection logic
- `internal/output/`: Output management (console)
- `internal/webhook/`: Webhook notification handler

### Adding New OAuth Providers

To add a new OAuth provider, implement the `oauth.Provider` interface:

```go
type Provider interface {
    Name() string
    Detect(client *http.Client, url string) (*DetectionResult, error)
    CheckLoginExists(client *http.Client, url string) (bool, error)
}
```

Then register it in `main.go`:

```go
providers := []oauth.Provider{
    oauth.NewB2CDetector(),
    oauth.NewYourProviderDetector(),
}
```

## Detection Methods

The Azure AD B2C detector uses multiple techniques:

1. **Static Content Analysis**: Scans HTML and JavaScript for B2C patterns
2. **SPA Detection**: Automatically detects React, Angular, Vue applications
3. **JavaScript Scanning**: Extracts and scans inline and external JavaScript files
4. **Endpoint Pattern Matching**: Detects b2clogin.com, login.microsoftonline.com with policies
5. **MSAL Configuration**: Finds MSAL config objects with B2C authority URLs
6. **Redirect Analysis**: Follows login links and analyzes redirect destinations
7. **Policy Detection**: Identifies B2C_1_* policy names (including B2C_1A_* variants)
8. **Headless Browser**: Optional browser-based detection for dynamic SPAs

## License

See LICENSE file for details.

