package oauth

import (
	"regexp"
	"strings"
)

type htmlDoc struct {
	content string
}

func parseHTML(content string) (*htmlDoc, error) {
	return &htmlDoc{content: content}, nil
}

func (d *htmlDoc) findScripts() []string {
	scripts := []string{}
	scriptRegex := regexp.MustCompile(`<script[^>]*>([\s\S]*?)</script>`)
	matches := scriptRegex.FindAllStringSubmatch(d.content, -1)

	for _, match := range matches {
		if len(match) > 1 {
			script := strings.TrimSpace(match[1])
			if script != "" {
				scripts = append(scripts, script)
			}
		}
	}

	externalScriptRegex := regexp.MustCompile(`<script[^>]+src=["']([^"']+)["'][^>]*>`)
	externalMatches := externalScriptRegex.FindAllStringSubmatch(d.content, -1)
	for _, match := range externalMatches {
		if len(match) > 1 {
			src := strings.TrimSpace(match[1])
			if src != "" && !strings.HasPrefix(src, "data:") {
				scripts = append(scripts, "EXTERNAL:"+src)
			}
		}
	}

	return scripts
}

func (d *htmlDoc) isSPA() bool {
	content := strings.ToLower(d.content)
	
	spaIndicators := []string{
		`id=["']root["']`,
		`id=["']app["']`,
		`id=["']main["']`,
		`react`,
		`angular`,
		`vue`,
		`__next`,
		`ng-app`,
		`data-reactroot`,
		`react-dom`,
		`@angular`,
		`vue.js`,
	}
	
	for _, indicator := range spaIndicators {
		if matched, _ := regexp.MatchString(indicator, content); matched {
			return true
		}
	}
	
	return false
}

func (d *htmlDoc) findLinks() []string {
	links := []string{}
	linkRegex := regexp.MustCompile(`<a[^>]+href=["']([^"']+)["'][^>]*>`)
	matches := linkRegex.FindAllStringSubmatch(d.content, -1)

	for _, match := range matches {
		if len(match) > 1 {
			href := strings.TrimSpace(match[1])
			if href != "" && !strings.HasPrefix(href, "#") && !strings.HasPrefix(href, "javascript:") {
				links = append(links, href)
			}
		}
	}

	return links
}

func (d *htmlDoc) findButtons() []string {
	buttons := []string{}
	buttonRegex := regexp.MustCompile(`<button[^>]*>([^<]+)</button>`)
	matches := buttonRegex.FindAllStringSubmatch(d.content, -1)

	for _, match := range matches {
		if len(match) > 1 {
			text := strings.TrimSpace(match[1])
			if text != "" {
				buttons = append(buttons, text)
			}
		}
	}

	inputButtonRegex := regexp.MustCompile(`<input[^>]+type=["']button["'][^>]+value=["']([^"']+)["']`)
	inputMatches := inputButtonRegex.FindAllStringSubmatch(d.content, -1)
	for _, match := range inputMatches {
		if len(match) > 1 {
			value := strings.TrimSpace(match[1])
			if value != "" {
				buttons = append(buttons, value)
			}
		}
	}

	return buttons
}

func (d *htmlDoc) findJavaScriptHandlers() []string {
	handlers := []string{}
	
	onClickRegex := regexp.MustCompile(`onclick=["']([^"']+)["']`)
	matches := onClickRegex.FindAllStringSubmatch(d.content, -1)
	for _, match := range matches {
		if len(match) > 1 {
			handler := strings.TrimSpace(match[1])
			if handler != "" {
				handlers = append(handlers, handler)
			}
		}
	}
	
	dataAttrRegex := regexp.MustCompile(`data-[^=]+=["']([^"']*login[^"']*)["']`)
	dataMatches := dataAttrRegex.FindAllStringSubmatch(d.content, -1)
	for _, match := range dataMatches {
		if len(match) > 1 {
			handler := strings.TrimSpace(match[1])
			if handler != "" {
				handlers = append(handlers, handler)
			}
		}
	}
	
	return handlers
}

