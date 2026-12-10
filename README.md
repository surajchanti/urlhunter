# urlhunter

> Multi-engine URL discovery and organization. Runs 5 recon sources in parallel,
> normalizes and deduplicates, and splits URLs into one file per extension for
> fast triage. **No headless browser required.**

## Sources

| Source    | Kind    | Provider                                                |
| --------- | ------- | ------------------------------------------------------- |
| katana    | Active  | ProjectDiscovery — browser-free crawler with JS parsing |
| gospider  | Active  | Fast recursive Go crawler                               |
| urlfinder | Passive | ProjectDiscovery — multiple passive providers           |
| gau       | Passive | Wayback, OTX, CommonCrawl                               |
| cdx       | Passive | Wayback CDX API (built-in, no binary required)          |

## Install

### 1. Install the Go sources

Requires Go 1.20+.

```bash
go install github.com/projectdiscovery/katana/cmd/katana@latest
go install github.com/jaeles-project/gospider@latest
go install github.com/projectdiscovery/urlfinder/cmd/urlfinder@latest
go install github.com/lc/gau/v2/cmd/gau@latest
```
