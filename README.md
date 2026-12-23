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

## Requirements

- **Go 1.20+** — [Download Go](https://go.dev/dl/)
- **Python 3.8+**
- **Git**

Ensure Go's bin directory is on your `PATH`:

```bash
export PATH=$PATH:$HOME/go/bin
```

## Install

### 1. Clone the repository

```bash
git clone https://github.com/surajchanti/urlhunter.git
cd urlhunter
```

### 2. Install the Go sources

Requires Go 1.20+.

```bash
go install github.com/projectdiscovery/katana/cmd/katana@latest
go install github.com/jaeles-project/gospider@latest
go install github.com/projectdiscovery/urlfinder/cmd/urlfinder@latest
go install github.com/lc/gau/v2/cmd/gau@latest
```

### 3. Install Python dependencies (if applicable)

```bash
pip install -r requirements.txt
```

### 4. Verify installation

```bash
python urlhunter.py --help
```

## Usage

```bash
python urlhunter.py --help
```
