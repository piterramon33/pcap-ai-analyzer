# PCAP AI Analyzer

[![tests](https://github.com/piterramon33/pcap-ai-analyzer/actions/workflows/tests.yml/badge.svg)](https://github.com/piterramon33/pcap-ai-analyzer/actions/workflows/tests.yml)
![Python](https://img.shields.io/badge/python-3.11%2B-blue)
![License](https://img.shields.io/badge/license-MIT-green)

[Español](README.md) · **English**

AI-assisted network capture analyzer. Upload a `.pcap` or `.pcapng` file and the app shows traffic metrics and the sites contacted over TLS, flags unusual DNS patterns, possible port scans and periodic connections with simple, explained rules, and produces a Spanish-language report from an LLM. The report contains findings, a severity and a next verification step for each.

The model **only receives an aggregated JSON summary**, never packets. It is also required to use cautious language ("possible", "requires verification").

![Walkthrough of the app: home page and the report for a synthetic capture](docs/demo.gif)

> The user interface and the generated report are in Spanish; the code and this document explain everything in both languages.

## Features

| Area | Details |
|---|---|
| Upload | `.pcap` and `.pcapng`, configurable size limit (100 MB by default). Extension and magic bytes are validated. The file is deleted when the analysis finishes, also when it fails. |
| Metrics | Packet count, bytes, duration, protocol distribution, top 10 IPs by bytes, top 10 connections (IP, port, protocol), top DNS queries, top sites contacted over TLS (SNI) and per-second traffic peaks. |
| DNS | Three simple, explained rules: very long domain names, high NXDOMAIN rate per client, and many queries to the same domain in a short time. |
| TCP | Two rules: possible port scan (a source trying to connect to many ports of the same host in a short time, with how many of them answered) and periodic connections (a source connecting to the same destination at almost regular intervals). |
| Report | LLM through any OpenAI-compatible API (OpenRouter by default). Without a key, or if the LLM fails, a deterministic rule-based report with the same structure is shown. |
| View | One page with tables and two Chart.js charts: protocols, and bytes per second with peaks highlighted. |
| Download | Buttons to download the report as Markdown (to read or paste into a ticket) or the full result as JSON. The server keeps nothing: the page already carries both and the browser builds the file. |
| API | `POST /api/analyze` returns everything as JSON. |
| Command line | `python -m app.cli` analyzes one or more captures without starting the web app: a text or JSON summary, and an exit code meant for scripts. |

**Out of scope:** live capture, traffic decryption and real malware detection.

## Screenshots

All screenshots use the synthetic capture produced by [`scripts/generate_synthetic_pcap.py`](scripts/generate_synthetic_pcap.py); no real traffic is involved.

| Upload | Charts |
|---|---|
| ![Upload page](docs/screenshot-upload.png) | ![Protocol and traffic charts](docs/screenshot-charts.png) |

The GIF at the top walks through the home page and the example report (the "Ver ejemplo" button). That report is real: `gemini-3.5-flash-lite` wrote it through Google's OpenAI-compatible endpoint, and it is saved in the repo. Without a key, the same block is built from the rules and labeled "Basado en reglas". The full report is also available as a [still image](docs/screenshot-report.png).

## Architecture

<p align="center"><img src="docs/architecture.en.svg" alt="Architecture diagram: upload, parser, metrics, DNS and TCP rules, LLM summary and report" width="620"></p>

Editable diagram source (Mermaid): [`docs/architecture.en.mmd`](docs/architecture.en.mmd).

The analysis runs in a threadpool so it does not block the event loop. The uploaded file is deleted **before** the LLM call, since the report only needs the summary.

## Installation (Windows / PowerShell)

Requirements: Python 3.11 or later. Wireshark and Npcap are not needed: the app reads files, it does not capture traffic.

```powershell
git clone https://github.com/piterramon33/pcap-ai-analyzer.git
```

```powershell
cd pcap-ai-analyzer
```

```powershell
py -3.13 -m venv .venv
```

Any Python 3.11 or later works (`py --list` shows what is installed); the project was tested with 3.13.

```powershell
.\.venv\Scripts\Activate.ps1
```

```powershell
python -m pip install -e ".[dev]"
```

```powershell
Copy-Item .env.example .env
```

On a slow connection pip may report "Could not find a version that satisfies the requirement" even though the package exists: it is usually a network timeout, not a project problem. If it happens, retry later or, if you have [uv](https://docs.astral.sh/uv/), install with `uv pip install -e ".[dev]"`.

Edit `.env` and set `LLM_API_KEY` to your [OpenRouter](https://openrouter.ai/keys) key. It is optional: without a key the app uses the rule-based report. If PowerShell refuses to activate the virtual environment, run `Set-ExecutionPolicy -Scope CurrentUser RemoteSigned` first.

**Using Gemini instead of OpenRouter.** With a [Google AI Studio](https://aistudio.google.com/apikey) key (it starts with `AQ.` or `AIza`), set in `.env`:

```
LLM_BASE_URL=https://generativelanguage.googleapis.com/v1beta/openai/
LLM_MODEL=gemini-3.5-flash-lite
```

That is how the report screenshot was produced. A Google key does not work against OpenRouter: it returns `401 Missing Authentication header`.

### Configuration (`.env`)

| Variable | Default | Purpose |
|---|---|---|
| `LLM_API_KEY` | empty | API key. Empty = rule-based report. |
| `LLM_BASE_URL` | `https://openrouter.ai/api/v1` | Any OpenAI-compatible API. |
| `LLM_MODEL` | `anthropic/claude-haiku-5.5` | Model ID (OpenRouter naming). |
| `LLM_TIMEOUT_SECONDS` | `60` | Per-call timeout. |
| `LLM_MAX_TOKENS` | `1500` | Response token cap. Models that reason before answering spend part of it on that reasoning: raise it if the report gets cut and falls back to the rules. |
| `MAX_UPLOAD_MB` | `100` | Upload size limit. |
| `UPLOAD_DIR` | system temp | Where uploads are stored while they are analyzed. |

## Usage

Generate a synthetic capture to try it out:

```powershell
python scripts/generate_synthetic_pcap.py --out samples/synthetic.pcap
```

Start the server:

```powershell
uvicorn app.main:app --reload
```

Open <http://127.0.0.1:8000> and upload `samples/synthetic.pcap`. The buttons at the top download the report as Markdown or JSON (`informe-<capture>.md` and `.json`). In the Markdown, names taken from the capture are code spans and all other text is escaped, so a crafted domain name can't break a table, inject HTML or turn into a web link (checked with GitHub's renderer). Text shaped like an email address can still become a `mailto:` link, because GitHub links it even when escaped.

The same data as JSON:

```powershell
curl.exe -F "file=@samples/synthetic.pcap" http://127.0.0.1:8000/api/analyze
```

The generator can also write `.pcapng` (`--format pcapng`) and large files for performance tests (`--target-mb 50`).

### Command line

The same analysis, without a server. It uses the key in `.env` when there is one; `--no-llm` builds the rule-based report:

```powershell
python -m app.cli samples/synthetic.pcap --no-llm
```

Several captures at once (wildcards are expanded even though PowerShell does not), with the full result as JSON saved to a file. With the LLM on, each capture is one call; for many of them, use `--no-llm`:

```powershell
python -m app.cli "captures\*.pcap" --json --out results.json
```

In a script, `--fail-on media` makes the command exit with code 1 when any rule flags a finding of medium or high severity:

```powershell
python -m app.cli capture.pcapng --no-llm --fail-on media; $LASTEXITCODE
```

Exit codes: `0` all good, `1` findings at the `--fail-on` level, `2` a file could not be read (this wins over 1). Progress notes and errors go to standard error, so `--json` leaves clean JSON. With one file and no wildcard the JSON is an object; with wildcards or several files it is always a list. `--out` writes UTF-8; JSON on screen is ASCII (accents as `\u00e1`), so it stays valid even when PowerShell redirects it with `>`. Unlike the web app, files are not deleted: they are yours. `--max-packets` changes the per-file packet cap (3,000,000 by default).

## Demo mode and Docker

[![Deploy to Render](https://render.com/images/deploy-to-render-button.svg)](https://render.com/deploy?repo=https://github.com/piterramon33/pcap-ai-analyzer)

The button creates the service on Render's free plan from `render.yaml`; Render asks for `LLM_API_KEY` when creating it (leave it empty to use only the rule-based report).

To publish the app for anyone to use there is a mode with limits, off by default (`DEMO_MODE=true` turns it on):

| Limit | Variable | Default |
|---|---|---|
| AI reports per day, across all visitors. Once used up, the rule-based report is shown. | `DEMO_DAILY_LLM_REPORTS` | 40 |
| Analyses per hour and per IP (returns 429 before reading the file) | `DEMO_ANALYSES_PER_HOUR` | 10 |
| Upload size (MB) | `DEMO_MAX_UPLOAD_MB` | 5 |
| Packets per analysis | `DEMO_MAX_PACKETS` | 200,000 |
| Trusted proxies that append to `X-Forwarded-For` (0 = header ignored) | `DEMO_TRUSTED_PROXY_HOPS` | 0 |

It also processes one analysis at a time, hides `/docs`, and only calls the LLM if the visitor ticks the option, because the summary contains IPs and domains. The **Ver ejemplo** button (`/ejemplo`) analyzes the synthetic capture and shows a real model report stored in the repo, so it never spends the key.

Counters live in memory: they reset with the process and need a single worker. For a public demo, use a separate key with a quota set in the provider's console.

```powershell
docker build -t pcap-ai-analyzer .
```

```powershell
docker run --rm -p 8000:8000 -e DEMO_MODE=true pcap-ai-analyzer
```

The image runs as non-root and does not include `.env`: pass the key as an environment variable. CI builds it and tests it with 512 MB of memory.

## How the metrics are computed

Everything is computed in **a single streaming pass**, without loading the file into memory.

| Metric | Definition |
|---|---|
| Bytes | On-the-wire length (`orig_len`), not the captured length, so a short snaplen does not shrink the traffic. |
| Duration | Last timestamp minus the first (min and max are used in case the capture is out of order). |
| Protocol distribution | Transport protocol (TCP, UDP, ICMP, ICMPv6, ...) or ARP; anything that is neither IP nor ARP is "Otro" (other). |
| Top 10 IPs by bytes | Each packet counts for its source IP (sent) and destination IP (received). Ranked by total. |
| Top 10 connections | Protocol plus both endpoints (IP, port), direction-independent: both directions are one connection. The "source" is whoever sent the first packet seen. ICMP is grouped by IP pair. |
| Top DNS queries | Queries (not responses) per name, lower-cased, trailing dot removed. Read from UDP/TCP port 53. |
| Sites over TLS (SNI) | Server Name Indication of every TLS ClientHello over TCP, on any port. It travels unencrypted in the first message of the connection, so it is read without decrypting anything. Connections and distinct clients are counted per name. |
| Per-second peaks | Seconds above the average bytes per second, sorted. The average includes empty seconds. The chart groups seconds into buckets when the capture is longer than 600 s. |

Supported linktypes: Ethernet (with 802.1Q/QinQ VLANs), Raw IP, Linux cooked capture (SLL and SLL2) and BSD loopback. IPv4 and IPv6, skipping extension headers. Non-first fragments have no ports.

## DNS rules

Thresholds are named constants in [`app/dns_rules.py`](app/dns_rules.py). Each finding carries concrete evidence: names, counts, clients and time window.

| Rule | Fires when... | Severity | Why it matters |
|---|---|---|---|
| Very long names | Name ≥ 60 characters, or any label ≥ 40. Grouped by base domain. | `media` with ≥ 3 distinct long names under the same base domain, otherwise `baja`. | DNS tunnels often encode data inside the subdomain. |
| High NXDOMAIN rate | A client has ≥ 10 DNS responses and ≥ 30 % are NXDOMAIN. | `media` from 60 %, otherwise `baja`. | Can be a broken configuration, or software trying generated domains (DGA). |
| Query burst | ≥ 20 queries to the same base domain within 10 s (sliding window). | `alta` if ≥ 90 % of those queries go to distinct subdomains, otherwise `media`. | Many unique subdomains in a short time is consistent with tunneling; many queries for one name is usually a busy legitimate service. |

Severities are in Spanish in the UI: `baja` = low, `media` = medium, `alta` = high. The base domain comes from the [Public Suffix List](https://publicsuffix.org/), using the copy bundled with the `publicsuffixlist` package (no network): `www.example.com` → `example.com`, `mail.empresa.com.ar` → `empresa.com.ar`. The list's private section is included, so each user of a shared service counts separately (`x.user1.github.io` → `user1.github.io`) instead of all adding up to a false burst to `github.io`.

## TCP rules

Thresholds are named constants in [`app/scan_rules.py`](app/scan_rules.py).

| Rule | Fires when... | Severity | Why it matters |
|---|---|---|---|
| Possible port scan | A source sends SYNs (without ACK) to ≥ 25 distinct TCP ports of the same host within 60 s (sliding window). | `alta` from 100 ports, otherwise `media`. | It is the pattern of a scan, but monitoring tools or an authorized vulnerability scanner produce it too. |
| Periodic connections | A source opens ≥ 8 new TCP connections to the same host and port, and ≥ 80 % of the intervals between them are within ±20 % of the median, which must be 2 s or more. | `media` from 20 connections, otherwise `baja`. | A program reporting back to a server leaves this pattern, but so do update checks, monitoring agents or a mail client polling every few minutes. |

The evidence says how many ports answered with SYN-ACK and which ones. Almost no answers can mean the ports are closed, or that the capture did not record the replies. Many connections to the same port (a browser opening several to 443) do not count, because the rule looks at distinct ports. So that a SYN flood cannot exhaust memory, at most 200,000 source, destination and port combinations are tracked; when the cap is reached, the page says so.

For periodic connections, a new connection is a SYN without ACK; a repeated SYN with the same source port is a retransmission and does not count. Comparing against the median with a tolerance lets through the random jitter these programs usually add and the odd missed connection. The evidence includes the median, the shortest and longest interval, and how many intervals are regular. A short capture only shows fast patterns: something that connects every five minutes needs about 40 minutes of capture to reach 8 connections.

## LLM report

1. **Aggregated summary only.** [`build_llm_summary`](app/llm_report.py) builds a JSON with counts, rankings, peaks, the most common TLS server names and rule findings. No packets, payloads or full time series (a few KB in total).
2. **Untrusted data.** Domain names, in DNS and in the TLS SNI, are controlled by whoever generates the traffic. Non-printable characters are removed, names are truncated to 100 characters, and the prompt states that everything inside `<datos>` is data, not instructions.
3. **Cautious language.** The system prompt requires "posible", "compatible con" and "requiere verificación", and forbids claiming malware, an intrusion or a compromised host.
4. **Structured output.** The model must return JSON with `resumen`, `hallazgos` (title, severity, evidence, next step) and `limitaciones`. The response is validated, severities are normalized and fields are truncated.
5. **Post-check.** If the text contains categorical claims without hedging words ("está infectado", "hay malware"), the page shows a warning.
6. **Fallback.** Without a key, or on any error (timeout, no JSON in the reply), the rule-based report is shown with an explanation of why.

Everything coming from the file or the model goes through Jinja2 autoescaping.

## Why Scapy (and not pyshark)

The brief asked to choose between Scapy and pyshark for files of about 50 MB. I chose **Scapy, without dissecting every packet**:

- **pyshark** wraps `tshark`: it needs Wireshark installed, spawns a subprocess and asks tshark for every dissected packet. For anyone cloning the repo on Windows that is a heavy external dependency. In the measurement below it was also hundreds of times slower than the project pipeline.
- **Scapy** is pure Python, installs with `pip`, and is the same library that generates the test captures. Its full dissection (`PcapReader`, or `rdpcap`, which also loads everything into memory) is slow, though, because it builds a layered `Packet` object for every packet.
- **The project's approach:** Scapy's `RawPcapReader` handles the container (pcap/pcapng, endianness, timestamp resolution, per-interface linktype) and returns raw bytes one packet at a time. Fixed headers (Ethernet, VLAN, IPv4/IPv6, TCP/UDP) and the DNS header and question are decoded with `struct`. When a DNS name uses compression (rare in the question section), Scapy's DNS dissector takes over. A test compares both parsers message by message.

Measured on a 50 MB synthetic capture ([`scripts/benchmark_parser.py`](scripts/benchmark_parser.py)):

| 50 MB capture | Strategy | Packets | Time | Packets/s | Peak Python memory |
|---|---|---:|---:|---:|---:|
| Mixed (varied TCP/UDP) | **Project pipeline** | 63,514 | **0.4 to 1.0 s** | 60,000 to 155,000 | < 2 MB |
| Mixed | Scapy `PcapReader`, full dissection | 63,514 | 15.9 s | 4,000 | 2 MB |
| Mixed | Scapy `rdpcap` | 63,514 | 14.3 s | 4,400 | 465 MB |
| Mostly DNS (resolver) | **Project pipeline** | 451,599 | **5.1 s** | 88,000 | 96 MB |

Environment: Windows 11, Python 3.13, Scapy 2.8, on a machine running other workloads at the same time. Timings varied up to 2× between runs, so the pipeline is reported as a range over three runs. On the mixed capture, the pipeline is 15 to 40 times faster than full dissection and its memory does not grow with the file. On the resolver capture, memory grows because the DNS rules keep one small event per DNS message.

**pyshark**, measured separately on a **5 MB** mixed capture (tshark 5.0.1, pyshark 0.6, `FileCapture` in its default mode):

| 5 MB capture, same run | Packets | Time | Packets/s |
|---|---:|---:|---:|
| Project pipeline | 6,359 | 0.3 s | 24,000 |
| pyshark | 6,359 | 112 s | 57 |

In that run pyshark was about 400 times slower. I used 5 MB rather than 50 because at that pace the 50 MB file takes 20 to 45 minutes: another run gave pyshark 23 packets per second. pyshark's memory is not listed because `tracemalloc` only sees Python's memory, and the heavy lifting happens in the `tshark` process.

None of these timings include loading the Public Suffix List used by the DNS rules: it happens once per process (the app preloads it at startup), and the script measures and prints it separately.

The tables were measured before TLS SNI and the TCP rules were added, which add work on every TCP packet, and before the synthetic scenario grew from 486 to 627 packets. A rerun will not match the packet counts exactly and timings may be somewhat higher; they were not re-measured because this machine does not give stable timings.

To reproduce:

```powershell
python scripts/benchmark_parser.py --mb 50
```

```powershell
python scripts/benchmark_parser.py --mb 5 --with-pyshark
```

pyshark is measured only when requested with `--with-pyshark` and both `pyshark` and `tshark` (Wireshark) are installed. That option compares pyshark against the project pipeline only, without the Scapy variants. The first command never includes pyshark, so having Wireshark installed does not turn it into a half-hour run.

## Tests

```powershell
python -m pytest
```

Tests generate their own captures with the synthetic script (a deterministic 627-packet, 60-second scenario) and compare against hand-computed expected values. They cover:

- **Metrics:** counts, duration, protocols, top IPs, top connections, DNS, peaks, identical pcap/pcapng results, empty capture and unordered timestamps.
- **DNS rules:** one positive and one negative case per rule, the edge of every threshold, and the base domain.
- **TCP rules:** for the port scan, the scenario's scan, the threshold edge, the time window, many connections to one port, a few answering services and the memory cap. For periodic connections, the scenario's pattern, the threshold edge, a missed connection, irregular connections, fast bursts, retransmissions and severity.
- **Parser:** VLAN, Raw IP, Linux SLL, fragments, truncated frames, malformed or compressed DNS, agreement with Scapy's DNS dissector, TLS SNI (with and without a name, a ClientHello cut at every byte, any port) and invalid files. Outside the test suite, I checked by hand with `tshark` (`tls.handshake.extensions_server_name`) that the scenario's SNI values are the same ones the parser reads, and that no packet is malformed.
- **Robustness:** absurd timestamps (0 or out of range) cause no hang or error.
- **Upload:** size limit (middleware and copy), extension, signature, empty file, corrupt capture, and file deletion in every case, including an unexpected crash.
- **Report:** what is sent to the model, domain and SNI name cleaning, the prompt, replies inside code fences, errors, the categorical-claim warning and the rule-based report.
- **Web:** pages, charts and escaping of user-controlled text.
- **Download:** every Markdown section, the LLM report, every table row keeping its columns, names with HTML, links, web addresses, pipes or control characters not getting through, captures with no ports, empty or partial, the file name, and the page carrying the same JSON as the API. I tested the buttons in the browser.
- **Command line:** text and JSON output, one or several files, wildcards, `--fail-on` with and without findings, missing or invalid files, `--no-llm` with a key set, UTF-8 `--out`, ASCII JSON on screen, the JSON shape with wildcards, an LLM report, the packet cap, and no control character reaching the terminal.

The LLM is replaced by a fake client: no test touches the network, and a fixture makes any attempt to build a real client fail.

## Project layout

```
pcap-ai-analyzer/
├── app/
│   ├── main.py            # FastAPI: HTML and API routes, display filters
│   ├── cli.py             # command-line mode (python -m app.cli)
│   ├── export.py          # downloadable Markdown report
│   ├── config.py          # settings from .env
│   ├── uploads.py         # size middleware, upload validation and copy
│   ├── parser.py          # streaming reader (Scapy RawPcapReader + struct)
│   ├── metrics.py         # single-pass metrics
│   ├── dns_rules.py       # 3 DNS rules with named thresholds
│   ├── scan_rules.py      # TCP rules: port scan and periodic connections
│   ├── analysis.py        # parser -> metrics -> rules
│   ├── demo.py            # demo-mode limits
│   ├── example.py         # example analysis (/ejemplo)
│   ├── llm_report.py      # JSON summary, prompt, validation, rule-based report
│   ├── templates/         # base, index, report (Jinja2)
│   └── static/            # CSS, charts.js, download.js and vendored Chart.js 4.4.1 (MIT)
├── scripts/
│   ├── generate_synthetic_pcap.py
│   └── benchmark_parser.py
├── tests/
├── docs/                  # screenshots and diagram (SVG + Mermaid source)
├── Dockerfile
├── .env.example
└── pyproject.toml
```

## Limitations

- **No malware detection.** The rules flag patterns *consistent with* DNS tunneling, DGAs, a port scan or a program reporting back, which also show up in legitimate services (CDNs, antivirus, telemetry). Every finding is a hypothesis to verify.
- **The LLM can be wrong.** Cautious language is requested and checked, but the model can still misread the summary. The categorical-claim check is a pattern list, not a guarantee.
- **IPs and domains leave the machine.** The summary has no packets, but it does contain IP addresses and domain names, which are sent to the LLM provider. For sensitive captures, leave `LLM_API_KEY` empty or point `LLM_BASE_URL` at a self-hosted OpenAI-compatible endpoint.
- **No encrypted content.** No TLS decryption or payload inspection. Protocols are classified by header, not by application.
- **SNI from the first segment only.** If the ClientHello is split across several TCP segments (browsers sending post-quantum key shares do this) and the name lands in the second one, it is missed. It is also missed when the SNI is encrypted (ECH). QUIC (HTTP/3 over UDP) is not analyzed.
- **Vertical TCP scans only.** The rule looks at one source against one host. It does not flag a sweep of one port across many hosts, UDP scans, or scans slower than the 60 s window.
- **Periodic connections over TCP only.** New connections are counted: a program that reuses one connection, or reports over UDP, DNS or QUIC, is not seen. Known and unknown destinations are not told apart either; that is left to verification.
- **DNS on port 53 only.** DoH, DoT and mDNS are not analyzed. For DNS over TCP only the first message of each segment is read.
- **Dated suffix list.** The Public Suffix List is the one bundled with the installed `publicsuffixlist` version; updating it means upgrading the package. Reserved TLDs missing from the list (`.example`, `.test`) are treated as one-label suffixes.
- **Fixed thresholds.** Rule thresholds are reasonable for a typical capture, but they do not adapt to each network's baseline.
- **Memory with heavy DNS.** The rules keep one event per DNS message (about 200 bytes each): a 50 MB capture that is almost all DNS uses about 100 MB.
- **Synchronous analysis.** Each upload is processed within its request. Captures much larger than the limit would need a job queue. There is a cap of 3 million packets per analysis; when it is reached, the result is marked as partial.
- **No authentication.** To expose it to the internet, use [demo mode](#demo-mode-and-docker) or an authenticating proxy.

## License

[MIT](LICENSE). Chart.js 4.4.1 is vendored in `app/static/vendor/` under its own MIT license, whose notice is in the file header.
