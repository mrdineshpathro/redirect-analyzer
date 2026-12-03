<div align="center">
  <img src="redirect-analyzer-logo.png" alt="DP monogram logo" width="180">
  <h1>redirect-analyzer</h1>
  <p>Follow the redirect chain of one URL and flag suspicious behaviour.<br>Defensive inspection, not scanning.</p>
</div>

`redirect_analyzer.py` takes a single `http://` or `https://` URL, follows its redirects one hop at a time, and reports each hop together with heuristic warning signs.

> Flags are heuristic indicators for review, not proof. The tool does not decide whether a URL is safe or malicious.

## Features

- Follows redirects manually, one hop at a time (301, 302, 303, 307, 308), with a configurable limit and loop detection.
- Sends one HTTP GET per hop and closes the response as soon as the headers are read. Response bodies are never read, stored or executed.
- Refuses localhost, private, loopback, link-local and reserved destinations for the input and for every redirect target. `--allow-private` lifts this for authorized local lab testing and prints a warning.
- Keeps TLS certificate and host-name verification enabled. It connects to the address it validated, so a second DNS answer cannot swap in a private address.
- Flags HTTPS-to-HTTP downgrades, long chains, loops, host and cross-domain changes, IP-literal and obfuscated numeric hosts, nested or percent-encoded redirect URLs, and more.
- Prints a readable report or, with `--json`, a machine-readable one.
- Uses only the Python standard library. No installation and no root privileges are needed.

## Requirements

- Linux, developed for Kali Linux.
- Python 3.8 or newer (tested with 3.11).
- No third-party packages.

## Setup on Kali Linux

```bash
python3 --version

git clone https://github.com/mrdineshpathro/redirect-analyzer.git
cd redirect-analyzer

python3 redirect_analyzer.py https://example.com
```

A virtual environment is optional, since there is nothing to install. Use one if you extend the tool:

```bash
sudo apt install -y python3-venv        # one-off; the tool itself does not need root
python3 -m venv .venv
source .venv/bin/activate
python3 redirect_analyzer.py https://example.com
deactivate
```

If you add packages later, install them inside the environment with `python3 -m pip install <package>`. Do not use `sudo pip`.

## Usage

```
python3 redirect_analyzer.py [options] URL
```

| Option | Default | Meaning |
|---|---|---|
| `--timeout SECONDS` | 10 | Timeout for each connect and read of a hop (0 < value ≤ 300) |
| `--max-redirects N` | 10 | Maximum redirects to follow (0–100) |
| `--long-chain N` | 5 | Flag chains with more than N redirects |
| `--allow-private` | off | Allow loopback, private, link-local and reserved destinations; prints a warning |
| `--json` | off | Print a JSON report on stdout; the banner and warnings go to stderr |
| `--no-color` | off | Disable ANSI colour (also honours `NO_COLOR`) |
| `--format text\|table\|csv\|json\|jsonl` | text | Select report format |
| `--output FILE` | off | Write the report to a UTF-8 file (overwrites it) |
| `--explain CODE` | off | Explain selected finding codes without a network request |
| `--no-banner` | off | Suppress the banner and analysis announcement; warnings remain on stderr |
| `--fail-on SEVERITY` | off | Exit 3 on a completed chain when a finding is at or above `high`, `medium`, `low`, or `info` |

| Exit code | Meaning |
|---|---|
| 0 | Chain followed to a final response without triggering `--fail-on` |
| 1 | Chain stopped: blocked destination, loop, redirect limit, timeout, DNS/TLS/connection error |
| 2 | Bad command line or invalid URL |
| 3 | Chain completed, but a finding matched the `--fail-on` severity threshold |
| 130 | Interrupted |

## Examples

IPs and timings will differ on your machine.

### Basic run

```console
$ python3 redirect_analyzer.py http://github.com
========================================================================
 redirect-analyzer v1.0.0  |  Dinesh Patro (@mrdineshpathro)
 Defensive redirect-chain inspection. Indicators only, not proof.
========================================================================
GitHub: [https://github.com/mrdineshpathro](https://github.com/mrdineshpathro)
Instagram: [https://www.instagram.com/mr_dineshpatro](https://www.instagram.com/mr_dineshpatro)
Buy Me a Coffee: [https://buymeacoffee.com/mrdineshpathro](https://buymeacoffee.com/mrdineshpathro)
========================================================================
Analyzing http://github.com ...
Hop 1  301 Moved Permanently  (40 ms)
  From : http://github.com/
  To   : https://github.com/
  IP   : 172.139.64.112

Hop 2  200 OK  (1270 ms)
  URL  : https://github.com/
  IP   : 4.149.173.80
  Note : final response; no further redirect

Findings
  [LOW   ] PLAIN_HTTP_INPUT
           input URL uses plain HTTP; the first hop is not encrypted

Summary
  Redirects in chain : 1
  Final URL          : https://github.com/
  Chain status       : chain completed
  Findings           : 1 (1 low)
  Total time         : 1342 ms

Flags are heuristic indicators for review, not proof. This tool does not decide whether a URL is safe or malicious.
```

### Blocked destination

No request is sent.

```console
$ python3 redirect_analyzer.py http://169.254.169.254/latest/meta-data/
...
Hop 1  request failed  (1 ms)
  URL  : http://169.254.169.254/latest/meta-data/
  Note : refusing '169.254.169.254': destination resolves to 169.254.169.254 (link-local address); use --allow-private only for authorized local lab testing

Findings
  [HIGH  ] BLOCKED_DESTINATION (hop 1)
           refusing '169.254.169.254': destination resolves to 169.254.169.254 (link-local address); use --allow-private only for authorized local lab testing
  [MEDIUM] IP_LITERAL_DESTINATION
           destination is a raw IP address (169.254.169.254) rather than a host name
  [LOW   ] PLAIN_HTTP_INPUT
           input URL uses plain HTTP; the first hop is not encrypted

Summary
  Redirects in chain : 0
  Final URL          : not reached
  Chain status       : chain stopped: blocked destination
  Findings           : 3 (1 high, 1 medium, 1 low)
```

### Authorized local lab

```console
$ python3 redirect_analyzer.py --allow-private http://127.0.0.1:18080/
...
WARNING: --allow-private is enabled. Localhost, private, loopback, link-local and reserved destinations are allowed. Use this only in an authorized lab.
Hop 1  301 Moved Permanently  (1 ms)
  From : http://127.0.0.1:18080/
  To   : http://127.0.0.1:18080/a
  Location header : /a
  IP   : 127.0.0.1

Hop 2  302 Found  (1 ms)
  From : http://127.0.0.1:18080/a
  To   : http://127.0.0.1:18080/b?next=https%3A%2F%2Fevil.example%2F&x=1
  Location header : /b?next=https%3A%2F%2Fevil.example%2F&x=1
  IP   : 127.0.0.1

Hop 3  200 OK  (0 ms)
  URL  : http://127.0.0.1:18080/b?next=https%3A%2F%2Fevil.example%2F&x=1
  IP   : 127.0.0.1
  Note : final response; no further redirect

Findings
  [MEDIUM] IP_LITERAL_DESTINATION (hops 1, 2)
           destination is a raw IP address (127.0.0.1) rather than a host name
  [MEDIUM] NESTED_OR_ENCODED_URL (hop 2)
           redirect target embeds another URL (?next -> https://evil.example/); the embedded URL is percent-encoded
  [LOW   ] PLAIN_HTTP_INPUT
           input URL uses plain HTTP; the first hop is not encrypted
  [LOW   ] NON_STANDARD_PORT (hops 1, 2)
           destination uses non-standard port 18080
  [INFO  ] PRIVATE_DESTINATION_ALLOWED (hops 1, 2, 3)
           destination resolves to 127.0.0.1 (loopback address); allowed by --allow-private
```

### JSON output

```console
$ python3 redirect_analyzer.py --json http://github.com 2>/dev/null
{
  "tool": "redirect-analyzer",
  "version": "1.0.0",
  "generated_at": "2026-12-03T06:47:07+00:00",
  "input_url": "http://github.com",
  "options": {
    "timeout": 10.0,
    "max_redirects": 10,
    "long_chain_threshold": 5,
    "allow_private": false
  },
  "completed": true,
  "stop_reason": "chain completed",
  "error": null,
  "final_url": "https://github.com/",
  "redirect_count": 1,
  "hops": [
    {
      "index": 1,
      "url": "http://github.com/",
      "status": 301,
      "reason": "Moved Permanently",
      "location": "https://github.com/",
      "next_url": "https://github.com/",
      "address": "20.29.134.23",
      "elapsed_ms": 32.29,
      "note": ""
    }
  ],
  "findings": [
    {
      "severity": "low",
      "code": "PLAIN_HTTP_INPUT",
      "message": "input URL uses plain HTTP; the first hop is not encrypted",
      "hop": null
    }
  ],
  "disclaimer": "Flags are heuristic indicators for review, not proof. This tool does not decide whether a URL is safe or malicious."
}
```

The text report lists identical findings once with their hop numbers. JSON keeps one entry per hop. `--format jsonl` emits one complete report per line. CSV contains hop and finding records; take care when opening untrusted values in spreadsheet software. Use `--explain HTTPS_DOWNGRADE` for explanations of supported codes.

## What gets flagged

| Flag | Severity | Meaning |
|---|---|---|
| `HTTPS_DOWNGRADE` | high | An HTTPS page redirects to plain HTTP |
| `REDIRECT_LOOP` | high | The chain returns to a URL that was already requested; it stops |
| `BLOCKED_DESTINATION` | high | The destination is loopback, private, link-local, reserved, or a `localhost` name; it stops |
| `TLS_VERIFICATION_FAILED` | high | The certificate chain or host name could not be verified; it stops |
| `CREDENTIALS_IN_URL` | high | A redirect target contains `user:pass@`; it is not followed |
| `UNSUPPORTED_SCHEME` | high | A redirect target uses a scheme other than http/https; it is not followed |
| `CROSS_DOMAIN_REDIRECT` | medium | The redirect goes to a different registrable domain |
| `IP_LITERAL_DESTINATION` | medium | The destination is a raw IP address |
| `OBFUSCATED_IP_HOST` | medium | The host is numeric, such as `2130706433` or `0x7f.1` |
| `NESTED_OR_ENCODED_URL` | medium | The target embeds another URL in its query, path or fragment, possibly percent-encoded |
| `LONG_CHAIN` | medium | More redirects than `--long-chain` |
| `REDIRECT_LIMIT` | medium | The `--max-redirects` limit was reached; it stops |
| `DNS_ERROR`, `TIMEOUT`, `CONNECTION_ERROR`, `TLS_ERROR`, `HTTP_PROTOCOL_ERROR` | medium | The request failed; it stops |
| `INVALID_URL` | medium | A redirect target could not be parsed; it stops |
| `HOST_CHANGE` | low | The host changes within the same registrable domain |
| `PLAIN_HTTP_INPUT` | low | The input URL uses plain HTTP |
| `PUNYCODE_HOST` | low | The host uses punycode (`xn--`); check it for look-alike characters |
| `NON_STANDARD_PORT` | low | The destination uses a port other than 80 or 443 |
| `LINK_SHORTENER` | low | Destination exactly matches a known shortener host; the list is incomplete |
| `POSSIBLE_OPEN_REDIRECT` | medium | Destination matches a URL in the current query; this does not prove arbitrary redirection |
| `URL_TOO_LONG` | low | URL exceeds 2000 characters |
| `DEEP_SUBDOMAIN` | info | Host has five or more labels |
| `REDIRECT_WITHOUT_LOCATION` | low | A 3xx response has no usable `Location` header; it ends the chain |
| `REFRESH_HEADER` | low | A `Refresh` header is present; it is reported, not followed |
| `PRIVATE_DESTINATION_ALLOWED` | info | With `--allow-private`, the destination resolved to a blocked range |

Cross-domain detection uses a short built-in list of common two-label public suffixes, so it is approximate.

## How it works

1. The URL is parsed and validated: only `http://` and `https://`, no embedded credentials, no control characters.
2. The host is resolved and every returned address is checked against the blocked ranges. If any is blocked, the chain stops before a connection is made.
3. The connection goes to a validated address. The real host name is sent in the `Host` header and used for TLS SNI and certificate verification.
4. One GET is sent. The response is closed as soon as the status line and headers are read; only the `Location` and `Refresh` headers are used.
5. The next URL is resolved against the current one, validated, and checked against the redirect limit and the list of visited URLs.
6. Steps 2 to 5 repeat for each hop.

The tool does not submit forms, send credentials or cookies, run scripts, download page content, or contact any host other than the ones in the chain. Environment proxy settings are ignored; it connects directly.

## Project files

| File | Purpose |
|---|---|
| `redirect_analyzer.py` | The tool |
| `redirect-analyzer-logo.png` | Logo, 2048×2048, for use as an avatar |
| `redirect-analyzer-logo.svg` | Editable vector source of the logo |
| `LICENSE` | MIT licence |

## Testing

Run the standard-library test suite with `python3 -m unittest discover -s tests -v`. It uses a local HTTP lab server and checks redirect handling, blocked addresses, and CLI exit codes. GitHub Actions runs it on supported Python versions.

## License

MIT. See [LICENSE](LICENSE).

## Author

Dinesh Patro ([@mrdineshpathro](https://github.com/mrdineshpathro))

- GitHub: [https://github.com/mrdineshpathro](https://github.com/mrdineshpathro)
- Instagram: [https://www.instagram.com/mr_dineshpatro](https://www.instagram.com/mr_dineshpatro)
- Buy Me a Coffee: [https://buymeacoffee.com/mrdineshpathro](https://buymeacoffee.com/mrdineshpathro)
