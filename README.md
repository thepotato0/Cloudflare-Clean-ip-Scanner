# Cloudflare-Clean-ip-Scanner

A simple command-line tool that TCP-pings ("tcpings") IP addresses from
Cloudflare's published IP ranges, or from your own list of CIDRs. It measures
TCP connect latency, which is useful for finding low-latency Cloudflare edge
nodes or just checking general TCP reachability on a given port.

## Requirements

- Python 3.7+

## Quick start

```bash
# Test 50 random IPs from Cloudflare's IP ranges on port 443
python3 main.py --count 50 --port 443

# Same, but sort results by latency (fastest first)
python3 main.py --count 50 --port 443 --sort

# Test every IP in one specific /24 CIDR, 3 pings each
python3 main.py --cidr 104.16.0.0/24 --pings 3 --all

# Use your own CIDR list from a file, IPv6 only, save results to CSV
python3 main.py --cidr-file myranges.txt --ipv6-only --csv results.csv

# Pause every 10 IPs for 3 seconds (useful to avoid rate limiting)
python3 main.py --count 100 --pause-every 10 --pause-seconds 3

# Just print Cloudflare's current published IP ranges
python3 main.py --list-ranges
```

## Options

| Option | Description |
|---|---|
| `--port`, `-p` | TCP port to test (default: `443`) |
| `--timeout`, `-t` | Connect timeout in seconds (default: `2.0`) |
| `--pings`, `-n` | Number of TCP attempts per IP (default: `1`) |
| `--count`, `-c` | Number of IPs to randomly sample (default: `20`) |
| `--all` | Test every IP in the given ranges instead of sampling |
| `--concurrency`, `-j` | Number of concurrent workers (default: `20`) |
| `--pause-every X` | Pause after every `X` IPs tested |
| `--pause-seconds X` | Seconds to pause for when `--pause-every` triggers (default: `5.0`) |
| `--cidr` | Specific CIDR to test (repeatable) instead of fetching Cloudflare's ranges |
| `--cidr-file` | Path to a file with one CIDR per line (`#` comments allowed) |
| `--ipv4-only` | Only test IPv4 addresses |
| `--ipv6-only` | Only test IPv6 addresses |
| `--seed` | Random seed for reproducible sampling |
| `--sort` | Sort results by average latency (fastest first) |
| `--csv FILE` | Write results to a CSV file |
| `--list-ranges` | Print Cloudflare's current IP ranges and exit |
| `--quiet`, `-q` | Only print the summary and (if `--sort`) final results |

## ⚠️ A note on `--all`

Cloudflare's published ranges include very large blocks (some `/12`s), which
can contain millions of addresses. Only use `--all` with a specific, small
`--cidr` (e.g. a `/24` or smaller) — don't use it against the default,
full Cloudflare range list.

## Output

Each tested IP prints a line like:

```
104.16.132.229                        port=443  loss=  0.0%  OK                   min=12.4ms avg=13.1ms max=13.8ms
```

At the end, a summary shows how many hosts were reachable and the fastest
host found. Use `--csv` to save full results for further analysis.