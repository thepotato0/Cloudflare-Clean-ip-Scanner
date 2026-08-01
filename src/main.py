import argparse
import concurrent.futures
import csv
import ipaddress
import random
import socket
import sys
import time
import urllib.request
from statistics import mean, median

CF_IPV4_URL = "https://www.cloudflare.com/ips-v4"
CF_IPV6_URL = "https://www.cloudflare.com/ips-v6"

DEFAULT_PORT = 443
DEFAULT_TIMEOUT = 2.0
DEFAULT_COUNT = 20
DEFAULT_PINGS = 1
DEFAULT_CONCURRENCY = 20


def fetch_cf_ranges(url, timeout=10):
    """Download a newline-separated list of CIDR ranges from a Cloudflare URL."""
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "cf-tcping/1.0"})
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            text = resp.read().decode("utf-8")
        return [line.strip() for line in text.splitlines() if line.strip()]
    except Exception as e:
        print(f"Error fetching Cloudflare ranges: {e}", file=sys.stderr)
        sys.exit(1)


def load_cidr_file(path):
    with open(path, "r") as f:
        return [line.strip() for line in f if line.strip() and not line.startswith("#")]


def sample_ips_from_networks(networks, count, seed=None):
    """
    Randomly sample up to `count` host IPs spread across the given networks.
    Networks can be huge (e.g. a /12), so we avoid materializing all hosts:
    we pick a random network (weighted by size) then a random address inside it.
    """
    rng = random.Random(seed)
    weighted = []
    total_hosts = 0
    for net in networks:
        num_hosts = net.num_addresses
        # Reserve fewer addresses for point-to-point-ish small networks
        weighted.append((net, num_hosts))
        total_hosts += num_hosts

    if total_hosts == 0:
        return []

    ips = []
    seen = set()
    attempts = 0
    max_attempts = count * 50 + 100
    while len(ips) < count and attempts < max_attempts:
        attempts += 1
        net, weight = rng.choices(weighted, weights=[w for _, w in weighted], k=1)[0]
        # Pick a random offset within the network
        offset = rng.randrange(net.num_addresses)
        ip = net.network_address + offset
        if net.version == 4 and net.num_addresses > 2:
            # Skip network/broadcast addresses when possible
            if ip == net.network_address or ip == net.broadcast_address:
                continue
        if ip in seen:
            continue
        seen.add(ip)
        ips.append(ip)
    return ips


def all_ips_from_network(net):
    """Yield every usable host address in a network (only safe for small CIDRs)."""
    if net.num_addresses > 2 and net.version == 4:
        yield from net.hosts()
    else:
        for i in range(net.num_addresses):
            yield net.network_address + i


def tcping_once(ip, port, timeout):
    """Attempt a single TCP connection, return elapsed ms or None on failure."""
    family = socket.AF_INET6 if ip.version == 6 else socket.AF_INET
    addr = str(ip)
    start = time.perf_counter()
    try:
        with socket.socket(family, socket.SOCK_STREAM) as sock:
            sock.settimeout(timeout)
            sock.connect((addr, port))
        elapsed_ms = (time.perf_counter() - start) * 1000
        return elapsed_ms
    except (socket.timeout, OSError):
        return None


def tcping_host(ip, port, timeout, pings):
    """Run `pings` TCP connect attempts against ip:port, return result dict."""
    results = []
    for _ in range(pings):
        rtt = tcping_once(ip, port, timeout)
        results.append(rtt)
    successes = [r for r in results if r is not None]
    return {
        "ip": str(ip),
        "port": port,
        "attempts": pings,
        "successes": len(successes),
        "loss_pct": round(100.0 * (pings - len(successes)) / pings, 1),
        "min_ms": round(min(successes), 2) if successes else None,
        "avg_ms": round(mean(successes), 2) if successes else None,
        "max_ms": round(max(successes), 2) if successes else None,
        "med_ms": round(median(successes), 2) if successes else None,
    }


def build_networks(args):
    cidrs = []
    if args.cidr:
        cidrs.extend(args.cidr)
    if args.cidr_file:
        cidrs.extend(load_cidr_file(args.cidr_file))

    if not cidrs:
        # Default: fetch Cloudflare's published ranges
        if not args.ipv6_only:
            cidrs.extend(fetch_cf_ranges(CF_IPV4_URL))
        if not args.ipv4_only:
            cidrs.extend(fetch_cf_ranges(CF_IPV6_URL))

    networks = []
    for c in cidrs:
        try:
            net = ipaddress.ip_network(c, strict=False)
        except ValueError as e:
            print(f"[warn] skipping invalid CIDR '{c}': {e}", file=sys.stderr)
            continue
        if args.ipv4_only and net.version != 4:
            continue
        if args.ipv6_only and net.version != 6:
            continue
        networks.append(net)
    return networks


def format_row(r):
    if r["successes"] == 0:
        status = "TIMEOUT/UNREACHABLE"
        latency = "-"
    else:
        status = "OK"
        latency = f"min={r['min_ms']}ms avg={r['avg_ms']}ms max={r['max_ms']}ms"
    return f"{r['ip']:<40} port={r['port']:<5} loss={r['loss_pct']:>5}%  {status:<20} {latency}"


def main():
    parser = argparse.ArgumentParser(
        description="TCP ping (tcping) across Cloudflare's IP ranges.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__,
    )
    parser.add_argument("--port", "-p", type=int, default=DEFAULT_PORT,
                         help=f"TCP port to test (default: {DEFAULT_PORT})")
    parser.add_argument("--timeout", "-t", type=float, default=DEFAULT_TIMEOUT,
                         help=f"Connect timeout in seconds (default: {DEFAULT_TIMEOUT})")
    parser.add_argument("--pings", "-n", type=int, default=DEFAULT_PINGS,
                         help=f"Number of TCP attempts per IP (default: {DEFAULT_PINGS})")
    parser.add_argument("--count", "-c", type=int, default=DEFAULT_COUNT,
                         help=f"Number of IPs to randomly sample and test (default: {DEFAULT_COUNT}). "
                              f"Ignored if --all is set.")
    parser.add_argument("--all", action="store_true",
                         help="Test every IP in the given ranges instead of sampling. "
                              "DANGEROUS with large default Cloudflare ranges; use with --cidr for small ranges.")
    parser.add_argument("--concurrency", "-j", type=int, default=DEFAULT_CONCURRENCY,
                         help=f"Number of concurrent workers (default: {DEFAULT_CONCURRENCY})")
    parser.add_argument("--pause-every", type=int, default=None, metavar="X",
                         help="Pause after every X IPs tested.")
    parser.add_argument("--pause-seconds", type=float, default=5.0, metavar="X",
                         help="Number of seconds to pause for when --pause-every triggers (default: 5.0).")
    parser.add_argument("--cidr", action="append",
                         help="Specific CIDR to test instead of fetching Cloudflare ranges. "
                              "Can be given multiple times.")
    parser.add_argument("--cidr-file",
                         help="Path to a file with one CIDR per line (# comments allowed).")
    parser.add_argument("--ipv4-only", action="store_true", help="Only test IPv4 addresses.")
    parser.add_argument("--ipv6-only", action="store_true", help="Only test IPv6 addresses.")
    parser.add_argument("--seed", type=int, default=None, help="Random seed for reproducible sampling.")
    parser.add_argument("--sort", action="store_true", help="Sort results by average latency (fastest first).")
    parser.add_argument("--csv", metavar="FILE", help="Write results to a CSV file.")
    parser.add_argument("--list-ranges", action="store_true",
                         help="Just fetch and print Cloudflare's current IP ranges, then exit.")
    parser.add_argument("--quiet", "-q", action="store_true", help="Only print the summary and final results.")

    args = parser.parse_args()

    if args.ipv4_only and args.ipv6_only:
        parser.error("--ipv4-only and --ipv6-only are mutually exclusive")

    if args.list_ranges:
        v4 = [] if args.ipv6_only else fetch_cf_ranges(CF_IPV4_URL)
        v6 = [] if args.ipv4_only else fetch_cf_ranges(CF_IPV6_URL)
        for c in v4 + v6:
            print(c)
        return

    networks = build_networks(args)
    if not networks:
        print("No valid CIDR ranges to test.", file=sys.stderr)
        sys.exit(1)

    if not args.quiet:
        total_addrs = sum(n.num_addresses for n in networks)
        print(f"Loaded {len(networks)} CIDR range(s), ~{total_addrs:,} total addresses.")

    if args.all:
        ips = []
        for net in networks:
            ips.extend(all_ips_from_network(net))
        if not args.quiet:
            print(f"Testing ALL {len(ips):,} addresses on port {args.port}...")
    else:
        ips = sample_ips_from_networks(networks, args.count, seed=args.seed)
        if not args.quiet:
            print(f"Sampled {len(ips)} address(es) to test on port {args.port} "
                  f"({args.pings} ping(s) each, timeout {args.timeout}s, "
                  f"concurrency {args.concurrency})...\n")

    # Split into batches if --pause-every is set; otherwise one big batch.
    batch_size = args.pause_every if args.pause_every and args.pause_every > 0 else len(ips)
    batches = [ips[i:i + batch_size] for i in range(0, len(ips), batch_size)] if ips else []

    results = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=args.concurrency) as executor:
        for batch_num, batch in enumerate(batches, start=1):
            future_to_ip = {
                executor.submit(tcping_host, ip, args.port, args.timeout, args.pings): ip
                for ip in batch
            }
            for future in concurrent.futures.as_completed(future_to_ip):
                r = future.result()
                results.append(r)
                if not args.quiet:
                    print(format_row(r))

            is_last_batch = batch_num == len(batches)
            if args.pause_every and not is_last_batch:
                if not args.quiet:
                    print(f"-- tested {len(results)} IP(s), pausing for {args.pause_seconds}s --")
                time.sleep(args.pause_seconds)

    if args.sort:
        results.sort(key=lambda r: (r["avg_ms"] is None, r["avg_ms"] if r["avg_ms"] is not None else float("inf")))

    reachable = [r for r in results if r["successes"] > 0]
    print("\n--- Summary ---")
    print(f"Tested: {len(results)}   Reachable: {len(reachable)}   Unreachable: {len(results) - len(reachable)}")
    if reachable:
        avgs = [r["avg_ms"] for r in reachable]
        print(f"Latency (avg across hosts): min={min(avgs):.2f}ms  "
              f"mean={mean(avgs):.2f}ms  max={max(avgs):.2f}ms")
        best = min(reachable, key=lambda r: r["avg_ms"])
        print(f"Fastest host: {best['ip']} ({best['avg_ms']}ms avg)")

    if args.sort and not args.quiet:
        print("\n--- Sorted results (fastest first) ---")
        for r in results:
            print(format_row(r))

    if args.csv:
        with open(args.csv, "w", newline="") as f:
            writer = csv.DictWriter(f, fieldnames=list(results[0].keys()) if results else
                                     ["ip", "port", "attempts", "successes", "loss_pct",
                                      "min_ms", "avg_ms", "max_ms", "med_ms"])
            writer.writeheader()
            writer.writerows(results)
        print(f"\nResults written to {args.csv}")


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\nInterrupted.", file=sys.stderr)
        sys.exit(130)