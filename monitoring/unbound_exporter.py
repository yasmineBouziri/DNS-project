#!/usr/bin/env python3
"""Exporter Prometheus minimaliste pour Unbound via unbound-control."""

from http.server import BaseHTTPRequestHandler, HTTPServer
import subprocess

PORT = 9167

METRIC_MAP = {
    "total.num.queries": (
        "unbound_queries_total",
        "counter",
        "Total number of DNS queries received by Unbound.",
    ),
    "total.num.cachehits": (
        "unbound_cache_hits_total",
        "counter",
        "Total number of DNS queries answered from cache.",
    ),
    "total.num.cachemiss": (
        "unbound_cache_misses_total",
        "counter",
        "Total number of DNS queries that missed the cache.",
    ),
    "total.num.queries_timed_out": (
        "unbound_queries_timed_out_total",
        "counter",
        "Total number of DNS queries that timed out.",
    ),
    "total.num.recursivereplies": (
        "unbound_recursive_replies_total",
        "counter",
        "Total number of recursive replies sent.",
    ),
    "num.answer.rcode.NOERROR": (
        "unbound_answers_noerror_total",
        "counter",
        "Total number of NOERROR responses.",
    ),
    "num.answer.rcode.NXDOMAIN": (
        "unbound_answers_nxdomain_total",
        "counter",
        "Total number of NXDOMAIN responses.",
    ),
    "num.answer.rcode.SERVFAIL": (
        "unbound_answers_servfail_total",
        "counter",
        "Total number of SERVFAIL responses.",
    ),
    "num.answer.rcode.FORMERR": (
        "unbound_answers_formerr_total",
        "counter",
        "Total number of FORMERR responses.",
    ),
    "num.answer.rcode.REFUSED": (
        "unbound_answers_refused_total",
        "counter",
        "Total number of REFUSED responses.",
    ),
    "total.recursion.time.avg": (
        "unbound_recursion_time_avg_seconds",
        "gauge",
        "Average recursion time in seconds.",
    ),
    "total.recursion.time.median": (
        "unbound_recursion_time_median_seconds",
        "gauge",
        "Median recursion time in seconds.",
    ),
    "mem.cache.rrset": (
        "unbound_cache_rrset_bytes",
        "gauge",
        "Memory used by the RRset cache in bytes.",
    ),
    "mem.cache.message": (
        "unbound_cache_message_bytes",
        "gauge",
        "Memory used by the message cache in bytes.",
    ),
}


def collect_unbound_metrics() -> str:
    """Interroge unbound-control stats_noreset et formate les métriques Prometheus."""
    lines = [
        "# HELP unbound_up Whether unbound-control stats_noreset succeeded (1 = up, 0 = down).",
        "# TYPE unbound_up gauge",
    ]
    try:
        proc = subprocess.run(
            ["/usr/sbin/unbound-control", "stats_noreset"],
            capture_output=True,
            text=True,
            timeout=5,
            check=True,
        )
    except (subprocess.SubprocessError, OSError):
        lines.append("unbound_up 0")
        return "\n".join(lines) + "\n"

    lines.append("unbound_up 1")
    raw_stats = {}
    for line in proc.stdout.splitlines():
        if "=" not in line:
            continue
        key, value = line.split("=", 1)
        raw_stats[key.strip()] = value.strip()

    for unbound_key, (prom_name, prom_type, help_text) in METRIC_MAP.items():
        if unbound_key not in raw_stats:
            continue
        try:
            num_val = float(raw_stats[unbound_key])
        except ValueError:
            continue
        lines.append(f"# HELP {prom_name} {help_text}")
        lines.append(f"# TYPE {prom_name} {prom_type}")
        lines.append(f"{prom_name} {num_val}")

    return "\n".join(lines) + "\n"


class MetricsHandler(BaseHTTPRequestHandler):
    """Serveur HTTP minimal exposant /metrics pour Prometheus."""

    def do_GET(self):
        if self.path not in ("/metrics", "/"):
            self.send_response(404)
            self.end_headers()
            return
        body = collect_unbound_metrics().encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format, *args):
        return


def main():
    server = HTTPServer(("0.0.0.0", PORT), MetricsHandler)
    server.serve_forever()


if __name__ == "__main__":
    main()
