"""Tests unitaires locaux pour le pipeline Tâche 6 (collecte, scénarios et adaptateur ML)."""

from collections import Counter
from pathlib import Path
import random
import socket
import struct
import sys
from types import SimpleNamespace
from unittest import mock

import pandas as pd
import pytest

ROOT = Path(__file__).resolve().parents[2]
SCRIPTS_DIR = ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import collect_data  # noqa: E402
import prepare_ml_dataset  # noqa: E402
import run_dns_scenario  # noqa: E402


def _make_dns_response(rcode: int = 0, ad: bool = False, ancount: int = 1, txid: int = 0x1234) -> bytes:
    flags = 0x8180 | (0x0020 if ad else 0) | (rcode & 0x0F)
    return struct.pack("!HHHHHH", txid, flags, 1, ancount, 0, 0) + b"\x00\x00\x01\x00\x01"


def test_prepare_dataset_mixed_iso8601_and_rates():
    raw = pd.DataFrame(
        [
            {
                "timestamp": "2026-12-02 10:00:00+00:00",
                "unbound_scrape_timestamp": 1796205600.0,
                "unbound_queries_total": 100.0,
                "unbound_cache_hits_total": 40.0,
                "unbound_cache_misses_total": 60.0,
                "unbound_queries_timed_out_total": 0.0,
                "unbound_answers_noerror_total": 90.0,
                "unbound_answers_nxdomain_total": 10.0,
                "unbound_answers_servfail_total": 0.0,
                "unbound_answers_formerr_total": 0.0,
                "unbound_answers_refused_total": 0.0,
                "unbound_recursion_time_avg_seconds": 0.004,
                "resolver_cpu_usage_percent": 12.0,
                "resolver_memory_usage_percent": 35.0,
            },
            {
                "timestamp": "2026-12-02 10:00:15.250000+00:00",
                "unbound_scrape_timestamp": 1796205615.0,
                "unbound_queries_total": 160.0,
                "unbound_cache_hits_total": 70.0,
                "unbound_cache_misses_total": 90.0,
                "unbound_queries_timed_out_total": 0.0,
                "unbound_answers_noerror_total": 135.0,
                "unbound_answers_nxdomain_total": 22.0,
                "unbound_answers_servfail_total": 3.0,
                "unbound_answers_formerr_total": 0.0,
                "unbound_answers_refused_total": 0.0,
                "unbound_recursion_time_avg_seconds": 0.005,
                "resolver_cpu_usage_percent": 15.0,
                "resolver_memory_usage_percent": 36.0,
            },
        ]
    )

    prepared = collect_data.prepare_dataset(raw, step=15)
    assert len(prepared) == 2
    assert bool(prepared.loc[0, "has_gap"]) is True
    assert bool(prepared.loc[1, "has_gap"]) is False
    assert bool(prepared.loc[1, "unbound_counter_reset"]) is False
    assert prepared.loc[1, "unbound_query_rate_per_sec"] == pytest.approx(4.0)
    assert prepared.loc[1, "unbound_nxdomain_percent"] == pytest.approx(20.0)
    assert prepared.loc[1, "unbound_servfail_percent"] == pytest.approx(5.0)
    assert prepared.loc[1, "unbound_error_percent"] == pytest.approx(5.0)
    assert prepared.loc[1, "unbound_avg_latency_ms"] == pytest.approx(5.0)


def test_prepare_dataset_detects_counter_reset():
    raw = pd.DataFrame(
        [
            {
                "timestamp": "2026-12-02T10:00:00Z",
                "unbound_scrape_timestamp": 1796205600.0,
                "unbound_queries_total": 200.0,
                "unbound_answers_nxdomain_total": 10.0,
                "unbound_answers_servfail_total": 0.0,
                "unbound_queries_timed_out_total": 0.0,
            },
            {
                "timestamp": "2026-12-02T10:00:15Z",
                "unbound_scrape_timestamp": 1796205615.0,
                "unbound_queries_total": 5.0,
                "unbound_answers_nxdomain_total": 1.0,
                "unbound_answers_servfail_total": 0.0,
                "unbound_queries_timed_out_total": 0.0,
            },
        ]
    )

    prepared = collect_data.prepare_dataset(raw, step=15)
    assert bool(prepared.loc[1, "unbound_counter_reset"]) is True
    assert pd.isna(prepared.loc[1, "unbound_query_rate_per_sec"])


def test_build_ml_dataset_mixed_timestamps_and_outage_windows():
    sup = pd.DataFrame(
        [
            {
                "timestamp": "2026-12-02 10:00:15+00:00",
                "prom_window_start": "2026-12-02 10:00:00+00:00",
                "prom_window_end": "2026-12-02 10:00:15+00:00",
                "has_gap": False,
                "unbound_counter_reset": False,
                "unbound_query_rate_per_sec": 4.0,
                "unbound_error_percent": 0.0,
                "unbound_servfail_percent": 0.0,
                "unbound_nxdomain_percent": 10.0,
                "resolver_cpu_usage_percent": 11.0,
                "resolver_memory_usage_percent": 32.0,
            },
            {
                "timestamp": "2026-12-02 10:00:30.400000+00:00",
                "prom_window_start": "2026-12-02 10:00:15+00:00",
                "prom_window_end": "2026-12-02 10:00:30.400000+00:00",
                "has_gap": False,
                "unbound_counter_reset": False,
                "unbound_query_rate_per_sec": 0.5,
                "unbound_error_percent": 100.0,
                "unbound_servfail_percent": 100.0,
                "unbound_nxdomain_percent": 0.0,
                "resolver_cpu_usage_percent": 12.0,
                "resolver_memory_usage_percent": 32.0,
            },
        ]
    )
    scen = pd.DataFrame(
        [
            {
                "timestamp": "2026-12-02 10:00:15.100000+00:00",
                "window_start": "2026-12-02 10:00:00.100000+00:00",
                "window_end": "2026-12-02 10:00:15.100000+00:00",
                "transport": "doh",
                "dnssec": 1,
                "client_avg_latency_ms": 6.2,
                "avg_response_size": 124.0,
                "unique_domain_ratio": 0.25,
            },
            {
                "timestamp": "2026-12-02 10:00:30+00:00",
                "window_start": "2026-12-02 10:00:15+00:00",
                "window_end": "2026-12-02 10:00:30+00:00",
                "transport": "doh",
                "dnssec": 1,
                "client_avg_latency_ms": 2000.0,
                "avg_response_size": float("nan"),
                "unique_domain_ratio": 0.5,
            },
        ]
    )

    strict_df, strict_rejected = prepare_ml_dataset.build_ml_dataset(sup, scenario_df=scen)
    assert len(strict_df) == 1
    assert len(strict_rejected) == 1
    assert "missing:avg_response_size" in strict_rejected[0]["reasons"]

    outage_df, outage_rejected = prepare_ml_dataset.build_ml_dataset(
        sup,
        scenario_df=scen,
        allow_missing_response_size=True,
    )
    assert len(outage_df) == 2
    assert len(outage_rejected) == 0
    assert list(outage_df.columns) == prepare_ml_dataset.TASK7_COLUMNS
    assert pd.isna(outage_df.loc[1, "avg_response_size"])


def test_build_dns_query_qtype_and_random_subdomain():
    pkt = run_dns_scenario.build_dns_query(
        "t1.lab.test",
        qtype=run_dns_scenario.QTYPE_MAP["TXT"],
        dnssec_ok=True,
        txid=0x4321,
    )
    txid, flags, qdcount, _, _, arcount = struct.unpack("!HHHHHH", pkt[:12])
    assert txid == 0x4321
    assert flags == 0x0100
    assert qdcount == 1
    assert arcount == 1  # OPT record pour DNSSEC
    assert struct.pack("!HH", 16, 1) in pkt  # QTYPE=TXT (16), QCLASS=IN (1)

    sub = run_dns_scenario.resolve_query_domain("t1.lab.test", random_subdomain=True)
    assert sub.endswith(".t1.lab.test")
    assert len(sub.split(".")[0]) == 12


def test_dot_session_reuses_connection_and_reconnects_on_drop():
    resp = _make_dns_response(rcode=0, ad=True)
    framed_resp = struct.pack("!H", len(resp)) + resp

    class FakeTlsSocket:
        def __init__(self, drop_first_recv: bool = False):
            self.sent = []
            self.closed = False
            self._buf = b""
            self._drop_first_recv = drop_first_recv

        def settimeout(self, timeout):
            self.timeout = timeout

        def sendall(self, data):
            self.sent.append(data)
            if not self._drop_first_recv:
                self._buf = framed_resp

        def recv(self, n):
            if self._drop_first_recv:
                self._drop_first_recv = False
                return b""
            out, self._buf = self._buf[:n], self._buf[n:]
            return out

        def close(self):
            self.closed = True

    sock1 = FakeTlsSocket(drop_first_recv=False)
    sock2 = FakeTlsSocket(drop_first_recv=False)
    # First socket works for 2 calls, then fails on 3rd, prompting reconnect to sock2
    socks = [sock1, sock2]
    created = []

    class FakeCtx:
        def wrap_socket(self, raw, server_hostname=None):
            s = socks.pop(0)
            created.append(s)
            return s

    with (
        mock.patch.object(run_dns_scenario, "_build_ssl_context", return_value=FakeCtx()),
        mock.patch.object(socket, "create_connection", side_effect=lambda *a, **kw: mock.MagicMock()),
    ):
        with run_dns_scenario.DotSession("10.10.10.20") as session:
            r1 = session.send(b"q1")
            r2 = session.send(b"q2")
            assert r1 == resp and r2 == resp
            assert len(created) == 1
            assert len(sock1.sent) == 2

            # Simulate remote idle close before 3rd query
            sock1._drop_first_recv = True
            r3 = session.send(b"q3")
            assert r3 == resp
            assert len(created) == 2


def test_verify_preconditions_dnssec_and_doh_missing_deps():
    ad_resp = _make_dns_response(rcode=0, ad=True)
    servfail_resp = _make_dns_response(rcode=2, ad=False)

    fake_session = mock.MagicMock()
    fake_session.__enter__.return_value = fake_session
    fake_session.send.side_effect = lambda q, timeout=3.0: _make_dns_response(
        rcode=0, ad=True, txid=struct.unpack("!H", q[:2])[0]
    )
    with mock.patch.object(run_dns_scenario, "create_session", return_value=fake_session):
        ok, msg = run_dns_scenario.verify_preconditions("10.10.10.20", "classic", dnssec=1)
        assert ok is True
        assert "AD=True" in msg

    fake_session.send.side_effect = lambda q, timeout=3.0: _make_dns_response(
        rcode=2, ad=False, txid=struct.unpack("!H", q[:2])[0]
    )
    with mock.patch.object(run_dns_scenario, "create_session", return_value=fake_session):
        ok_strict, _ = run_dns_scenario.verify_preconditions("10.10.10.20", "classic", dnssec=1)
        ok_verified, _ = run_dns_scenario.verify_preconditions(
            "10.10.10.20", "classic", dnssec=1, dnssec_mode_verified=True
        )
        assert ok_strict is False
        assert ok_verified is True

    with mock.patch.dict(sys.modules, {"httpx": None}):
        ok_doh, msg_doh = run_dns_scenario.verify_preconditions("10.10.10.20", "doh", dnssec=0)
        assert ok_doh is False
        assert "HTTP/2" in msg_doh


def test_doh_session_uses_http2_client_and_retries_transient_http_error():
    resp_bytes = _make_dns_response(rcode=0, ad=True)

    class FakeTimeout(Exception):
        pass

    class FakeHttpError(Exception):
        pass

    client1 = mock.MagicMock()
    client1.post.side_effect = [
        SimpleNamespace(status_code=200, content=resp_bytes),
        FakeHttpError("stream reset"),
    ]
    client2 = mock.MagicMock()
    client2.post.return_value = SimpleNamespace(status_code=200, content=resp_bytes)
    fake_httpx = SimpleNamespace(
        Client=mock.MagicMock(side_effect=[client1, client2]),
        TimeoutException=FakeTimeout,
        HTTPError=FakeHttpError,
    )
    fake_h2 = SimpleNamespace()

    with mock.patch.dict(sys.modules, {"httpx": fake_httpx, "h2": fake_h2}):
        with run_dns_scenario.DohSession("10.10.10.20", ca_file="/tmp/ca.crt", tls_hostname="resolver.lab.test") as session:
            assert session.url == "https://10.10.10.20/dns-query"
            assert session.send(b"dns-query-1") == resp_bytes
            assert session.send(b"dns-query-2") == resp_bytes

    assert fake_httpx.Client.call_count == 2
    assert fake_httpx.Client.call_args_list[0].kwargs["http2"] is True
    assert fake_httpx.Client.call_args_list[0].kwargs["verify"] == "/tmp/ca.crt"
    assert fake_httpx.Client.call_args_list[0].kwargs["headers"]["Host"] == "resolver.lab.test"
    assert client1.post.call_args_list[0].kwargs["extensions"] == {"sni_hostname": "resolver.lab.test"}
    client1.close.assert_called_once()
    client2.close.assert_called_once()


def test_dot_session_does_not_double_wait_on_timeout_and_checks_txid():
    with pytest.raises(ValueError, match="TXID"):
        run_dns_scenario.parse_dns_response(_make_dns_response(txid=0x1111), expected_txid=0x2222)

    sock = mock.MagicMock()
    sock.recv.side_effect = TimeoutError("timed out")
    ctx = mock.MagicMock()
    ctx.wrap_socket.return_value = sock
    with (
        mock.patch.object(run_dns_scenario, "_build_ssl_context", return_value=ctx),
        mock.patch.object(socket, "create_connection", return_value=mock.MagicMock()),
    ):
        with run_dns_scenario.DotSession("10.10.10.20") as session:
            with pytest.raises(TimeoutError):
                session.send(b"q1", timeout=0.5)
            # Timeout should close immediately and NOT reconnect/retry a second time
            assert ctx.wrap_socket.call_count == 1
            sock.close.assert_called_once()


def test_build_ml_dataset_rejects_mismatch_and_gap():
    sup = pd.DataFrame(
        [
            {
                "timestamp": "2026-12-02 10:00:15+00:00",
                "prom_window_start": "2026-12-02 10:00:00+00:00",
                "prom_window_end": "2026-12-02 10:00:15+00:00",
                "has_gap": True,
                "unbound_counter_reset": False,
                "unbound_query_rate_per_sec": 4.0,
                "unbound_error_percent": 0.0,
                "unbound_servfail_percent": 0.0,
                "unbound_nxdomain_percent": 0.0,
                "resolver_cpu_usage_percent": 10.0,
                "resolver_memory_usage_percent": 30.0,
            }
        ]
    )
    scen = pd.DataFrame(
        [
            {
                "timestamp": "2026-12-02 10:00:15+00:00",
                "window_start": "2026-12-02 10:00:00+00:00",
                "window_end": "2026-12-02 10:00:15+00:00",
                "transport": "classic",
                "dnssec": 0,
                "client_avg_latency_ms": 2.0,
                "avg_response_size": 55.0,
                "unique_domain_ratio": 0.2,
            }
        ]
    )
    df, rejected = prepare_ml_dataset.build_ml_dataset(sup, scenario_df=scen)
    assert df.empty
    assert rejected[0]["reasons"] == ["no_valid_supervision_window"]


def test_build_ml_dataset_preserves_zero_qrate_total_outage_window():
    sup = pd.DataFrame(
        [
            {
                "timestamp": "2026-12-02 14:23:21+00:00",
                "prom_window_start": "2026-12-02 14:23:06+00:00",
                "prom_window_end": "2026-12-02 14:23:21+00:00",
                "has_gap": False,
                "unbound_counter_reset": False,
                "unbound_query_rate_per_sec": 0.0,
                "unbound_error_percent": float("nan"),
                "unbound_servfail_percent": float("nan"),
                "unbound_nxdomain_percent": float("nan"),
                "resolver_cpu_usage_percent": 4.0,
                "resolver_memory_usage_percent": 38.7,
            }
        ]
    )
    scen = pd.DataFrame(
        [
            {
                "timestamp": "2026-12-02 14:23:21.810+00:00",
                "window_start": "2026-12-02 14:23:06.810+00:00",
                "window_end": "2026-12-02 14:23:21.810+00:00",
                "transport": "classic",
                "dnssec": 1,
                "total_queries": 8,
                "client_error_count": 8,
                "client_servfail_count": 0,
                "client_nxdomain_count": 0,
                "client_avg_latency_ms": 1812.591,
                "avg_response_size": float("nan"),
                "unique_domain_ratio": 0.625,
            }
        ]
    )

    outage_df, rejected = prepare_ml_dataset.build_ml_dataset(
        sup,
        scenario_df=scen,
        allow_missing_response_size=True,
    )
    assert len(outage_df) == 1
    assert len(rejected) == 0
    assert outage_df.loc[0, "query_rate"] == 0.0
    assert outage_df.loc[0, "error_rate"] == pytest.approx(100.0)
    assert outage_df.loc[0, "servfail_rate"] == pytest.approx(0.0)
    assert outage_df.loc[0, "nxdomain_rate"] == pytest.approx(0.0)
    assert pd.isna(outage_df.loc[0, "avg_response_size"])


def _decode_qname(pkt: bytes) -> str:
    labels = []
    idx = 12
    while idx < len(pkt):
        length = pkt[idx]
        if length == 0:
            break
        idx += 1
        labels.append(pkt[idx : idx + length].decode("ascii"))
        idx += length
    return ".".join(labels)


def _run_mocked_scenario(tmp_path: Path, argv: list[str]) -> list[str]:
    sent_domains = []
    time_calls = 0

    def fake_time() -> float:
        nonlocal time_calls
        time_calls += 1
        if time_calls <= 2:
            return 1000.0  # line 477 (scenario_id) + line 483 (start_aligned=1005.0, active_end=1019.75)
        return 1005.25 + len(sent_domains) * 1.25

    class FakeSession:
        def __enter__(self):
            return self

        def __exit__(self, exc_type, exc, tb):
            return False

        def send(self, query: bytes, timeout: float = 2.0) -> bytes:
            sent_domains.append(_decode_qname(query))
            txid = struct.unpack("!H", query[:2])[0]
            return _make_dns_response(rcode=0, ad=True, txid=txid)

    with (
        mock.patch.object(sys, "argv", ["run_dns_scenario.py", *argv]),
        mock.patch.object(run_dns_scenario, "verify_preconditions", return_value=(True, "ok")),
        mock.patch.object(run_dns_scenario, "create_session", return_value=FakeSession()),
        mock.patch.object(run_dns_scenario.time, "time", side_effect=fake_time),
        mock.patch.object(run_dns_scenario.time, "sleep", return_value=None),
    ):
        run_dns_scenario.main()

    return sent_domains


def test_select_pool_domain_round_robin_cycle_and_distribution():
    pool = run_dns_scenario.build_domain_pool(unique_count=6, nxdomain_ratio=0.2)
    assert len(pool) == 6

    sampled = [run_dns_scenario.select_pool_domain(pool, "round-robin", i) for i in range(18)]
    assert sampled == pool * 3

    counts = Counter(sampled)
    assert len(counts) == 6
    assert set(counts.values()) == {3}
    assert counts["nonexistent-0.lab.test"] / len(sampled) == pytest.approx(1 / 6)

    with mock.patch.object(random, "choice", return_value="mail.lab.test") as mocked_choice:
        chosen = run_dns_scenario.select_pool_domain(pool, "random", 0)
        assert chosen == "mail.lab.test"
        mocked_choice.assert_called_once_with(pool)


def test_comparable_transports_share_exact_sequence_and_random_default_preserved(tmp_path: Path):
    sequences = {}
    for transport in ("classic", "dot", "doh"):
        out_csv = tmp_path / f"{transport}.csv"
        sequences[transport] = _run_mocked_scenario(
            tmp_path,
            [
                "--transport",
                transport,
                "--dnssec",
                "1",
                "--duration",
                "15",
                "--qps",
                "4",
                "--qtype",
                "A",
                "--unique-pool",
                "6",
                "--nxdomain-ratio",
                "0.2",
                "--selection-mode",
                "round-robin",
                "--prom-url",
                "",
                "--output",
                str(out_csv),
            ],
        )

    assert len(sequences["classic"]) == 12  # 2 cycles complets de pool=6
    assert sequences["classic"] == sequences["dot"] == sequences["doh"]
    assert set(Counter(sequences["classic"]).values()) == {2}

    # Mode random par défaut conservé (random.choice appelé)
    out_rand = tmp_path / "default_random.csv"
    with mock.patch.object(random, "choice", return_value="mail.lab.test") as mocked_choice:
        rand_domains = _run_mocked_scenario(
            tmp_path,
            [
                "--transport",
                "classic",
                "--dnssec",
                "0",
                "--duration",
                "15",
                "--qps",
                "4",
                "--prom-url",
                "",
                "--output",
                str(out_rand),
            ],
        )
    assert mocked_choice.call_count == len(rand_domains)
    assert set(rand_domains) == {"mail.lab.test"}

    # Absence de régression sur --random-subdomain (préfixe aléatoire 12 chars + domaine du pool)
    pool = run_dns_scenario.build_domain_pool(unique_count=6, nxdomain_ratio=0.2)
    out_sub = tmp_path / "dot_random_sub.csv"
    sub_domains = _run_mocked_scenario(
        tmp_path,
        [
            "--transport",
            "dot",
            "--dnssec",
            "1",
            "--duration",
            "15",
            "--qps",
            "4",
            "--qtype",
            "TXT",
            "--random-subdomain",
            "--unique-pool",
            "6",
            "--nxdomain-ratio",
            "0.2",
            "--prom-url",
            "",
            "--output",
            str(out_sub),
        ],
    )
    assert len(sub_domains) == 12
    assert len(set(sub_domains)) == 12
    for d in sub_domains:
        prefix, base = d.split(".", 1)
        assert len(prefix) == 12
        assert base in pool
