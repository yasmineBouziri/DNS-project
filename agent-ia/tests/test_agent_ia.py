"""Tests unitaires et d'intégration hors-ligne pour l'Agent IA (sans VM ni réseau)."""

import builtins
import json
import os
from pathlib import Path
import shutil
import sys
import time

import pytest
from jsonschema import ValidationError

AGENT_IA_ROOT = Path(__file__).resolve().parents[1]
AGENT_SRC = AGENT_IA_ROOT / "agent"
REPO_ROOT = AGENT_IA_ROOT.parent
if str(AGENT_SRC) not in sys.path:
    sys.path.insert(0, str(AGENT_SRC))

import agent  # noqa: E402
import relay_alerts  # noqa: E402

SCHEMA = json.loads((AGENT_IA_ROOT / "schemas" / "alerte.schema.json").read_text(encoding="utf-8-sig"))


def _make_alert(**overrides):
    base = {
        "alert_id": "ALR-20261203-0001",
        "timestamp": "2026-12-03T01:00:00Z",
        "anomaly_type": "flood",
        "severity": "high",
        "score": 0.92,
        "source_ip": "10.10.10.40",
        "target": "resolver (10.10.10.20)",
        "transport": "classic",
        "features": {"qps": 120.5, "nxdomain_rate": 35.0},
    }
    base.update(overrides)
    return base


def _patch_agent_dirs(monkeypatch, tmp_path: Path):
    inbox = tmp_path / "alertes"
    done = inbox / "traitees"
    invalid = inbox / "invalides"
    journal = tmp_path / "journal" / "actions.jsonl"
    monkeypatch.setattr(agent, "INBOX", inbox)
    monkeypatch.setattr(agent, "DONE", done)
    monkeypatch.setattr(agent, "INVALID", invalid)
    monkeypatch.setattr(agent, "JOURNAL", journal)
    return inbox, done, invalid, journal


def test_validate_correct_alert_and_reject_malformed():
    valid_alert = _make_alert()
    checked = agent.check_alert(valid_alert, SCHEMA)
    assert checked["alert_id"] == "ALR-20261203-0001"
    assert checked["source_ip"] == "10.10.10.40"

    missing_ts = _make_alert()
    del missing_ts["timestamp"]
    with pytest.raises(ValidationError):
        agent.check_alert(missing_ts, SCHEMA)

    bad_type = _make_alert(anomaly_type="bgp_hijack")
    with pytest.raises(ValidationError):
        agent.check_alert(bad_type, SCHEMA)

    bad_ip = _make_alert(source_ip="999.999.1.1")
    with pytest.raises(ValueError):
        agent.check_alert(bad_ip, SCHEMA)


def test_timestamp_iso8601_validation():
    for ok_ts in (
        "2026-12-03T01:00:00Z",
        "2026-12-03 01:00:00+00:00",
        "2026-12-03 01:00:00.123456+00:00",
        "2026-12-03T01:00:00.500Z",
    ):
        res = agent.check_alert(_make_alert(timestamp=ok_ts), SCHEMA)
        assert res["timestamp"] == ok_ts

    for bad_ts in ("not-a-timestamp", "2026-12-03", "2026-13-45T99:00:00Z"):
        with pytest.raises(ValueError):
            agent.check_alert(_make_alert(timestamp=bad_ts), SCHEMA)


def test_lab_and_ipv4_ipv6_protection_and_normalization():
    protected_cases = [
        "10.10.10.10",             # client
        "10.10.10.20",             # resolver
        "10.10.20.30",             # primary
        "10.10.20.31",             # secondary
        "10.10.30.50",             # supervision
        "10.10.10.1",              # router
        "10.10.20.1",              # router
        "10.10.30.1",              # router
        "127.0.0.1",               # IPv4 loopback
        "127.0.1.1",               # IPv4 loopback range
        "::1",                     # IPv6 loopback
        "0:0:0:0:0:0:0:1",         # IPv6 loopback non compressée
        "::ffff:10.10.10.10",      # IPv4-mapped client
        "::ffff:10.10.10.20",      # IPv4-mapped resolver
        "::ffff:127.0.0.1",        # IPv4-mapped loopback
    ]
    for raw_ip in protected_cases:
        alert = _make_alert(source_ip=raw_ip, anomaly_type="flood", severity="critical")
        checked = agent.check_alert(alert, SCHEMA)
        actions = agent.propose_actions(checked)
        assert len(actions) == 1
        assert actions[0]["action"] == "notify_only"
        assert agent.apply_action(
            {"action": "block_ip", "target_ip": raw_ip, "command": "sim"},
            real=False,
        ) == "REFUSÉE : IP protégée"

    # IPv6 externe autorisée et normalisée (non protégée)
    ext_v6 = _make_alert(source_ip="2001:0db8:0000:0000:0000:0000:0000:0042", anomaly_type="tunneling")
    checked_v6 = agent.check_alert(ext_v6, SCHEMA)
    assert checked_v6["source_ip"] == "2001:db8::42"
    actions_v6 = agent.propose_actions(checked_v6)
    assert any(a["action"] == "block_ip" and a["target_ip"] == "2001:db8::42" for a in actions_v6)


@pytest.mark.parametrize(
    "anomaly_type,source_ip,expected_actions",
    [
        ("flood", "10.10.10.40", {"rate_limit", "block_ip"}),
        ("flood", "unknown", {"rate_limit_global", "notify_only"}),
        ("tunneling", "10.10.10.40", {"block_ip", "notify_only"}),
        ("nxdomain_burst", "10.10.10.40", {"rate_limit", "notify_only"}),
        ("amplification", "10.10.10.40", {"rate_limit", "notify_only"}),
        ("amplification", "unknown", {"rate_limit_global", "notify_only"}),
        ("unknown", "unknown", {"notify_only"}),
    ],
)
def test_proposals_cover_all_five_anomaly_types(anomaly_type, source_ip, expected_actions):
    alert = _make_alert(anomaly_type=anomaly_type, source_ip=source_ip, severity="high")
    actions = agent.propose_actions(alert)
    proposed_names = {a["action"] for a in actions}
    assert expected_actions.issubset(proposed_names)
    for a in actions:
        if a["command"] is not None:
            assert a["command"].startswith("[SIMULATION DRY-RUN]")
            assert "iptables" not in a["command"]


def test_transport_awareness_classic_dot_doh():
    expected_channels = {
        "classic": "UDP/53",
        "dot": "TCP/853",
        "doh": "TCP/443",
    }
    for transport, channel in expected_channels.items():
        alert = _make_alert(transport=transport, anomaly_type="flood", source_ip="10.10.10.40")
        actions = agent.propose_actions(alert)
        coercive = [a for a in actions if a["action"] != "notify_only"]
        assert coercive
        for a in coercive:
            assert a["transport"] == transport
            assert channel in a["explanation"]
            assert channel in a["command"]
            assert channel in a["justification"]


def test_dry_run_refusal_utf8_no_bom_and_no_overwrite(monkeypatch, tmp_path: Path):
    inbox, done, invalid, journal = _patch_agent_dirs(monkeypatch, tmp_path)
    inbox.mkdir(parents=True)

    # 1. Alerte acceptée en dry-run puis seconde alerte refusée par l'utilisateur
    f1 = inbox / "alerts.json"
    f1.write_text(json.dumps(_make_alert(alert_id="ALR-ACCEPT", severity="medium")), encoding="utf-8")
    monkeypatch.setattr(builtins, "input", lambda _: "o")
    assert agent.process(f1, SCHEMA, real=False) == "done"

    f2 = inbox / "alerts.json"
    f2.write_text(json.dumps(_make_alert(alert_id="ALR-REFUSE", severity="medium")), encoding="utf-8")
    monkeypatch.setattr(builtins, "input", lambda _: "n")
    assert agent.process(f2, SCHEMA, real=False) == "done"

    # Vérifier absence d'écrasement dans traitees/
    done_files = sorted(p.name for p in done.glob("*.json"))
    assert len(done_files) == 2
    assert "alerts.json" in done_files

    # Vérifier absence d'écrasement dans invalides/
    for idx in range(2):
        bad = inbox / "corrupt.json"
        bad.write_text("{not-json", encoding="utf-8")
        assert agent.process(bad, SCHEMA, real=False) == "invalid"
    assert len(list(invalid.glob("*.json"))) == 2

    # Vérifier journal UTF-8 sans BOM
    raw_bytes = journal.read_bytes()
    assert not raw_bytes.startswith(b"\xef\xbb\xbf")
    entries = [json.loads(line) for line in raw_bytes.decode("utf-8").splitlines()]
    decisions = [e for e in entries if e["event"] == "decision"]
    assert any(d["alert_id"] == "ALR-ACCEPT" and d["approved"] is True and d["result"] == "dry-run (non exécuté)" for d in decisions)
    assert any(d["alert_id"] == "ALR-REFUSE" and d["approved"] is False and d["result"] == "refused" for d in decisions)


def test_eoferror_and_not_implemented_preserve_alert_without_loss(monkeypatch, tmp_path: Path):
    inbox, done, _, journal = _patch_agent_dirs(monkeypatch, tmp_path)
    inbox.mkdir(parents=True)

    # EOFError pendant ask_human : le fichier reste dans alertes/ (pas déplacé dans traitees/)
    f_eof = inbox / "eof_case.json"
    f_eof.write_text(json.dumps(_make_alert(alert_id="ALR-EOF")), encoding="utf-8")

    def raise_eof(_prompt):
        raise EOFError("stdin closed")

    monkeypatch.setattr(builtins, "input", raise_eof)
    assert agent.process(f_eof, SCHEMA, real=False) == "aborted"
    assert f_eof.exists()
    assert not (done / "eof_case.json").exists()

    # NotImplementedError en --real : erreur journalisée, fichier préservé dans alertes/
    f_real = inbox / "real_case.json"
    f_real.write_text(json.dumps(_make_alert(alert_id="ALR-REAL")), encoding="utf-8")
    monkeypatch.setattr(builtins, "input", lambda _: "o")
    assert agent.process(f_real, SCHEMA, real=True) == "aborted"
    assert f_real.exists()
    assert not (done / "real_case.json").exists()

    entries = [json.loads(line) for line in journal.read_text(encoding="utf-8").splitlines()]
    error_types = [e.get("error_type") for e in entries if e["event"] == "processing_error"]
    assert "EOFError" in error_types
    assert "NotImplementedError" in error_types


def test_relay_t7_alerts_deduplication_preserves_ids_and_logs_errors(tmp_path: Path):
    t7_source = REPO_ROOT / "final" / "results" / "lab_alerts" / "alerts.json"
    expected_alerts = json.loads(t7_source.read_text(encoding="utf-8"))

    dest_dir = tmp_path / "alertes"
    state_path = tmp_path / "journal" / "t7_relay_state.json"
    log_path = tmp_path / "journal" / "transmission.jsonl"

    # 1re transmission : toutes les 400 alertes transmises, IDs conservés
    s1 = relay_alerts.relay_alerts(
        source_path=t7_source,
        dest_dir=dest_dir,
        schema_path=AGENT_IA_ROOT / "schemas" / "alerte.schema.json",
        state_path=state_path,
        log_path=log_path,
    )
    assert s1["read"] == len(expected_alerts) == 400
    assert s1["transmitted"] == 400
    assert s1["duplicates_skipped"] == 0
    assert s1["invalid_skipped"] == 0
    out_file = Path(s1["output_file"])
    assert out_file.exists()
    relayed = json.loads(out_file.read_text(encoding="utf-8"))
    assert [a["alert_id"] for a in relayed] == [a["alert_id"] for a in expected_alerts]

    # 2e transmission sur le même fichier : 0 doublon réémis
    s2 = relay_alerts.relay_alerts(
        source_path=t7_source,
        dest_dir=dest_dir,
        schema_path=AGENT_IA_ROOT / "schemas" / "alerte.schema.json",
        state_path=state_path,
        log_path=log_path,
    )
    assert s2["transmitted"] == 0
    assert s2["duplicates_skipped"] == 400
    assert len(list(dest_dir.glob("*.json"))) == 1

    # Source manquante journalisée dans transmission.jsonl
    with pytest.raises(FileNotFoundError):
        relay_alerts.relay_alerts(
            source_path=tmp_path / "missing.json",
            dest_dir=dest_dir,
            state_path=state_path,
            log_path=log_path,
        )
    logs = [json.loads(line) for line in log_path.read_text(encoding="utf-8").splitlines()]
    assert any(entry["event"] == "relay_error" for entry in logs)


def test_relay_corrupt_source_partial_batch_corrupt_state_atomic_and_features(monkeypatch, tmp_path: Path):
    dest_dir = tmp_path / "alertes"
    state_path = tmp_path / "journal" / "t7_relay_state.json"
    log_path = tmp_path / "journal" / "transmission.jsonl"
    schema_path = AGENT_IA_ROOT / "schemas" / "alerte.schema.json"

    # 1. Fichier .tmp abandonné ancien nettoyé, .tmp récent conservé, agent ignore .tmp
    dest_dir.mkdir(parents=True)
    stale_tmp = dest_dir / ".t7_old.json.tmp"
    stale_tmp.write_text("{", encoding="utf-8")
    old_ts = time.time() - 120
    os.utime(stale_tmp, (old_ts, old_ts))
    fresh_tmp = dest_dir / ".t7_fresh.json.tmp"
    fresh_tmp.write_text("{", encoding="utf-8")
    assert list(dest_dir.glob("*.json")) == []

    # 2. JSON source corrompu -> relay_error journalisé, aucun .json publié
    bad_src = tmp_path / "bad.json"
    bad_src.write_text("{corrupt", encoding="utf-8")
    with pytest.raises(ValueError):
        relay_alerts.relay_alerts(bad_src, dest_dir, schema_path, state_path, log_path)
    assert not stale_tmp.exists()
    assert fresh_tmp.exists()
    assert list(dest_dir.glob("*.json")) == []

    # 3. Lot mixte (2 valides + 1 invalide) + écriture atomique via .tmp -> replace()
    mixed_src = tmp_path / "mixed.json"
    a1 = _make_alert(alert_id="ALR-MIX-1", features={"qps": 100.0, "nxdomain_rate": 10.0})
    a2 = _make_alert(alert_id="ALR-MIX-2", features={"qps": 200.0, "nxdomain_rate": 10.0})
    bad_item = {"alert_id": "ALR-BAD", "anomaly_type": "flood"}
    mixed_src.write_text(json.dumps([a1, bad_item, a2]), encoding="utf-8")

    atomic_calls = []
    orig_write_atomic = relay_alerts.write_json_atomic

    def spy_atomic(dest_path: Path, payload: str):
        atomic_calls.append(dest_path)
        tmp_candidate = dest_path.with_name(f".{dest_path.name}.tmp")
        orig_write_atomic(dest_path, payload)
        assert not tmp_candidate.exists()
        assert dest_path.exists()

    monkeypatch.setattr(relay_alerts, "write_json_atomic", spy_atomic)
    res_mix = relay_alerts.relay_alerts(mixed_src, dest_dir, schema_path, state_path, log_path)
    assert len(atomic_calls) == 1
    assert res_mix["transmitted"] == 2
    assert res_mix["invalid_skipped"] == 1

    # 4. Empreinte incluant features : même alert_id/timestamp mais features différents != doublon
    diff_feat_src = tmp_path / "diff_features.json"
    a1_other_feat = _make_alert(alert_id="ALR-MIX-1", features={"qps": 555.0, "nxdomain_rate": 10.0})
    diff_feat_src.write_text(json.dumps([a1_other_feat]), encoding="utf-8")
    res_feat = relay_alerts.relay_alerts(diff_feat_src, dest_dir, schema_path, state_path, log_path)
    assert res_feat["transmitted"] == 1

    # 5. État du relais corrompu -> relay_state_corrupt journalisé, PAS de réinitialisation silencieuse
    state_path.write_text("{corrupt-state", encoding="utf-8")
    with pytest.raises(ValueError, match="corrompu"):
        relay_alerts.relay_alerts(diff_feat_src, dest_dir, schema_path, state_path, log_path)
    logs = [json.loads(line) for line in log_path.read_text(encoding="utf-8").splitlines()]
    events = [e["event"] for e in logs]
    assert "relay_error" in events
    assert "relay_alert_invalid" in events
    assert "relay_state_corrupt" in events


def test_process_alerte_t7_reelle_and_move_error_resilience(monkeypatch, tmp_path: Path):
    inbox, done, _, journal = _patch_agent_dirs(monkeypatch, tmp_path)
    inbox.mkdir(parents=True)

    sample = AGENT_IA_ROOT / "exemples" / "alerte_t7_reelle.json"
    target = inbox / "alerte_t7_reelle.json"
    shutil.copy(sample, target)
    monkeypatch.setattr(builtins, "input", lambda _: "o")

    assert agent.process(target, SCHEMA, real=False) == "done"
    assert not target.exists()
    assert (done / "alerte_t7_reelle.json").exists()

    entries = [json.loads(line) for line in journal.read_text(encoding="utf-8").splitlines()]
    assert len([e for e in entries if e["event"] == "alert_completed"]) == 2
    assert len([e for e in entries if e["event"] == "alert_invalid"]) == 1

    # Erreur de déplacement simulée (PermissionError) : ne fait pas tomber la boucle
    f_err = inbox / "move_fail.json"
    f_err.write_text(json.dumps(_make_alert(alert_id="ALR-MOVE-ERR", source_ip="unknown")), encoding="utf-8")
    monkeypatch.setattr(shutil, "move", mock_raise_permission := (lambda *_a, **_kw: (_ for _ in ()).throw(PermissionError("locked"))))
    assert agent.process(f_err, SCHEMA, real=False) == "move_error"
    entries_after = [json.loads(line) for line in journal.read_text(encoding="utf-8").splitlines()]
    assert any(e["event"] == "move_error" and e["error_type"] == "PermissionError" for e in entries_after)


def test_resume_after_mid_batch_interruption_no_duplicates_no_loss(monkeypatch, tmp_path: Path):
    inbox, done, _, journal = _patch_agent_dirs(monkeypatch, tmp_path)
    inbox.mkdir(parents=True)

    # Lot de 3 alertes :
    # - A1 : flood avec IP (2 actions -> rate_limit + block_ip) -> terminée (alert_completed)
    # - A2 : flood avec IP (2 actions -> rate_limit validée = 1 decision, puis EOFError sur block_ip!)
    # - A3 : unknown (1 action) -> jamais atteinte avant interruption
    a1 = _make_alert(alert_id="ALR-1", anomaly_type="flood", severity="high", source_ip="10.10.10.40")
    a2 = _make_alert(alert_id="ALR-2", anomaly_type="flood", severity="high", source_ip="10.10.10.41")
    a3 = _make_alert(alert_id="ALR-3", anomaly_type="unknown", severity="low", source_ip="unknown")
    batch = inbox / "batch.json"
    batch.write_text(json.dumps([a1, a2, a3]), encoding="utf-8")

    # 1er passage : o, o (A1 complète), o (A2 action 1 décidée), puis EOFError sur A2 action 2!
    responses = iter(["o", "o", "o"])

    def flaky_input(_prompt):
        try:
            return next(responses)
        except StopIteration as exc:
            raise EOFError("stdin interrupted") from exc

    monkeypatch.setattr(builtins, "input", flaky_input)
    assert agent.process(batch, SCHEMA, real=False) == "aborted"
    assert batch.exists()
    assert not (done / "batch.json").exists()

    entries_1 = [json.loads(line) for line in journal.read_text(encoding="utf-8").splitlines()]
    assert [e["alert_id"] for e in entries_1 if e["event"] == "alert_completed"] == ["ALR-1"]
    assert [e["alert_id"] for e in entries_1 if e["event"] == "alert_interrupted"] == ["ALR-2"]
    assert len([e for e in entries_1 if e["event"] == "decision" and e["alert_id"] == "ALR-2"]) == 1

    # Redémarrage : A1 (alert_completed) NE DOIT PAS être retraitée ; A2 (interrompue malgré 1 decision) + A3 doivent l'être
    prompts_on_resume = []

    def resume_input(prompt):
        prompts_on_resume.append(prompt)
        return "o"

    monkeypatch.setattr(builtins, "input", resume_input)
    assert agent.process(batch, SCHEMA, real=False) == "done"
    assert not batch.exists()
    assert (done / "batch.json").exists()

    # A2 (2 actions) + A3 (1 action) = 3 prompts seulement (A1 jamais redemandée!)
    assert len(prompts_on_resume) == 3

    entries_2 = [json.loads(line) for line in journal.read_text(encoding="utf-8").splitlines()]
    completed_ids = [e["alert_id"] for e in entries_2 if e["event"] == "alert_completed"]
    assert completed_ids == ["ALR-1", "ALR-2", "ALR-3"]


def test_single_instance_lock_prevents_concurrent_run(tmp_path: Path):
    lock_file = tmp_path / "journal" / "agent.lock"
    with agent.InstanceLock(lock_file):
        with pytest.raises(RuntimeError, match="autre instance"):
            with agent.InstanceLock(lock_file):
                pass
    # Après libération, un nouveau lancement réussit
    with agent.InstanceLock(lock_file):
        assert lock_file.exists()
