"""Unit tests for log-file IP extraction (app/log_parser.py)."""

from __future__ import annotations

from pathlib import Path

from app.log_parser import extract_ips

SAMPLES = Path(__file__).resolve().parent.parent / "samples"


def test_auth_log_extraction() -> None:
    line = "Dec  3 01:12:44 host sshd[1]: Failed password for root from 45.155.205.233 port 50122 ssh2"
    result = extract_ips(line + "\n" + line)
    assert result.ips == ["45.155.205.233"]
    assert result.counts["45.155.205.233"] == 2
    assert result.lines_scanned == 2


def test_access_log_extraction() -> None:
    line = '193.32.162.157 - - [03/Dec/2026:05:58:10 +0000] "GET /.env HTTP/1.1" 404 162 "-" "zgrab"'
    assert extract_ips(line).ips == ["193.32.162.157"]


def test_ipv6_and_bracketed_ipv6() -> None:
    text = "Failed password for root from 2a06:4880:1000::b ssh2\n[2606:4700:4700::1111]:443 connected"
    assert extract_ips(text).ips == ["2a06:4880:1000::b", "2606:4700:4700::1111"]


def test_ignores_timestamps_versions_and_invalid_octets() -> None:
    text = "at 10:22:33 version 1.2.3.4.5 bad 999.1.1.1 date [03/Dec/2026:10:22:33 +0000] build 01:23:45"
    assert extract_ips(text).ips == []


def test_ipv4_mapped_counted_once() -> None:
    result = extract_ips("client ::ffff:8.8.4.4 connected")
    assert result.ips == ["8.8.4.4"]
    assert result.counts["8.8.4.4"] == 1


def test_keeps_private_ips_for_reporting() -> None:
    # The parser returns every valid IP; filtering happens in validation so we can say why.
    assert extract_ips("from 10.0.0.5 and 127.0.0.1").ips == ["10.0.0.5", "127.0.0.1"]


def test_trailing_punctuation() -> None:
    assert extract_ips("Blocked 62.102.148.69, then 80.82.77.139.").ips == ["62.102.148.69", "80.82.77.139"]


def test_sample_files() -> None:
    auth = extract_ips((SAMPLES / "auth.log").read_text())
    assert "45.155.205.233" in auth.ips and "10.20.0.15" in auth.ips
    assert auth.counts["45.155.205.233"] == 3
    access = extract_ips((SAMPLES / "access.log").read_text())
    assert "2606:4700:4700::1111" in access.ips
    assert len(access.ips) == len(set(access.ips))


def test_empty_input() -> None:
    result = extract_ips("")
    assert result.ips == [] and result.lines_scanned == 0
