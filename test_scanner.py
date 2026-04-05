"""
Testes unitários para os módulos do scanner de portas.
Execute com: pytest tests/
"""

import pytest
from unittest.mock import patch, MagicMock
import socket
import sys
import os

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
from scanner import parse_port_range, resolve_host, scan_port, PortResult, ScanResult


# ── parse_port_range ──────────────────────────────────────────────────────────

def test_parse_porta_unica():
    assert parse_port_range("80") == [80]

def test_parse_multiplas_portas():
    assert parse_port_range("22,80,443") == [22, 80, 443]

def test_parse_intervalo():
    assert parse_port_range("1-5") == [1, 2, 3, 4, 5]

def test_parse_misto():
    result = parse_port_range("22,80-82,443")
    assert result == [22, 80, 81, 82, 443]

def test_parse_deduplicacao():
    result = parse_port_range("80,80,80")
    assert result == [80]


# ── resolve_host ──────────────────────────────────────────────────────────────

def test_resolve_ip_valido():
    assert resolve_host("127.0.0.1") == "127.0.0.1"

def test_resolve_host_invalido():
    with pytest.raises(ValueError, match="Não foi possível resolver o host"):
        resolve_host("this.host.does.not.exist.invalid")


# ── scan_port ─────────────────────────────────────────────────────────────────

def test_scan_porta_aberta():
    with patch("scanner.socket.create_connection") as mock_conn:
        mock_conn.return_value.__enter__ = MagicMock(return_value=MagicMock())
        mock_conn.return_value.__exit__ = MagicMock(return_value=False)
        result = scan_port("127.0.0.1", 80, grab_banners=False)
    assert result.state == "open"
    assert result.port == 80

def test_scan_porta_fechada():
    with patch("scanner.socket.create_connection", side_effect=ConnectionRefusedError):
        result = scan_port("127.0.0.1", 9999, grab_banners=False)
    assert result.state == "closed"
    assert result.port == 9999

def test_scan_porta_filtrada():
    with patch("scanner.socket.create_connection", side_effect=socket.timeout):
        result = scan_port("127.0.0.1", 9998, grab_banners=False)
    assert result.state == "filtered"

def test_scan_deteccao_servico():
    with patch("scanner.socket.create_connection", side_effect=ConnectionRefusedError):
        result = scan_port("127.0.0.1", 22, grab_banners=False)
    assert result.service == "SSH"

def test_scan_servico_desconhecido():
    with patch("scanner.socket.create_connection", side_effect=ConnectionRefusedError):
        result = scan_port("127.0.0.1", 9876, grab_banners=False)
    assert result.service == "desconhecido"


# ── ScanResult helpers ────────────────────────────────────────────────────────

def test_scan_result_filtro_portas_abertas():
    scan = ScanResult(target="localhost", ip="127.0.0.1", scan_start="2024-01-01T00:00:00")
    scan.ports = [
        PortResult(port=80, state="open", service="HTTP"),
        PortResult(port=81, state="closed", service="desconhecido"),
        PortResult(port=443, state="open", service="HTTPS"),
    ]
    assert len(scan.open_ports) == 2
    assert all(p.state == "open" for p in scan.open_ports)
