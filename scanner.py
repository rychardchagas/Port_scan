"""
Scanner de Portas - Motor principal de escaneamento
Suporta TCP Connect com captura de banner.
"""

import socket
import concurrent.futures
import json
import csv
import time
from datetime import datetime
from typing import Optional
from dataclasses import dataclass, field, asdict


# Serviços comuns mapeados por porta
SERVICE_MAP = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS",
    80: "HTTP", 110: "POP3", 143: "IMAP", 443: "HTTPS", 445: "SMB",
    3306: "MySQL", 3389: "RDP", 5432: "PostgreSQL", 6379: "Redis",
    8080: "HTTP-Alt", 8443: "HTTPS-Alt", 27017: "MongoDB",
}


@dataclass
class PortResult:
    port: int
    state: str          # open | closed | filtered
    service: str
    banner: str = ""
    response_time_ms: float = 0.0


@dataclass
class ScanResult:
    target: str
    ip: str
    scan_start: str
    scan_end: str = ""
    duration_seconds: float = 0.0
    ports: list[PortResult] = field(default_factory=list)

    @property
    def open_ports(self) -> list[PortResult]:
        return [p for p in self.ports if p.state == "open"]


def resolve_host(host: str) -> str:
    """Resolve o hostname para um endereço IP."""
    try:
        return socket.gethostbyname(host)
    except socket.gaierror as e:
        raise ValueError(f"Não foi possível resolver o host '{host}': {e}")


def grab_banner(host: str, port: int, timeout: float = 2.0) -> str:
    """Tenta capturar o banner do serviço em uma porta aberta."""
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            sock.settimeout(timeout)
            # Envia uma sonda genérica para protocolos que respondem primeiro
            try:
                sock.send(b"HEAD / HTTP/1.0\r\n\r\n")
            except Exception:
                pass
            try:
                banner = sock.recv(1024).decode("utf-8", errors="ignore").strip()
                return banner[:200]  # limita o tamanho do banner
            except Exception:
                return ""
    except Exception:
        return ""


def scan_port(host: str, port: int, timeout: float = 1.0, grab_banners: bool = True) -> PortResult:
    """Escaneia uma única porta TCP e retorna o resultado."""
    service = SERVICE_MAP.get(port, "desconhecido")
    start = time.perf_counter()

    try:
        with socket.create_connection((host, port), timeout=timeout):
            response_ms = (time.perf_counter() - start) * 1000
            banner = ""
            if grab_banners:
                banner = grab_banner(host, port, timeout)
            return PortResult(
                port=port,
                state="open",
                service=service,
                banner=banner,
                response_time_ms=round(response_ms, 2),
            )
    except socket.timeout:
        return PortResult(port=port, state="filtered", service=service)
    except (ConnectionRefusedError, OSError):
        return PortResult(port=port, state="closed", service=service)


def parse_port_range(port_range: str) -> list[int]:
    """
    Converte uma string de intervalo de portas em lista de inteiros.
    Exemplos: '80', '80,443', '1-1024', '22,80,443,8000-8100'
    """
    ports = set()
    for part in port_range.split(","):
        part = part.strip()
        if "-" in part:
            start, end = part.split("-", 1)
            ports.update(range(int(start), int(end) + 1))
        else:
            ports.add(int(part))
    return sorted(ports)


def run_scan(
    target: str,
    port_range: str = "1-1024",
    timeout: float = 1.0,
    threads: int = 100,
    grab_banners: bool = True,
    only_open: bool = False,
    verbose: bool = False,
) -> ScanResult:
    """
    Executa um scan completo de portas em um alvo.

    Args:
        target:       Hostname ou endereço IP para escanear
        port_range:   String de intervalo de portas, ex: '1-1024' ou '22,80,443'
        timeout:      Timeout do socket em segundos por porta
        threads:      Número de threads concorrentes de escaneamento
        grab_banners: Tentar capturar banners dos serviços em portas abertas
        only_open:    Se True, o resultado contém apenas portas abertas
        verbose:      Exibir progresso no stdout

    Returns:
        Dataclass ScanResult com todos os resultados
    """
    ip = resolve_host(target)
    ports = parse_port_range(port_range)
    total = len(ports)

    result = ScanResult(
        target=target,
        ip=ip,
        scan_start=datetime.now().isoformat(),
    )

    if verbose:
        print(f"[*] Escaneando {target} ({ip}) — {total} portas | threads={threads}")

    t_start = time.perf_counter()

    with concurrent.futures.ThreadPoolExecutor(max_workers=threads) as executor:
        futures = {
            executor.submit(scan_port, ip, port, timeout, grab_banners): port
            for port in ports
        }
        completed = 0
        for future in concurrent.futures.as_completed(futures):
            completed += 1
            port_result = future.result()
            if only_open and port_result.state != "open":
                continue
            result.ports.append(port_result)
            if verbose and port_result.state == "open":
                banner_info = f' | "{port_result.banner[:60]}"' if port_result.banner else ""
                print(f"  [+] {port_result.port}/tcp  ABERTA  {port_result.service}{banner_info}")

    result.ports.sort(key=lambda p: p.port)
    result.scan_end = datetime.now().isoformat()
    result.duration_seconds = round(time.perf_counter() - t_start, 2)

    if verbose:
        print(f"\n[*] Scan concluído em {result.duration_seconds}s — {len(result.open_ports)} porta(s) aberta(s) encontrada(s)")

    return result


# ── Geradores de relatório ─────────────────────────────────────────────────────

def save_json(result: ScanResult, filepath: str) -> None:
    """Salva o resultado do scan como JSON."""
    data = asdict(result)
    with open(filepath, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2, ensure_ascii=False)
    print(f"[+] Relatório JSON salvo em {filepath}")


def save_csv(result: ScanResult, filepath: str, only_open: bool = True) -> None:
    """Salva o resultado do scan como CSV."""
    ports = result.open_ports if only_open else result.ports
    with open(filepath, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=["port", "state", "service", "banner", "response_time_ms"])
        writer.writeheader()
        for p in ports:
            writer.writerow(asdict(p))
    print(f"[+] Relatório CSV salvo em {filepath}")


def save_html(result: ScanResult, filepath: str) -> None:
    """Salva o resultado do scan como relatório HTML independente."""
    rows = ""
    for p in result.open_ports:
        banner_safe = p.banner.replace("<", "&lt;").replace(">", "&gt;")
        rows += f"""
        <tr>
          <td>{p.port}</td>
          <td><span class="badge open">ABERTA</span></td>
          <td>{p.service}</td>
          <td class="banner">{banner_safe or "—"}</td>
          <td>{p.response_time_ms} ms</td>
        </tr>"""

    html = f"""<!DOCTYPE html>
<html lang="pt-BR">
<head>
<meta charset="UTF-8">
<title>Relatório de Scan de Portas — {result.target}</title>
<style>
  body {{ font-family: monospace; background: #0d1117; color: #c9d1d9; margin: 2rem; }}
  h1 {{ color: #58a6ff; }} h2 {{ color: #3fb950; font-size: 1rem; }}
  table {{ width: 100%; border-collapse: collapse; margin-top: 1rem; }}
  th {{ background: #161b22; color: #8b949e; text-align: left; padding: 8px 12px; }}
  td {{ padding: 8px 12px; border-bottom: 1px solid #21262d; }}
  tr:hover td {{ background: #161b22; }}
  .badge.open {{ background: #1a4731; color: #3fb950; padding: 2px 8px; border-radius: 4px; font-size: 0.8rem; }}
  .banner {{ color: #8b949e; font-size: 0.85rem; max-width: 400px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }}
  .meta {{ color: #8b949e; font-size: 0.85rem; margin: 0.5rem 0; }}
</style>
</head>
<body>
<h1>&#x1F50D; Relatório de Scan de Portas</h1>
<p class="meta">Alvo: <strong style="color:#e3b341">{result.target}</strong> ({result.ip})</p>
<p class="meta">Início do scan: {result.scan_start} | Duração: {result.duration_seconds}s</p>
<p class="meta">Portas abertas encontradas: <strong style="color:#3fb950">{len(result.open_ports)}</strong></p>
<table>
  <thead><tr><th>Porta</th><th>Estado</th><th>Serviço</th><th>Banner</th><th>Resposta</th></tr></thead>
  <tbody>{rows}</tbody>
</table>
</body>
</html>"""

    with open(filepath, "w", encoding="utf-8") as f:
        f.write(html)
    print(f"[+] Relatório HTML salvo em {filepath}")
