#!/usr/bin/env python3
"""
Scanner de Portas CLI — ponto de entrada
Uso: python main.py <alvo> [opções]
"""

import argparse
import sys
import os

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "src"))

from scanner import run_scan, save_json, save_csv, save_html


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="port-scanner",
        description="Scanner de Portas — scanner TCP com captura de banner e geração de relatórios",
        formatter_class=argparse.RawTextHelpFormatter,
        epilog="""
Exemplos:
  python main.py scanme.nmap.org
  python main.py 192.168.1.1 -p 1-65535 --threads 200
  python main.py example.com -p 22,80,443,8080 --output relatorios/resultado
  python main.py 10.0.0.1 --no-banner --only-open --format json
        """,
    )
    parser.add_argument("target", help="Hostname ou endereço IP para escanear")
    parser.add_argument(
        "-p", "--ports",
        default="1-1024",
        metavar="INTERVALO",
        help="Intervalo de portas (padrão: 1-1024)\nExemplos: 80, 1-65535, 22,80,443",
    )
    parser.add_argument(
        "-t", "--timeout",
        type=float,
        default=1.0,
        metavar="SEGUNDOS",
        help="Timeout do socket por porta em segundos (padrão: 1.0)",
    )
    parser.add_argument(
        "--threads",
        type=int,
        default=100,
        metavar="N",
        help="Número de threads concorrentes (padrão: 100)",
    )
    parser.add_argument(
        "--no-banner",
        action="store_true",
        help="Pular captura de banner (scan mais rápido)",
    )
    parser.add_argument(
        "--only-open",
        action="store_true",
        help="Exibir/salvar apenas portas abertas",
    )
    parser.add_argument(
        "--output",
        metavar="CAMINHO",
        help="Caminho base para os relatórios (sem extensão)\nExemplo: --output relatorios/meuscan",
    )
    parser.add_argument(
        "--format",
        choices=["json", "csv", "html", "all"],
        default="all",
        help="Formato de saída (padrão: all)",
    )
    parser.add_argument(
        "-q", "--quiet",
        action="store_true",
        help="Suprimir saída detalhada",
    )
    return parser


def main() -> None:
    parser = build_parser()
    args = parser.parse_args()

    try:
        result = run_scan(
            target=args.target,
            port_range=args.ports,
            timeout=args.timeout,
            threads=args.threads,
            grab_banners=not args.no_banner,
            only_open=args.only_open,
            verbose=not args.quiet,
        )
    except ValueError as e:
        print(f"[!] Erro: {e}")
        sys.exit(1)
    except KeyboardInterrupt:
        print("\n[!] Scan interrompido pelo usuário.")
        sys.exit(0)

    # ── Tabela de resumo no terminal ───────────────────────────────────────
    if not args.quiet:
        print("\n" + "=" * 60)
        print(f"  ALVO   : {result.target} ({result.ip})")
        print(f"  ABERTAS: {len(result.open_ports)} porta(s)")
        print(f"  TEMPO  : {result.duration_seconds}s")
        print("=" * 60)
        if result.open_ports:
            print(f"  {'PORTA':<8} {'SERVIÇO':<14} {'BANNER'}")
            print("  " + "-" * 56)
            for p in result.open_ports:
                banner_preview = (p.banner[:45] + "…") if len(p.banner) > 45 else p.banner
                print(f"  {p.port:<8} {p.service:<14} {banner_preview}")
        print("=" * 60 + "\n")

    # ── Salvar relatórios ──────────────────────────────────────────────────
    if args.output:
        os.makedirs(os.path.dirname(args.output) or ".", exist_ok=True)
        fmt = args.format
        if fmt in ("json", "all"):
            save_json(result, f"{args.output}.json")
        if fmt in ("csv", "all"):
            save_csv(result, f"{args.output}.csv")
        if fmt in ("html", "all"):
            save_html(result, f"{args.output}.html")


if __name__ == "__main__":
    main()
