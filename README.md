# 🔍 Scanner de Portas

> Scanner de portas TCP com captura de banner, escaneamento concorrente e relatórios em múltiplos formatos — desenvolvido para portfólios de cibersegurança e aprendizado.

![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB?style=flat&logo=python&logoColor=white)
![Licença](https://img.shields.io/badge/Licen%C3%A7a-MIT-green?style=flat)
![Testes](https://img.shields.io/badge/Testes-pytest-blue?style=flat)

---

## Funcionalidades

- **TCP Connect Scan** — detecção confiável do estado das portas (aberta / fechada / filtrada)
- **Captura de Banner** — identifica versões de serviços em portas abertas
- **Escaneamento concorrente** — pool de threads configurável para resultados rápidos
- **Intervalos de portas flexíveis** — portas individuais, intervalos e listas separadas por vírgula
- **Relatórios em múltiplos formatos** — JSON, CSV e HTML independente
- **CLI limpa** — flags intuitivas com exemplos de uso

## Estrutura do Projeto

```
port-scanner/
├── src/
│   └── scanner.py       # Motor principal, captura de banner, geradores de relatório
├── tests/
│   └── test_scanner.py  # Testes unitários (pytest)
├── reports/             # Diretório de saída para relatórios de scan
├── main.py              # Ponto de entrada da CLI
├── requirements.txt
└── README.md
```

## Instalação

```bash
git clone https://github.com/seu-usuario/port-scanner.git
cd port-scanner
pip install -r requirements.txt
```

> Nenhuma dependência externa necessária para o scan — apenas stdlib. `pytest` é necessário apenas para os testes.

## Uso

### Scan básico (portas 1–1024)
```bash
python main.py scanme.nmap.org
```

### Scan completo com relatório HTML
```bash
python main.py 192.168.1.1 -p 1-65535 --threads 200 --output relatorios/resultado
```

### Portas específicas, modo silencioso
```bash
python main.py example.com -p 22,80,443,8080,8443 -q --output relatorios/exemplo
```

### Scan rápido sem captura de banner
```bash
python main.py 10.0.0.1 --no-banner --only-open --format json --output relatorios/rapido
```

### Todas as opções da CLI
```
uso: port-scanner [-h] [-p INTERVALO] [-t SEGUNDOS] [--threads N]
                  [--no-banner] [--only-open] [--output CAMINHO]
                  [--format {json,csv,html,all}] [-q]
                  target

argumentos posicionais:
  target                  Hostname ou endereço IP para escanear

argumentos opcionais:
  -p, --ports INTERVALO   Intervalo de portas (padrão: 1-1024)
  -t, --timeout SEGUNDOS  Timeout do socket por porta (padrão: 1.0)
  --threads N             Threads concorrentes (padrão: 100)
  --no-banner             Pular captura de banner (mais rápido)
  --only-open             Exibir/salvar apenas portas abertas
  --output CAMINHO        Caminho base para os arquivos de relatório
  --format FORMATO        Formato de saída: json | csv | html | all
  -q, --quiet             Suprimir saída detalhada
```

## Exemplo de Saída

```
============================================================
  ALVO   : scanme.nmap.org (45.33.32.156)
  ABERTAS: 3 porta(s)
  TEMPO  : 4.21s
============================================================
  PORTA    SERVIÇO        BANNER
  --------------------------------------------------------
  22       SSH            SSH-2.0-OpenSSH_6.6.1p1 Ubuntu…
  80       HTTP           HTTP/1.1 200 OK\r\nDate: …
  9929     desconhecido
============================================================
```

## Executando os Testes

```bash
pytest tests/ -v
pytest tests/ --cov=src --cov-report=term-missing
```

## Formatos de Relatório

| Formato | Descrição |
|---------|-----------|
| `json`  | Dados estruturados completos — ideal para integrar com outras ferramentas |
| `csv`   | Apenas portas abertas — fácil de importar em planilhas |
| `html`  | Relatório com tema escuro e independente — pronto para compartilhar |

## Uso Ético

> Esta ferramenta destina-se **exclusivamente a avaliações de segurança autorizadas**.  
> Escanear sistemas sem permissão explícita pode violar leis locais.  
> Sempre obtenha autorização por escrito antes de escanear qualquer alvo.

## Recursos de Aprendizado

- [Guia de Referência do Nmap](https://nmap.org/book/man.html) — entenda o que um scanner real faz
- [Guia de Testes OWASP](https://owasp.org/www-project-web-security-testing-guide/) — scan de portas em contexto
- [Documentação do `socket` Python](https://docs.python.org/3/library/socket.html) — a stdlib por trás desta ferramenta

## Licença

MIT — veja [LICENSE](LICENSE) para detalhes.
