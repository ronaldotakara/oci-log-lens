# OCI Log Lens

> **English summary:** A human-readable dashboard for OCI WAF, Load Balancer, and network flow logs. It highlights suspicious traffic, scanner patterns, unusual destination ports, backend errors, and the operational decision each signal requires.

Dashboard humano para leitura de logs OCI de WAF, Load Balancer e fluxo de rede. O objetivo é responder rapidamente:

- O que está entrando no ambiente?
- Quem está acessando, de onde e com que frequência?
- O que parece varredura, tentativa de ataque ou abuso?
- O que está chegando em portas altas ou não padrão?
- O problema é ataque, regra do WAF, aplicação ou backend?
- Qual decisão tomar: bloquear, limitar, investigar, corrigir ou ignorar?

## MVP incluído

Este repositório já contém um MVP executável sem credenciais e sem dependências externas:

- lê logs em JSON ou JSONL;
- normaliza campos comuns de WAF e Load Balancer;
- classifica eventos suspeitos com motivos em português;
- detecta padrões de SQL injection, XSS, path traversal e execução de comando;
- identifica caminhos típicos de scanner, como `/.env`, `/wp-admin` e `/phpmyadmin`;
- reconhece User-Agents de ferramentas de varredura;
- destaca portas de destino altas ou não padrão;
- agrupa risco por IP, incluindo repetição de 404 e falhas 401/403;
- separa bloqueio do WAF de erro 5xx do backend;
- gera dashboard HTML responsivo e resumo Markdown.

## Como executar

Requer Python 3.11 ou superior.

```bash
cd ~/workspace/projects/oci-log-lens
PYTHONPATH=src python3 -m oci_log_lens examples/sample_logs.jsonl \
  --dashboard reports/dashboard.html \
  --summary reports/summary.md
PYTHONPATH=src python3 -m unittest discover -s tests -v
```

Depois, abra `reports/dashboard.html` no navegador.

## Fontes de log planejadas

### OCI WAF

Campos importantes:

- horário;
- IP e país do cliente;
- método e URL/caminho;
- ação do WAF: permitir, detectar, bloquear, redirecionar;
- regra correspondente;
- código de resposta;
- User-Agent;
- tipo de log e chave do incidente.

### OCI Load Balancer

Campos importantes:

- IP e porta de origem;
- requisição e User-Agent;
- status retornado pelo balanceador;
- status do backend;
- bytes e latência;
- erros de conexão e timeout.

### VCN Flow Logs

Essenciais para enxergar o que não passa pela camada HTTP:

- IP de origem e destino;
- porta de destino, inclusive portas altas;
- protocolo;
- ação aceita/rejeitada;
- volume de pacotes e bytes.

## Coleta real

O coletor descobre log groups e logs habilitados em um compartimento, classifica fontes WAF, Load Balancer e VCN Flow, consulta o OCI Logging Search com paginação, deduplica eventos, redige parâmetros sensíveis da URL e gera dashboard/resumo localmente.

No Windows, a partir da raiz do repositório:

```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\run-log-lens-windows.ps1 -DiscoverOnly
powershell -ExecutionPolicy Bypass -File .\scripts\run-log-lens-windows.ps1 -WindowMinutes 60
```

O script pede o OCID localmente e grava dados em `$HOME\oci-log-lens-data`, fora do repositório e do OneDrive. Não commite eventos, dashboard ou inventário de fontes de ambiente real.

O plano detalhado de integração com OCI Logging está em [`docs/coleta-real-oci-logging.md`](docs/coleta-real-oci-logging.md). Ele cobre fontes, IAM somente leitura, consulta `SearchLogs`, paginação, janela com sobreposição, deduplicação, redação de dados sensíveis, armazenamento, validação e critérios de aceite.

## Arquitetura alvo

```text
OCI Logging
  ├─ WAF logs
  ├─ Load Balancer access/error logs
  └─ VCN Flow Logs
          │
          ▼
Coletor somente leitura (OCI SDK / Logging Search)
          │
          ▼
Normalização e enriquecimento
  ├─ país/ASN quando disponível
  ├─ classificação de risco
  ├─ agregação por IP, caminho, porta e horário
  └─ correlação WAF × Load Balancer × backend
          │
          ├─ Dashboard operacional
          ├─ Resumo executivo com IA
          ├─ Alertas por limiar
          └─ Backlog de decisões
```

## Como interpretar

### Bloquear ou limitar

IP com risco alto e repetição, varredura de caminhos sensíveis, ferramenta conhecida de ataque ou bloqueio recorrente do WAF. Antes de bloquear, verificar NAT compartilhado, parceiros legítimos e falso positivo.

### Investigar

Caminho sensível permitido, muitas falhas de login, porta alta inesperada, país incomum para o negócio ou aumento repentino de volume.

### Corrigir aplicação/backend

Erros 5xx, timeout e latência alta sem evidência de ataque. Nesse caso, bloquear IP não resolve a causa.

### Ignorar por enquanto

Evento isolado, baixo risco, sem repetição e sem acesso a área sensível. Registrar tendência em vez de reagir a cada ruído da internet.

## Segurança e privacidade

- Coleta somente leitura e com permissões mínimas.
- Não armazenar corpo de requisição, senha, token ou cookie.
- Mascarar parâmetros sensíveis da URL antes de compartilhar relatórios.
- Tratar IP como dado pessoal e limitar retenção/acesso ao dashboard.
- IA apenas resume e explica evidências; não bloqueia automaticamente.
- Toda ação de bloqueio precisa de aprovação humana e registro da decisão.

## Roteiro de evolução

### Fase 1 — MVP local

- Dashboard HTML com dados de exemplo.
- Regras explicáveis e testes.
- Importação JSON/JSONL exportado da OCI.

### Fase 2 — Coleta real

- Integrar OCI Logging Search com SDK Python.
- Buscar janelas de 1h, 24h e 7 dias.
- Correlacionar WAF, Load Balancer e VCN Flow Logs.
- Salvar snapshots anonimizados para comparação.

### Fase 3 — Operação contínua

- Atualização agendada do dashboard.
- Alertas para IP de risco alto, pico de 404/401, porta alta nova e erro 5xx.
- Lista de decisões: bloquear, monitorar, falso positivo, corrigir backend.
- Relatório semanal executivo.

### Fase 4 — IA aplicada

- Resumo em linguagem simples do período.
- Explicação de incidentes com evidências.
- Sugestão de regra WAF/rate limit, sempre para revisão humana.
- Detecção de mudança de padrão em relação à linha de base.

## Valor de carreira e comercial

Este projeto complementa o OCI AI Audit: um audita a configuração do ambiente; o outro lê o tráfego e ajuda na decisão operacional. Juntos, formam uma oferta de **segurança e operação inteligente em OCI** para consultoria, demonstração interna e conteúdo técnico.
