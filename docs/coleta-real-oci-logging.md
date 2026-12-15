# Plano de coleta real via OCI Logging

## Objetivo

Substituir o arquivo de exemplo por eventos reais de WAF, Load Balancer e VCN Flow Logs, mantendo o mesmo analisador e dashboard do MVP.

## Decisão de arquitetura

Começar com **coleta ativa periódica** usando a API `SearchLogs` do OCI Logging Search:

- execução a cada 5 ou 15 minutos;
- janela móvel com sobreposição de 2 minutos;
- deduplicação por identificador do log ou hash do evento;
- paginação completa;
- gravação em JSONL particionado por data e fonte;
- regeneração do dashboard após cada coleta.

Essa abordagem é simples, auditável e suficiente para portfólio, consultoria e operação de pequeno/médio volume. Connector Hub, Streaming e Functions entram apenas quando houver necessidade de quase tempo real ou volume que torne a busca periódica cara/lenta.

## Fontes

| Fonte | O que habilita | Uso no dashboard |
|---|---|---|
| WAF logs | Logs no firewall/política WAF | ação, regra, país, IP, URL, User-Agent |
| Load Balancer access logs | Categoria access em Monitoring > Logs | requisição, status do LB/backend, latência, bytes |
| Load Balancer error logs | Categoria error em Monitoring > Logs | timeout, erro de conexão e falha de backend |
| VCN Flow Logs | Capture filter + flow log em VCN/subnet/VNIC/recurso | IP, porta de destino, protocolo, aceito/rejeitado, volume |

Começar por WAF + Load Balancer access. Adicionar error logs em seguida. VCN Flow Logs são a fonte que realmente mostra varredura de portas fora da camada HTTP, mas podem gerar volume alto; usar subnet/recurso específico e avaliar amostragem.

## Pré-requisitos

1. Região e compartment definidos.
2. Log group criado para o projeto, por exemplo `oci-log-lens`.
3. Logs habilitados nas fontes escolhidas.
4. OCIDs de compartment, log group e cada log registrados em arquivo de configuração fora do Git.
5. Usuário/grupo dedicado para leitura.
6. Relógio e fuso padronizados: coletar em UTC e exibir em `America/Sao_Paulo`.

## IAM mínimo para leitura

Para o coletor, começar com leitura no compartment dos logs:

```text
allow group <grupo-leitura-logs> to read log-groups in compartment <compartment>
allow group <grupo-leitura-logs> to read log-content in compartment <compartment>
```

Habilitar logs e criar log groups são tarefas administrativas separadas e podem exigir permissões de gerenciamento. O coletor não precisa dessas permissões no dia a dia.

### Autenticação

- **Laboratório local:** perfil da OCI CLI/SDK fora do repositório, com chave protegida e usuário dedicado.
- **Execução dentro da OCI:** instance principal ou resource principal com dynamic group restrito ao recurso coletor.
- **Nunca:** chave privada, OCID sensível, token ou arquivo `~/.oci/config` dentro do Git.

## Configuração

Criar `config.local.json` a partir de `examples/config.example.json` e manter o arquivo local fora do versionamento.

Campos:

- `region`
- `profile`
- `compartment_ocid`
- `log_group_ocid`
- `sources[]`: nome lógico, tipo (`waf`, `load_balancer_access`, `load_balancer_error`, `vcn_flow`) e `log_ocid`
- `window_minutes`
- `overlap_minutes`
- `page_limit`
- `max_events_per_run`
- `output_dir`
- `state_file`

## Consulta

Modelo de consulta por fonte:

```text
search "<compartment_ocid>/<log_group_ocid>/<log_ocid>" | sort by datetime asc
```

A janela de tempo vai nos parâmetros `time_start` e `time_end` da chamada `SearchLogs`, não embutida manualmente na string.

### Paginação

- Usar `limit` explícito.
- Enquanto houver `opc-next-page`, repetir a chamada com `page`.
- Registrar quantidade de páginas e eventos por fonte.
- Interromper com alerta se atingir `max_events_per_run`, sem fingir que a coleta foi completa.

### Janela e deduplicação

- Guardar `last_successful_end` por fonte em arquivo de estado.
- Próxima coleta começa em `last_successful_end - overlap`.
- Deduplicar por `id` do evento quando existir; caso contrário, hash SHA-256 de timestamp, fonte, IP, método, caminho, status e porta.
- Só avançar o watermark depois de gravar os eventos com sucesso.

## Normalização

Converter cada fonte para o esquema já usado pelo MVP:

```json
{
  "timestamp": "2026-12-14T22:00:00Z",
  "source": "waf",
  "client_ip": "203.0.113.10",
  "country": "BR",
  "method": "GET",
  "path": "/login",
  "status": 403,
  "backend_status": 403,
  "destination_port": 443,
  "user_agent": "Mozilla/5.0",
  "action": "BLOCK",
  "rule": "regra-ou-chave",
  "bytes": 1234,
  "latency_ms": 180
}
```

### Redação de dados sensíveis

Antes de gravar ou enviar para IA:

- remover valores de `token`, `password`, `senha`, `secret`, `api_key`, `authorization` e parâmetros equivalentes;
- não coletar corpo da requisição, cookie ou cabeçalho de autorização;
- mascarar IP em demonstrações públicas;
- definir retenção curta para logs brutos e acesso restrito ao dashboard.

## Armazenamento

### Fase inicial

```text
data/
  raw/2026-12-14/waf.jsonl
  raw/2026-12-14/load_balancer_access.jsonl
  normalized/2026-12-14/events.jsonl
  state.json
reports/
  dashboard.html
  summary.md
```

### Evolução

- Object Storage para retenção e auditoria.
- SQLite para consultas locais e comparação histórica.
- PostgreSQL apenas quando houver múltiplos ambientes/usuários.
- Connector Hub para enviar Logging a Object Storage, Streaming, Functions ou Logging Analytics em arquitetura orientada a eventos.

## Agendamento

- Laboratório: cron local a cada 15 minutos.
- Produção simples: VM ou Function agendada, com lock para evitar coletas simultâneas.
- Registrar início, fim, janela, páginas, eventos, duplicados descartados e erros.
- Alertar se duas coletas seguidas falharem ou se uma fonte ficar sem eventos por período anormal.

## Validação

1. Gerar tráfego controlado em laboratório: página normal, 404, login inválido e caminho de scanner.
2. Confirmar os eventos no console do OCI Logging.
3. Rodar o coletor para a mesma janela.
4. Comparar contagens por fonte com a busca no console.
5. Forçar paginação com limite pequeno e confirmar que nenhum evento some.
6. Rodar a mesma janela duas vezes e confirmar deduplicação.
7. Simular falha de rede/permissão e confirmar que o watermark não avança.
8. Conferir horário UTC no dado bruto e horário de São Paulo no dashboard.

## Critérios de aceite da primeira integração

- Coleta WAF e Load Balancer access de uma janela de 1 hora.
- Nenhuma credencial no repositório.
- Paginação e deduplicação testadas.
- Dashboard gerado a partir de eventos reais de laboratório.
- Relatório informa fonte, janela, total coletado e possíveis truncamentos.
- Dados sensíveis redigidos antes da gravação.

## Riscos e cuidados

- **Volume de VCN Flow Logs:** começar por subnet/recurso específico.
- **Custo e retenção:** definir retenção do log group e do armazenamento bruto.
- **Falso positivo:** IP compartilhado/NAT e scanner autorizado precisam de lista de exceções revisada.
- **Atraso de ingestão:** sobreposição de janela e watermark conservador.
- **Mudança de esquema:** testes com fixtures anonimizadas de cada fonte.
- **Permissão excessiva:** coletor somente leitura; bloqueio continua sendo ação humana separada.

## Ordem de implementação

1. Configuração e validação de OCIDs.
2. Cliente `SearchLogs` com paginação.
3. Watermark, sobreposição e deduplicação.
4. Normalizadores WAF e Load Balancer access.
5. Redação de parâmetros sensíveis.
6. Gravação JSONL e regeneração do dashboard.
7. Load Balancer error logs.
8. VCN Flow Logs e visão de portas.
9. Alertas e comparação histórica.
10. Connector Hub apenas se o volume/tempo real justificar.
