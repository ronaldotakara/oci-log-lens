# Resumo OCI Log Lens

- Eventos: **31**
- IPs únicos: **11**
- Suspeitos: **11**
- Bloqueios WAF: **5**
- Erros 5xx: **1**
- Destinos em porta alta: **2**

## IPs prioritários

- `203.0.113.8` (NL): risco 100/100, 3 requisições, 3 suspeitas — bloqueio pelo WAF.
- `198.51.100.20` (RU): risco 100/100, 2 requisições, 2 suspeitas — bloqueio pelo WAF.
- `198.51.100.103` (SG): risco 88/100, 3 requisições, 3 suspeitas — sem sinal agregado forte.
- `203.0.113.45` (DE): risco 70/100, 3 requisições, 3 suspeitas — bloqueio pelo WAF.
- `192.0.2.40` (BR): risco 15/100, 1 requisições, 0 suspeitas — sem sinal agregado forte.
- `192.0.2.10` (BR): risco 0/100, 4 requisições, 0 suspeitas — sem sinal agregado forte.
- `192.0.2.11` (BR): risco 0/100, 4 requisições, 0 suspeitas — sem sinal agregado forte.
- `192.0.2.12` (BR): risco 0/100, 4 requisições, 0 suspeitas — sem sinal agregado forte.
- `192.0.2.13` (BR): risco 0/100, 3 requisições, 0 suspeitas — sem sinal agregado forte.
- `192.0.2.14` (BR): risco 0/100, 3 requisições, 0 suspeitas — sem sinal agregado forte.

## Eventos suspeitos

- Risco 100/100 — 203.0.113.8 GET /.env status 404 porta 443: WAF bloqueou a requisição; Acesso a caminho frequentemente procurado por scanners; User-Agent associado a ferramenta de varredura; Recurso não encontrado; pode indicar varredura se repetir.
- Risco 100/100 — 203.0.113.8 GET /produto?id=1 UNION SELECT password status 403 porta 443: WAF bloqueou a requisição; Possível tentativa de SQL injection; User-Agent associado a ferramenta de varredura.
- Risco 100/100 — 198.51.100.20 GET /busca?q=<script>alert(1)</script> status 403 porta 443: WAF bloqueou a requisição; Possível tentativa de XSS; User-Agent associado a ferramenta de varredura.
- Risco 85/100 — 198.51.100.103 GET /phpmyadmin/ status 404 porta 8080: WAF detectou comportamento suspeito; Acesso a caminho frequentemente procurado por scanners; User-Agent associado a ferramenta de varredura; Recurso não encontrado; pode indicar varredura se repetir.
- Risco 70/100 — 203.0.113.8 GET /wp-admin/ status 404 porta 443: WAF bloqueou a requisição; Acesso a caminho frequentemente procurado por scanners; Recurso não encontrado; pode indicar varredura se repetir.
- Risco 65/100 — 198.51.100.20 GET /../../etc/passwd status 404 porta 443: WAF detectou comportamento suspeito; Possível tentativa de path traversal; Recurso não encontrado; pode indicar varredura se repetir.
- Risco 55/100 — 203.0.113.45 POST /login status 403 porta 443: WAF bloqueou a requisição; Falha de autenticação/autorização em área sensível.
- Risco 50/100 — 198.51.100.103 GET / status 200 porta 31337: User-Agent associado a ferramenta de varredura; Destino em porta alta incomum (31337).
- Risco 50/100 — 198.51.100.103 GET / status - porta 54321: User-Agent associado a ferramenta de varredura; Destino em porta alta incomum (54321).
- Risco 40/100 — 203.0.113.45 POST /login status 401 porta 443: WAF detectou comportamento suspeito; Falha de autenticação/autorização em área sensível.
- Risco 40/100 — 203.0.113.45 POST /login status 401 porta 443: WAF detectou comportamento suspeito; Falha de autenticação/autorização em área sensível.
