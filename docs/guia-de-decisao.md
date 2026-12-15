# Guia rápido de decisão

## Perguntas em ordem

1. O WAF bloqueou ou apenas detectou?
2. O caminho acessado existe e deveria ser público?
3. O mesmo IP repetiu o comportamento?
4. Houve falha de login ou apenas 404?
5. A porta de destino é esperada para esse serviço?
6. O backend respondeu erro ou a requisição nem chegou nele?
7. O país/ASN faz sentido para os usuários reais?
8. Existe parceiro, monitoramento ou scanner autorizado com essa origem?

## Decisões

| Situação | Decisão inicial |
|---|---|
| Scanner conhecido + caminho sensível + repetição | Bloquear ou aplicar rate limit |
| Muitas falhas 401/403 no login | Investigar, reforçar MFA/rate limit e revisar contas |
| Porta alta nova e inesperada | Investigar serviço, regra de rede e processo no host |
| WAF detecta, mas permite | Revisar regra e considerar modo de bloqueio após validar falso positivo |
| Erro 502/503 sem ataque | Investigar backend, health check, timeout e capacidade |
| 404 isolado | Monitorar tendência, sem bloquear de imediato |
| País incomum com acesso normal | Comparar com a base de usuários antes de decidir |

## Registro mínimo da decisão

- Data e horário.
- IP/rede afetada.
- Evidências observadas.
- Decisão tomada e responsável.
- Prazo de expiração do bloqueio.
- Como reverter.
