# Regras para agentes de IA (Claude, Codex, Cursor, Copilot…) neste repositório

## Nunca faça commit ou push de segredos
- **Nunca** dê `git add`, commit ou push no `.env` nem em qualquer arquivo `.env.*`. A única exceção é o `.env.example`, que deve ter só valores vazios.
- Nunca faça commit de:
  - capturas HAR (`*.har`) e anotações `requests*`;
  - arquivos de token: `*.enc`, `tokens*.json`, `.ifood-tokens.json`, `~/.ifood-mcp/`;
  - chaves: `*.pem`, `*.key`.
- Nunca cole tokens, cookies, PINs ou chaves reais em código, testes, documentação, mensagens de commit, issues ou PRs. Use valores obviamente falsos.
- Use `git add <arquivos específicos>`, nunca `git add -A` ou `git add .`. Rode `git status` e leia a lista antes de commitar.
- O hook pre-commit (`scripts/check-secrets.sh`) bloqueia quase tudo isso. **Nunca o contorne** com `--no-verify`. Se ele bloquear um commit, tire o segredo em vez de desligar a verificação.
- Num clone novo, ative o hook com: `git config core.hooksPath .githooks`

## Nunca enfraqueça a trava de compra
Tem dinheiro envolvido. O bot prepara o pedido, e só a pessoa pode aprová-lo na página de aprovação, com Face ID (passkey) ou, antes de cadastrar uma passkey, com o PIN.

Não remova nem afrouxe nada disto (`src/checkout/guard.ts`) só para "fazer funcionar":
- o PIN (guardado só como hash) e as passkeys: com uma passkey cadastrada, o PIN não aprova nem cadastra aparelhos;
- no bot de aprovação do Telegram: a lista de IDs permitidos, a exigência de conversa privada e a confirmação em dois toques;
- o payload congelado;
- a conferência de itens e do total;
- a lista de campos permitidos.

Se um carrinho real for recusado, ajuste a extração dos campos e mantenha a trava falhando fechada.

## Antes de commitar
`npm run typecheck && npm test`
