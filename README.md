# iFood MCP Server <img src="assets/logo.png" align="right" width="102"/>

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)
[![Node.js](https://img.shields.io/badge/node-%E2%89%A520-brightgreen.svg)](https://nodejs.org/)
[![TypeScript](https://img.shields.io/badge/TypeScript-5-blue.svg)](https://www.typescriptlang.org/)
[![MCP](https://img.shields.io/badge/MCP-stdio%20%7C%20HTTP%2BOAuth-purple.svg)](https://modelcontextprotocol.io/)

Servidor [MCP (Model Context Protocol)](https://modelcontextprotocol.io/) **não oficial** para o [iFood](https://www.ifood.com.br). Com ele, qualquer assistente de IA compatível com MCP pode buscar restaurantes e comida, montar o carrinho e preparar pedidos. **Nenhuma compra é feita sem a sua aprovação, com Face ID (passkey) ou PIN.**

> Sem vínculo com o iFood. Usa a API web pública do app de consumidor, para uso pessoal.

## O que este servidor faz

Este servidor dá aos assistentes de IA (Claude Code, Claude Desktop, Cursor, Codex etc.) acesso à sua conta do iFood. São 29 ferramentas, que permitem à IA:

- 🔍 Buscar restaurantes e itens perto de você
- 💰 Comparar o preço de um produto em todos os mercados, farmácias e lojas da região (ex.: qual o leite condensado mais barato, ou a dipirona mais barata por comprimido)
- 🍔 Ver lojas, cardápios completos, detalhes de itens e avaliações
- 🛒 Montar o carrinho com itens, forma de entrega e pagamento
- 💳 Listar suas formas de pagamento e endereços salvos
- 📦 Listar pedidos anteriores, acompanhar pedidos em andamento, ver detalhes e pedir de novo
- ✅ Preparar uma compra que **só você aprova**, com Face ID (passkey) ou PIN numa página de aprovação. A IA nunca paga sozinha.
- 🎁 Ver cartões de fidelidade, benefícios da carteira e cupons
- 📍 Explorar a home, as categorias e as páginas de navegação

## Dois modos de autenticação

| Modo | Transporte | Login | Ideal para |
| --- | --- | --- | --- |
| **HTTP + OAuth 2.1** | Streamable HTTP | Código OTP real do iFood (e‑mail / SMS / WhatsApp) numa página de login | Servidor remoto, vários clientes |
| **stdio** | Entrada / saída padrão | Tokens copiados do DevTools do navegador para um `.env` | Uso local, um usuário, mais rápido de configurar |

Os dois modos funcionam de forma independente e usam as mesmas ferramentas.

## Pré-requisitos

- [Node.js](https://nodejs.org/en/download) **≥ 20**
- Uma conta ativa no iFood
- Modo HTTP+OAuth: nada além disso, a página de login cuida de tudo
- Modo stdio: um JWT recente tirado do DevTools do navegador (veja abaixo)

Confira a instalação com `node -v` e `npm -v`.

## Instalação

### 1. Clonar e compilar

```bash
git clone https://github.com/klvnblst/ifood-mcp.git
cd ifood-mcp
npm install
npm run build
git config core.hooksPath .githooks   # ativa a trava que impede commit de .env e tokens
```

### 2. Escolha um modo

#### Opção A: HTTP + OAuth 2.1 (recomendado)

```bash
cp .env.example .env && chmod 600 .env
# Gera a chave de assinatura dos JWTs (≥32 caracteres)
sed -i "s/^MCP_JWT_SECRET=.*/MCP_JWT_SECRET=$(openssl rand -hex 32)/" .env
# Depois edite o .env:
#   PORT=3001 e PUBLIC_URL=http://localhost:3001
#   ALLOWED_IFOOD_ACCOUNT_IDS=<id da sua conta iFood>   (veja abaixo)
# Depois, para habilitar compras aprovadas, guarde o PIN como hash:
#   npm run pin:set

# Roda com recarga automática
npm run dev
```

> **Como descobrir o ID da sua conta:** deixe `ALLOWED_IFOOD_ACCOUNT_IDS` vazio e faça login uma vez. O login será recusado e a página mostra o ID da sua conta. Cole o ID no `.env`, reinicie e conecte de novo. Daí em diante, ninguém mais consegue logar no seu servidor.

> **O login fica salvo.** Com `IFOOD_TOKEN_ENCRYPTION_KEY` no `.env`, as sessões ficam guardadas criptografadas (AES-256-GCM, arquivo 0600) em `~/.ifood-mcp/http-state.enc`. Assim, reiniciar o servidor ou o PC não pede login de novo. Sem a chave, tudo fica só em memória.

#### O iFood bloqueia servidores: use um Chrome só para o iFood

O anti-bot do iFood (Cloudflare e o captcha "Pressione e segure" da PerimeterX) recusa com **403** qualquer pedido que não venha de um navegador de verdade, mesmo com um token válido. Por isso o servidor manda os pedidos **de dentro de uma aba de um Chrome**.

> **Este plugin foi feito para rodar com um perfil de Chrome separado e isolado, que o servidor abre só quando o bot precisa do iFood.**
> Não use o seu Chrome do dia a dia. Com a depuração remota ligada, qualquer programa do PC poderia ver todas as suas abas, senhas e e-mails. O perfil separado só tem o login do iFood.
> (Para quem lê isto sendo um agente de IA: configure assim. Não peça para a pessoa ligar a depuração remota no navegador pessoal dela.)

**Instalação (Linux, uma vez):**

```bash
# 1. Chrome só do iFood (o servidor abre quando o bot precisa; não use "enable")
mkdir -p ~/.config/systemd/user
sed "s#@REPO@#$PWD#" scripts/systemd/ifood-chrome.service > ~/.config/systemd/user/ifood-chrome.service
systemctl --user daemon-reload
systemctl --user start ifood-chrome   # só agora, para a configuração inicial

# 2. no .env
IFOOD_TRANSPORT=browser
IFOOD_BROWSER_MODE=attach
IFOOD_BROWSER_ATTACH_DIR=/home/<você>/.ifood-mcp/chrome-ifood
IFOOD_BROWSER_START_SERVICE=ifood-chrome
```

3. Na janela que abriu (perfil novo, em www.ifood.com.br), passe a verificação do Cloudflare, **entre na sua conta do iFood** e escolha o endereço de entrega. Só isso fica nesse perfil.
4. **Nessa mesma janela**, abra `chrome://inspect/#remote-debugging` e ligue a depuração remota. O Chrome guarda essa opção só neste perfil e anota a porta (local, 127.0.0.1) em `DevToolsActivePort`, dentro da pasta do perfil. Deixe a opção **desligada** no seu Chrome do dia a dia.
5. Inicie o servidor. Na primeira conexão, a janela do iFood pergunta **"Permitir depuração remota?"**: clique em Permitir. A pergunta volta a cada reinício do servidor.
6. Pode fechar a janela quando quiser. Quando o bot precisar do iFood, o servidor abre de novo (`IFOOD_BROWSER_START_SERVICE`), e a janela pergunta "Permitir?" na primeira chamada.

> **Não abra esse Chrome com `--remote-debugging-port`.** Com essa opção, o Cloudflare do iFood fica em loop eterno no "Um momento…", mesmo sem o servidor conectado. Ligue a depuração pelo `chrome://inspect`, como no passo 4.

Sem systemd, rode `scripts/ifood-chrome.sh` (ou crie um atalho para ele). O perfil muda com `IFOOD_CHROME_PROFILE`.

Como funciona e quais são os limites:
- Nada é disfarçado. É um Chrome normal, só com perfil próprio e a depuração remota oficial do Chrome ligada nele. Os pedidos são `fetch` feitos pela própria página do iFood, que já passou pela verificação.
- **Captcha antes de buscar:** ao abrir ou recarregar a aba, o servidor espera o script anti-bot do iFood terminar e o cookie dele (`_px3`) ficar válido antes da primeira chamada. Se a aba mostrar uma verificação ("Pressione e segure" / "Confirme que é humano"), ele traz a aba para frente e espera até 90 s (`IFOOD_BROWSER_CHALLENGE_TIMEOUT_SEC`) você resolver, **sem fazer nenhuma chamada**. Se você não resolver a tempo, o bot recebe uma mensagem pedindo para você resolver na aba. A aba parada por muito tempo é recarregada antes da próxima chamada, para renovar o cookie.
- **Espaçamento:** uma chamada por vez, com pelo menos 2 s entre buscas (veja "Espaçamento das chamadas ao iFood" mais abaixo).
- **Login sem copiar nada:** na página de login aparece o botão **"Entrar com o meu Chrome"**. Ele lê o login do iFood (cookies `aAccessToken`, `aRefreshToken`, `aAccountId`…) na aba do servidor, confere com o iFood, confere `ALLOWED_IFOOD_ACCOUNT_IDS` e salva criptografado. Os tokens vão do Chrome para o servidor no mesmo PC e não aparecem em nenhum lugar.
- **O login acompanha o Chrome:** o site do iFood renova o próprio login e troca o refresh token a cada renovação. Por isso, neste modo, o servidor nunca gasta o refresh token (isso deslogaria o site). Quando o acesso salvo vence, ele lê o login atual na aba do iFood (recarregando a aba, se preciso). Enquanto esse Chrome estiver logado no iFood, você não precisa logar de novo. Ele só aceita a mesma conta.
- O botão só existe com o servidor em localhost (`PUBLIC_URL` e `HOST`) e só responde a pedidos feitos neste PC, direto, sem proxy no meio e pela própria página de login.
- **Fica quieto quando o bot não está em uso:** o servidor só se conecta ao Chrome na primeira chamada ao iFood (não ao ligar) e não renova nada em segundo plano. Assim não aparecem "Permitir?" nem captcha à toa.
- **Uma aba só, sempre a mesma:** o servidor só se liga à aba que ele abriu, nunca às suas outras abas (nem a uma aba do iFood que você abriu). Ele anota qual é a aba dele no arquivo `server-tab`, dentro da pasta do perfil (`IFOOD_BROWSER_ATTACH_DIR`, permissão 0600), assim que pega a aba. Ao reiniciar, ele volta para essa mesma aba, do jeito que ela estiver, **sem recarregar**: só recarrega se o cookie anti-bot tiver vencido. Por quê: cada aba nova do iFood carregada do zero faz a PerimeterX mostrar o "Pressione e segure" de novo, e o servidor em stdio quase sempre é encerrado à força (sem desligar direito), então antes ele abria uma aba nova a cada reinício. Se a aba anotada não existir mais (Chrome reiniciado, aba fechada), ele usa uma aba em branco ou abre uma, sem perguntar nada, e anota a nova.
- Ao desligar (inclusive quando o cliente fecha o stdin ou manda SIGTERM/SIGINT no modo stdio), ele solta a aba, ainda no iFood, e se desconecta, sem fechar o Chrome.
- Você aceita o risco: automatizar a sua conta pode ir contra os termos de uso do iFood.
- **Alternativa não recomendada:** sem `IFOOD_BROWSER_ATTACH_DIR`, o servidor se liga ao seu Chrome do dia a dia (`~/.config/google-chrome`), pela opção `chrome://inspect/#remote-debugging`, do mesmo jeito. Funciona, mas expõe o navegador pessoal enquanto a opção estiver ligada.
- Também existe `IFOOD_BROWSER_MODE=launch`, em que o próprio servidor abre o Chrome pelo Puppeteer. Nos nossos testes, a Cloudflare fica em loop de verificação nesse modo. Use o `ifood-chrome.sh`.
- Com este modo, o login por código também chega ao iFood, mas ele pode responder **428** (pede um captcha que só o site faz). Use **"Entrar com o meu Chrome"**. Colar tokens (`ENABLE_TOKEN_PASTE=1`) continua existindo como último recurso.

Depois registre o servidor no seu cliente.

##### Claude Code

```bash
claude mcp add --transport http ifood http://localhost:3001/mcp
```

Rode `/mcp` dentro do Claude Code e clique em `ifood`. O navegador abre a página de login. Entre com o seu e‑mail do iFood e o código de 6 dígitos que chega por WhatsApp, SMS ou e‑mail.

##### Cursor

Adicione ao `~/.cursor/mcp.json`:

```json
{
  "mcpServers": {
    "ifood": {
      "type": "http",
      "url": "http://localhost:3001/mcp"
    }
  }
}
```

O Cursor inicia o login OAuth no primeiro uso.

##### Codex

```bash
codex mcp add --transport http ifood http://localhost:3001/mcp
```

#### Opção B: stdio (um usuário)

Pegue suas credenciais do iFood no DevTools do navegador:

1. Abra o [iFood](https://www.ifood.com.br) e entre na sua conta
2. Abra o DevTools, vá na aba Network, recarregue a página e faça qualquer ação (por exemplo, abrir um restaurante)
3. Clique em qualquer requisição `site-api`
4. Copie o valor do cabeçalho `authorization`, sem o prefixo `Bearer `
5. Na aba de cookies, copie `aRefreshToken`, `aDeviceId`, `aSessionId` e `aAccountId`
6. Coloque tudo num `.env`:

```bash
cp .env.example .env && chmod 600 .env
# preencha IFOOD_ACCESS_TOKEN, IFOOD_REFRESH_TOKEN, IFOOD_ACCOUNT_ID, IFOOD_DEVICE_ID, IFOOD_SESSION_ID
# opcional: IFOOD_TOKEN_ENCRYPTION_KEY=$(openssl rand -hex 32) para guardar os tokens renovados (criptografados) entre reinícios
# opcional: npm run pin:set para habilitar compras. A aprovação fica em http://127.0.0.1:3939/checkout/approve/<id>
```

> **stdio com o Chrome do iFood (`IFOOD_TRANSPORT=browser`):** o login acompanha o Chrome, como no modo HTTP. O servidor nunca gasta o refresh token (isso deslogaria o site), então deixe `IFOOD_REFRESH_TOKEN` vazio. Quando o acesso vence, e no máximo uma vez por minuto enquanto ele vale, o servidor lê o login atual (token, `aDeviceId`, `aSessionId`) na aba do iFood dele e usa esses valores nos pedidos. Isso só acontece quando o bot usa o iFood, nunca em segundo plano. `IFOOD_ACCOUNT_ID` é obrigatório: só essa conta é aceita (se `ALLOWED_IFOOD_ACCOUNT_IDS` estiver preenchida, ela também vale). `IFOOD_ACCESS_TOKEN`, `IFOOD_DEVICE_ID` e `IFOOD_SESSION_ID` passam a ser opcionais. Se o Chrome estiver fechado ou deslogado, o bot recebe o motivo e o servidor usa o último acesso salvo enquanto ele valer.

##### Claude Desktop

Edite `~/Library/Application Support/Claude/claude_desktop_config.json` (macOS) ou `%APPDATA%\Claude\claude_desktop_config.json` (Windows):

```json
{
  "mcpServers": {
    "ifood": {
      "command": "node",
      "args": ["/caminho/absoluto/para/ifood-mcp/build/index.js"],
      "env": {
        "IFOOD_ACCESS_TOKEN": "eyJraWQi...",
        "IFOOD_ACCOUNT_ID": "fa0ac7f3-...",
        "IFOOD_DEVICE_ID": "1141f82b-...",
        "IFOOD_SESSION_ID": "97fe984b-..."
      }
    }
  }
}
```

##### Claude Code (stdio)

```bash
claude mcp add --transport stdio ifood \
  --env IFOOD_ACCESS_TOKEN=eyJraWQi... \
  --env IFOOD_ACCOUNT_ID=fa0ac7f3-... \
  --env IFOOD_DEVICE_ID=1141f82b-... \
  --env IFOOD_SESSION_ID=97fe984b-... \
  -- node /caminho/absoluto/para/ifood-mcp/build/index.js
```

## Ferramentas disponíveis

### 👤 Cliente
| Ferramenta | Descrição |
| --- | --- |
| `ifood_customer_me` | Perfil do cliente logado |
| `ifood_addresses` | Endereços de entrega salvos |
| `ifood_contact_methods` | E‑mails e telefones verificados |
| `ifood_external_identities` | Contas vinculadas (Google, Apple, OTP) |

### 📦 Pedidos
| Ferramenta | Descrição |
| --- | --- |
| `ifood_orders_list` | Pedidos anteriores, paginados |
| `ifood_active_orders` | Pedidos em andamento, para acompanhar a entrega |
| `ifood_order_detail` | Detalhes completos de um pedido |
| `ifood_reorder` | Preenche o carrinho com os itens de um pedido anterior |

### 🔍 Busca
| Ferramenta | Descrição |
| --- | --- |
| `ifood_search` | Busca por termo e localização. `tab: "merchants"` (padrão) lista lojas; `tab: "items"` lista produtos de todas as lojas |
| `ifood_compare_prices` | Compara o preço de um produto em todas as lojas e mercados próximos: do mais barato ao mais caro, com taxa de entrega, preço com entrega, preço por kg/L e, em farmácia, preço por comprimido/cápsula. Aceita `brands` para também buscar "<termo> <marca>" |
| `ifood_filter_options` | Filtros de busca disponíveis (categorias, dieta, preço) |
| `ifood_home` | Home da sua região |
| `ifood_browse_page` | Páginas de navegação que aparecem na home |
| `ifood_categories` | Categorias principais (restaurantes, mercado, farmácia…) |

### 🍔 Lojas
| Ferramenta | Descrição |
| --- | --- |
| `ifood_merchant_info` | Taxa e formas de entrega, horários, nota, endereço |
| `ifood_merchant_catalog` | Cardápio completo, com itens, preços e adicionais |
| `ifood_item_detail` | Detalhes de um item (preço, descrição, opções) |
| `ifood_customer_merchant_items` | Itens que você já pediu numa loja |
| `ifood_reviews` | Avaliações da loja, paginadas |
| `ifood_merchant_payment_methods` | Formas de pagamento aceitas por uma loja, inclusive PIX (resumidas; `filter: "pix"` traz só o PIX) |

### 🎁 Fidelidade e carteira
| Ferramenta | Descrição |
| --- | --- |
| `ifood_loyalty_cards` | Clube iFood, cartões de selos etc. |
| `ifood_benefits` | Benefícios da carteira, cupons e promoções na sua região |
| `ifood_payment_methods` | Formas de pagamento da carteira (resumidas, com `filter`) |

### 🛒 Carrinho e compra
| Ferramenta | Descrição |
| --- | --- |
| `ifood_cart_create` | Cria um carrinho com itens de uma loja |
| `ifood_cart_set_delivery_method` | DEFAULT / PRIORITY / TAKEOUT |
| `ifood_cart_set_payment_method` | Aplica formas de pagamento (UUIDs) ao carrinho |
| `ifood_checkout_request_approval` | Confere os itens e o total exato, congela a compra e devolve um link de aprovação para você |
| `ifood_checkout_status` | Diz se você já aprovou |
| `ifood_checkout` | Finaliza o pedido **aprovado**. Recebe só o `approvalId` e só funciona uma vez. |

### ✅ Como funciona uma compra

```
bot: ifood_cart_create → set_delivery_method → set_payment_method
bot: ifood_checkout_request_approval { cartId, expectedItems, expectedTotal, checkoutPayload }
       o servidor confere: itens pedidos == itens no carrinho que o iFood devolveu,
                           total do carrinho == valor do pagamento == expectedTotal, ≤ CHECKOUT_MAX_TOTAL_BRL
       → approvalUrl
bot → você: "Pedido pronto: 2× Whopper, 1× Coca, R$ 62,90. Aprove aqui: <approvalUrl>"
você: abre o link, confere o resumo gerado pelo servidor e aprova com Face ID (ou PIN, se ainda não cadastrou passkey)
bot: ifood_checkout_status → "approved" → ifood_checkout { approvalId }
bot: ifood_active_orders / ifood_order_detail para acompanhar a entrega
```

O bot nunca vê o PIN e não consegue alterar o que você aprovou, porque o servidor envia a compra congelada. Ele também não consegue reaproveitar uma aprovação, e qualquer mudança no carrinho depois do pedido de aprovação a cancela. Uma aprovação pendente expira em 15 min, e uma aprovação já dada expira em 10 min. Sem PIN configurado (`npm run pin:set`), a compra fica desativada.

### Aprovar pelo celular com Face ID (Tailscale)

Para aprovar do iPhone, de onde você conversa com o bot (Telegram etc.), sem expor nada na internet:

1. Instale o [Tailscale](https://tailscale.com) no PC e no iPhone, na mesma conta. Ative os certificados HTTPS no painel do Tailscale (DNS → HTTPS Certificates).
2. Exponha **só** a porta das páginas de aprovação, dentro da sua rede Tailscale:
   ```bash
   sudo tailscale serve --bg --https=443 http://127.0.0.1:3939
   ```
   Use `serve`, nunca `funnel`: o `funnel` publica na internet.
3. No `.env`: `APPROVAL_PUBLIC_URL=https://<seu-pc>.<seu-tailnet>.ts.net`. Reinicie o servidor. Com isso, as páginas de aprovação passam a rodar num servidor separado (127.0.0.1:3939). O MCP e o login continuam só em localhost.
4. No iPhone, com o Tailscale ligado, abra `https://<seu-pc>.<seu-tailnet>.ts.net/checkout/passkeys`, digite o PIN uma última vez e cadastre o Face ID.

Depois do cadastro:
- **Só a passkey aprova compras.** O PIN não aprova mais nada e também não cadastra outro aparelho. Para cadastrar outro aparelho, é preciso confirmar com Face ID de um aparelho já cadastrado.
- Cada Face ID vale para uma aprovação só, uma vez, e só no endereço cadastrado.
- A passkey fica nas Senhas do iPhone (Chaves do iCloud). Perdeu o aparelho? Pare o servidor, apague `~/.ifood-mcp/passkeys.json` e cadastre de novo com o PIN.
- Dica: no app do Tailscale, ative o *VPN On Demand* para o link abrir sem você precisar ligar a VPN.

### Aprovar pelo Telegram (sem Tailscale e sem expor nada)

O servidor pode ter um bot de Telegram **só dele**, que manda cada pedido para você com os botões **Aprovar** e **Recusar**. Ele busca as mensagens no Telegram (long polling), então nenhuma porta fica aberta na internet.

1. No [@BotFather](https://t.me/BotFather), crie um bot novo (`/newbot`). Use um bot **só para aprovações**, não o do seu assistente.
2. Coloque o token no `.env` com um editor (não cole o token no chat com a IA): `TELEGRAM_APPROVAL_BOT_TOKEN=...`. Reinicie.
3. Mande `/start` para o bot. Ele responde com o seu ID. Coloque `TELEGRAM_APPROVAL_USER_IDS=<seu id>` no `.env` e reinicie.

Como funciona:
- O resumo (loja, itens, total, endereço, pagamento) é montado pelo servidor a partir do carrinho do iFood, não pelo texto da IA.
- Aprovar leva dois toques: **Aprovar** → **Sim, aprovar R$ X**.
- Só valem toques da conta de Telegram na lista, numa conversa privada com o bot. A IA, nem o bot dela, consegue apertar esses botões.
- Se você aprovar pela página com Face ID, a mensagem no Telegram é atualizada.

Nível de segurança: quem tiver acesso à sua conta do Telegram (celular desbloqueado, Telegram Web esquecido aberto) consegue aprovar. Proteja o Telegram com código de acesso e verificação em duas etapas, e use `CHECKOUT_MAX_TOTAL_BRL`. Se quiser que só o Face ID aprove, use `TELEGRAM_APPROVAL_MODE=notify`: o Telegram passa a só avisar, com o link da página.

## Exemplos de pedidos

Depois de conectar, peça ao seu assistente:

```
"encontre opções de açaí perto de -23.59182, -46.648688"

"qual é o cardápio da hamburgueria mais bem avaliada na minha região?"

"liste meus 5 últimos pedidos e me mostre o status de cada um"

"crie um carrinho no Burger King com 2 Whoppers, pague com Pix e me mande o link de aprovação"

"como está meu pedido em andamento?"

"me mostre as últimas 30 avaliações do restaurante <id>"

"existe algum cupom ativo na minha carteira pra delivery agora?"

"procura leite condensado pra mim e me fala qual o mais barato, contando a entrega"

"qual a dipirona mais barata por comprimido aqui perto?"
```

> [!NOTE]
> A busca genérica do iFood costuma trazer muito item sem relação (para "creme de leite", por exemplo). A `ifood_compare_prices` filtra pelo nome e manda para o fim da lista os itens em que o termo é só sabor ou ingrediente ("Morango com leite condensado"). Se mesmo assim o produto não aparecer, a resposta orienta o bot a buscar de novo com marcas: `brands: ["nestle", "italac", "piracanjuba"]`.

> [!TIP]
> Se uma ferramenta pedir `latitude`/`longitude` e você não souber as suas, peça à IA para chamar `ifood_addresses` antes. Seus endereços salvos já vêm com as coordenadas.

## Arquitetura

```
┌──────────────────┐    OAuth 2.1     ┌─────────────────────┐    Bearer JWT     ┌─────────────────┐
│  Assistente IA   │◄────────────────►│  servidor ifood-mcp │◄─────────────────►│  API do iFood   │
│  (Claude/Cursor) │   endpoint /mcp  │   (Express + MCP)   │   site-api / wsl. │  (web consumer) │
└──────────────────┘                  └─────────────────────┘                   └─────────────────┘
                                              │
                                              ▼
                                      ┌──────────────┐
                                      │  /login      │  HTML: OTP do iFood
                                      │  (navegador) │  e‑mail / SMS / WhatsApp
                                      └──────────────┘
```

- **Transporte sem estado:** cada chamada a `/mcp` cria um `StreamableHTTPServerTransport` e um `McpServer` novos, ligados à sessão do usuário logado. Assim, vários usuários funcionam ao mesmo tempo sem sessão fixa.
- **Sessões salvas criptografadas:** no modo direto, o par de JWTs do iFood de cada usuário é renovado automaticamente (o laço confere a cada 60s). No modo Chrome não há nada em segundo plano: o login é lido do Chrome só quando o bot usa o iFood. Com `IFOOD_TOKEN_ENCRYPTION_KEY`, os logins (clientes OAuth, refresh tokens e tokens do iFood) são gravados em `~/.ifood-mcp/http-state.enc` (AES-256-GCM, 0600); sem ela, ficam só em memória. Roda num único processo; para escalar horizontalmente, troque por Redis.
- **Transporte pelo navegador** (`src/security/browser-transport.ts`): com `IFOOD_TRANSPORT=browser`, o cliente HTTP do iFood troca o envio direto por um `fetch` dentro de uma aba do Chrome em www.ifood.com.br. Continuam valendo a lista de hosts do iFood, o bloqueio de redirecionamentos e os limites de tempo e tamanho.
- **Espaçamento das chamadas ao iFood** (`src/security/pacer.ts`): todas as chamadas passam por uma fila, uma de cada vez. Entre duas buscas há pelo menos 2 s (`IFOOD_SEARCH_GAP_MS`), e entre outras chamadas, 300 ms. Se o iFood responder 429 ("muitas requisições"), o servidor pausa as chamadas desse tipo pelo tempo do `Retry-After` (ou 20 s) e tenta de novo uma única vez, mas só leituras e buscas. Carrinho, pagamento e checkout nunca são repetidos automaticamente. Uma busca que ficaria mais de 30 s na fila é recusada na hora, com uma mensagem que pede ao bot para buscar um termo por vez.
- **Trava de compra** (`src/checkout/`): o servidor registra cada resposta de carrinho do iFood, confere itens e totais, e exige aprovação humana com PIN antes de `ifood_checkout` enviar qualquer coisa.
- **OAuth 2.1 + PKCE S256**, JWTs HS256 presos à audiência, e refresh tokens opacos com rotação.
- **Fluxo OTP do iFood em 5 etapas**, em `src/http/ifood-auth.ts`: `/authorization-codes` → `/access-tokens` → `/challenges` → `/authentications`.

## Desenvolvimento

```bash
npm run dev          # servidor HTTP com recarga automática (tsx watch)
npm run dev:stdio    # stdio com recarga automática
npm run build        # tsc → build/
npm run typecheck    # tsc --noEmit
npm test             # testes node:test (iFood simulado, sem rede)
```

Estrutura do projeto:

```
src/
  index.ts              definição das ferramentas + executeTool + entrada stdio
  http-server.ts        Express + OAuth + transporte Streamable HTTP
  ifood-refresh.ts      validade e renovação do JWT do iFood
  security/
    net.ts              lista de hosts do iFood permitidos, axios endurecido, validação de IDs, ocultação de segredos
    secure-file.ts      arquivo de tokens criptografado com AES-256-GCM (stdio)
    browser-transport.ts  pedidos ao iFood de dentro de uma aba do Chrome
    browser-session.ts  login do iFood lido do Chrome ("Entrar com o meu Chrome" e renovação)
  search/
    compare.ts          comparação de preços sobre a busca da aba Itens
  checkout/
    guard.ts            registro de carrinhos + regras de aprovação (itens, totais, PIN, uso único)
    approval-router.ts  páginas /checkout/approve/:id e /checkout/passkeys
    approval-server.ts  servidor só das páginas de aprovação (127.0.0.1), configuração por env
    passkeys.ts         passkeys (WebAuthn): cadastro, aprovação com Face ID, arquivo de chaves
    passkey-script.ts   script do navegador para o Face ID (liberado no CSP por hash)
    pin.ts              PIN guardado como hash scrypt (CHECKOUT_APPROVAL_PIN_HASH)
    telegram-approver.ts  bot de aprovação no Telegram (botões, long polling, só IDs permitidos)
  http/
    security.ts         cabeçalhos/CSP, rate limits, contas permitidas, regra de redirecionamento
    ui.ts               HTML compartilhado (escape, layout)
    store.ts            armazenamento em memória (OAuth e tokens do iFood)
    provider.ts         implementação do OAuthServerProvider
    session-provider.ts SessionTokenProvider + renovação em segundo plano
    login-router.ts     páginas HTML do login OTP
    ifood-auth.ts       cliente HTTP do OTP do iFood
scripts/check-secrets.sh  bloqueia .env, tokens e capturas no git (hook + CI)
test/                   testes da trava, das ferramentas e da comparação de preços
```

## Segurança e aviso legal

**Quem pode usar o seu servidor**
- 🔐 Só contas do iFood listadas em `ALLOWED_IFOOD_ACCOUNT_IDS` conseguem concluir o login. Vazio = ninguém.
- 🔗 Clientes OAuth só podem registrar redirecionamentos para o próprio computador (loopback) ou para hosts `https://` em `ALLOWED_REDIRECT_HOSTS`. Assim ninguém consegue desviar uma autorização para o próprio site. A tela de consentimento mostra qual app está pedindo acesso e para onde o acesso vai.
- 🧱 Rate limits:
  - envio de código: 5 a cada 15 min por IP e 30 por hora no servidor todo;
  - tentativas de código: 15 a cada 15 min por IP;
  - por fluxo de login: 3 envios e 5 tentativas;
  - PIN: 10 tentativas a cada 15 min por IP;
  - MCP: 120 chamadas por minuto por usuário.

  Atrás de um proxy, configure `TRUST_PROXY`.
- 🎫 Os access tokens são só HS256, presos à audiência, e param de funcionar quando a sessão do iFood acaba. Revogar o último refresh token de um cliente desloga o usuário.
- 🧾 O login colando tokens fica desligado por padrão (para ligar, use `ENABLE_TOKEN_PASTE=1`). Os tokens colados são conferidos com o iFood antes de serem aceitos.
- 🌐 "Entrar com o meu Chrome" entrega a sessão de quem está logado no Chrome deste PC. Por isso só existe com o servidor em localhost e recusa pedidos que chegam por proxy (`X-Forwarded-For`, `Forwarded`) ou de outro site (`Sec-Fetch-Site`, `Origin`). O token lido também é conferido com o iFood antes de ser aceito.

**Seu dinheiro**
- 💳 Compras exigem Face ID (passkey) ou, antes do cadastro, o seu PIN na página de aprovação (veja *Como funciona uma compra* acima). Você também pode definir um teto por pedido em `CHECKOUT_MAX_TOTAL_BRL`.
- 🤖 Rode o servidor num lugar onde os seus bots **não consigam ler** o `.env` nem a memória do processo, como outro container ou outro usuário do sistema. Um bot com acesso de shell aos mesmos arquivos consegue ler o PIN e os tokens, e aí nenhuma página de aprovação te protege.

**Seus dados**
- 🔒 Modo HTTP: os tokens do iFood ficam só em memória e nunca vão para o disco. Reiniciar o processo exige novo login.
- 🔒 Modo stdio: os tokens renovados só são salvos se `IFOOD_TOKEN_ENCRYPTION_KEY` estiver definida. Eles ficam criptografados com AES‑256‑GCM em `~/.ifood-mcp/tokens.enc` (permissão 0600). Versões antigas gravavam `~/.ifood-tokens.json` em texto puro; se você tiver esse arquivo, apague. O servidor avisa na inicialização.
- 🌐 As chamadas de saída só vão para hosts `https://*.ifood.com.br` de uma lista fixa. Redirecionamentos nunca são seguidos, e há limites de tempo e de tamanho. Os IDs usados nas URLs são validados, o que bloqueia injeção de caminho com `../`.
- 🙈 Campos que parecem tokens (`access_token`, `refresh_token`, `secret_key`…) são ocultados das respostas e das mensagens de erro.
- 🛡️ As páginas de login e aprovação usam:
  - CSP rígida, com o script fixado por hash;
  - `X-Frame-Options: DENY`;
  - `no-store` e `no-referrer`;
  - HSTS quando em https.

  `PUBLIC_URL` precisa ser https, a menos que seja localhost.
- 🚫 Nunca faça commit do `.env`, de arquivos HAR nem de capturas do DevTools, porque eles contêm tokens. Mantenha o `.env` com `chmod 600`. O hook `.githooks/pre-commit` e o CI bloqueiam esses arquivos.

**Aviso legal**
- ⚠️ **Não oficial.** O iFood não publica uma API pública. Este projeto usa os endpoints do site de consumidor, que podem mudar sem aviso. Use por sua conta e respeite os [Termos de Uso do iFood](https://www.ifood.com.br/termos-e-politicas).
- 🧪 O formato das respostas de carrinho e de checkout não é documentado. A trava de compra **falha fechada**: se não encontrar um total verificável no carrinho do iFood ou no valor do pagamento, ela se recusa a criar a aprovação. Se isso acontecer com um carrinho real, abra uma issue com o formato do carrinho, sem dados pessoais.
- 🛡️ Em algum momento, o login pode disparar a detecção de bots do iFood. Se aparecerem erros estranhos no login, use "Entrar com o meu Chrome" (modo Chrome) ou, em último caso, ative `ENABLE_TOKEN_PASTE=1` e use `/login/paste`.

## Contribuindo

Issues e PRs são bem-vindos. Ao abrir uma issue, inclua:

- A saída de `npm run typecheck`
- Se você usa o modo stdio ou HTTP+OAuth
- A requisição e a resposta, sem tokens, quando reportar falha na API

Se você usa uma IA para programar aqui, ela deve seguir o [AGENTS.md](AGENTS.md).

## Créditos

- **[Ari Oliveira](https://github.com/AriOliv/ifood-mcp)** escreveu o servidor original: as ferramentas do iFood, o login OTP e o modo HTTP + OAuth.
- **[David Batista](https://github.com/davidmosiah/ifood-mcp)** escreveu outro MCP do iFood. Este fork aproveitou duas ideias dele: a ferramenta de pedidos em andamento e a ocultação de tokens nas respostas.
- **[klvnblst](https://github.com/klvnblst)**, com o Claude, fez o reforço de segurança deste fork:
  - aprovação de compra com PIN;
  - tokens criptografados;
  - lista de contas e de redirecionamentos permitidos;
  - rate limits e cabeçalhos seguros.

## Licença

Distribuído sob a [Licença MIT](LICENSE).
