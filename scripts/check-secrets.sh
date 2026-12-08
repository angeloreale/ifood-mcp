#!/usr/bin/env bash
# Impede que segredos cheguem ao git.
#   scripts/check-secrets.sh --staged   → verifica os arquivos do commit (hook pre-commit)
#   scripts/check-secrets.sh            → verifica todos os arquivos versionados (CI)
set -euo pipefail

if [[ "${1:-}" == "--staged" ]]; then
  files=$(git diff --cached --name-only --diff-filter=ACMR)
else
  files=$(git ls-files)
fi

fail=0
# Nomes proibidos: .env* (exceto .env.example), capturas HAR, arquivos de token/chave.
bad_names=$(printf '%s\n' "$files" | grep -E '(^|/)\.env($|\.)|\.har$|\.enc$|\.pem$|\.key$|\.p12$|(^|/)\.?ifood-tokens\.json$|(^|/)tokens[^/]*\.json$' | grep -vE '(^|/)\.env\.example$' || true)
if [[ -n "$bad_names" ]]; then
  echo "✋ Arquivos secretos não podem ir para o commit:" >&2
  printf '   %s\n' $bad_names >&2
  fail=1
fi

# Conteúdo proibido: JWTs reais e variáveis secretas preenchidas.
for f in $files; do
  [[ -f "$f" ]] || continue
  grep -Iq . "$f" 2>/dev/null || continue   # ignora binários/vazios
  if [[ "${1:-}" == "--staged" ]]; then content=$(git show ":$f" 2>/dev/null || true); else content=$(cat "$f"); fi
  if printf '%s' "$content" | grep -qE 'eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}'; then
    echo "✋ $f parece conter um token JWT real." >&2; fail=1
  fi
  if printf '%s' "$content" | grep -qE '^(IFOOD_(ACCESS|REFRESH)_TOKEN|IFOOD_SECRET_KEY|IFOOD_ACCESS_KEY|IFOOD_DEVICE_PAYMENT_SECRET|IFOOD_TOKEN_ENCRYPTION_KEY|MCP_JWT_SECRET|CHECKOUT_APPROVAL_PIN|CHECKOUT_APPROVAL_PIN_HASH|TELEGRAM_APPROVAL_BOT_TOKEN)=.+'; then
    echo "✋ $f tem uma variável secreta preenchida (valores só no .env)." >&2; fail=1
  fi
done

if [[ $fail -ne 0 ]]; then
  echo "Commit bloqueado. Tire o segredo (git restore --staged <arquivo>) e tente de novo." >&2
  exit 1
fi
