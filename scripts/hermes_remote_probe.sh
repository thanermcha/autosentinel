#!/usr/bin/env bash
set -euo pipefail

# Wrapper interativo para sondagem remota autorizada.
# Nao armazena senhas; o SSH solicita a senha quando necessario.

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TARGETS=(
  "moore@192.168.15.72"
  "maia@192.168.15.25"
  "chagas@10.0.0.106"
)

if ! command -v ssh >/dev/null 2>&1; then
  echo "[!] ssh nao encontrado."
  exit 1
fi

echo "[*] Iniciando probe remoto interativo."
echo "[*] O SSH pode solicitar a senha de cada host."
echo

for target in "${TARGETS[@]}"; do
  echo "[*] Host: $target"
  ssh -o PreferredAuthentications=password,keyboard-interactive \
      -o PubkeyAuthentication=no \
      -o ConnectTimeout=10 \
      -o StrictHostKeyChecking=accept-new \
      "$target" \
      "uname -a && uptime && (command -v systemctl >/dev/null 2>&1 && systemctl is-active ssh docker fail2ban 2>/dev/null || true) && (ss -tlnp 2>/dev/null | head -15 || netstat -tlnp 2>/dev/null | head -15 || true)" \
    || echo "[!] Falha ao coletar em $target"
  echo
done

echo "[*] Concluido."
