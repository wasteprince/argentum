#!/bin/sh
# Установка Argentum на Linux (x86_64, aarch64) с systemd:
#   curl -fsSL https://raw.githubusercontent.com/wasteprince/argentum/main/install.sh | sudo sh
# Версия: ARGENTUM_VERSION=v0.1.0 (по умолчанию — последний релиз).
# Повторный запуск обновляет бинарник; конфиги не трогаются.
set -eu
REPO=${ARGENTUM_REPO:-wasteprince/argentum}
VER=${ARGENTUM_VERSION:-latest}

[ "$(id -u)" = 0 ] || { echo "Нужен root (sudo)." >&2; exit 1; }
case "$(uname -m)" in
    x86_64|amd64) ARCH=x86_64 ;;
    aarch64|arm64) ARCH=aarch64 ;;
    *) echo "Архитектура $(uname -m) не поддерживается." >&2; exit 1 ;;
esac
command -v curl >/dev/null 2>&1 || { echo "Нужен curl." >&2; exit 1; }

if [ "$VER" = latest ]; then
    BASE="https://github.com/$REPO/releases/latest/download"
else
    BASE="https://github.com/$REPO/releases/download/$VER"
fi
FILE="argentum-linux-$ARCH.tar.gz"
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT

echo "▶ Скачиваю $FILE ($VER)"
curl -fsSL "$BASE/$FILE" -o "$T/$FILE"
curl -fsSL "$BASE/SHA256SUMS" -o "$T/SHA256SUMS"
(cd "$T" && grep " $FILE\$" SHA256SUMS | sha256sum -c -) || { echo "Контрольная сумма не совпала." >&2; exit 1; }
tar -xzf "$T/$FILE" -C "$T"

install -m 755 "$T/argentum" /usr/local/bin/argentum
mkdir -p /etc/argentum /data/acme
[ -f /etc/argentum/settings.conf ] || install -m 644 "$T/settings.conf" /etc/argentum/settings.conf
[ -f /etc/argentum/.env.example ] || install -m 644 "$T/.env.example" /etc/argentum/.env.example
if [ ! -f /etc/argentum/argentum.conf ]; then
    cat > /etc/argentum/argentum.conf <<'CONF'
# Ваши сайты. Пример — замените example.com своим доменом (A-запись на этот сервер).
look nginx

site example.com www.example.com {
    tls letsencrypt
    root /var/www/html
    index index.html
    files
}
CONF
    echo "▶ Записан пример /etc/argentum/argentum.conf — поправьте его под себя."
fi

if [ -d /run/systemd/system ]; then
    install -m 644 "$T/argentum.service" /etc/systemd/system/argentum.service
    systemctl daemon-reload
    if systemctl is-active -q argentum; then
        systemctl restart argentum && echo "▶ Argentum обновлён и перезапущен."
    else
        echo "▶ Готово. Проверьте конфиг и запустите:"
        echo "    argentum validate && systemctl enable --now argentum"
    fi
else
    echo "▶ Готово (systemd нет): запуск — argentum run"
fi
/usr/local/bin/argentum version
