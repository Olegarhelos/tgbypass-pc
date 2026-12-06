# tgbypass-pc (TgWs + ByeDPI Hybrid для Windows)

ПК-версия гибридного приложения для обхода блокировок **Telegram**, **YouTube** и **Discord** на Windows 10/11 с тем же принципом работы, что и Android-приложение: **Per-App маршрутизация** только выбранных программ, без перенаправления банков, Госуслуг и остальных сервисов ПК.

## Возможности

- **Per-App Routing (ProxiFyre + Windows Packet Filter):** прозрачный перехват только выбранных приложений (`Telegram`, `Discord`, `Opera / Opera GX`, `Chrome`, `Edge`, `Firefox`, `Yandex`, `Brave` + любые добавленные `.exe`).
- **YouTube и `googlevideo.com`:** адресная TCP-фрагментация `ciadpi.exe` + мгновенный отказ QUIC (`RFC 9000 Version Negotiation`) на порту 443.
- **Discord (приложение и голос):** обход TLS/SNI-блокировок `discord.com`, `gateway.discord.gg`, `cdn.discordapp.com`, `media.discordapp.net` + UDP relay.
- **Telegram (MTProto Obfuscated2 → Cloudflare WebSocket):** туннелирование MTProto через пул доменов Cloudflare с балансировкой, кулдауном и обходом через ByeDPI.
- **Прямой обход `.ru` и банков:** встроенный TLS SNI / HTTP Host сниффер отправляет `.ru`, `.рф`, `.su`, `.by`, банки и локальные адреса напрямую даже внутри выбранных браузеров.
- **Защита DNS (DoH):** перехват UDP/TCP DNS (порт 53) через `1.1.1.1` / `dns.google` / Yandex DoH с отсечением AAAA.
- **Режим «Только SOCKS5»:** работа локального `127.0.0.1:1080` без установки драйвера (с опцией системного прокси Windows).
- **Трей и автозапуск с Windows:** переключатель автозапуска в интерфейсе и запуск свернутым в трей (`--start-vpn --minimized`).

## Установка готовой сборки (Releases)

1. Скачайте `TgByeDpiPC-v1.0.0-win-x64.zip` из раздела **Releases** и распакуйте.
2. Запустите `TgByeDpiPC.exe`.
3. При первом нажатии **«▶ Включить VPN»** приложение предложит установить драйвер `Windows Packet Filter` в 1 клик (установщик уже встроен).
   Без драйвера доступен режим **«Только SOCKS5»**.
4. Для **Telegram Desktop** выберите в настройках Telegram *Тип соединения → По умолчанию / Отключить прокси* (чтобы Per-App VPN перехватывал трафик сам) либо укажите `SOCKS5 127.0.0.1:1080`.

## Сборка из исходников

```powershell
python -m venv .venv
.venv\Scripts\pip install -r requirements.txt
.venv\Scripts\python pc_app\download_bins.py
.venv\Scripts\python -m unittest pc_app.tests.test_core -v
.venv\Scripts\python pc_app\build_pc.py
```

Готовая сборка появится в `pc_app\dist\TgByeDpiPC\TgByeDpiPC.exe`.
