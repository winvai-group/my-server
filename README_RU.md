# linux-hardening-setup

[English](README.md) | [Русский](README_RU.md)

Модульный, идемпотентный комплекс автоматизации на Bash производственного уровня (production-grade) для первичного развертывания и харденинга Linux-серверов, используемых под веб-сервисы, обратные прокси (reverse proxy) и VPN-нагрузки. Строго следует рекомендациям **CIS Linux Benchmarks**, **NIST SP 800-123** и официальной документации операционных систем.

---

## 1. Матрица совместимости с операционными системами

| Семейство дистрибутивов | Поддерживаемые версии | Инициализация / Service Manager | Межсетевой экран (Firewall) | Мандатный контроль доступа (MAC) | Механизм SSH |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Ubuntu** | 22.04 LTS | systemd 249 | UFW (nftables) | AppArmor | `ssh.service` |
| **Ubuntu** | 24.04 LTS, 26.04 LTS | systemd 255+ | UFW (nftables) | AppArmor | `ssh.socket` (Socket Activation) |
| **Debian** | 12 (Bookworm), 13 (Trixie) | systemd 252+ | UFW (nftables) | AppArmor | `ssh.service` |
| **RHEL / Rocky / AlmaLinux** | 9, 10 | systemd | firewalld (nftables) | SELinux (Enforcing) | `sshd.service` (dnf) |
| **CentOS Stream** | 9, 10 | systemd | firewalld (nftables) | SELinux (Enforcing) | `sshd.service` (dnf) |
| **Fedora** | 41+ | systemd | firewalld (nftables) | SELinux (Enforcing) | `sshd.service` (dnf5) |

---

## 2. Архитектура и модульная структура

```
linux-hardening-setup/
├── deploy.sh                     # Оркестратор удаленного развертывания (с рабочей станции оператора)
├── setup.sh                      # Основной оркестратор (для локального запуска на сервере)
├── config/
│   ├── server.conf.example       # Универсальный шаблон конфигурации с подробными комментариями
│   └── server.conf               # Активная конфигурация (в .gitignore)
├── lib/
│   ├── constants.sh              # Именованные константы и протоколы (Zero Magic Numbers)
│   ├── common.sh                 # Общие утилиты, атомарный бэкап, откат, валидация конфигурации
│   ├── detect_os.sh              # Автоопределение ОС и учет специфики дистрибутивов
│   ├── phase1_iam.sh             # Фаза 1: Базовые обновления, IAM, SSH-ключи, NTP, часовой пояс, hostname
│   ├── phase2_ssh.sh             # Фаза 2: Харденинг OpenSSH, drop-in конфигурации, активация по сокету, SELinux
│   ├── phase3_perimeter.sh       # Фаза 3: Строгий межсетевой экран на 3 порта (80, 443, кастомный SSH), Fail2ban
│   ├── phase4_kernel.sh          # Фаза 4: Параметры ядра sysctl, BBR, защита от спуфинга, rp_filter
│   ├── phase5_doh_nginx.sh       # Фаза 5: Исходящий DoH (dnscrypt-proxy), блокировка 53 порта, реверс-прокси Nginx
│   ├── phase6_audit.sh           # Фаза 6: Правила auditd, лимиты journald, аудит Lynis, бэкап Restic
│   └── verify.sh                 # Комплексный набор тестов для верификации после установки
└── templates/                    # Продакшн-шаблоны для Nginx, Fail2ban, sysctl, auditd, restic
```

---

## 3. Быстрый старт и сценарии выполнения

### Шаг 1: Подготовка конфигурации
Скопируйте универсальный шаблон и настройте параметры под ваше окружение:
```bash
cp config/server.conf.example config/server.conf
chmod 600 config/server.conf
nano config/server.conf
```

### Сценарий A: Удаленное развертывание (`deploy.sh`)
Выполняется с рабочей станции администратора для целевого VPS или виртуальной машины VMware:

1. **Непривилегированный пользователь с паролем sudo (например, по умолчанию в Ubuntu/Debian):**
   ```bash
   ./deploy.sh --config config/server.conf
   ```
2. **Пользователь root с SSH-ключом:**
   Укажите `INITIAL_USER="root"` и `INITIAL_AUTH_METHOD="key"` в `config/server.conf`, затем запустите:
   ```bash
   ./deploy.sh --config config/server.conf
   ```
3. **Проверка в режиме симуляции (Dry-Run):**
   ```bash
   ./deploy.sh --config config/server.conf --dry-run
   ```

### Сценарий B: Локальный запуск на сервере (`setup.sh`)
Выполняется непосредственно на целевом сервере с привилегиями root:

```bash
# Полная автоматическая подготовка и харденинг
sudo ./setup.sh --config config/server.conf

# Режим симуляции dry-run (без изменения системы)
sudo ./setup.sh --dry-run

# Запуск только набора проверок верификации
sudo ./setup.sh --verify

# Выполнение отдельной фазы (например, только Фаза 2 SSH)
sudo ./setup.sh --phase 2
```

---

## 4. Подсистема атомарного резервного копирования и отката

Каждое изменение системных файлов (`/etc/ssh/`, `/etc/nginx/`, `/etc/fail2ban/`, `/etc/sysctl.d/`, `/etc/hosts`, `/etc/fstab` и др.) автоматически создает атомарный снимок (бэкап) перед внесением изменений.

- Резервные копии сохраняются в: `/var/backups/hardening-<YYYYMMDD-HHMMSS>/`
- Полная иерархия каталогов, права доступа и владельцы сохраняются с помощью `cp -a --parents`.
- Каждый сеанс фиксирует журнал аудита в `manifest.log`.

### Выполнение отката:
Для отката всех изменений системных файлов, сделанных во время определенного сеанса харденинга:
```bash
sudo ./setup.sh --rollback /var/backups/hardening-YYYYMMDD-HHMMSS
```

---

## 5. Автоматизированный набор тестов верификации (`lib/verify.sh`)

Соответствие требованиям безопасности после проведения харденинга автоматически проверяется по 11 критическим доменам безопасности (26 автоматических проверок):
1. **Прослушиваемые порты**: Проверяет, что `PORT_SSH_DEFAULT` (22) закрыт, и активны только порты HTTP (80), HTTPS (443) и `TARGET_SSH_PORT`.
2. **Конфигурация OpenSSH**: Проверяет действующие директивы `sshd -T` (`PermitRootLogin no`, `PasswordAuthentication no`, `PubkeyAuthentication yes`).
3. **Межсетевой экран хоста**: Проверяет активное состояние UFW / firewalld с блокировкой входящего трафика по умолчанию (default incoming deny).
4. **Исходящий DoH и блокировка прямого DNS-трафика**: Проверяет, что локальные DoH-запросы (`dig @127.0.0.1 example.com`) разрешаются успешно, а внешние незашифрованные запросы (`dig @8.8.8.8 example.com`) блокируются на WAN.
5. **Параметры ядра**: Проверяет применение `tcp_syncookies`, `kptr_restrict`, `bbr` и `rp_filter`.
6. **Мандатный контроль доступа (MAC)**: Проверяет статус AppArmor или SELinux (Enforcing).
7. **Реверс-прокси Nginx и защитные меры против уязвимостей**:
   - Валидация синтаксиса конфигурации `nginx -t`.
   - Активное состояние службы systemd `nginx.service`.
   - Защитные таймауты чтения тела запроса и DNS-резолвера (нейтрализация CVE-2026-118899 и CVE-2026-123634).
   - Настройка емкости соединений воркеров (`worker_connections >= 4096`, нейтрализация CVE-2026-123633).
   - Песочница (изоляция) службы systemd (`NoNewPrivileges`, `ProtectSystem=full`, `ProtectHome=true`).
8. **Fail2ban**: Проверяет статус джейлов при `backend = systemd`.
9. **Подсистема аудита**: Проверяет правила `auditctl` для отслеживания учетных записей и конфигурации.
10. **Целостность резервных копий**: Проверяет корректность снапшота и манифеста.
11. **Аудит соответствия Lynis**: Автоматизированная экспресс-оценка параметров безопасности.

---

## 6. Чек-лист оператора после установки

- [ ] Проверить подключение по SSH на кастомном порту: `ssh -p <TARGET_SSH_PORT> -i <KEY> <TARGET_ADMIN_USER>@<SERVER_IP>`
- [ ] Выпустить продакшн-сертификат ACME/Certbot для `PRIMARY_DOMAIN`:
  ```bash
  certbot --nginx -d app.example.com
  ```
- [ ] Задать ключ шифрования репозитория Restic в `/etc/restic/restic.env` (`RESTIC_PASSWORD=...`)
- [ ] Запустить внутреннее бэкенд-приложение на `127.0.0.1:8080` (или активировать шаблон `/etc/systemd/system/backend-sample.service.example`).

---

## 7. Матрица верификации на реальных стендах (VMware)

| Целевой хост (Hostname) | Целевая ОС | Версия ядра | Механизм SSH | Версия Nginx | Результат верификации |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `test-u2204ser64b` | Ubuntu 22.04.5 LTS | 5.15.0-203-generic | `ssh.service` | 1.18.0 (с патчем USN-9159-1) | **26/26 пройдено (100%)** |
| `test-u2404ser64b` | Ubuntu 24.04.5 LTS | 6.8.0-149-generic | `ssh.socket` (Socket Activation) | 1.24.0 (с патчем USN-9159-1) | **26/26 пройдено (100%)** |
| `test-u2604ser64b` | Ubuntu 26.04.1 LTS | 7.0.0-43-generic | `ssh.socket` (Socket Activation) | 1.28.3 (с патчем USN-9159-1) | **26/26 пройдено (100%)** |

---

## 8. Матрица нейтрализации уязвимостей безопасности Nginx (ноябрь 2026 г.)

В ответ на бюллетени безопасности Nginx от 18 ноября 2026 года (включая критические уязвимости повреждения памяти «NGINX2Root» и отказ в обслуживании DoS), в комплексе реализована эшелонированная защита на уровне пакетов, сервисов и директив конфигурации:

| Уязвимость | Критичность | Вектор и предварительные условия | Реализация и нейтрализация в комплексе |
| :--- | :--- | :--- | :--- |
| **CVE-2026-123007** | **Высокая (Major)** (CVSS ~9.2) | Целочисленное переполнение (underflow/overflow) при управлении потоком HTTP/2, приводящее к переполнению буфера в куче и RCE. Требует активного HTTP/2. | • Обновление до пакетов со встроенными бэкпортами USN-9159-1.<br>• HTTP/2 отключен по умолчанию на публичных листенерах (`listen 443 ssl;`).<br>• Изоляция процесса в systemd предотвращает побег из песочницы воркера. |
| **CVE-2026-123633** | **Высокая (Major)** (CVSS ~9.2) | Use-After-Free при сбросе соединений в условиях недостаточного пула `worker_connections`. | • Увеличен пул `worker_connections 4096;` и включен параметр `multi_accept on;` в `/etc/nginx/nginx.conf`.<br>• Активирована изоляция процессов через systemd. |
| **CVE-2026-118899** | **Высокая (Major)** | Зацикливание при чтении тела запроса клиента по TLS 1.3 (100% загрузка CPU / отказ в обслуживании DoS). | • Заданы строгие таймауты чтения тела и заголовков: `client_body_timeout 10s;`, `client_header_timeout 10s;`, `send_timeout 10s;`.<br>• Максимальный размер тела запроса ограничен `client_max_body_size 16M;`. |
| **CVE-2026-123634** | Средняя | Use-After-Free при обработке ответов DNS-резолвера в рабочем процессе. | • Настроен таймаут `resolver_timeout 5s;` в `conf.d/99-hardening.conf`. |
| **CVE-2026-121810** | Средняя | Use-After-Free в потоках HTTP/3 / QUIC. | • Протоколы QUIC/HTTP/3 не активируются на публичных портах без явной конфигурации. |
| **CVE-2026-120993** | Низкая | Разыменование нулевого указателя (NULL pointer dereference) при использовании протокола PROXY v2. | • Добавлен таймаут `proxy_protocol_timeout 5s;` для раннего сброса некорректных заголовков. |
| **CVE-2026-123640** | Низкая | Недостаточная валидация в модуле stream `ssl_preread`. | • Добавлен таймаут `ssl_preread_timeout 5s;` в `stream.d/vpn-multiplex.conf.example`. |
| **Изоляция воркеров от RCE** | Эшелонированная защита | Неаутентифицированное RCE внутри рабочих процессов. | • Развернут дроп-ин `/etc/systemd/system/nginx.service.d/99-hardening.conf` с директивами `ProtectSystem=full`, `ProtectHome=true`, `NoNewPrivileges=true`, `PrivateTmp=true`, `ProtectKernelTunables=true`, `ProtectKernelModules=true`, `ProtectControlGroups=true`, `LockPersonality=true`. |
