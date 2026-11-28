# linux-hardening-setup

[English](README.md) | [Русский](README_RU.md)

Модульный, идемпотентный комплекс автоматизации на Bash производственного уровня (production-grade) для первичного развертывания и харденинга Linux-серверов, используемых под веб-сервисы, обратные прокси (reverse proxy) и VPN-нагрузки. Строго следует рекомендациям **CIS Linux Benchmarks**, **NIST SP 800-123** и официальной документации операционных систем.

---

## 1. Матрица совместимости с операционными системами и тестирование

Проект спроектирован и актуален для следующих семейств Linux:

| Семейство дистрибутивов | Поддерживаемые версии | Инициализация / Service Manager | Межсетевой экран (Firewall) | Мандатный контроль доступа (MAC) | Пакетный менеджер |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Ubuntu** | 22.04 LTS | systemd 249 | UFW (nftables) | AppArmor | `apt` |
| **Ubuntu** | 24.04 LTS, 26.04 LTS | systemd 255+ | UFW (nftables) | AppArmor | `apt` (активация OpenSSH по сокету) |
| **Debian** | 11 (Bullseye), 12 (Bookworm), 13 (Trixie) | systemd 247+ | UFW (nftables) | AppArmor | `apt` (бэкенд journald для Fail2ban) |
| **AlmaLinux / RHEL** | 9, 10.2 | systemd | firewalld (nftables) | SELinux (Enforcing) | `dnf` / `dnf5` |
| **CentOS Stream** | 9, 10 | systemd | firewalld (nftables) | SELinux (Enforcing) | `dnf` |
| **Fedora** | 41, 45+ | systemd | firewalld (nftables) | SELinux (Enforcing) | `dnf5` |

> [!IMPORTANT]
> **Гейткипер ветки main (Main Branch Gatekeeper)**: Обновление ветки `main` допускается только после успешного прохождения автоматизированного тестирования на всех 10 целевых ОС (`ubuntu-22.04`, `ubuntu-24.04`, `ubuntu-26.04`, `debian-11`, `debian-12`, `debian-13`, `almalinux-9`, `almalinux-10.2`, `centos-9-stream`, `fedora-45`) на текущем коммите.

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
│   ├── common.sh                 # Общие утилиты, атомарный бэкап, откат, валидация конфигурации, swap и ожидание apt lock
│   ├── detect_os.sh              # Автоопределение ОС и учет специфики дистрибутивов
│   ├── phase1_iam.sh             # Фаза 1: Базовые обновления, авто-swap, синхронизация cloud-init, IAM, SSH-ключи, NTP, часовой пояс, hostname
│   ├── phase2_ssh.sh             # Фаза 2: Харденинг OpenSSH, drop-in конфигурации, активация по сокету, SELinux
│   ├── phase3_perimeter.sh       # Фаза 3: Строгий межсетевой экран на 3 порта (80, 443, кастомный SSH), Fail2ban
│   ├── phase4_kernel.sh          # Фаза 4: Параметры ядра sysctl, BBR, защита от спуфинга, rp_filter
│   ├── phase5_doh_nginx.sh       # Фаза 5: Исходящий DoH (dnscrypt-proxy), блокировка 53 порта, реверс-прокси Nginx
│   ├── phase5_nginx.sh           # Фаза 5 (Nginx): Харденинг реверс-прокси, песочница systemd и обход конфликта портов
│   ├── phase6_audit.sh           # Фаза 6: Правила auditd, лимиты journald, аудит Lynis, бэкап Restic
│   └── verify.sh                 # Комплексный набор тестов для верификации после установки
├── .agents/                      # Автоматизация и правила для работы агентов уровня Продакшн
│   ├── AGENTS.md                 # Правила и требования для AI-агентов
│   ├── hooks.json                # Хуки жизненного цикла агента
│   ├── rules/                    # Модульные правила (гейткипер, гитхаб, синхронизация документации, без магических чисел)
│   ├── skills/                   # Навыки агентов (тестирование матрицы ОС, релизы, синхронизация)
│   ├── scripts/                  # Исполняемые скрипты автоматизации и линтеры
│   └── knowledge/                # База знаний специфики дистрибутивов и статус матрицы тестов
├── .github/                      # CI/CD воркфлоу, шаблоны задач и PR для GitHub
└── templates/                    # Продакшн-шаблоны для Nginx, Fail2ban, sysctl, auditd, restic
```

---

## 3. Управление конфигурацией и политика отсутствия магических чисел

<!-- BEGIN_SERVER_CONF_VARS -->

| Параметр | По умолчанию | Описание |
| :--- | :--- | :--- |
| `EXECUTION_MODE` | `remote` | Execution mode: 'remote' when running deploy.sh from an admin workstation, or 'local' when running setup.sh directly on the destination server. |
| `SERVER_IP` | `203.0.113.10` | Target server IP address or FQDN (IPv4 or IPv6). Examples: "203.0.113.10", "198.51.100.25", "node1.example.com" |
| `SSH_PORT` | `22` | Active SSH connection port used by deploy.sh for remote connection. Set to 22 (or INITIAL_SSH_PORT) for initial deployment on a fresh server. For repeated execution / re-runs on an already hardened server, change to your hardened port (e.g., 2222 or TARGET_SSH_PORT). If left empty, deploy.sh defaults to INITIAL_SSH_PORT. |
| `INITIAL_SSH_PORT` | `22` | Initial SSH port currently active on the target server prior to hardening. Examples: 22, 2222 |
| `SSH_USER` | *(empty)* | Active user account to establish SSH connection: Set to TARGET_ADMIN_USER for repeated runs after hardening when root login is disabled. If empty, deploy.sh defaults to INITIAL_USER. |
| `INITIAL_USER` | `ubuntu` | Initial user account to establish the first connection. Cloud VM defaults: "ubuntu" (Ubuntu), "debian" (Debian), "ec2-user" (AWS), "rocky" (Rocky Linux), "fedora" (Fedora), "root" (Bare-metal / DigitalOcean). |
| `INITIAL_AUTH_METHOD` | `password` | Authentication method for the initial connection: - "key": Use an SSH private key located at INITIAL_SSH_KEY_PATH. - "password": Use password authentication (read securely from prompt or INITIAL_PASSWORD). - "key_with_passphrase": Use an SSH private key with passphrase prompt. - "interactive": OpenSSH prompts interactively. |
| `INITIAL_SSH_KEY_PATH` | *(empty)* | Path to the private SSH key on the local machine (if INITIAL_AUTH_METHOD="key"). Example: "${HOME}/.ssh/id_ed25519" |
| `INITIAL_PASSWORD` | *(empty)* | Initial login password for INITIAL_USER. SECURITY TIP: Leave this empty to trigger a secure hidden interactive prompt (read -s), or pass via environment variable INITIAL_PASSWORD=... |
| `INITIAL_PRIVILEGE_ESCALATION` | `sudo_password` | Method of privilege escalation to root during initial execution: - "none": INITIAL_USER is already root (EUID=0). - "sudo_nopasswd": INITIAL_USER has passwordless sudo access. - "sudo_password": INITIAL_USER requires sudo password to elevate. - "su": Elevate via 'su -' (requires root password). |
| `SUDO_PASSWORD` | *(empty)* | Sudo/root password for INITIAL_USER (if INITIAL_PRIVILEGE_ESCALATION="sudo_password"). SECURITY TIP: Leave empty to prompt or reuse INITIAL_PASSWORD if identical. |
| `SSH_EXTRA_OPTS` | `-o StrictHostKeyChecking=accept-new` | Extra SSH connection options for bastion hosts, proxies, or specific ciphers. Example: "-o ProxyJump=bastion.example.com -o ServerAliveInterval=15" |
| `TARGET_ADMIN_USER` | `secadmin` | Dedicated non-root administrator account created and granted sudo/wheel. Root login will be completely disabled. |
| `TARGET_ADMIN_SSH_PUBKEY` | *(empty)* | Ed25519 or RSA public key string to be authorized for TARGET_ADMIN_USER. Leave empty if using TARGET_ADMIN_SSH_PUBKEY_FILE instead. Example: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI... operator@workstation" |
| `TARGET_ADMIN_SSH_PUBKEY_FILE` | `${HOME}/.ssh/id_ed25519.pub` | Path to a public key file on the local deployment machine. Used if TARGET_ADMIN_SSH_PUBKEY is left blank. |
| `TARGET_SSH_PORT` | `2222` | Hardened SSH listening port. MUST NOT be 22 (PORT_SSH_DEFAULT), 80, 443, or within ephemeral ranges (32768-60999). Recommended values: 2222, 5022, 52222 |
| `TARGET_HOSTNAME` | `server.hardened.local` | System FQDN hostname. Examples: "web01.example.com", "gateway.infra.internal" |
| `TARGET_TIMEZONE` | `UTC` | System timezone configuration (UTC strictly recommended for log coherence). |
| `PRIMARY_DOMAIN` | `server.hardened.local` | Primary domain name served by Nginx HTTPS. Example: "app.example.com" |
| `ADDITIONAL_DOMAINS` | *(empty)* | Additional space-separated domains or subdomains (optional). Example: "api.example.com static.example.com" |
| `NGINX_BACKEND_HOST` | `127.0.0.1` | Internal backend host to which Nginx forwards reverse-proxied requests. MUST be loopback or internal interface. |
| `NGINX_BACKEND_PORT` | `8080` | Internal backend listening TCP port. Example: 8080 (Node.js, Go, Python, or Docker backend) |
| `ENABLE_IP_FORWARDING` | `false` | Enable IP forwarding (net.ipv4.ip_forward) for VPN, WireGuard, or container routing. Values: "false" (strict host), "true" (router / VPN host) |
| `RP_FILTER_MODE` | `auto` | Reverse Path Filtering mode: - "strict": CIS Benchmark default (rp_filter = 1). Best for single-WAN servers. - "loose": (rp_filter = 2). Required for multi-homed / VMware / asymmetric routing. - "auto": Detects multi-homed interfaces automatically and sets loose mode if needed. |
| `ALLOW_CLOUD_DNS_IP` | *(empty)* | Optional Cloud Metadata / DNS IP to allow plaintext egress (if required by AWS/GCP). Example: "169.254.169.254" or "169.254.169.253" (leave empty for strict egress) |
| `DOH_UPSTREAM_SERVERS` | `quad9-doh-ip4-filter-pri cloudflare` | Upstream DoH servers used by dnscrypt-proxy. Space-separated list of recognized server stamps (Quad9, Cloudflare, etc.). |
| `DOH_BOOTSTRAP_RESOLVERS` | `9.9.9.9:53,1.1.1.1:53` | Static IP bootstrap resolvers used by dnscrypt-proxy to resolve initial DoH endpoints. Comma-separated list with port 53. |
| `TEST_EXTERNAL_DNS_IP` | `8.8.8.8` | External DNS IP used by the post-hardening verification suite to verify WAN port 53 egress blocking. Must be an external IP outside of DOH_BOOTSTRAP_RESOLVERS and ALLOW_CLOUD_DNS_IP. |
| `DOH_LISTEN_PORT` | `53` | Local DoH listener port on 127.0.0.1 (default: 5353 or 53). |
| `JOURNALD_MAX_USE` | `500M` | Maximum disk usage capped for systemd-journald logs. Examples: "250M", "500M", "1G" |
| `RESTIC_REPOSITORY` | `/var/backups/restic-repo` | Restic encrypted backup destination repository. Local path, SFTP path, or object storage URL. Examples: "/var/backups/restic-repo", "s3:s3.amazonaws.com/my-backup-bucket" |
| `BACKUP_RETENTION_DAYS` | `30` | Retention duration for snapshots in days. |

<!-- END_SERVER_CONF_VARS -->

Все операционные параметры передаются исключительно через файл `config/server.conf`. Проект строго следует инварианту **Zero Magic Numbers** (отсутствие "магических чисел"):
- Протокольные константы и системные базисы задаются в `lib/constants.sh` (`readonly PORT_HTTP=80`, `readonly PORT_HTTPS=443`, `readonly PORT_SSH_DEFAULT=22`, `readonly PORT_DNS_PLAINTEXT=53`).
- Динамически меняющиеся параметры задаются только в `config/server.conf`:
  - `SERVER_IP`: IP-адрес или FQDN целевого сервера.
  - `SSH_PORT`: Порт подключения SSH для повторных запусков.
  - `INITIAL_USER`: Пользователь для первичного подключения (`root`, `ubuntu`, `debian` и т.д.).
  - `INITIAL_AUTH_METHOD`: Метод аутентификации (`key`, `password`, `key_with_passphrase`).
  - `TARGET_ADMIN_USER`: Имя выделенного администратора (non-root, по умолчанию `secadmin`). Создается только при наличии единственного пользователя root; если на сервере уже существует non-root пользователь, имя сохраняется, и применяются права администратора (sudo без пароля, SSH-ключи, AllowUsers) и ограничения root (`PermitRootLogin no`). Как удаленный деплой (`deploy.sh`), так и локальная установка (`setup.sh`) строго соблюдают это правило разрешения.
  - `TARGET_SSH_PORT`: Защищенный нестандартный порт SSH (например, 2222).
  - `PRIMARY_DOMAIN`: Основной домен для Nginx HTTPS.
  - `NGINX_BACKEND_HOST`: Внутренний адрес бэкенда (по умолчанию `127.0.0.1`).
  - `NGINX_BACKEND_PORT`: Внутренний порт приложения (например, `8080`).
  - `DOH_UPSTREAM_SERVERS`: Стемпы публичных DoH-резолверов (Quad9, Cloudflare).
  - `DOH_BOOTSTRAP_RESOLVERS`: Статические IP-адреса bootstrap-резолверов.
  - `JOURNALD_MAX_USE`: Лимит дискового пространства под журналы systemd (например, `500M`).

---

## 4. Быстрый старт и сценарии выполнения

### Шаг 1: Подготовка конфигурации
Скопируйте универсальный шаблон и настройте параметры под ваше окружение:
```bash
cp config/server.conf.example config/server.conf
chmod 600 config/server.conf
nano config/server.conf
```

### Сценарий A: Удаленное развертывание (`deploy.sh`)
Выполняется с рабочей станции администратора для целевого сервера:

```bash
# Стандартное удаленное развертывание
./deploy.sh --config config/server.conf

# Локальный режим развертывания без SSH-транспорта
./deploy.sh --config config/server.conf --local

# Режим сухой проверки (dry-run)
./deploy.sh --config config/server.conf --dry-run

# Удаленный запуск верификационных тестов
./deploy.sh --config config/server.conf --verify

# Выполнение отдельной фазы удаленно (например, фаза 2 SSH)
./deploy.sh --config config/server.conf --phase 2

# Восстановление удаленного сервера из резервной копии
./deploy.sh --config config/server.conf --rollback /var/backups/hardening-YYYYMMDD-HHMMSS.NNN

# Справка по опциям
./deploy.sh --help
```

### Сценарий B: Локальный запуск на сервере (`setup.sh`)
Выполняется непосредственно на сервере с правами root:

```bash
# Полная установка и харденинг
sudo ./setup.sh --config config/server.conf

# Режим имитации (dry-run)
sudo ./setup.sh --dry-run

# Запуск только верификационных тестов
sudo ./setup.sh --verify

# Запуск отдельной фазы (например, фаза 2 SSH)
sudo ./setup.sh --phase 2

# Откат из атомарного бэкапа
sudo ./setup.sh --rollback /var/backups/hardening-YYYYMMDD-HHMMSS.NNN

# Справка по опциям
sudo ./setup.sh --help
```

---

## 5. Справочник параметров командной строки (CLI)

| Скрипт | Параметр | Описание |
| :--- | :--- | :--- |
| `deploy.sh` | `--config <путь>` | Путь к внешнему конфигурационному файлу `server.conf` |
| `deploy.sh` | `--local` | Выполнить установку локально без сетевого SSH-транспорта |
| `deploy.sh` | `--dry-run` | Проверить параметры без внесения изменений на сервере |
| `deploy.sh` | `--verify` | Запуск верификационного набора тестов на целевом сервере |
| `deploy.sh` | `--phase <1-6>` | Выполнение только одной указанной фазы удаленно |
| `deploy.sh` | `--rollback <дир>`| Выполнить откат на удаленном сервере из каталога бэкапа |
| `deploy.sh` | `--help` | Показать справку по доступным параметрам |
| `setup.sh` | `--config <путь>` | Путь к внешнему конфигурационному файлу `server.conf` |
| `setup.sh` | `--dry-run` | Имитация установки и рендеринга шаблонов |
| `setup.sh` | `--verify` | Запуск автоматизированного верификационного набора тестов |
| `setup.sh` | `--phase <1-6>` | Выполнение только одной указанной фазы |
| `setup.sh` | `--rollback <дир>`| Восстановление измененных файлов из резервной копии |
| `setup.sh` | `--help` | Показать справку по доступным параметрам |

> [!NOTE]
> Параметры `--phase`, `--verify` и `--rollback` являются взаимоисключающими.

---

## 6. Подсистема атомарного резервного копирования и отката

Каждое изменение системных файлов (`/etc/ssh/`, `/etc/nginx/`, `/etc/fail2ban/`, `/etc/sysctl.d/`, `/etc/hosts`, `/etc/fstab` и др.) автоматически сопровождается созданием атомарного снимка:
- Бэкапы сохраняются в `/var/backups/hardening-<YYYYMMDD-HHMMSS.NNN>/` (временная метка содержит миллисекунды).
- Сохраняются полная структура каталогов, права и владельцы через независимую от каталога репликацию дерева файлов.
- В каталоге бэкапа ведется журнал `manifest.log` с точностью до миллисекунд.

### Выполнение отката:
```bash
sudo ./setup.sh --rollback /var/backups/hardening-YYYYMMDD-HHMMSS.NNN
```

---

## 7. Автоматизированная верификация (`lib/verify.sh`)

После завершения настройки автоматически проверяются 12 доменов безопасности:
1. **Сетевые порты**: Закрыт стандартный порт 22, открыты только 80, 443 и `TARGET_SSH_PORT`.
2. **Конфигурация OpenSSH**: Проверка `sshd -T` (`PermitRootLogin no`, `PasswordAuthentication no`).
3. **Межсетевой экран**: Активность UFW / firewalld с политикой запрета входящего трафика по умолчанию.
4. **Исходящий DoH и блокировка 53 порта**: Запросы `dig @127.0.0.1` проходят, открытые `dig @8.8.8.8` на WAN блокируются.
5. **Параметры ядра sysctl**: Проверка `tcp_syncookies`, `kptr_restrict`, `bbr`, `rp_filter`.
6. **Мандатный контроль доступа**: Активность AppArmor или SELinux в режиме Enforcing.
7. **Nginx Reverse Proxy**: Успешный синтаксис `nginx -t`, песочница systemd и современный TLS.
8. **Fail2ban**: Статус джейлов с бэкендом `systemd`.
9. **Подсистема аудита**: Правила `auditctl` для отслеживания изменений учетных записей.
10. **Целостность бэкапа**: Проверка архива и `manifest.log`.
11. **Управление доступом (IAM)**: Проверка учетной записи администратора, группы sudo/wheel, файла sudoers, ключей SSH и ограничений root.
12. **Аудит соответствия Lynis**: Быстрая проверка безопасности.

---

## 8. Проверенная матрица стендов (Живые стенды)

| Целевой узел | ОС | Ядро | Служба SSH | Фаервол и MAC | Результат верификации |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `vps-ubuntu-22.04` | Ubuntu 22.04 LTS | Linux 5.15+ | `ssh.service` | UFW + AppArmor | **30/30 Пройдено (100%)** |
| `vps-ubuntu-24.04` | Ubuntu 24.04 LTS | Linux 6.8+ | `ssh.service` (migrated) | UFW + AppArmor | **30/30 Пройдено (100%)** |
| `vps-ubuntu-26.04` | Ubuntu 26.04 LTS | Linux 6.11+ | `ssh.service` | UFW + AppArmor | **30/30 Пройдено (100%)** |
| `vps-debian-11` | Debian 11 (Bullseye) | Linux 5.10+ | `ssh.service` | UFW + AppArmor | **30/30 Пройдено (100%)** |
| `vps-debian-12` | Debian 12 (Bookworm) | Linux 6.1+ | `ssh.service` | UFW + AppArmor | **30/30 Пройдено (100%)** |
| `vps-debian-13` | Debian 13 (Trixie) | Linux 6.12+ | `ssh.service` | UFW + AppArmor | **30/30 Пройдено (100%)** |
| `vps-almalinux-9` | AlmaLinux 9 | Linux 5.14+ | `sshd.service` | firewalld + SELinux (Enforcing) | **30/30 Пройдено (100%)** |
| `vps-almalinux-10.2` | AlmaLinux 10.2 | Linux 6.12+ | `sshd.service` | firewalld + SELinux (Enforcing) | **30/30 Пройдено (100%)** |
| `vps-centos-9-stream` | CentOS Stream 9 | Linux 5.14+ | `sshd.service` | firewalld + SELinux (Enforcing) | **30/30 Пройдено (100%)** |
| `vmware-fedora-45` | Fedora 45 (Rawhide) | Linux 6.14+ | `sshd.service` | firewalld + SELinux (Enforcing) | **30/30 Пройдено (100%)** |

---

## 9. Непрерывная интеграция, DevSecOps и удобство разработки (DX)

Репозиторий применяет многоэтапный fail-fast пайплайн CI/CD (`.github/workflows/ci.yml`), контроль цепочки поставок релизов (`.github/workflows/release.yml`) и опциональную ручную верификацию Staging VPS (`.github/workflows/staging-verify.yml`):

1. **Этап 1 — Быстрый линтинг и аудиты безопасности**:
   - **Синтаксис и стиль Bash**: `bash -n`, проверка форматирования Google Shell Style (`shfmt` через `.agents/scripts/format-code.sh --check`) и `shellcheck -x -e SC1090,SC1091` по всем скриптам и `tests/*.sh`.
   - **Валидация YAML и workflow**: `yamllint` (`.yamllint.yml`) и `actionlint` для `.github/workflows/`.
   - **Поиск секретов и инварианты**: Gitleaks (`.agents/scripts/audit-secrets.sh`), отсутствие магических чисел (`.agents/scripts/audit-magic-numbers.sh`), синхронизация документации (`.agents/scripts/audit-doc-sync.sh`) и стандарты GitHub (`.agents/scripts/audit-github.sh`).
2. **Этап 2 — Модульные тесты, покрытие и сканирование безопасности**:
   - **Автоматизированные тесты**: прохождение всех 6 тестовых модулей (`tests/run_tests.sh`) и отчёт покрытия `kcov` в виде артефакта CI (`.agents/scripts/run-coverage.sh`).
   - **Trivy-сканирование**: проверка файловой системы, конфигураций и шаблонов на уязвимости, мисконфигурации и утечки секретов.
3. **Этап 3 — Контейнерная матрица 10 ОС и гейткипер**:
   - Проверка `--dry-run` (`setup.sh`, `deploy.sh --local`) и запуск тестов во всех 10 целевых Linux-контейнерах, а также проверка `.agents/scripts/gatekeeper-main.sh` для ветки `main`.

### Локальные инструменты разработчика (`Makefile` и `pre-commit`)
- Выполните `make help` для просмотра единых команд (`make lint`, `make test`, `make coverage`, `make audit`, `make audit-secrets`, `make matrix-dry-run`, `make hooks`).
- Установка Git-хуков: `make hooks` (`.agents/hooks/install-git-hooks.sh`) или через `.pre-commit-config.yaml` (`pre-commit install`).
- Автоматическая настройка GitHub Environment `staging` и правил защиты веток: `make github-bootstrap` (`.agents/scripts/bootstrap-github.sh`).
- Архитектурные решения зафиксированы в `docs/adr/`.

---

## 10. Стратегия двух веток и управление релизами

```mermaid
flowchart TD
    subgraph Development ["Разработка и поставка функционала"]
        F1["feat/* (Ветка фичи)"] --> PR1["PR в develop"]
        B1["fix/* (Ветка исправления)"] --> PR1
        PR1 --> CI1["CI контроль качества<br/>• bash -n<br/>• ShellCheck (0 предупреждений)<br/>• Модульные тесты (138/138 PASS)<br/>• Аудит магических чисел<br/>• Аудит синхронизации документации"]
        CI1 --> DEV["Ветка develop<br/>(Интеграция / Pre-Release)"]
    end

    subgraph ReleasePromotion ["Управление релизами и промоушен"]
        DEV --> REL_PREP["Подготовка релиза<br/>1. Прогон матрицы ОС (10/10 PASS)<br/>2. SemVer бамп: release-version.sh<br/>3. Обновление CHANGELOG.md и VERSION"]
        REL_PREP --> PR2["Fast-Forward / Release PR в main"]
        PR2 --> GATE["Гейткипер ветки main<br/>• gatekeeper-main.sh<br/>• Проверка os-matrix-state.json"]
        GATE --> MAIN["Ветка main<br/>(Неизменяемый production-источник)"]
    end

    subgraph Distribution ["Дистрибуция и релизы"]
        MAIN --> TAG["Аннотированный Git-тег<br/>(vMAJOR.MINOR.PATCH)"]
        TAG --> GH_REL["GitHub Actions Release Workflow<br/>• Сборка архива дистрибутива<br/>• Расчет контрольных сумм SHA-256<br/>• Публикация релиза на GitHub"]
    end
```

### Архитектура ветвления
- **Ветка `develop` (Интеграционная линия)**: Непрерывная интеграция новых функций и исправлений. Разработчики создают ветки от `develop` (`feat/*`, `fix/*`). Слияние в `develop` требует прохождения полного набора CI-проверок.
- **Ветка `main` (Продакшн линия)**: Канонический, неизменяемый источник истины. Прямые коммиты и force-push строго заблокированы. Обновления требуют статуса 10/10 PASS по всем 10 поддерживаемым дистрибутивам через `.agents/scripts/gatekeeper-main.sh`.

### Семантическое версионирование и GitHub Releases
- Строгое следование стандарту **SemVer 2.0.0** (`vMAJOR.MINOR.PATCH`).
- Автоматизированное повышение версий через `.agents/scripts/release-version.sh --bump <major|minor|patch>`.
- Автоматический пайплайн релизов (`.github/workflows/release.yml`), запускаемый при пуше тега `v*.*.*`: сверяет тег с `VERSION`, собирает `linux-hardening-setup.tar.gz`, генерирует CycloneDX SBOM, вычисляет `SHA-256` контрольные суммы в `SHA256SUMS`, формирует build provenance attestation (для публичных репозиториев) и публикует релиз на GitHub.
- Опциональная ручная проверка Staging VPS (`.github/workflows/staging-verify.yml`) запускает `deploy.sh --dry-run` или `--verify` по SSH с использованием секретов GitHub Environment `staging`.

### Стандартные операционные процедуры (SOP)
- **SOP-1: Поставка фич**: Ответвление от `develop` -> реализация -> валидация (`shellcheck`, `tests/run_tests.sh`, аудиты) -> слияние в `develop`.
- **SOP-2: Промоушен релиза**: Проверка матрицы 10 ОС (`gatekeeper-main.sh --summary`) -> повышение версии (`release-version.sh --bump <type>`) -> fast-forward слияние в `main` -> проверка гейткипера (`gatekeeper-main.sh --branch main`) -> пуш тега (`git push origin vX.Y.Z`).
- **SOP-3: Продакшн хотфикс**: Ответвление от `main` (`hotfix/*`) -> исправление -> запись прохождения матрицы -> бамп патч-версии -> слияние в `main` и тег -> бэкпорт в `develop`.
