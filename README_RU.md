# linux-hardening-setup

[English](README.md) | [Русский](README_RU.md)

Модульный, идемпотентный комплекс автоматизации на Bash производственного уровня (production-grade) для первичного развертывания и харденинга Linux-серверов, используемых под веб-сервисы, обратные прокси (reverse proxy) и VPN-нагрузки. Строго следует рекомендациям **CIS Linux Benchmarks**, **NIST SP 800-123** и официальной документации операционных систем.

---

## 1. Матрица совместимости с операционными системами и тестирование

Проект спроектирован и актуален **исключительно** для поддерживаемых LTS-релизов Ubuntu:

| Дистрибутив | Поддерживаемые версии | Инициализация / Service Manager | Межсетевой экран (Firewall) | Мандатный контроль доступа (MAC) | Пакетный менеджер |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Ubuntu** | 24.04 LTS, 26.04 LTS | systemd 255+ | UFW (nftables) | AppArmor | `apt` (активация OpenSSH по сокету, бэкенд journald для Fail2ban) |

> [!IMPORTANT]
> **Гейткипер ветки main (Main Branch Gatekeeper)**: Обновление ветки `main` допускается только после успешного прохождения как Docker-проверок (`docker_smoke`), так и последовательного E2E-тестирования на чистых VMware-клонах (`real_host_e2e`) по обоим каноническим релизам Ubuntu LTS (`ubuntu-24.04`, `ubuntu-26.04`) для актуального `code_tree_hash`.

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
│   ├── phase2_ssh.sh             # Фаза 2: Харденинг OpenSSH, drop-in конфигурации, миграция с сокет-активации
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
| `INITIAL_USER` | `ubuntu` | Initial user account to establish the first connection. Ubuntu defaults: "ubuntu" (Cloud VM), "root" (Bare-metal / DigitalOcean), or your pre-provisioned sudo administrator account. |
| `INITIAL_AUTH_METHOD` | `password` | Authentication method for the initial connection: - "key": Use an SSH private key located at INITIAL_SSH_KEY_PATH. - "password": Use password authentication (read securely from prompt or INITIAL_PASSWORD). - "key_with_passphrase": Use an SSH private key with passphrase prompt. - "interactive": OpenSSH prompts interactively. |
| `INITIAL_SSH_KEY_PATH` | *(empty)* | Path to the private SSH key on the local machine (if INITIAL_AUTH_METHOD="key"). Example: "${HOME}/.ssh/id_ed25519" |
| `INITIAL_PASSWORD` | *(empty)* | Initial login password for INITIAL_USER. SECURITY TIP: Leave this empty to trigger a secure hidden interactive prompt (read -s), or pass via environment variable INITIAL_PASSWORD=... |
| `INITIAL_PRIVILEGE_ESCALATION` | `sudo_password` | Method of privilege escalation to root during initial execution: - "none": INITIAL_USER is already root (EUID=0). - "sudo_nopasswd": INITIAL_USER has passwordless sudo access. - "sudo_password": INITIAL_USER requires sudo password to elevate. - "su": Elevate via 'su -' (requires root password). |
| `SUDO_PASSWORD` | *(empty)* | Sudo/root password for INITIAL_USER (if INITIAL_PRIVILEGE_ESCALATION="sudo_password"). SECURITY TIP: Leave empty to prompt or reuse INITIAL_PASSWORD if identical. |
| `SSH_EXTRA_OPTS` | `-o StrictHostKeyChecking=accept-new` | Extra SSH connection options for bastion hosts, proxies, or specific ciphers. Example: "-o ProxyJump=bastion.example.com -o ServerAliveInterval=15" |
| `TARGET_ADMIN_USER` | `secadmin` | Dedicated non-root administrator account created and granted sudo/wheel. Root login will be completely disabled. |
| `ALLOW_PASSWORDLESS_SUDO` | `false` | Grant passwordless sudo (NOPASSWD:ALL) to TARGET_ADMIN_USER. SECURITY WARNING: Set to "false" in production so sudo elevation requires an account password. Set to "true" only if non-interactive automated re-runs via sudo_nopasswd are required (or ensure TARGET_ADMIN_USER has an interactive password configured). |
| `TARGET_ADMIN_PASSWORD_HASH` | *(empty)* | Optional pre-hashed password for TARGET_ADMIN_USER (never enter plaintext). Required on fresh root-only servers when ALLOW_PASSWORDLESS_SUDO="false" so sudo works. Generate with: openssl passwd -6  (or: mkpasswd -m sha-512) Wrap in single quotes so '$' is not expanded by Bash, e.g.: '$6$...' or '$y$...'. |
| `TARGET_ADMIN_SSH_PUBKEY` | *(empty)* | Ed25519 or RSA public key string to be authorized for TARGET_ADMIN_USER. Leave empty if using TARGET_ADMIN_SSH_PUBKEY_FILE instead. Example: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI... operator@workstation" |
| `TARGET_ADMIN_SSH_PUBKEY_FILE` | `${HOME}/.ssh/id_ed25519.pub` | Path to a public key file on the local deployment machine. Used if TARGET_ADMIN_SSH_PUBKEY is left blank. |
| `TARGET_SSH_PORT` | `2222` | Hardened SSH listening port. MUST NOT be 22 (PORT_SSH_DEFAULT), 80, 443, or within ephemeral ranges (32768-60999). Recommended values: 2222, 5022, 52222 |
| `SSH_ALLOW_TCP_FORWARDING` | `no` | Allow SSH TCP port forwarding (AllowTcpForwarding: "no" or "yes"). Default "no" prevents SSH tunneling abuse; set "yes" only if SSH port forwarding is needed. |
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
  - `INITIAL_USER`: Пользователь для первичного подключения (`ubuntu`, `root` или существующий sudo-администратор).
  - `INITIAL_AUTH_METHOD`: Метод аутентификации (`key`, `password`, `key_with_passphrase`).
  - `TARGET_ADMIN_USER`: Имя выделенного администратора (non-root, по умолчанию `secadmin`). Создается только при наличии единственного пользователя root; если на сервере уже существует non-root пользователь, имя сохраняется, и применяются права администратора (настраиваемый sudo через `ALLOW_PASSWORDLESS_SUDO`, SSH-ключи, AllowUsers) и ограничения root (`PermitRootLogin no`). Как удаленный деплой (`deploy.sh`), так и локальная установка (`setup.sh`) строго соблюдают это правило разрешения.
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
| `deploy.sh` | `--reset-host-keys`| Удалить устаревшие записи `~/.ssh/known_hosts` для целевого хоста перед подключением |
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

После завершения настройки автоматически проверяются 12 доменов безопасности со строгими статусами `PASS` / `WARN` / `FAIL` (возврат `EXIT_ERR_SECURITY` при наличии хотя бы одного `FAIL`):
1. **Сетевые порты**: Закрыт стандартный порт 22, открыты только 80, 443 и `TARGET_SSH_PORT`.
2. **Конфигурация OpenSSH**: Проверка `sshd -T` (`PermitRootLogin no`, `PasswordAuthentication no`, `PubkeyAuthentication yes`, `AllowTcpForwarding`, `LogLevel VERBOSE`, современные алгоритмы Kex/Ciphers/MACs через `00-hardening.conf`).
3. **Межсетевой экран**: Активность UFW с политикой запрета входящего трафика по умолчанию (повторный изолированный запуск `--phase 3` автоматически сохраняет правила исходящей блокировки 53 порта из Фазы 5).
4. **Исходящий DoH и блокировка 53 порта**: Запросы `dig @127.0.0.1` проходят, открытые `dig @8.8.8.8` на WAN блокируются.
5. **Параметры ядра sysctl**: Проверка `tcp_syncookies`, `kptr_restrict`, `bbr`, `rp_filter`.
6. **Мандатный контроль доступа**: Активность AppArmor в режиме enforcing.
7. **Nginx Reverse Proxy**: Успешный синтаксис `nginx -t`, песочница systemd, защита от Host-header injection и современный ECDHE TLS.
8. **Fail2ban**: Статус джейлов (бэкенд `systemd` для `sshd`, файловый мониторинг логов для Nginx).
9. **Подсистема аудита**: Правила `auditctl` для отслеживания изменений учетных записей.
10. **Целостность бэкапа и готовность Restic**: Проверка `manifest.log` и готовности Restic/таймера (откладывает запуск таймера с инструкцией при отсутствии `/etc/restic/password`; поддерживает оповещения через `RESTIC_FAILURE_WEBHOOK_URL`).
11. **Управление доступом (IAM)**: Проверка учетной записи администратора, группы `sudo`, файла sudoers (`ALLOW_PASSWORDLESS_SUDO`), ключей SSH и ограничений root.
12. **Аудит соответствия Lynis**: Быстрая проверка безопасности.

---

## 8. Проверенная матрица стендов (Ubuntu 24.04 и 26.04 LTS — Docker и VMware)

| ID цели | Клон VMware | ОС | Служба SSH | Фаервол и MAC | Контур верификации |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `ubuntu-24.04` | `clone-test-u2404ser64b` | Ubuntu 24.04 LTS | `ssh.service` (socket) | UFW + AppArmor | Docker CI + VMware E2E |
| `ubuntu-26.04` | `clone-test-u2604ser64b` | Ubuntu 26.04 LTS | `ssh.service` (socket) | UFW + AppArmor | Docker CI + VMware E2E |
| **CD-сервер** | Любой сервер по `*.conf` (VPS / bare-metal / VM) или `clone-dev-u2604ser64b` | Ubuntu 24.04 / 26.04 LTS | `ssh.service` (socket) | UFW + AppArmor | Пострелизная доставка (`.agents/scripts/run-cd-deploy.sh --config <path/to/server.conf>`) |

> [!NOTE]
> Локальные параметры подключения и учётные данные VMware хранятся исключительно в файле `config/vmware-lab.conf`, добавленном в `.gitignore` (шаблон: `config/vmware-lab.conf.example`). Скрипт `.agents/scripts/run-vmware-matrix.sh` запускает строго одну чистую ВМ `clone-*` за раз и блокирует любые действия с эталонами `test-*`. Для серверно-независимого Continuous Delivery на любой VPS, выделенный сервер или ВМ используйте `.agents/scripts/run-cd-deploy.sh --config <path/to/server.conf>` (`make cd CD_CONFIG=<path/to/server.conf>`).

---

## 9. Непрерывная интеграция, DevSecOps и удобство разработки (DX)

Репозиторий применяет многоэтапный fail-fast пайплайн CI/CD (`.github/workflows/ci.yml`), контроль цепочки поставок релизов (`.github/workflows/release.yml`) и опциональную ручную верификацию Staging VPS (`.github/workflows/staging-verify.yml`):

1. **Этап 1 — Быстрый линтинг и аудиты безопасности**:
   - **Синтаксис и стиль Bash**: `bash -n`, проверка форматирования Google Shell Style (`shfmt` через `.agents/scripts/format-code.sh --check`) и `shellcheck -x -e SC1090,SC1091` по всем скриптам и `tests/*.sh`.
   - **Валидация YAML и workflow**: `yamllint` (`.yamllint.yml`) и `actionlint` для `.github/workflows/`.
   - **Поиск секретов и инварианты**: Gitleaks (`.agents/scripts/audit-secrets.sh`), отсутствие магических чисел (`.agents/scripts/audit-magic-numbers.sh`), синхронизация документации (`.agents/scripts/audit-doc-sync.sh`) и стандарты GitHub (`.agents/scripts/audit-github.sh`).
2. **Этап 2 — Модульные тесты, покрытие и сканирование безопасности**:
   - **Автоматизированные тесты**: прохождение всех тестовых модулей (`tests/run_tests.sh`) и отчёт покрытия `kcov` в виде артефакта CI (`.agents/scripts/run-coverage.sh`).
   - **Trivy-сканирование**: проверка файловой системы, конфигураций и шаблонов на уязвимости, мисконфигурации и утечки секретов.
3. **Этап 3 — Docker-матрица Ubuntu LTS и последовательный VMware-гейткипер**:
   - **PR -> `develop`**: проверка `--dry-run` (`setup.sh`, `deploy.sh --local`) и запуск тестов в обоих целевых контейнерах (`ubuntu:24.04`, `ubuntu:26.04`).
   - **PR `develop -> main`**: последовательный E2E-прогон на чистых клонах VMware (`.agents/scripts/run-vmware-matrix.sh`) с проверкой `.agents/scripts/gatekeeper-main.sh --branch main`.

### Локальные инструменты разработчика (`Makefile` и `pre-commit`)
- Выполните `make help` для просмотра единых команд (`make lint`, `make test`, `make coverage`, `make audit`, `make audit-secrets`, `make matrix-dry-run`, `make vmware-dry-run`, `make vmware-matrix`, `make cd CD_CONFIG=<path>`, `make cd-dry-run CD_CONFIG=<path>`, `make vmware-cd`, `make worktree-clean`, `make hooks`).
- Установка Git-хуков: `make hooks` (`.agents/hooks/install-git-hooks.sh`) или через `.pre-commit-config.yaml` (`pre-commit install`).
- Автоматическая настройка GitHub Environment `staging` и автоудаления веток (`delete_branch_on_merge=true`): `make github-bootstrap` (`.agents/scripts/bootstrap-github.sh`).
- Очистка отработанных агентских worktree: `.agents/scripts/worktree-cleanup.sh --prune`.
- Архитектурные решения зафиксированы в `docs/adr/`.

---

## 10. Стратегия двух веток и управление релизами

```mermaid
flowchart TD
    subgraph Development ["Разработка и поставка через Worktree"]
        F1["New worktree от origin/develop"] --> PR1["PR в develop (Squash & Merge)"]
        PR1 --> CI1["GitHub CI контроль качества<br/>• bash -n, shfmt, ShellCheck<br/>• Unit-тесты + kcov + Trivy<br/>• Docker-проверка Ubuntu 24.04 и 26.04<br/>• Автоудаление ветки после мерджа"]
        CI1 --> DEV["Ветка develop<br/>(Интеграция / Release Candidate)"]
    end

    subgraph ReleasePromotion ["Последовательный VMware E2E и промоушен"]
        DEV --> REL_PREP["Подготовка релиза<br/>1. Прогон чистых VMware-клонов Ubuntu 24.04 и 26.04 (по 1 ВМ)<br/>2. SemVer бамп: release-version.sh<br/>3. Обновление CHANGELOG.md и VERSION"]
        REL_PREP --> PR2["Release PR develop -> main (Merge Commit)"]
        PR2 --> GATE["Гейткипер ветки main<br/>• gatekeeper-main.sh (2/2 Docker + 2/2 VMware)<br/>• Проверка code_tree_hash"]
        GATE --> MAIN["Ветка main<br/>(Неизменяемый production-источник)"]
    end

    subgraph Distribution ["Дистрибуция, релизы и CD"]
        MAIN --> TAG["Аннотированный Git-тег (vMAJOR.MINOR.PATCH)"]
        TAG --> GH_REL["GitHub Release + SBOM + SHA256SUMS"]
        MAIN --> CD["Универсальный CD: run-cd-deploy.sh --config server.conf"]
    end
```

### Архитектура ветвления
- **Ветка `develop` (Интеграционная линия)**: Непрерывная интеграция задач из агентских worktree. Временные ветки создаются от `origin/develop`, проходят CI, вливаются через **Squash & Merge** и автоматически удаляются на GitHub.
- **Ветка `main` (Продакшн линия)**: Канонический, неизменяемый источник истины. Прямые коммиты и force-push строго заблокированы. Обновления попадают через **Merge Commit** PR из `develop` и требуют статуса `2/2 docker_smoke` + `2/2 real_host_e2e` через `.agents/scripts/gatekeeper-main.sh`.

### Семантическое версионирование и GitHub Releases
- Строгое следование стандарту **SemVer 2.0.0** (`vMAJOR.MINOR.PATCH`).
- Автоматизированное повышение версий через `.agents/scripts/release-version.sh --bump <major|minor|patch>`.
- Автоматический пайплайн релизов (`.github/workflows/release.yml`), запускаемый при пуше тега `v*.*.*`: сверяет тег с `VERSION`, собирает `linux-hardening-setup.tar.gz`, генерирует CycloneDX SBOM, вычисляет `SHA-256` контрольные суммы в `SHA256SUMS`, формирует build provenance attestation (для публичных репозиториев) и публикует релиз на GitHub.
- Серверно-независимый CD-оркестратор (`.agents/scripts/run-cd-deploy.sh --config <path/to/server.conf>`, либо `make cd CD_CONFIG=<path>`), последовательный прогон VMware и опциональный VMware CD (`.agents/scripts/run-vmware-matrix.sh`) дополняются проверкой Staging VPS (`.github/workflows/staging-verify.yml`).

### Стандартные операционные процедуры (SOP)
- **SOP-1: Задача в Worktree**: Синхронизация с `origin/develop` -> реализация -> локальные проверки (`make lint test audit audit-secrets`) -> PR в `develop` (Squash & Merge с автоудалением ветки) -> `make worktree-clean`.
- **SOP-2: Промоушен релиза и CD**: Прогон Docker + последовательный VMware E2E для Ubuntu 24.04 и 26.04 (`run-vmware-matrix.sh --reclone`) -> бамп версии (`release-version.sh --bump <type>`) -> PR `develop -> main` (Merge Commit, Gatekeeper PASS) -> тег `vX.Y.Z` на `main` -> CD деплой на целевой сервер (`.agents/scripts/run-cd-deploy.sh --config <path/to/server.conf>` или `make cd CD_CONFIG=<path>`; опционально для VMware-лаборатории: `run-vmware-matrix.sh --cd`).
- **SOP-3: Продакшн хотфикс**: Ответвление `hotfix/*` от `main` -> исправление и проверка Docker + VMware -> бамп патч-версии -> PR в `main` (Merge Commit) и тег -> обратный PR в `develop`.
