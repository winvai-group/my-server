# linux-hardening-setup

[English](README.md) | [Русский](README_RU.md)

Модульный, идемпотентный комплекс автоматизации на Bash производственного уровня (production-grade) для первичного развертывания и харденинга Linux-серверов, используемых под веб-сервисы, обратные прокси (reverse proxy) и нагрузки защищённой сети. Согласован с выбранными контролями **CIS Linux Benchmarks** и **NIST SP 800-123** ([Матрица соответствия](docs/COMPLIANCE_MATRIX_RU.md)), а также официальной документацией операционных систем.

---

## Содержание

- [1. Матрица совместимости с операционными системами и тестирование](#1-матрица-совместимости-с-операционными-системами-и-тестирование)
- [2. Архитектура и модульная структура](#2-архитектура-и-модульная-структура)
- [3. Управление конфигурацией и политика отсутствия магических чисел](#3-управление-конфигурацией-и-политика-отсутствия-магических-чисел)
- [4. Быстрый старт, практические примеры `*.conf` и сценарии выполнения](#4-быстрый-старт-практические-примеры-conf-и-сценарии-выполнения)
- [5. Справочник параметров командной строки (CLI)](#5-справочник-параметров-командной-строки-cli)
- [6. Подсистема атомарного резервного копирования и отката](#6-подсистема-атомарного-резервного-копирования-и-отката)
- [7. Автоматизированная верификация (`lib/verify.sh`)](#7-автоматизированная-верификация-libverifysh)
- [8. Проверенная матрица стендов (Ubuntu 24.04 и 26.04 LTS — Docker и VMware)](#8-проверенная-матрица-стендов-ubuntu-2404-и-2604-lts--docker-и-vmware)
- [9. Непрерывная интеграция, DevSecOps и удобство разработки (DX)](#9-непрерывная-интеграция-devsecops-и-удобство-разработки-dx)
- [10. Стратегия двух веток и управление релизами](#10-стратегия-двух-веток-и-управление-релизами)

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
├── deploy.sh                         # Оркестратор удалённого развёртывания (с автоопределением повторных запусков)
├── setup.sh                          # Основной оркестратор (для локального запуска на сервере)
├── Makefile                          # Единые команды DX и автоматизации рабочего процесса
├── VERSION                           # Единый источник версии SemVer
├── CHANGELOG.md                      # История релизов (Keep a Changelog)
├── CONTRIBUTING.md                   # Руководство по участию и dual-branch разработке
├── SECURITY.md                       # Поддерживаемые версии и политика раскрытия уязвимостей
├── LICENSE                           # Лицензия MIT
├── AGENTS.md                         # Главные операционные инварианты агентов
├── GEMINI.md                         # Сводка инвариантов рабочего пространства
├── config/
│   ├── server.conf.example           # Универсальный шаблон конфигурации с подробными комментариями
│   ├── vmware-lab.conf.example       # Шаблон конфигурации стенда VMware Workstation
│   └── server.conf                   # Активная конфигурация сервера (в .gitignore)
├── lib/
│   ├── constants.sh                  # Именованные константы и протоколы (Zero Magic Numbers)
│   ├── common.sh                     # Общие утилиты, атомарный бэкап, откат, валидатор, ожидание apt lock
│   ├── deploy_ssh.sh                 # SSH/SCP-транспорт, очистка ключей хоста, проверка SSH-баннера и ключей
│   ├── deploy_profile.sh             # Автоопределение повторных запусков без правки *.conf, подбор admin и sudo
│   ├── detect_os.sh                  # Определение Ubuntu LTS и системные проверки
│   ├── phase1_iam.sh                 # Фаза 1: Обновления, авто-swap, cloud-init, IAM, SSH-ключи, NTP, hostname
│   ├── phase2_ssh.sh                 # Фаза 2: Харденинг OpenSSH (00-hardening.conf), миграция ssh.socket
│   ├── phase3_perimeter.sh           # Фаза 3: Строгий UFW (80, 443, кастомный SSH), Fail2ban
│   ├── phase4_kernel.sh              # Фаза 4: Параметры ядра sysctl, BBR, защита от спуфинга, rp_filter
│   ├── phase5_doh_nginx.sh           # Фаза 5: Исходящий DoH (dnscrypt-proxy), блокировка 53 порта
│   ├── phase5_nginx.sh               # Фаза 5 (Nginx): Харденинг реверс-прокси, песочница systemd, автовыбор HTTP/2
│   ├── phase6_audit.sh               # Фаза 6: Правила auditd, лимиты journald, Lynis, бэкапы Restic
│   ├── verify.sh                     # Оркестратор пост-инсталляционной верификации соответствия (12 доменов)
│   ├── verify_network.sh             # Проверки сокетов, sshd -T, UFW/APT-пина, DoH UDP/TCP и Fail2ban
│   └── verify_system.sh              # Проверки sysctl/apport, MAC, Nginx, auditd, Restic, IAM, hosts и Lynis
├── templates/
│   ├── audit/                        # Шаблоны правил auditd
│   ├── dnscrypt/                     # Шаблон dnscrypt-proxy.toml
│   ├── fail2ban/                     # Шаблон jail.local для Fail2ban
│   ├── journald/                     # Шаблон лимитов 99-limits.conf для systemd-journald
│   ├── nginx/                        # Шаблоны Nginx (харденинг, HTTP/HTTPS, заголовки, stream-прокси)
│   ├── restic/                       # Шаблоны скрипта, systemd-сервиса и таймера Restic
│   └── sysctl/                       # Шаблон параметров ядра 99-hardening.conf
├── tests/                            # Модульный автоматизированный набор unit/integration тестов на Bash
│   ├── framework.sh                  # Общий каркас проверок и assert-функций
│   └── run_tests.sh                  # Главный запускатор всех модулей (test_*.sh)
├── docs/
│   ├── COLOCATED_CONTAINERS.md       # Руководство по совмещённому хостингу Docker / Supabase (EN)
│   ├── COLOCATED_CONTAINERS_RU.md    # Руководство по совмещённому хостингу контейнеров (RU)
│   └── adr/                          # Архитектурные решения (ADR 0001, 0002)
├── .agents/                          # Автоматизация, правила, хуки, навыки и база знаний
│   ├── AGENTS.md                     # Спецификация каталога .agents
│   ├── hooks.json                    # Конфигурация хуков жизненного цикла (SessionStart, PreToolUse)
│   ├── hooks/                        # Хуки и Git-хуки (git-hooks/, install-git-hooks.sh, pre-tool-check.sh)
│   ├── rules/                        # Модульные инварианты (01..08)
│   ├── skills/                       # Операционные руководства (skills)
│   ├── knowledge/                    # Особенности Ubuntu LTS, os-matrix-state.json, server-conf-descriptions-ru.json
│   └── scripts/                      # Скрипты автоматизации и библиотеки (lib/, dev-workflow.sh, run-cd-deploy.sh и др.)
└── .github/                          # CI/CD воркфлоу (ci.yml, codeql.yml, release.yml, upstream-pins-check.yml), Dependabot, шаблоны
```

---

## 3. Управление конфигурацией и политика отсутствия магических чисел

<!-- BEGIN_SERVER_CONF_VARS -->

| Параметр | По умолчанию | Описание |
| :--- | :--- | :--- |
| `EXECUTION_MODE` | `remote` | Режим выполнения: 'remote' при запуске deploy.sh с рабочей станции администратора или 'local' при запуске setup.sh непосредственно на целевом сервере. |
| `SERVER_IP` | `203.0.113.10` | IP-адрес или FQDN целевого сервера (IPv4 или IPv6). Примеры: "203.0.113.10", "198.51.100.25", "node1.example.com". |
| `SSH_PORT` | `22` | Необязательное переопределение активного SSH-порта для deploy.sh (обычно не требуется). Оставьте 22 или пустым: deploy.sh автоматически определяет повторные запуски на TARGET_SSH_PORT. |
| `INITIAL_SSH_PORT` | `22` | Исходный SSH-порт, активный на целевом сервере до выполнения харденинга. Примеры: 22, 2222. |
| `SSH_USER` | *(пусто)* | Необязательное переопределение пользователя SSH для deploy.sh (обычно не требуется). Оставьте пустым: deploy.sh автоматически выбирает INITIAL_USER при первом запуске и учётную запись администратора при повторных. |
| `INITIAL_USER` | `ubuntu` | Исходная учётная запись для первого подключения к серверу. По умолчанию для Ubuntu: "ubuntu" (облачные ВМ), "root" (VPS/bare-metal) или существующий sudo-администратор. |
| `INITIAL_AUTH_METHOD` | `password` | Метод аутентификации для первичного подключения: "key" (приватный SSH-ключ по пути INITIAL_SSH_KEY_PATH), "password" (пароль из запроса или INITIAL_PASSWORD), "key_with_passphrase" (ключ с парольной фразой), "interactive" (интерактивный запрос OpenSSH). |
| `INITIAL_SSH_KEY_PATH` | *(пусто)* | Путь к приватному SSH-ключу на локальной рабочей станции (для INITIAL_AUTH_METHOD="key"). Пример: "${HOME}/.ssh/id_ed25519". |
| `INITIAL_PASSWORD` | *(пусто)* | Пароль первичного входа для INITIAL_USER. Рекомендация по безопасности: оставьте пустым для безопасного скрытого ввода (read -s) или передайте через переменную окружения INITIAL_PASSWORD. |
| `INITIAL_PRIVILEGE_ESCALATION` | `sudo_password` | Способ повышения привилегий до root при первичном запуске: "none" (INITIAL_USER уже root), "sudo_nopasswd" (sudo без пароля), "sudo_password" (sudo с запросом пароля). Режим "su" не поддерживается и отклоняется в validate_config(). |
| `SUDO_PASSWORD` | *(пусто)* | Пароль sudo/root для INITIAL_USER (при INITIAL_PRIVILEGE_ESCALATION="sudo_password"). Рекомендация: оставьте пустым для интерактивного запроса или повторного использования INITIAL_PASSWORD. |
| `SSH_EXTRA_OPTS` | `-o StrictHostKeyChecking=yes` | Дополнительные параметры SSH для бастион-хостов, прокси или шифров. Пример: "-o ProxyJump=bastion.example.com -o ServerAliveInterval=15". |
| `TARGET_ADMIN_USER` | `secadmin` | Выделенная непривилегированная учётная запись администратора с правами sudo. Вход под root по SSH будет полностью отключён. |
| `ALLOW_ADMIN_USER_FALLBACK` | `false` | Разрешить устаревший автовыбор первого найденного не-root пользователя (UID >= 1000), если ни INITIAL_USER, ни TARGET_ADMIN_USER не совпадают с существующими аккаунтами. По умолчанию "false" — завершается ошибкой (EXIT_ERR_CONFIG) при неоднозначности вместо молчаливого выбора. |
| `SSH_ALLOWED_USERS` | *(пусто)* | Необязательный список имён пользователей через пробел для директивы sshd AllowUsers. Если пусто, используется только TARGET_ADMIN_USER; если задано, обязано включать TARGET_ADMIN_USER (без root и дубликатов). |
| `ALLOW_PASSWORDLESS_SUDO` | `false` | Предоставлять ли TARGET_ADMIN_USER беспарольный sudo (NOPASSWD:ALL). Для продакшена рекомендуется "false" (sudo с паролем). Защита от блокировки (ensure_sudo_anti_lockout): если создаётся новая учётная запись с пустым TARGET_ADMIN_PASSWORD_HASH (статус L/LK/NP), развёртывание намеренно прервётся при "false" до отключения root в Фазе 2. Для автоматизации задайте "true" (только вход по SSH-ключу), укажите хэш или переиспользуйте существующего INITIAL_USER с паролем. |
| `TARGET_ADMIN_PASSWORD_HASH` | *(пусто)* | Необязательный предвычисленный хэш пароля для TARGET_ADMIN_USER (никогда не указывайте открытый текст). Требуется на новых root-only серверах при ALLOW_PASSWORDLESS_SUDO="false" для прохождения ensure_sudo_anti_lockout(). Генерация: openssl passwd -6 (в одинарных кавычках '$6$...' или '$y$...'). |
| `TARGET_ADMIN_SSH_PUBKEY` | *(пусто)* | Строка публичного ключа Ed25519 или RSA для авторизации TARGET_ADMIN_USER. Оставьте пустым, если используется TARGET_ADMIN_SSH_PUBKEY_FILE. Пример: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI... operator@workstation". |
| `TARGET_ADMIN_SSH_PUBKEY_FILE` | `${HOME}/.ssh/id_ed25519.pub` | Путь к файлу публичного SSH-ключа на локальной рабочей станции (используется, если TARGET_ADMIN_SSH_PUBKEY не задан). |
| `TARGET_SSH_PORT` | `2222` | Целевой нестандартный порт прослушивания OpenSSH после харденинга. НЕ должен быть 22, 80, 443 или в эфемерном диапазоне (32768-60999). Рекомендуется: 2222, 5022, 52222. |
| `SSH_ALLOW_TCP_FORWARDING` | `no` | Режим перенаправления TCP-портов через SSH (AllowTcpForwarding: "no", "local" или "yes"). По умолчанию "no" полностью запрещает туннелирование; "local" рекомендуется для совмещённых Docker/Supabase-стеков (например, Supabase Studio MCP в режиме MCP_MODE="ssh-tunnel" на 127.0.0.1) — разрешает локальный проброс (ssh -L), сохраняя GatewayPorts=no и PermitTunnel=no (блокировка обратного проброса ssh -R); "yes" включает полное перенаправление. |
| `TARGET_HOSTNAME` | `server.hardened.local` | Системное полное доменное имя хоста (FQDN). Примеры: "web01.example.com", "gateway.infra.internal". |
| `TARGET_TIMEZONE` | `UTC` | Системный часовой пояс (для согласованности логов строго рекомендуется "UTC"). |
| `ENABLE_HOST_NGINX` | `true` | Включить хостовый реверс-прокси Nginx на портах 80/443: "true" (по умолчанию: установить, настроить харденинг и запустить nginx.service с защитой от конфликтов портов) или "false" (рекомендуется для совмещённых контейнерных edge-прокси, например Nginx-контейнера Supabase Stack: отключает nginx.service и оставляет порты 80/443 свободными при разрешённых правилах UFW 80/tcp и 443/tcp). |
| `PRIMARY_DOMAIN` | `server.hardened.local` | Основное доменное имя, обслуживаемое Nginx по HTTPS. Пример: "app.example.com". |
| `ADDITIONAL_DOMAINS` | *(пусто)* | Дополнительные домены или поддомены через пробел (необязательно). Пример: "api.example.com static.example.com". |
| `SSL_CERT_PATH` | `/etc/ssl/certs/hardening-selfsigned.crt` | Путь к TLS-сертификату для Nginx HTTPS. По умолчанию используется самоподписанный bootstrap-сертификат (создаётся только при отсутствии). Пользовательские пути никогда не перезаписываются и обязаны существовать до запуска Фазы 5. |
| `SSL_KEY_PATH` | `/etc/ssl/private/hardening-selfsigned.key` | Путь к приватному TLS-ключу для SSL_CERT_PATH. Пользовательские пути никогда не перезаписываются и обязаны существовать до запуска Фазы 5. |
| `NGINX_HSTS_INCLUDE_SUBDOMAINS` | `false` | Добавлять ли директиву '; includeSubDomains' в заголовок Strict-Transport-Security. Держите "false", если не все поддомены гарантированно работают по HTTPS. |
| `NGINX_HSTS_PRELOAD` | `false` | Добавлять ли директиву '; preload' в заголовок Strict-Transport-Security. Держите "false", если домен не планируется включать в списки HSTS preload. |
| `ENABLE_ACME_CERTBOT` | `false` | Явное включение автоматизации TLS-сертификатов ACME/Certbot (certbot не устанавливается по умолчанию). Держите "false" для офлайн-сред, приватных лабораторий и внешне управляемых сертификатов. |
| `ACME_EMAIL` | *(пусто)* | Контактный email для регистрации Let's Encrypt ACME (обязателен только при ENABLE_ACME_CERTBOT="true"). |
| `NGINX_BACKEND_HOST` | `127.0.0.1` | Внутренний адрес бэкенда, на который Nginx проксирует запросы. ДОЛЖЕН быть loopback или внутренним интерфейсом. |
| `NGINX_BACKEND_PORT` | `8080` | Внутренний TCP-порт прослушивания бэкенда. Пример: 8080 (Node.js, Go, Python или Docker). |
| `ENABLE_IP_FORWARDING` | `false` | Включить пересылку IP-пакетов (net.ipv4.ip_forward) в /etc/sysctl.d/99-zz-hardening.conf: "false" (строгий автономный хост) или "true" (обязательно для bridge-сетей Docker, изоляции DOCKER-USER, шлюзов защищённой сети и контейнеров Supabase). Важно о порядке загрузки: файл 99-zz-hardening.conf применяется после 99-supabase-stack.conf (и большинства 99-*.conf) и при "false" перезапишет net.ipv4.ip_forward в 0 при перезагрузке или вызове systemd-sysctl. |
| `RP_FILTER_MODE` | `auto` | Режим Reverse Path Filtering: "strict" (CIS Benchmark, rp_filter=1 для single-WAN), "loose" (rp_filter=2 для multi-homed / VMware / асимметричной маршрутизации), "auto" (автовыбор). |
| `ALLOW_CLOUD_DNS_IP` | *(пусто)* | Необязательный IP облачного DNS/метаданных для разрешения исходящего plaintext DNS (для AWS/GCP), например "169.254.169.254" или "169.254.169.253" (оставьте пустым для строгой блокировки). |
| `ALLOW_DNS_EGRESS_IPS` | *(пусто)* | Необязательный список IPv4/CIDR через пробел для разрешения исходящего DNS-трафика в дополнение к ALLOW_CLOUD_DNS_IP. Пример: "192.0.2.53 198.51.100.0/24". |
| `UFW_MODE` | `reconcile` | Режим согласования правил межсетевого экрана UFW: "reconcile" (по умолчанию: идемпотентно управляет только правилами с префиксом 'lhs:' и сохраняет пользовательские правила) или "strict-reset" (полный сброс UFW; требует UFW_ALLOW_DESTRUCTIVE_RESET="true"). |
| `UFW_ALLOW_DESTRUCTIVE_RESET` | `false` | Явное подтверждение безопасности, необходимое для UFW_MODE="strict-reset" (деструктивный сброс ufw --force reset). |
| `UFW_EXTRA_TCP_PORTS` | *(пусто)* | Необязательный список дополнительных входящих TCP-портов или диапазонов через пробел (например, "8443" или "8081:8085"). Порт 22 всегда отклоняется. |
| `UFW_EXTRA_UDP_PORTS` | *(пусто)* | Необязательный список дополнительных входящих UDP-портов или диапазонов через пробел (например, "51820"). Порт 22 всегда отклоняется. |
| `PROTECT_UFW_APT_PIN` | `true` | Защита UFW от тихого удаления через APT (/etc/apt/preferences.d/99-hardening-firewall с Pin-Priority: -1 для iptables-persistent и netfilter-persistent). Конфликтует с пакетами, требующими iptables-persistent/netfilter-persistent; задайте "false" для отключения. |
| `FAIL2BAN_BANACTION` | `ufw` | Бэкенд блокировки Fail2ban (banaction): "ufw" (по умолчанию), "nftables-multiport" или "iptables-multiport". |
| `FAIL2BAN_ENABLE_NGINX_JAILS` | `auto` | Условные джейлы Nginx в Fail2ban ([nginx-http-auth], [nginx-botsearch]): "auto" (по умолчанию: включаются только при ENABLE_HOST_NGINX="true"), "false" (отключить и не создавать заглушки /var/log/nginx) или "true" (включить принудительно, например для логов контейнерного прокси). |
| `DNS_MODE` | `doh-global` | Режим DNS и политики исходящего трафика: "doh-global" (по умолчанию: весь DNS через локальный dnscrypt-proxy DoH и блокировка WAN порта 53), "system-default" (не изменять /etc/resolv.conf и исходящий порт 53), "split-dns" (DoH для публичных доменов и forwarding для DNS_SPLIT_DOMAINS). |
| `DNS_SPLIT_DOMAINS` | *(пусто)* | Необязательный список пар домен:upstream-IP через пробел для режима DNS_MODE="split-dns". Пример: "internal.corp:192.0.2.53 lab.local:198.51.100.2". |
| `DOH_UPSTREAM_SERVERS` | `quad9-doh-ip4-filter-pri cloudflare` | Апстрим-серверы DNS-over-HTTPS (DoH) для dnscrypt-proxy: список распознаваемых стэмпов через пробел (Quad9, Cloudflare и др.). |
| `DOH_BOOTSTRAP_RESOLVERS` | `9.9.9.9:53,1.1.1.1:53` | Статические IP-адреса bootstrap-резолверов для первичного разрешения DoH-доменов в dnscrypt-proxy (через запятую с портом 53). |
| `TEST_EXTERNAL_DNS_IP` | `8.8.8.8` | Внешний DNS IP для проверки блокировки исходящего 53-го порта на WAN в наборе верификации (не должен входить в DOH_BOOTSTRAP_RESOLVERS и ALLOW_CLOUD_DNS_IP). |
| `DOH_LISTEN_PORT` | `53` | Локальный порт прослушивания DoH на 127.0.0.1 (по умолчанию 53 или 5353). |
| `JOURNALD_MAX_USE` | `500M` | Максимальный лимит дискового пространства для журналов systemd-journald. Примеры: "250M", "500M", "1G". |
| `RESTIC_REPOSITORY` | `/var/lib/restic-repo` | Репозиторий для зашифрованных резервных копий Restic (рекомендуется удалённое S3 или SFTP-хранилище). Локальный путь по умолчанию вынесен из /var/backups и всегда автоматически исключается из копирования. Примеры: "/var/lib/restic-repo", "s3:s3.amazonaws.com/my-backup-bucket". |
| `BACKUP_RETENTION_DAYS` | `30` | Срок хранения снимков резервных копий Restic в днях. |

<!-- END_SERVER_CONF_VARS -->

Все операционные параметры передаются исключительно через файл `config/server.conf`. Проект строго следует инварианту **Zero Magic Numbers** (отсутствие "магических чисел"):
- Протокольные константы и системные базисы задаются в `lib/constants.sh` (`readonly PORT_HTTP=80`, `readonly PORT_HTTPS=443`, `readonly PORT_SSH_DEFAULT=22`, `readonly PORT_DNS_PLAINTEXT=53`).
- Динамически меняющиеся параметры задаются только в `config/server.conf`:
  - `SERVER_IP`: IP-адрес или FQDN целевого сервера.
  - `SSH_PORT`: Порт подключения SSH для повторных запусков.
  - `INITIAL_USER`: Пользователь для первичного подключения (`ubuntu`, `root` или существующий sudo-администратор).
  - `INITIAL_AUTH_METHOD`: Метод аутентификации (`key`, `password`, `key_with_passphrase`).
  - `TARGET_ADMIN_USER`: Имя выделенного администратора (non-root, по умолчанию `secadmin`). Создается только при наличии единственного пользователя root; если на сервере уже существует non-root пользователь, имя сохраняется, и применяются права администратора (настраиваемый sudo через `ALLOW_PASSWORDLESS_SUDO`, SSH-ключи, AllowUsers) и ограничения root (`PermitRootLogin no`). Как удаленный деплой (`deploy.sh`), так и локальная установка (`setup.sh`) строго соблюдают это правило разрешения.
  - `ALLOW_PASSWORDLESS_SUDO` и `TARGET_ADMIN_PASSWORD_HASH`: В `lib/phase1_iam.sh` проверка `ensure_sudo_anti_lockout()` намеренно прерывает развёртывание при `ALLOW_PASSWORDLESS_SUDO="false"`, если `TARGET_ADMIN_USER` — свежесозданная учётная запись с пустым `TARGET_ADMIN_PASSWORD_HASH` (заблокированный/пустой пароль `L`/`LK`/`NP`), предотвращая необратимую потерю `sudo` после отключения `root` в Фазе 2. Для автоматических прогонов укажите `ALLOW_PASSWORDLESS_SUDO="true"` (вход только по SSH-ключу), задайте хэш SHA-512/yescrypt в `TARGET_ADMIN_PASSWORD_HASH` либо переиспользуйте существующего sudo-пользователя `INITIAL_USER` с паролем.
  - `TARGET_SSH_PORT`: Защищенный нестандартный порт SSH (например, 2222).
  - `SSH_ALLOW_TCP_FORWARDING`: Записывается в `/etc/ssh/sshd_config.d/00-hardening.conf` (`"no"` — строгий автономный режим по умолчанию; `"local"` — рекомендуется для совмещённых стеков Docker/Supabase, где шлюзы вроде Supabase Studio MCP в режиме `MCP_MODE="ssh-tunnel"` слушают только `127.0.0.1`: разрешает клиентский `ssh -L`, сохраняя `GatewayPorts no` и `PermitTunnel no` для блокировки обратного проброса `ssh -R`; либо `"yes"`).
  - `ENABLE_HOST_NGINX`: Переключатель хостового `nginx.service` (`"true"` по умолчанию — автономный веб-прокси с защитой от конфликтов портов; `"false"` — останавливает и отключает `nginx.service`, оставляя порты `80`/`443` свободными для контейнерных edge-прокси вроде Nginx-контейнера Supabase Stack при открытых правилах UFW `80/tcp` и `443/tcp`).
  - `ENABLE_IP_FORWARDING`: Записывается в `/etc/sysctl.d/99-zz-hardening.conf` (`"false"` по умолчанию для строгого хоста, `"true"` — обязательно для bridge-сетей Docker, изоляции периметра `DOCKER-USER` и шлюзов защищённой сети). Поскольку `99-zz-hardening.conf` сортируется лексикографически **после** `/etc/sysctl.d/99-supabase-stack.conf` и большинства сторонних `99-*.conf`, значение `"false"` перезапишет `net.ipv4.ip_forward` обратно в `0` при вызове `systemd-sysctl` или перезагрузке.
  - `PROTECT_UFW_APT_PIN`: Развёртывает `/etc/apt/preferences.d/99-hardening-firewall` (`Pin-Priority: -1` для `iptables-persistent`/`netfilter-persistent`), защищая `ufw` от тихого удаления через APT. Примечание: конфликтует с пакетами, требующими `iptables-persistent`/`netfilter-persistent`; задайте `"false"`, если эти пакеты необходимы.
  - **Граница профилей защищённой сети**: Профили защищённой сети выполняют только подготовку уровня ОС (например, опциональный `ENABLE_IP_FORWARDING` и пример шаблона Nginx stream). Прикладные сервисы туннелирования **не** устанавливаются и не управляются данным проектом.
  - `FAIL2BAN_BANACTION`: Бэкенд блокировки Fail2ban (`"ufw"` по умолчанию, `"nftables-multiport"` или `"iptables-multiport"`), проверяется на активность до генерации `jail.local`.
  - `FAIL2BAN_ENABLE_NGINX_JAILS`: Управление джейлами Nginx в Fail2ban (`"auto"` — включаются только при `ENABLE_HOST_NGINX="true"`, `"false"` — отключаются без создания заглушек логов, `"true"` — принудительно включены).
  - `PRIMARY_DOMAIN`: Основной домен для Nginx HTTPS.
  - `NGINX_BACKEND_HOST`: Внутренний адрес бэкенда (по умолчанию `127.0.0.1`).
  - `NGINX_BACKEND_PORT`: Внутренний порт приложения (например, `8080`).
  - `DOH_UPSTREAM_SERVERS`: Стемпы публичных DoH-резолверов (Quad9, Cloudflare).
  - `DOH_BOOTSTRAP_RESOLVERS`: Статические IP-адреса bootstrap-резолверов.
  - `JOURNALD_MAX_USE`: Лимит дискового пространства под журналы systemd (например, `500M`).

---

## 4. Быстрый старт, практические примеры `*.conf` и сценарии выполнения

### Шаг 1: Подготовка конфигурации
Скопируйте универсальный шаблон и настройте параметры (права `0600`, файл в `.gitignore`):
```bash
cp config/server.conf.example config/server.conf
chmod 600 config/server.conf
```

> [!TIP]
> **Повторные запуски CD без редактирования файла**: **Один и тот же файл `*.conf`** подходит без каких-либо изменений как для первичного развёртывания, так и для повторных запусков Continuous Delivery (CD). Перед запросом паролей `deploy.sh` вызывает `detect_connection_profile()`: если `INITIAL_SSH_PORT` закрыт, а `TARGET_SSH_PORT` открыт (либо `SSH_PORT == TARGET_SSH_PORT`, либо первичное подключение не удалось, а `TARGET_SSH_PORT` принимает SSH-ключ), скрипт автоматически переключается на `TARGET_SSH_PORT`, включает аутентификацию `"key"` (как для `root`, так и для обычных пользователей вроде `ubuntu`), перебирает кандидатов (`SSH_USER` -> non-root `INITIAL_USER` -> `TARGET_ADMIN_USER`), пропускает запрос `INITIAL_PASSWORD` и сам определяет `sudo -n` или `sudo_password`.

### Практические примеры конфигурации `*.conf`

#### Сценарий 1A: Продакшн с запросом пароля `sudo` — новый `root`-only VPS (`ALLOW_PASSWORDLESS_SUDO="false"`)
Сгенерируйте SHA-512 хэш пароля для нового `TARGET_ADMIN_USER` (`openssl passwd -6`) и оберните его в одинарные кавычки:
```bash
EXECUTION_MODE="remote"
SERVER_IP="203.0.113.10"
SSH_PORT=22
INITIAL_SSH_PORT=22
SSH_USER=""
INITIAL_USER="root"
INITIAL_AUTH_METHOD="password"
INITIAL_SSH_KEY_PATH=""
INITIAL_PASSWORD=""
INITIAL_PRIVILEGE_ESCALATION="none"
SUDO_PASSWORD=""
SSH_EXTRA_OPTS="-o StrictHostKeyChecking=yes"

TARGET_ADMIN_USER="secadmin"
ALLOW_PASSWORDLESS_SUDO="false"
TARGET_ADMIN_PASSWORD_HASH='$6$REPLACE_WITH_SALT$REPLACE_WITH_OPENSSL_PASSWD_6_HASH'
TARGET_ADMIN_SSH_PUBKEY=""
TARGET_ADMIN_SSH_PUBKEY_FILE="${HOME}/.ssh/id_ed25519.pub"
TARGET_SSH_PORT=2222
SSH_ALLOW_TCP_FORWARDING="no"
TARGET_HOSTNAME="web01.example.com"
TARGET_TIMEZONE="UTC"
PRIMARY_DOMAIN="app.example.com"
NGINX_BACKEND_HOST="127.0.0.1"
NGINX_BACKEND_PORT=8080
```
- **Первичный запуск**: подключается как `root@203.0.113.10:22`, создаёт `secadmin` с хэшированным паролем и SSH-ключом, отключает вход под `root`, переносит SSH на `2222`.
- **Повторный запуск CD (тот же `.conf`)**: `deploy.sh` видит, что порт `22` закрыт, а `2222` открыт, сам переключается на `secadmin@203.0.113.10:2222` с методом `key` (не запрашивая `INITIAL_PASSWORD`) и один раз безопасно запрашивает пароль `sudo` для `secadmin` (или берёт `SUDO_PASSWORD`).

#### Сценарий 1B: Продакшн с запросом пароля `sudo` — существующий пользователь (`ubuntu`, `ALLOW_PASSWORDLESS_SUDO="false"`)
```bash
EXECUTION_MODE="remote"
SERVER_IP="203.0.113.10"
SSH_PORT=22
INITIAL_SSH_PORT=22
SSH_USER=""
INITIAL_USER="ubuntu"
INITIAL_AUTH_METHOD="password"
INITIAL_SSH_KEY_PATH=""
INITIAL_PASSWORD=""
INITIAL_PRIVILEGE_ESCALATION="sudo_password"
SUDO_PASSWORD=""
SSH_EXTRA_OPTS="-o StrictHostKeyChecking=yes"

TARGET_ADMIN_USER="secadmin"
ALLOW_PASSWORDLESS_SUDO="false"
TARGET_ADMIN_PASSWORD_HASH=""
TARGET_ADMIN_SSH_PUBKEY=""
TARGET_ADMIN_SSH_PUBKEY_FILE="${HOME}/.ssh/id_ed25519.pub"
TARGET_SSH_PORT=2222
SSH_ALLOW_TCP_FORWARDING="no"
TARGET_HOSTNAME="web01.example.com"
TARGET_TIMEZONE="UTC"
PRIMARY_DOMAIN="app.example.com"
NGINX_BACKEND_HOST="127.0.0.1"
NGINX_BACKEND_PORT=8080
```
- **Первичный запуск**: подключается как `ubuntu@203.0.113.10:22` (`password`), сохраняет `ubuntu` в роли `TARGET_ADMIN_USER`, добавляет SSH-ключ и настраивает порт `2222`.
- **Повторный запуск CD (тот же `.conf`)**: `deploy.sh` автоматически переключает `INITIAL_AUTH_METHOD="key"` даже для не-root пользователя `ubuntu`, подключается как `ubuntu@203.0.113.10:2222` по ключу и запрашивает пароль `sudo` для `ubuntu`.

#### Сценарий 2: Полностью автоматический CD без запроса пароля `sudo` (`ALLOW_PASSWORDLESS_SUDO="true"`)
```bash
EXECUTION_MODE="remote"
SERVER_IP="198.51.100.25"
SSH_PORT=22
INITIAL_SSH_PORT=22
SSH_USER=""
INITIAL_USER="ubuntu"
INITIAL_AUTH_METHOD="key"
INITIAL_SSH_KEY_PATH="${HOME}/.ssh/id_ed25519"
INITIAL_PASSWORD=""
INITIAL_PRIVILEGE_ESCALATION="sudo_nopasswd"
SUDO_PASSWORD=""
SSH_EXTRA_OPTS="-o StrictHostKeyChecking=yes"

TARGET_ADMIN_USER="secadmin"
ALLOW_PASSWORDLESS_SUDO="true"
TARGET_ADMIN_PASSWORD_HASH=""
TARGET_ADMIN_SSH_PUBKEY=""
TARGET_ADMIN_SSH_PUBKEY_FILE="${HOME}/.ssh/id_ed25519.pub"
TARGET_SSH_PORT=2222
SSH_ALLOW_TCP_FORWARDING="no"
TARGET_HOSTNAME="cd01.example.com"
TARGET_TIMEZONE="UTC"
PRIMARY_DOMAIN="cd.example.com"
NGINX_BACKEND_HOST="127.0.0.1"
NGINX_BACKEND_PORT=8080
```
- **Первичный и повторные запуски CD (тот же `.conf`)**: полностью без интерактивного ввода. Первичный запуск подключается по ключу на порт `22`; повторные автоматически определяют порт `2222`, проверяют `sudo -n true` (`sudo_nopasswd`) и применяют обновления.

#### Сценарий 3: Совмещённый хостинг контейнеров / Docker / Supabase Stack (`--colocated`)
Подробное обоснование параметров, разбор защиты от блокировки `sudo` и команды проверки вынесены в [docs/COLOCATED_CONTAINERS_RU.md](docs/COLOCATED_CONTAINERS_RU.md) ([English](docs/COLOCATED_CONTAINERS.md)).
```bash
EXECUTION_MODE="remote"
SERVER_IP="203.0.113.10"
SSH_PORT=22
INITIAL_SSH_PORT=22
SSH_USER=""
INITIAL_USER="root"
INITIAL_AUTH_METHOD="password"
INITIAL_SSH_KEY_PATH=""
INITIAL_PASSWORD=""
INITIAL_PRIVILEGE_ESCALATION="none"
SUDO_PASSWORD=""
SSH_EXTRA_OPTS="-o StrictHostKeyChecking=yes"

TARGET_ADMIN_USER="secadmin"
ALLOW_PASSWORDLESS_SUDO="true"          # Либо "false" + TARGET_ADMIN_PASSWORD_HASH / существующий INITIAL_USER с паролем
TARGET_ADMIN_PASSWORD_HASH=""
TARGET_ADMIN_SSH_PUBKEY=""
TARGET_ADMIN_SSH_PUBKEY_FILE="${HOME}/.ssh/id_ed25519.pub"
TARGET_SSH_PORT=2222
SSH_ALLOW_TCP_FORWARDING="local"        # Разрешает ssh -L для шлюзов на 127.0.0.1 (например, MCP_MODE="ssh-tunnel"); GatewayPorts=no и PermitTunnel=no сохраняются
TARGET_HOSTNAME="stack01.example.com"
TARGET_TIMEZONE="UTC"

ENABLE_HOST_NGINX="false"               # Отключает хостовый nginx.service, освобождая порты 80/443 для контейнерного Nginx/Traefik при открытом UFW (80/tcp, 443/tcp)
ENABLE_IP_FORWARDING="true"             # Сохраняет net.ipv4.ip_forward=1 в /etc/sysctl.d/99-zz-hardening.conf (сортируется после 99-supabase-stack.conf)
FAIL2BAN_ENABLE_NGINX_JAILS="auto"
```
- **Почему эти четыре параметра критичны в связке**:
  - `SSH_ALLOW_TCP_FORWARDING="local"` открывает клиентский проброс (`ssh -L`) к локально привязанным сервисам (например, Supabase Studio MCP в режиме `MCP_MODE="ssh-tunnel"` на `127.0.0.1`), сохраняя `GatewayPorts no` и `PermitTunnel no` в `/etc/ssh/sshd_config.d/00-hardening.conf`.
  - `ENABLE_IP_FORWARDING="true"` гарантирует сохранность bridge-сетей Docker и периметра `DOCKER-USER` после перезапуска `systemd-sysctl` или перезагрузки (`99-zz-hardening.conf` применяется **после** `/etc/sysctl.d/99-supabase-stack.conf` и сбросил бы `ip_forward` в `0` при `"false"`).
  - `ENABLE_HOST_NGINX="false"` оставляет порты `80`/`443` свободными для контейнерного edge-прокси (например, Nginx-контейнера Supabase Stack) с защитой от конфликтов портов, UFW открывает `80/tcp` и `443/tcp`, `FAIL2BAN_ENABLE_NGINX_JAILS="auto"` отключает неиспользуемые Nginx-джейлы, а `lib/verify.sh` завершается с `0` ошибок.
  - `ALLOW_PASSWORDLESS_SUDO` / `TARGET_ADMIN_PASSWORD_HASH`: на свежем сервере, где `TARGET_ADMIN_USER` создаётся с пустым хэшем (`L`/`LK`/`NP`), `ensure_sudo_anti_lockout()` прервёт установку при `ALLOW_PASSWORDLESS_SUDO="false"`. Для неинтерактивных перезапусков выберите `ALLOW_PASSWORDLESS_SUDO="true"` (по SSH-ключу), укажите `TARGET_ADMIN_PASSWORD_HASH` или переиспользуйте `INITIAL_USER` с паролем.

### Сценарий A: Удалённое развёртывание, повторный CD и live-верификация (`deploy.sh`, `run-cd-deploy.sh`, `verify-live-server.sh`)
```bash
# 1. Первичная настройка ИЛИ повторный идемпотентный CD-запуск (один и тот же *.conf без правок)
./deploy.sh --config config/server.conf

# 2. Недеструктивная live-верификация сервера (внешние пробы SSH/forwarding + --verify на хосте)
make verify-live CD_CONFIG=config/server.conf
make verify-live-dry-run CD_CONFIG=config/server.conf

# 3. Проверка конфигурации и симуляция (dry-run; с --local проверяет setup.sh локально)
./deploy.sh --config config/server.conf --local --dry-run

# 4. Удалённый запуск верификационного набора (12 доменов; сам определяет порт 2222 и ключ)
./deploy.sh --config config/server.conf --verify

# 5. Повторное выполнение отдельной фазы удалённо (например, фаза 2 OpenSSH или фаза 5 Nginx/DoH)
./deploy.sh --config config/server.conf --phase 2

# 6. Очистка устаревших записей ~/.ssh/known_hosts после переустановки ОС VPS
./deploy.sh --config config/server.conf --reset-host-keys

# 7. Откат удалённого сервера из атомарного снимка резервной копии
./deploy.sh --config config/server.conf --rollback /var/backups/hardening-20261202-120000.123

# 8. Серверно-независимый CD-оркестратор (проверяет Main Branch Gatekeeper)
.agents/scripts/run-cd-deploy.sh --config config/server.conf --dry-run
.agents/scripts/run-cd-deploy.sh --config config/server.conf
.agents/scripts/run-cd-deploy.sh --config config/server.conf --verify-only
CD_CONFIG=config/server.conf .agents/scripts/run-cd-deploy.sh --reset-host-keys
```

### Сценарий B: Локальный запуск на сервере (`setup.sh`)
Выполняется непосредственно на целевом сервере с правами root:

```bash
# Полная установка и харденинг
sudo ./setup.sh --config config/server.conf

# Режим имитации (dry-run: проверяет конфиг и шаблоны без изменений в системе)
sudo ./setup.sh --config config/server.conf --dry-run

# Запуск только верификационных тестов
sudo ./setup.sh --config config/server.conf --verify

# Запуск отдельной фазы (например, фаза 2 SSH)
sudo ./setup.sh --config config/server.conf --phase 2

# Откат из атомарного бэкапа
sudo ./setup.sh --rollback /var/backups/hardening-20261202-120000.123

# Справка по опциям
./setup.sh --help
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

Каждое изменение системных файлов (`/etc/ssh/`, `/etc/nginx/`, `/etc/ufw/`, `/etc/fail2ban/`, `/etc/sysctl.d/`, `/etc/audit/`, `/etc/dnscrypt-proxy/`, `/etc/hosts`, `/etc/fstab` и др.) автоматически сопровождается созданием атомарного снимка:
- Бэкапы сохраняются в `/var/backups/hardening-<YYYYMMDD-HHMMSS.NNN>/` (временная метка содержит миллисекунды).
- Перед изменениями сохраняется состояние UFW (`/etc/ufw/ufw.conf`, `user.rules`, `user6.rules`) и снимок исходных параметров среды (`state.env`: активность UFW, `ssh.socket`, `apport`, hostname, часовой пояс).
- Режим по умолчанию `UFW_MODE="reconcile"` идемпотентно сохраняет правила оператора без префикса `lhs:`; деструктивный сброс `ufw --force reset` требует `UFW_MODE="strict-reset"` вместе с `UFW_ALLOW_DESTRUCTIVE_RESET="true"`.
- Сохраняются полная структура каталогов, права и владельцы через независимую от каталога репликацию дерева файлов.
- В каталоге бэкапа ведется журнал `manifest.log` с точностью до миллисекунд: существующие файлы фиксируются с `SHA-256`, новые файлы — с маркером `NEW`, созданный `/swapfile` — с маркером `NEW_SWAP` (отключается через `swapoff` и удаляется), а маскирование юнитов — с маркером `STATE`.
- `restore_backup()` сверяет `SHA-256` каждого обычного файла до перезаписи, блокирует пути с `..`, выполняет предварительную проверку `sshd -t` / `nginx -t`, восстанавливает `state.env` (состояние UFW, `ssh.socket`, `apport`, hostname, часовой пояс) и выборочно перезагружает только затронутые подсистемы (`ssh`, `nginx` включая `nginx.service.d/*`, `ufw`, `sysctl`, `fail2ban`, `auditd`, `systemd-journald`, `dnscrypt-proxy`, `systemd-resolved`, `NetworkManager`, `restic-backup.timer`, `apport`).
- **Ограничения отката:** Откат конфигурации **не** отменяет обновления APT-пакетов и не удаляет созданных пользователей/группы ОС. Для полного восстановления системы используйте снапшот ВМ/VPS.
- Повторные вызовы `backup_config_file()` для одного и того же пути в рамках одного запуска сохраняют исходный снимок до изменений (предотвращая перезапись и ошибки `cp` на относительных симлинках вроде `/etc/resolv.conf`).
- Удалённый деплой (`deploy.sh`) собирает архив по строгому allowlist (через `.agents/scripts/build-release-bundle.sh`), вырезает `INITIAL_PASSWORD` и `SUDO_PASSWORD` из упаковываемой копии `config/server.conf`, проверяет архив на отсутствие запрещённых файлов до загрузки, экранирует удалённые аргументы через `printf '%q'`, валидирует пути `--rollback` и завершается с ошибкой при неудаче независимой SSH-проверки после харденинга.

### Выполнение отката:
```bash
sudo ./setup.sh --rollback /var/backups/hardening-YYYYMMDD-HHMMSS.NNN
```

---

## 7. Автоматизированная верификация (`lib/verify.sh`)

После завершения настройки автоматически проверяются 12 доменов безопасности (`lib/verify.sh`, `lib/verify_network.sh`, `lib/verify_system.sh`) со строгими статусами `PASS` / `WARN` / `FAIL` (возврат `EXIT_ERR_SECURITY` при наличии хотя бы одного `FAIL`):
1. **Сетевые порты**: Закрыт стандартный порт 22, открыты только 80, 443 и `TARGET_SSH_PORT`.
2. **Конфигурация OpenSSH**: Полная матрица `sshd -T` (`PermitRootLogin no`, `PasswordAuthentication no`, `PubkeyAuthentication yes`, `Port`, `AllowUsers`, `AllowTcpForwarding`, `GatewayPorts no`, `X11Forwarding no`, `AllowAgentForwarding no`, `PermitTunnel no`, `LogLevel VERBOSE`, современные алгоритмы Kex/Ciphers/MACs через `00-hardening.conf`).
3. **Межсетевой экран и APT-защита**: Активность UFW (`Status: active`), политика `Default: deny (incoming)`, отсутствие порта `22`, наличие `80/tcp`, `443/tcp` и `${TARGET_SSH_PORT}/tcp`, активный `/etc/apt/preferences.d/99-hardening-firewall` (`PROTECT_UFW_APT_PIN`) и отсутствие `iptables-persistent` / `netfilter-persistent` (изолированный `--phase 3` сохраняет правила блокировки 53 порта из Фазы 5).
4. **Исходящий DoH и блокировка 53 порта**: Запросы `dig @127.0.0.1` проходят, а открытые запросы `dig @8.8.8.8` на WAN блокируются как по UDP, так и по TCP (`+tcp`).
5. **Параметры ядра sysctl и core dumps**: Проверка `tcp_syncookies`, `fs.suid_dumpable == 0` и неактивного/замаскированного `apport.service`, `kernel.kptr_restrict == 2`, `kernel.dmesg_restrict == 1`, `kernel.yama.ptrace_scope >= 2`, `kernel.unprivileged_bpf_disabled == 1`, `fs.protected_fifos == 2`, `fs.protected_regular == 2` и `bbr`.
6. **Мандатный контроль доступа**: Активность AppArmor в режиме enforcing и флаги монтирования `/dev/shm` (`nodev,nosuid,noexec`).
7. **Nginx Reverse Proxy**: Успешный синтаксис `nginx -t`, песочница systemd, защита от Host-header injection и современный ECDHE TLS (либо подтверждает, что `nginx.service` отключён при `ENABLE_HOST_NGINX="false"`, переводя проверки хостового Nginx в `WARN` для прохождения без ошибок на контейнерных хостах).
8. **Fail2ban**: Активность `fail2ban.service` и джейла `sshd`, соответствие `banaction` в `jail.local` установленному и активному бэкенду (`ufw` / `nftables-multiport` / `iptables-multiport`), отсутствие ошибок действий в логах/журнале, а также соответствие джейлов Nginx политике `ENABLE_HOST_NGINX` / `FAIL2BAN_ENABLE_NGINX_JAILS`.
9. **Подсистема аудита**: Правила `auditctl` для отслеживания изменений учетных записей.
10. **Целостность бэкапа и готовность Restic**: Проверка `manifest.log` и готовности Restic/таймера (откладывает запуск таймера с инструкцией при отсутствии `/etc/restic/password`; поддерживает оповещения через `RESTIC_FAILURE_WEBHOOK_URL`).
11. **Управление доступом (IAM) и Hostname**: Проверка учетной записи администратора, группы `sudo`, файла sudoers (`ALLOW_PASSWORDLESS_SUDO`), ключей SSH, ограничений root (`umask 027`), соответствия `hostname -f == TARGET_HOSTNAME` без склеенных IP и корректной записи `127.0.1.1` в `/etc/hosts`.
12. **Аудит соответствия Lynis**: Быстрая проверка безопасности с безопасными временными файлами `mktemp`.

Для безопасной внешней проверки с рабочей станции оператора (без риска срабатывания Fail2ban) используйте `make verify-live CD_CONFIG=<path/to/server.conf>` (`.agents/scripts/verify-live-server.sh`), выполняющий внешние пробы порта 22, баннера `TARGET_SSH_PORT`, отклонения `root`, входа по ключу, политики проброса портов (`ssh -L` / `ssh -R`) и запуск `./deploy.sh --config <path> --verify`.

---

## 8. Проверенная матрица стендов (Ubuntu 24.04 и 26.04 LTS — Docker и VMware)

| ID цели | Клон VMware | ОС | Служба SSH | Фаервол и MAC | Контур верификации |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `ubuntu-24.04` | `clone-test-u2404ser64b` | Ubuntu 24.04 LTS | `ssh.service` (socket) | UFW + AppArmor | Docker CI + VMware E2E (standalone и `--colocated`) |
| `ubuntu-26.04` | `clone-test-u2604ser64b` | Ubuntu 26.04 LTS | `ssh.service` (socket) | UFW + AppArmor | Docker CI + VMware E2E (standalone и `--colocated`) |
| **CD-сервер** | Любой сервер по `*.conf` (VPS / bare-metal / VM) или `clone-dev-u2604ser64b` | Ubuntu 24.04 / 26.04 LTS | `ssh.service` (socket) | UFW + AppArmor | Пострелизная доставка (`.agents/scripts/run-cd-deploy.sh --config <path/to/server.conf>`) |

> [!NOTE]
> Локальные параметры подключения и учётные данные VMware хранятся исключительно в файле `config/vmware-lab.conf`, добавленном в `.gitignore` (шаблон: `config/vmware-lab.conf.example`). Скрипт `.agents/scripts/run-vmware-matrix.sh` запускает строго одну чистую ВМ `clone-*` за раз и блокирует любые действия с эталонами `test-*`. Для серверно-независимого Continuous Delivery на любой VPS, выделенный сервер или ВМ используйте `.agents/scripts/run-cd-deploy.sh --config <path/to/server.conf>` (`make cd CD_CONFIG=<path/to/server.conf>`).

---

## 9. Непрерывная интеграция, DevSecOps и удобство разработки (DX)

Репозиторий применяет многоэтапный fail-fast пайплайн CI/CD (`.github/workflows/ci.yml`), контроль цепочки поставок релизов (`.github/workflows/release.yml`) и еженедельный мониторинг внешних пинов/advisories (`.github/workflows/upstream-pins-check.yml`):

1. **Этап 1 — Быстрый линтинг и аудиты безопасности**:
   - **Синтаксис и стиль Bash**: `bash -n`, проверка форматирования Google Shell Style (`shfmt` через `.agents/scripts/format-code.sh --check`) и `shellcheck -x -e SC1090,SC1091` по всем скриптам, файлам `*.sh.template`, хукам и `tests/*.sh`.
   - **SAST для inline Python**: `.agents/scripts/audit-inline-python.sh` (опционально `--include-untracked`) извлекает inline-блоки `python3` (heredoc и `-c`), проверяет их через `ast.parse` и `ruff check` (`E,F,B,S`) и явно предупреждает о пропущенных сложных блоках в двойных кавычках.
   - **Валидация YAML и workflow**: `yamllint` (`.yamllint.yml`), `actionlint` и `zizmor --no-online-audits --min-severity high .github/` (SHA-256-верифицированный бинарник в CI) по `.github/workflows/` и composite actions.
   - **Поиск секретов и инварианты**: Gitleaks (`.agents/scripts/audit-secrets.sh` в режиме по умолчанию `full` выполняет оба прохода: `dir` и историю `git`; `--staged` корректно работает из любого каталога), отсутствие магических чисел (`.agents/scripts/audit-magic-numbers.sh`, включая IPv6 и проверку портов в workflow), синхронизация документации (`.agents/scripts/audit-doc-sync.sh`) и усиленный аудит стандартов GitHub (`.agents/scripts/audit-github.sh` — проверяет политики без комментариев, SHA-пиннинг в workflow и composite actions, `permissions: {}`, `timeout-minutes`, `persist-credentials: false`, лейблы `actionlint.yaml` и совпадение `ruleset-*.json` с именами job).
2. **Этап 2 — Модульные тесты, покрытие и сканирование безопасности**:
   - **Автоматизированные тесты**: прохождение всех тестовых модулей (`tests/run_tests.sh` с проверкой 0 ошибок `readonly variable`), отчёт покрытия `kcov` в виде артефакта CI и обязательный порог `>= 60%` (`.agents/scripts/run-coverage.sh --min-coverage 60`) плюс per-module минимумы по всем 15 ключевым модулям (`deploy.sh`, `setup.sh`, `lib/common.sh`, `lib/deploy_profile.sh`, `lib/deploy_ssh.sh`, `lib/phase1_iam.sh`..`lib/phase6_audit.sh`, `lib/verify*.sh`).
   - **Trivy SBOM и вторичный поиск секретов**: сборка allowlisted-бандла через `.agents/scripts/build-release-bundle.sh`, генерация и обогащение CycloneDX SBOM (`components >= 1`), проверка `trivy sbom --severity CRITICAL,HIGH` (fail-closed SARIF) и вторичный скан секретов `trivy fs --scanners secret`. Оба сканера (Trivy и CodeQL) работают с правами только на чтение и передают загрузку SARIF (`security-events: write`) в отдельные защищённые downstream-джобы (`upload-trivy-sarif`, `upload-codeql-sarif`). Актуальность `dnscrypt-proxy` security advisories и не-Dependabot пинов отслеживается еженедельно в `.github/workflows/upstream-pins-check.yml`.
3. **Этап 3 — Docker-матрица Ubuntu LTS и последовательный VMware-гейткипер**:
   - **PR -> `develop`**: проверка `--dry-run` (`setup.sh`, `deploy.sh --local`) и запуск тестов в обоих целевых контейнерах (`ubuntu:24.04`, `ubuntu:26.04`).
   - **PR `develop -> main`**: последовательный E2E-прогон на чистых клонах VMware (`.agents/scripts/run-vmware-matrix.sh`) с проверкой `.agents/scripts/gatekeeper-main.sh --branch main`.

### Локальные зависимости и установка инструментов DevSecOps

Все **10** инструментов ниже обязательны для выполнения `make doctor` и `make check` (политика fail-closed: отсутствие любой обязательной утилиты завершает проверку ненулевым кодом). `zizmor` запускается дополнительно в GitHub Actions CI (11-й инструмент, локально не обязателен). Запрещено запускать удалённые скрипты через `curl | sh` — для всех релизных архивов и бинарников проверяйте контрольную сумму SHA-256.

| # | Инструмент | Назначение | Установка на Ubuntu 24.04 / 26.04 LTS | Команда проверки |
| :-: | :--- | :--- | :--- | :--- |
| 1 | `shellcheck` | Статический анализ Bash-скриптов и `*.sh.template` | `sudo apt-get install -y --no-install-recommends shellcheck` (директивы совместимы с `shellcheck` в CI Ubuntu 24.04) | `shellcheck --version` |
| 2 | `shfmt` | Проверка и форматирование Google Shell Style | `apt` (`3.8.0` в CI Ubuntu 24.04) либо официальный бинарник из GitHub Releases с проверкой SHA-256 в `${HOME}/.local/bin` (совместимость с `3.8.0` и `3.15+`) | `shfmt --version` |
| 3 | `actionlint` | Валидация workflow GitHub Actions | Официальный архив из GitHub Releases с проверкой SHA-256 в `${HOME}/.local/bin` | `actionlint -version` |
| 4 | `yamllint` | Проверка YAML по правилам `.yamllint.yml` | `sudo apt-get install -y --no-install-recommends yamllint` | `yamllint --version` |
| 5 | `ruff` | SAST для inline Python (`E,F,B,S`) через `audit-inline-python.sh` | Официальный архив из GitHub Releases с проверкой SHA-256 в `${HOME}/.local/bin` | `ruff --version` |
| 6 | `gitleaks` | Поиск секретов и учётных данных (`.gitleaks.toml`) | Официальный архив из GitHub Releases с проверкой SHA-256 в `${HOME}/.local/bin` | `gitleaks version` |
| 7 | `kcov` | Построчное покрытие Bash-тестов | `sudo apt-get install -y --no-install-recommends kcov` (либо закреплённый контейнер `kcov/kcov` через `.agents/scripts/run-coverage.sh`) | `kcov --version` |
| 8 | `trivy` | Сканирование SBOM и вторичный поиск секретов | Официальный подписанный APT-репозиторий Aqua Security либо архив с проверкой SHA-256 в `${HOME}/.local/bin` | `trivy --version` |
| 9 | `docker` | Tier-1 smoke-матрица `ubuntu:24.04` / `26.04` | Официальный подписанный APT-репозиторий Docker Engine (с добавлением пользователя в группу `docker`) | `docker --version && docker info` |
| 10 | `gh` | GitHub CLI (PR, bootstrap, read-only аудиты) | Официальный подписанный APT-репозиторий GitHub CLI; изолируйте профиль по Rule 09 (`GH_CONFIG_DIR="${HOME}/.config/gh-profiles/<repo>"`) | `gh --version && GH_CONFIG_DIR="${HOME}/.config/gh-profiles/my-server" gh auth status` |

- **Рабочие станции вне Ubuntu:**
  - **macOS:** Homebrew (`brew install shellcheck shfmt actionlint yamllint gitleaks trivy gh`), Docker Desktop или OrbStack, `kcov` через Homebrew или закреплённый Docker-образ.
  - **WSL2:** Выполните инструкции для Ubuntu 24.04/26.04 внутри дистрибутива WSL2 и включите интеграцию Docker Desktop WSL2 (или нативный Docker Engine).
- **Rule 09 (изоляция `gh`):** Неинтерактивные оболочки обязаны задавать `GH_CONFIG_DIR="${HOME}/.config/gh-profiles/my-server"` (если не заданы `GH_CONFIG_DIR` или `GH_TOKEN`). Запрещено выполнять вход в глобальный `~/.config/gh`, а также читать/печатать `hosts.yml` или `gh auth token`.
- **Предварительная проверка:** Запускайте `make doctor` (или `.agents/scripts/dev-workflow.sh doctor`) перед открытием PR.

### Локальные инструменты и автоматизация процесса разработки (`Makefile` и `dev-workflow.sh`)

| Команда / Скрипт | Назначение и основные флаги |
| :--- | :--- |
| `make worktree-new BRANCH=feat/<имя>` | `.agents/scripts/dev-workflow.sh worktree-new --branch feat/<имя> [--path <дир>] [--dry-run]` — обновляет `origin/develop`, создаёт worktree/ветку и устанавливает Git-хуки. |
| `make check` | `.agents/scripts/dev-workflow.sh check [--fix] [--dry-run]` — единая локальная проверка: `doctor` (10 инструментов), `bash -n`, `shellcheck`, `audit-inline-python.sh` (`ruff`), `shfmt`, `yamllint`, `actionlint`, `tests/run_tests.sh`, `audit-*`, `sync-docs.sh --check`, `audit-secrets.sh` и `trivy` (SBOM + поиск секретов). |
| `make pr-develop` | `.agents/scripts/dev-workflow.sh pr-develop [--auto-squash] [--dry-run]` — выполняет `rebase` на `origin/develop`, запускает `check`, пушит ветку и создаёт/обновляет PR -> `develop`. |
| `make worktree-prune` | `.agents/scripts/worktree-cleanup.sh --prune [--fetch] [--dry-run]` — безопасно удаляет смердженные worktree и локальные ветки. |
| `make release-pr BUMP=<тип>` | `.agents/scripts/dev-workflow.sh release-pr --bump <patch\|minor\|major> [--snapshot-revert] [--reuse-valid-matrix] [--dry-run]` — выполняет `check`, Docker + VMware матрицу (или переиспользует валидный подписанный `8/8` state), проверяет `os-matrix-state.json.asc` (выход `2` с командой подписи, если `.asc` отсутствует/устарел), создаёт `chore/release-v<NEW_VER>` от `origin/develop`, коммитит `os-matrix-state.json` + `.asc` + бамп SemVer и открывает PR `chore/release-v<NEW_VER> -> develop`. |
| `make promote-main` | `.agents/scripts/dev-workflow.sh promote-main [--dry-run]` — проверяет чистый `develop`, `VERSION`, `CHANGELOG.md` и `gatekeeper-main.sh --branch main --commit HEAD` (без пересборки ВМ/Docker) и открывает/обновляет Release PR `develop -> main` (останавливается для Merge Commit человеком). |
| `.agents/scripts/run-docker-matrix.sh` | `[--target ubuntu-24.04\|ubuntu-26.04\|all] [--profiles all\|id1,id2] [--profiles-manifest <path>] [--record\|--no-record] [--dry-run]` — контейнерные smoke-проверки (Ubuntu 24.04 и 26.04 × 4 профиля) и unit-тесты. |
| `.agents/scripts/run-os-matrix.sh` | `[-t <os_id>] [-p <id>] [-r FAIL\|PENDING] [--tier docker\|real] [--list] [--dry-run]` — ручная запись статусов `FAIL`/`PENDING` для схемы v2 (`PASS` строго запрещён; только раннерами). |
| `.agents/scripts/run-vmware-matrix.sh` | `[--reclone\|--snapshot-revert\|--no-reset] [--target <os\|all>] [--profiles all\|id1,id2] [--profile <id>] [--export-profiles] [--cd] [--verify-only] [--verify-reboot\|--no-verify-reboot] [--verify-live\|--no-verify-live] [--log-dir <dir>] [--colocated] [--dry-run]` — последовательный E2E-прогон на VMware (2 ОС × 4 профиля = 8 запусков, откат `clean-baseline` перед каждым профилем, reboot и live-пробы включены по умолчанию, по-профильные логи `0600` + `summary.log` в git-ignored `logs/vmware-matrix/<utc-ts>/`, реальный `remote_exit` из `deploy.sh`) или CD-доставка. |
| `.agents/scripts/generate-profile-confs.sh` | `[--config <vmware-lab.conf>] [--output-dir <дир>] [--target <os\|all>] [--profiles all\|id1,id2] [--force] [--dry-run]` (или `make export-profiles`) — экспортирует локальные git-ignored `config/profiles/*.conf` (права `0600`) из `.agents/knowledge/matrix-profiles.json`. |
| `.agents/scripts/verify-live-server.sh` | `--config <путь> [--dry-run]` (или `make verify-live CD_CONFIG=<путь>`) — недеструктивные внешние пробы SSH/forwarding и запуск `deploy.sh --verify` на сервере. |
| `.agents/scripts/gatekeeper-main.sh` | `[--branch main] [--commit <sha>] [--repo-root <dir>] [--profiles-manifest <path>] [--summary]` — проверяет схему v2 (`8/8 docker_smoke` + `8/8 real_host_e2e` с `verify_reboot=true` и `verify_live=true`) и detached GPG-подпись аттестации (`os-matrix-state.json.asc`) для активного `code_tree_hash`. |
| `.agents/scripts/sign-matrix-state.sh` | `--signing-key <MATRIX_SUB_FPR!> [--commit <sha>]` — утилита только для оператора (запрещена в CI/GitHub Actions), создающая `.agents/knowledge/os-matrix-state.json.asc` после fail-closed проверки `8/8`. |
| `.agents/scripts/audit-inline-python.sh` | `[--path <dir>] [--include-untracked]` (или `make lint-python`) — извлекает inline-блоки `python3` (heredoc и `-c`) и проверяет `ast.parse` + `ruff check` (`E,F,B,S`). |
| `.agents/scripts/check-upstream-pins.sh` | `[--format text\|markdown] [--strict]` (или `make check-pins`) — проверяет не-Dependabot пины (`ACTIONLINT_*`, `RUFF_*`, `ZIZMOR_*`, `DNSCRYPT_*`, security advisories, `@sha256:` digest'ы контейнеров). |
| `.agents/scripts/release-version.sh` | `[--bump <patch\|minor\|major>] [--set <X.Y.Z>] [--print-next <patch\|minor\|major>] [--tag] [--current]` — обновляет `VERSION` и `CHANGELOG.md` по Conventional Commits (от старшего SemVer-тега) на `chore/release-v*`/`develop`; ставит теги на `main`. |
| `.agents/scripts/sync-docs.sh` | `[--check\|--sync\|--dump]` — синхронизирует и проверяет русскоязычную (`README_RU.md`) и англоязычную (`README.md`) таблицы параметров через `server-conf-descriptions-ru.json`. |
| `.agents/scripts/run-cd-deploy.sh` | `--config <путь> [--dry-run] [--verify-only] [--reset-host-keys]` (или `CD_CONFIG=<путь>`) — серверно-независимый CD-оркестратор (аварийный обход требует `--skip-gatekeeper --break-glass-confirm I-ACCEPT-UNVERIFIED-CD`). |

- Установка Git-хуков: `make hooks` (`.agents/hooks/install-git-hooks.sh`) или через `.pre-commit-config.yaml` (`pre-commit install`).
- Предпросмотр декларативных GitHub Rulesets, окружения (`release`), настроек безопасности и immutable releases: `make github-bootstrap` (`governance/apply-governance.sh`; передайте `--apply` для применения и `--prune-env-policies` для удаления лишних политик тегов). Все настройки (`private-vulnerability-reporting`, `immutable-releases`, `actions/permissions`, активные rulesets, `release`) проходят read-back верификацию fail-closed при `--apply`.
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
        DEV --> REL_PREP["Подготовка релиза<br/>1. 8/8 Docker + 8/8 VMware последовательный E2E (по 1 ВМ)<br/>2. Подпись человеком os-matrix-state.json.asc (sign-matrix-state.sh)<br/>3. release-pr: коммит state+.asc + VERSION/CHANGELOG -> PR develop"]
        REL_PREP --> PR2["Release PR develop -> main (Merge Commit человеком)"]
        PR2 --> GATE["Гейткипер ветки main<br/>• gatekeeper-main.sh (8/8 Docker + 8/8 VMware)<br/>• Проверка code_tree_hash и GPG-подписи"]
        GATE --> MAIN["Ветка main<br/>(Неизменяемый production-источник)"]
    end

    subgraph Distribution ["Дистрибуция, релизы и CD"]
        MAIN --> TAG["GPG-подписанный тег человеком (vMAJOR.MINOR.PATCH)<br/>release-version.sh --tag && git push origin vX.Y.Z"]
        TAG --> WAIT["environment: release<br/>15-мин wait_timer"]
        WAIT --> GH_REL["Immutable GitHub Release + SBOM + SHA256SUMS + Attestations"]
        MAIN --> CD["Универсальный CD: make cd CD_CONFIG=server.conf"]
    end
```

### Архитектура ветвления
- **Ветка `develop` (Интеграционная линия)**: Непрерывная интеграция задач из агентских worktree. Временные ветки создаются от `origin/develop`, проходят CI, вливаются через **Squash & Merge** и автоматически удаляются на GitHub.
- **Ветка `main` (Продакшн линия)**: Канонический, неизменяемый источник истины. Прямые коммиты и force-push строго заблокированы. Обновления попадают через **Merge Commit** PR из `develop` и требуют статуса `8/8 docker_smoke` + `8/8 real_host_e2e` (2 ОС × 4 профиля, reboot + live) и проверенной GPG-аттестации матрицы через `.agents/scripts/gatekeeper-main.sh`.
- **Защита веток (`governance/apply-governance.sh` и `governance/*.json`)**: Декларативно настраивает GitHub Repository Rulesets (`protect-main`, `protect-develop`, `protect-release-tags`) с `bypass_actors: []`, `required_signatures`, строгими проверками CI (включая `Dependency Review` и `CodeQL (actions)`), ограничением методов слияния (`squash` для `develop`, `merge` для `main`), `immutable-releases`, окружение `release` с **15-минутным окном ожидания (`wait_timer: 15`)** для отмены ошибочных тегов перед публикацией артефактов и готовые профили правил `--mode team` (`ruleset-*.team.json`). Не-Dependabot пины (`ACTIONLINT_*`, `RUFF_*`, `DNSCRYPT_*` и `@sha256:` digest'ы контейнеров) отслеживаются еженедельно в `.github/workflows/upstream-pins-check.yml`.

### Семантическое версионирование и GitHub Releases
- Строгое следование стандарту **SemVer 2.0.0** (`vMAJOR.MINOR.PATCH`).
- Автоматизированное повышение версий через `.agents/scripts/release-version.sh --bump <major|minor|patch>`.
- Автоматический пайплайн релизов (`.github/workflows/release.yml`), запускаемый по `tags: ['v*']` (строгая SemVer-валидация до `git fetch --force`; prerelease-теги с `-` автоматически публикуются с `prerelease: true`), проверяет совпадение с `VERSION`, верифицирует GPG-подпись тега (ровно 1 строка `VALIDSIG`) строго по ключу `origin/main:.github/release-gpg-pubkey.asc` во временном изолированном `GNUPGHOME`, выполняет fail-closed проверку `security-advisories` для `dnscrypt-proxy` в read-only job `verify-release-eligibility` (без передачи write-токена в composite action), запускает `gatekeeper-main.sh` из отдельного detached worktree `origin/main`, делегирует сборку бандла, обогащение воспроизводимого CycloneDX SBOM, проверку уязвимостей реального SHA-256-верифицированного бинарника `dnscrypt-proxy` и `trivy sbom` локальному composite action `.github/actions/build-and-scan-sbom` (`run-advisory-check: "false"`), ожидает 15-минутное окно `environment: release`, вычисляет `SHA256SUMS`, формирует аттестации **SLSA build provenance** и **типизированного CycloneDX SBOM** (`actions/attest`, для публичных репозиториев) и публикует неизменяемый релиз на GitHub.
  Примечание: все три GitHub Rulesets требуют `required_signatures: true`. При `Squash & Merge` GitHub проверяет подписи всех исходных коммитов в ветке PR (`git config --local user.signingkey "<RELEASE_SUB_FPR>!" && git config --local commit.gpgsign true`; отпечатки ключей хранятся только в `governance/README.md`).
  Локальная проверка выпущенных артефактов (официальная [документация Artifact Attestations](https://docs.github.com/en/actions/how-tos/secure-your-work/use-artifact-attestations/use-artifact-attestations)):
  ```bash
  git verify-tag v<VER>
  sha256sum -c SHA256SUMS
  gh attestation verify linux-hardening-setup-<VER>.tar.gz -R winvai-group/my-server
  gh attestation verify linux-hardening-setup-<VER>.tar.gz -R winvai-group/my-server --predicate-type https://cyclonedx.org/bom
  ```
- **Модель безопасности Solo-разработки (GitHub Free Public):** репозиторий намеренно поддерживается в режиме одного мейнтейнера на персональном аккаунте GitHub Free (командные профили `governance/*.team.json` сохраняются как неактивный резерв). Компенсирующие контроли: аппаратный 2FA/passkey, оффлайн корневой GPG-ключ `[C]` с раздельными ежегодными `[S]`-сабключами (`RELEASE_SUB_FPR`, `MATRIX_SUB_FPR`), запрет `self-hosted` раннеров, `sha_pinning_required: true` и `immutable-releases`.
- Серверно-независимый CD-оркестратор (`.agents/scripts/run-cd-deploy.sh --config <path/to/server.conf>`, либо `make cd CD_CONFIG=<path>`) и последовательный прогон VMware с опциональным VMware CD (`.agents/scripts/run-vmware-matrix.sh`).

### Стандартные операционные процедуры (SOP)
- **SOP-1: Задача в Worktree**: `make worktree-new BRANCH=feat/<имя>` -> реализация -> `make check` -> `make pr-develop` (Squash & Merge человеком или `--auto-squash`, автоудаление ветки) -> `make worktree-prune`.
- **SOP-2: Промоушен релиза и CD**: `make release-pr BUMP=<тип>` (выполняет `check`, `8/8` Docker + последовательный `8/8` VMware E2E; если `.asc` отсутствует/устарел, завершается с кодом `2` и командой подписи) -> **Человек** подписывает `.agents/knowledge/os-matrix-state.json.asc` (`MATRIX_SIGNING_KEY="<MATRIX_SUB_FPR>!" .agents/scripts/sign-matrix-state.sh`) -> `.agents/scripts/dev-workflow.sh release-pr --bump <тип> --reuse-valid-matrix` (коммитит `os-matrix-state.json` + `.asc` + `VERSION`/`CHANGELOG.md`, открывает PR `chore/release-v<NEW_VER> -> develop`) -> **Человек** Squash & Merge в `develop` -> `make promote-main` (без перезапуска ВМ, открывает Release PR `develop -> main`) -> **Человек** Merge Commit -> **Человек** `.agents/scripts/release-version.sh --tag && git push origin "v$(tr -d '[:space:]' < VERSION)"` на `main` (`15-min wait_timer` на `environment: release`) -> CD деплой (`make cd CD_CONFIG=<path>` + `make verify-live CD_CONFIG=<path>`; опционально для VMware-лаборатории: `run-vmware-matrix.sh --cd`).
- **SOP-3: Продакшн хотфикс (совместимый с `squash`-only `develop`)**: Ответвление `hotfix/*` от `main` -> исправление, `make check`, `8/8` Docker + `8/8` VMware -> **Человек** подписывает `.asc` (`sign-matrix-state.sh`) -> `release-version.sh --bump patch` -> PR в `main` (**Merge Commit** человеком) -> **Человек** `release-version.sh --tag && git push origin "v$(tr -d '[:space:]' < VERSION)"` (`15-min wait_timer`) -> обратный перенос через `cherry-pick` ветку `chore/backport-vX.Y.Z` от `origin/develop` -> PR в `develop` (**Squash & Merge**).
