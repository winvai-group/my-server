# Профиль совмещённого хостинга контейнеров / Docker

[English](COLOCATED_CONTAINERS.md) | [Русский](COLOCATED_CONTAINERS_RU.md)

Данное руководство описывает настройку `linux-hardening-setup` для серверов, на которых совместно с системным харденингом разворачиваются **контейнерные стеки** (Docker Engine, Docker Compose с контейнерным edge-прокси Nginx/Traefik/Caddy и админ-шлюзами через SSH-туннель). В документе зафиксировано точное инженерное обоснование четырёх ключевых параметров `server.conf`, их взаимодействие с фазами настройки, проверками `lib/verify.sh` и профилем тестирования `--profile <id>` (текущее имя профиля — `colocated-containers`; устаревший псевдоним `--colocated` не рекомендуется).

---

## Содержание

- [1. Обзор архитектуры совмещённого хоста](#1-обзор-архитектуры-совмещённого-хоста)
- [2. Ключевые параметры `server.conf` и операционное обоснование](#2-ключевые-параметры-serverconf-и-операционное-обоснование)
  - [2.1 `SSH_ALLOW_TCP_FORWARDING="local"` (`lib/phase2_ssh.sh`)](#21-ssh_allow_tcp_forwardinglocal-libphase2_sshsh)
  - [2.2 `ENABLE_IP_FORWARDING="true"` (`lib/phase4_kernel.sh`)](#22-enable_ip_forwardingtrue-libphase4_kernelsh)
  - [2.3 `ENABLE_HOST_NGINX="false"` (`lib/phase5_nginx.sh` и `lib/phase3_perimeter.sh`)](#23-enable_host_nginxfalse-libphase5_nginxsh-и-libphase3_perimetersh)
  - [2.4 `ALLOW_PASSWORDLESS_SUDO`, `TARGET_ADMIN_USER` и `TARGET_ADMIN_PASSWORD_HASH` (`lib/phase1_iam.sh`)](#24-allow_passwordless_sudo-target_admin_user-и-target_admin_password_hash-libphase1_iamsh)
- [3. Готовые профили `server.conf` для совмещённого хостинга](#3-готовые-профили-serverconf-для-совмещённого-хостинга)
  - [3.1 Новый `root`-only сервер с запросом пароля `sudo`](#31-новый-root-only-сервер-с-запросом-пароля-sudo)
  - [3.2 Автоматизированный CD и перезапуски стеков (`ALLOW_PASSWORDLESS_SUDO="true"`)](#32-автоматизированный-cd-и-перезапуски-стеков-allow_passwordless_sudotrue)
- [4. Live-проверка и тестирование на VMware (`--profile`)](#4-live-проверка-и-тестирование-на-vmware---profile)

---

## 1. Обзор архитектуры совмещённого хоста

В автономной (standalone) конфигурации `linux-hardening-setup` исходит из того, что TLS завершает хостовый `nginx.service`, пересылка IP-пакетов отключена (`net.ipv4.ip_forward = 0`), а проброс TCP через SSH полностью запрещён (`AllowTcpForwarding no`).

При совместном размещении **контейнерных стеков (Docker)** на одном хосте Ubuntu 24.04 или 26.04 LTS необходимо согласовать четыре границы между хостом и контейнерами без ослабления принципов CIS/NIST и наименьших привилегий:

1. **Loopback SSH-туннели для администрирования**: Приватные панели и шлюзы, привязанные строго к `127.0.0.1`, требуют клиентского проброса `ssh -L`.
2. **Bridge-сети контейнеров и `DOCKER-USER`**: Маршрутизация bridge-сетей Docker и периметровая изоляция контейнеров зависят от сохранения `net.ipv4.ip_forward = 1` после перезапусков `systemd-sysctl` и перезагрузок ОС.
3. **Владение портами `80`/`443` edge-прокси**: Контейнерный обратный прокси (например, Nginx, Traefik или Caddy в контейнере) занимает порты `80` и `443`, поэтому хостовый `nginx.service` должен оставаться отключённым, тогда как UFW разрешает входящий трафик на `80/tcp` и `443/tcp`.
4. **Защита от блокировки `sudo` в автоматизации**: Создание нового администратора или повторное применение харденинга обязаны проходить проверку `ensure_sudo_anti_lockout()` до отключения входа под `root` в Фазе 2.

---

## 2. Ключевые параметры `server.conf` и операционное обоснование

### 2.1 `SSH_ALLOW_TCP_FORWARDING="local"` (`lib/phase2_ssh.sh`)

- **Целевой файл**: `/etc/ssh/sshd_config.d/00-hardening.conf` (генерируется функцией `render_ssh_hardening_dropin()`).
- **Автономное значение по умолчанию**: `"no"` (`AllowTcpForwarding no`), полностью блокирующее любой проброс TCP-портов, включая `ssh -L`.
- **Требование совмещённых стеков**: Внешние стеки, привязывающие административные шлюзы исключительно к loopback-интерфейсу (`127.0.0.1`) через SSH-туннель, недоступны с рабочей станции без локального туннеля `ssh -L`.
- **Почему рекомендуется именно `"local"`**:
  - Разрешает только **инициированный клиентом локальный loopback-проброс (`ssh -L`)** с авторизованной машины администратора к сервисам на `127.0.0.1`.
  - Явно закрепляет в `/etc/ssh/sshd_config.d/00-hardening.conf` директивы `GatewayPorts no` и `PermitTunnel no` (совместно с `X11Forwarding no` и `AllowAgentForwarding no`), строго блокируя обратный проброс (`ssh -R`), прослушивание на внешних интерфейсах и L2/L3-туннелирование.
  - Проверяется как матрицей `sshd -T` в `lib/verify_network.sh` (`allowtcpforwarding local`, `gatewayports no`, `permittunnel no`), так и внешними живыми пробами в `.agents/scripts/verify-live-server.sh`.

### 2.2 `ENABLE_IP_FORWARDING="true"` (`lib/phase4_kernel.sh`)

- **Целевой файл**: `/etc/sysctl.d/99-zz-hardening.conf` (рендерится из `templates/sysctl/99-hardening.conf.template` и применяется через `sysctl --system`).
- **Требование Docker**: Bridge-сети Docker и изоляция контейнерного периметра в цепочке `DOCKER-USER` требуют значения `net.ipv4.ip_forward = 1` (включение `ENABLE_IP_FORWARDING="true"` также выставляет `rp_filter = 2`, предотвращая отбрасывание маршрутизируемых пакетов между интерфейсами и bridge-сетями).
- **Критическая особенность лексикографического порядка `/etc/sysctl.d/`**:
  - `lib/phase4_kernel.sh` намеренно записывает параметры в файл `/etc/sysctl.d/99-zz-hardening.conf` (чтобы гарантированно перекрывать системные значения по умолчанию вроде `/usr/lib/sysctl.d/99-protect-links.conf`).
  - Поскольку имя `99-zz-hardening.conf` сортируется лексикографически **после** сторонних drop-in файлов `/etc/sysctl.d/99-*.conf`, при значении `ENABLE_IP_FORWARDING="false"` файл `99-zz-hardening.conf` **перезапишет `net.ipv4.ip_forward` обратно в `0`** при каждом вызове `systemd-sysctl` или перезагрузке сервера, нарушив сетевую связность контейнеров.
  - По этой причине на любом сервере с Docker или совмещёнными контейнерами необходимо явно задавать `ENABLE_IP_FORWARDING="true"`.

### 2.3 `ENABLE_HOST_NGINX="false"` (`lib/phase5_nginx.sh` и `lib/phase3_perimeter.sh`)

- **Автономное значение по умолчанию**: `"true"`, при котором устанавливается, усиливается и запускается хостовый `nginx.service` на портах `80` и `443` (с встроенной в `lib/phase5_nginx.sh` защитой от конфликта портов через `get_external_tcp_port_owner()`, пропускающей занятые внешними службами порты).
- **Поведение при `ENABLE_HOST_NGINX="false"`**:
  - Функция `configure_nginx_reverse_proxy()` удаляет симлинки конфигов виртуальных хостов и вызывает `disable_host_nginx_service()` (`systemctl stop/disable/reset-failed nginx`), оставляя порты `80` и `443` полностью свободными для контейнерного edge-прокси (например, Nginx, Traefik или Caddy в контейнере).
  - Фаза 3 (`lib/phase3_perimeter.sh`) **по-прежнему открывает `80/tcp` и `443/tcp` в UFW**, обеспечивая приём внешнего HTTP/HTTPS-трафика контейнерным прокси.
  - При значении `FAIL2BAN_ENABLE_NGINX_JAILS="auto"` (по умолчанию) `resolve_fail2ban_nginx_enabled()` автоматически отключает джейлы `[nginx-http-auth]` и `[nginx-botsearch]` и не создаёт пустые заглушки `/var/log/nginx/{access,error}.log` (установите `"true"` только если логи контейнерного прокси монтируются в `/var/log/nginx/` на хосте).
  - При выполнении `lib/verify.sh` проверки хостового Nginx фиксируются со статусом `WARN` вместо `FAIL`, благодаря чему верификация завершается с `0` ошибок как до, так и после запуска контейнеров.

### 2.4 `ALLOW_PASSWORDLESS_SUDO`, `TARGET_ADMIN_USER` и `TARGET_ADMIN_PASSWORD_HASH` (`lib/phase1_iam.sh`)

- **Защита от блокировки (`ensure_sudo_anti_lockout()`)**:
  - В `lib/phase1_iam.sh` функция `run_phase1_iam()` вызывает `resolve_target_admin_user "/etc/passwd"`, при наличии применяет `TARGET_ADMIN_PASSWORD_HASH`, добавляет SSH-ключи и перед записью `/etc/sudoers.d/99-hardening-admin` выполняет `ensure_sudo_anti_lockout "${TARGET_ADMIN_USER}" "${ALLOW_PASSWORDLESS_SUDO:-false}"`.
  - Если `TARGET_ADMIN_USER` указывает на свежесозданную учётную запись (например, `secadmin` на новом `root`-only сервере) при пустом `TARGET_ADMIN_PASSWORD_HASH=""`, статус пароля в `passwd -S` оказывается заблокированным или пустым (`L`, `LK` или `NP`).
  - При `ALLOW_PASSWORDLESS_SUDO="false"` функция `ensure_sudo_anti_lockout()` **намеренно прерывает развёртывание** с ошибкой `log_fatal`, так как Фаза 2 устанавливает `PermitRootLogin no` и администратор остался бы одновременно без SSH-доступа под `root` и без пароля для `sudo`.
- **Два корректных варианта для автоматических перезапусков и интеграции со стеками**:
  1. **Только SSH-ключ и беспарольный `sudo` (`ALLOW_PASSWORDLESS_SUDO="true"`)**: Укажите `TARGET_ADMIN_SSH_PUBKEY` или `TARGET_ADMIN_SSH_PUBKEY_FILE` (вход по паролю по SSH остаётся строго отключённым через `PasswordAuthentication no`) и задайте `ALLOW_PASSWORDLESS_SUDO="true"`. Подходит для неинтерактивных CD-пайплайнов и автоматизации стеков, требующих `sudo -n`.
  2. **Интерактивный `sudo` с паролем (`ALLOW_PASSWORDLESS_SUDO="false"`)**:
     - На новом `root`-only сервере задайте в `TARGET_ADMIN_PASSWORD_HASH` хэш SHA-512/yescrypt в одинарных кавычках (генерация через `openssl passwd -6`, например `'$6$...'` или `'$y$...'`), либо
     - Используйте существующего непривилегированного пользователя `INITIAL_USER` с правами `sudo` (например, `ubuntu`), у которого уже настроен пароль — `resolve_target_admin_user()` автоматически сохранит эту учётную запись.

---

## 3. Готовые профили `server.conf` для совмещённого хостинга

Скопируйте `config/server.conf.example` в `config/server.conf` (`chmod 600 config/server.conf`) и адаптируйте параметры под ваш сервер.

### 3.1 Новый `root`-only сервер с запросом пароля `sudo`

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
SSH_ALLOW_TCP_FORWARDING="local"
TARGET_HOSTNAME="stack01.example.com"
TARGET_TIMEZONE="UTC"

ENABLE_HOST_NGINX="false"
ENABLE_IP_FORWARDING="true"
FAIL2BAN_ENABLE_NGINX_JAILS="auto"
PROTECT_UFW_APT_PIN="true"
```

### 3.2 Автоматизированный CD и перезапуски стеков (`ALLOW_PASSWORDLESS_SUDO="true"`)

Подходит как для новых `root`-only серверов (`INITIAL_USER="root"`, `INITIAL_PRIVILEGE_ESCALATION="none"`), так и для облачных образов с существующим sudo-пользователем (`INITIAL_USER="ubuntu"`, `INITIAL_PRIVILEGE_ESCALATION="sudo_nopasswd"`):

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
SSH_ALLOW_TCP_FORWARDING="local"
TARGET_HOSTNAME="stack01.example.com"
TARGET_TIMEZONE="UTC"

ENABLE_HOST_NGINX="false"
ENABLE_IP_FORWARDING="true"
FAIL2BAN_ENABLE_NGINX_JAILS="auto"
PROTECT_UFW_APT_PIN="true"
```

> [!NOTE]
> `StrictHostKeyChecking=yes` — рекомендуемое значение по умолчанию для продакшена, соответствующее `config/server.conf.example`. При первичном добавлении нового хоста оператор при желании может временно скорректировать этот параметр.

> [!TIP]
> Редактировать `server.conf` между первичным развёртыванием и повторными запусками CD **не требуется**: `deploy.sh` (`detect_connection_profile()`) автоматически определяет повторный запуск на `TARGET_SSH_PORT` по ключу и подбирает `TARGET_ADMIN_USER` / `INITIAL_USER`.

---

## 4. Live-проверка и тестирование на VMware (`--profile`)

1. **Последовательная матрица VMware (`--profile colocated-containers`; `--colocated` устарел)**:
   Скрипт `.agents/scripts/run-vmware-matrix.sh --profile colocated-containers` (флаг `--colocated` сохранён как устаревший псевдоним с предупреждением) автоматически подставляет в сгенерированный конфиг:
   - `ENABLE_HOST_NGINX=false`
   - `SSH_ALLOW_TCP_FORWARDING=local`
   - `ENABLE_IP_FORWARDING=true`

   Прогон на чистых клонах Ubuntu 24.04 и 26.04 LTS с проверкой после перезагрузки и внешними живыми пробами:
   ```bash
   .agents/scripts/run-vmware-matrix.sh --snapshot-revert --profile colocated-containers --verify-reboot --verify-live
   ```

2. **Недеструктивная live-проверка с рабочей станции**:
   ```bash
   make verify-live CD_CONFIG=config/server.conf
   ```
   Скрипт `.agents/scripts/verify-live-server.sh` проверяет:
   - Закрытие устаревшего порта `22` и наличие баннера `SSH-` на `TARGET_SSH_PORT`.
   - Отклонение входа под `root` и успешный вход по ключу под итоговым администратором.
   - При `SSH_ALLOW_TCP_FORWARDING="local"` — успешность локального проброса `ssh -L` и отклонение обратного проброса `ssh -R`.
   - Выполнение `./deploy.sh --config config/server.conf --verify` с `0` ошибок (`nginx.service` отключён согласно конфигурации, `ip_forward = 1`, `GatewayPorts no`, `PermitTunnel no`, правила UFW `80/tcp` и `443/tcp` активны).
