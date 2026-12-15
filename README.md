# Server Guard v0.8.0 (beta)

Оперативная диагностика и точечное смягчение HTTP-флуда на Linux. Самостоятельная реализация, вдохновлённая подходами Nginx Ultimate Bad Bot Blocker, Fail2Ban и CrowdSec. Не является WAF, защитой канала от объёмных DDoS или заменой CDN.

## Быстрый запуск

```bash
# Отчёт, план, интерактивное подтверждение [y/N]. Enter = нет.
curl -fsSL https://raw.githubusercontent.com/lyfreedomitsme/server-guard/main/server_guard.sh | bash
# Только анализ и план, без изменений:
curl -fsSL https://raw.githubusercontent.com/lyfreedomitsme/server-guard/main/server_guard.sh | bash -s -- --dry-run
```

Для контролируемого применения от root скачайте и проверьте скрипт из доверенного коммита, а не запускайте непроверенную сетевую выдачу. В репозитории есть SHA256SUMS; контрольная сумма проверяет совпадение файла, а не подпись автора.

```bash
bash server_guard.sh --domain example.com
bash server_guard.sh --dry-run --domain example.com
bash server_guard.sh --domain example.com --policy rate --rate 5
bash server_guard.sh --domain example.com --policy block
bash server_guard.sh --domain example.com --verify-search --cloudflare-check
bash server_guard.sh --rollback example.com
```

Linux, Bash 4.2+, Python 2.7 или 3, GNU timeout, curl. Для автоматического применения — systemd и Nginx с -T либо Apache 2.4 с mod_rewrite. Пакеты не устанавливаются автоматически.

## Анализ и выбор защиты

До 12 свежих доменных access-логов, до 4 МиБ и 10000 последних строк каждого, окно 5 минут. Слои прокси/backend не суммируются. Поддерживаются combined logs, известные расположения VestaCP, HestiaCP, ISPmanager, FastPanel, aaPanel и обычные расположения Nginx/Apache. Для нестандартных логов явно задайте:

```bash
bash server_guard.sh --domain example.com --log /absolute/path/access.log --dry-run
```

В отчёте — коды HTTP, методы, горячие IP из логов, CPU, число динамических запросов, точные браузерные профили и известные краулеры. IP из лога не считается автоматически источником атаки. Эвристика профиля: минимум 120 запросов, минимум 60 IP, не менее 50% уникальных IP относительно запросов, минимум 90% динамических GET/HEAD к PHP, пик 60/мин и минимум 10% выборки. Для известных краулеров: минимум 120 запросов, 50% динамических, пик 60/мин, минимум 10% выборки. Уже отклонённые 403/429/444 не используются как основание для новых правил. Не все типы HTTP-флуда распознаются; эвристики не являются доказательством атаки.

### Адаптивный Rate Limiting (Nginx)

По умолчанию Nginx использует общую корзину запросов для выбранных браузерных сигнатур на PHP и выбранных краулеров. Это работает при ротации IP. Не совпавшие запросы имеют пустой ключ и не учитываются в этой корзине. Лимит оценивается по наблюдаемому пику (около 20% суммарного пика, минимум 2, максимум 20 запросов/с), `burst=2*rate`, `nodelay`, превышение — 429. Это эвристический лимит, а не гарантированная пропускная способность сервера. Явный `--rate 1..100` переопределяет расчёт. Не создаёт очередь с искусственными задержками.

`--policy block` возвращает 403 для совпавших запросов. При rate-режиме существующие директивы limit_req требуют ручной проверки: автоматическая конфигурация не заменяет их наследование. Это ограничение консервативно и может препятствовать одновременной установке rate-правил на нескольких сайтах.

`--allow IP/CIDR` (повторяемый) задаёт исключения на основе Nginx remote_addr, а не HTTP-заголовков. При обнаружении конфигурации real_ip скрипт отказывается от автоматического IP-allowlist: сначала требуется проверка доверенной цепочки. Исключения не вычитаются из оценки покрытия выборки.

### Googlebot, YandexBot и Cloudflare

`--verify-search` делает до 12 уникальных проверок адресов из логов за запуск: PTR с проверкой доменного суффикса googlebot.com или yandex.ru/net/com, затем прямой DNS и совпадение адреса. Результат диагностический; это не автоматический whitelist и не автоматический бан при отказе DNS. Googlebot/Yandex/Bingbot/DuckDuckBot по заявленному UA исключены из правил известных нежелательных краулеров; имитация этих UA остаётся возможным обходом. Проверка не доказывает, что в логах записан исходный адрес за CDN.

`--cloudflare-check` получает официальные списки IP Cloudflare по HTTPS и сравнивает точные записи с объявленными set_real_ip_from; показывает отсутствующие/лишние записи и предупреждает о чрезмерном доверии. Не меняет real_ip_header, set_real_ip_from, firewall или конфигурацию Cloudflare; не доверяет CF-Connecting-IP/X-Forwarded-For самостоятельно. Это сравнение объявленных записей, а не проверка всей эффективной цепочки доверия. UA/PHP-защита работает и за CDN на запросах, достигших origin.

## Интеграция веб-серверов

Автовыбор предпочитает Nginx, если работают и Nginx, и Apache. Можно выбрать `--backend nginx` / `--backend apache`.

| Стек | Применение |
|---|---|
| VestaCP / HestiaCP + Nginx | Автоматическое при распознанном уникальном серверном include |
| ISPmanager / FastPanel / aaPanel + Nginx | Автоматическое при выделенном SITE/*.conf или явном --include; иначе отчёт |
| Nginx без панели | Те же условия, поддерживаются несколько HTTP server-блоков в одном файле |
| Apache 2.4 без Nginx | Отдельный адаптер mod_rewrite, только 403 (без rate или IP-allowlist), выделенный IncludeOptional внутри vhost |

Пример Nginx: в нужном server-блоке уже имеется `include /etc/nginx/site.d/example.com/*.conf;`. Пример Apache: в нужном VirtualHost имеется `IncludeOptional /etc/apache2/site.d/example.com/*.conf`. При необходимости точный путь задаётся явно:

```bash
bash server_guard.sh --domain example.com --include '/etc/nginx/site.d/example.com/*.conf'
bash server_guard.sh --backend apache --policy block --domain example.com --include '/etc/apache2/site.d/example.com/*.conf'
```

Скрипт не редактирует шаблоны панелей, существующие vhost-файлы, .htaccess и чужие правила. Проверяет серверный контекст, отдельность домена, пересечение include, root-владельцев каталогов и отсутствие небезопасных симлинков. Если точку подключения нельзя подтвердить или права каталога небезопасны, применение отменяется. Не ослабляйте права ради скрипта. В таких установках требуется подготовить отдельный include вручную. Полноценная автоматическая интеграция со всеми версиями панелей пока не заявлена. Проверки origin ограничены IPv4 HTTP/HTTPS; иные listen/прокси-схемы могут потребовать ручной проверки.

Apache использует mod_rewrite, а не mod_ratelimit (последний ограничивает пропускную способность ответа, не частоту запросов). Apache должен быть единственным фронтендом, Nginx не должен быть активным. Проверка Apache требует доступного DUMP_INCLUDES и активной systemd-службы apache2/httpd.

## Безопасность транзакции

Перед изменениями показывает домен, полное содержимое новых правил, точные пути, нагрузку и оценку совпавших запросов. Покрытие выборки не равно проценту отклонённых запросов при rate limiting и не равно снижению CPU. После применения сравнивает короткие замеры CPU и HTTP-ответы.

Enter, n, неизвестный ответ, EOF, Ctrl+C на подтверждении и отсутствие управляющего терминала означают отказ. `--dry-run` никогда не применяет правила. Только явное `--apply --yes` разрешает автоматизацию без вопроса. Перед применением и после исходных проб сверяет конфигурацию, создаёт собственные файлы, выполняет проверку Nginx/Apache, проверяет их загрузку, делает reload (не restart). При жёсткой блокировке проверяет 403, при rate-режиме не устраивает искусственный флуд на клиентском сервере. Проверяет обычный запрос, откатывает изменения при регрессии рабочего ответа. При неработавшем исходном сайте улучшение не гарантируется. Если нет подтверждения здоровья сайта, выводится предупреждение.

Root-only журнал в /var/lib/server-guard хранит собственные файлы и срок действия. Откат не удаляет изменённые сторонним администратором правила. При ошибке восстановления журнал сохраняется; может потребоваться ручная проверка. Блокировка защищает от параллельных запусков Guard, но не от параллельной правки панелью. Избегайте одновременной правки конфигураций.

Не меняет firewall, SSH, SWAP, DNS, базы данных. Не отправляет логи наружу. Не перезапускает службы. Не является гарантией отсутствия ложных срабатываний.

## Временная защита и мониторинг

Без `--ttl` правила сохраняются до явного отката. Срок задаётся в секундах, 1..604800. Перед применением временных правил по умолчанию проверяется активность server-guard-expire.timer и совпадение версии установленного worker. Не устанавливается ничего без явного действия администратора.

Один раз установите проверенную локальную копию скрипта и unit-файлы из contrib/:

```bash
# Из каталога клонированного репозитория, после проверки исходников:
sha256sum -c SHA256SUMS
install -d -m 0755 /usr/local/lib/server-guard
install -m 0755 server_guard.sh /usr/local/lib/server-guard/server_guard.sh
install -m 0644 contrib/server-guard-expire.service /etc/systemd/system/
install -m 0644 contrib/server-guard-expire.timer /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now server-guard-expire.timer
systemctl list-timers server-guard-expire.timer
```

```bash
# Защита на час, после подтверждения:
bash server_guard.sh --domain example.com --ttl 3600
# Проверить истёкшие правила вручную:
bash server_guard.sh --expire-only
# Наблюдение в терминале каждые 60 секунд (без новой блокировки):
bash server_guard.sh --monitor --interval 60
# Наблюдение + снятие истёкших правил:
bash server_guard.sh --monitor --interval 60 --expire
# Альтернатива timer: явная ответственность за внешний cleanup:
bash server_guard.sh --domain example.com --ttl 3600 --external-expiry
```

Timer проверяет срок примерно каждую минуту; истечение означает успешное удаление и reload, а не гарантированное отключение при недоступном worker/веб-сервере. При ошибке очистка будет повторяться. При --external-expiry необходимо действительно запустить внешний worker или --monitor --expire. Не выключайте timer, пока имеются временные правила. При обновлении скрипта обновите и его установленную локальную копию. Мониторинг не устанавливает новые правила без отдельного подтверждения.

Опционально, после установки проверенной локальной копии скрипта, можно включить постоянное read-only наблюдение:

```bash
install -m 0644 contrib/server-guard-monitor.service /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now server-guard-monitor.service
journalctl -u server-guard-monitor.service -f
# Остановить мониторинг (не снимает действующие правила):
systemctl disable --now server-guard-monitor.service
```

Мониторинг пишет в системный журнал; timer очистки управляется отдельно.

## Проверки и тестирование

```bash
bash -n server_guard.sh
bash server_guard.sh --version
sudo python3 test_guard.py
python test_guard_legacy.py
```

GitHub Actions: Ubuntu 22.04/24.04, Debian 13, CentOS Stream 9 и smoke-test CentOS 7 (Bash 4.2/Python 2.7). Изолированные тесты Nginx/Apache используют свободный локальный высокий порт и временную конфигурацию. Реальные VPS с панелями, SSL и прокси требуют отдельного тестирования. См. TEST_RESULTS.txt и актуальный статус Actions. v0.8.0 — расширенная beta, не стабильная v1.0.

## Источники идей и документация

- https://github.com/mitchellkrogza/nginx-ultimate-bad-bot-blocker
- https://github.com/mitchellkrogza/apache-ultimate-bad-bot-blocker
- https://github.com/crowdsecurity/cs-nginx-bouncer
- https://github.com/fail2ban/fail2ban
- https://nginx.org/en/docs/http/ngx_http_limit_req_module.html
- https://developers.google.com/search/docs/crawling-indexing/verifying-googlebot
- https://yandex.com/support/webmaster/en/robot-workings/check-yandex-robots
- https://developers.cloudflare.com/support/troubleshooting/restoring-visitor-ips/restoring-original-visitor-ips/
- https://httpd.apache.org/docs/2.4/mod/mod_rewrite.html

Сторонние исходники и списки не копировались. MIT (см. LICENSE).
