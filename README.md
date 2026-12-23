# Server Guard 0.20.0 — анализ HTTP-нагрузки и лимиты Nginx по источникам

**[Первый запуск на сервере](DEPLOY.md)** · [План доработок](ROADMAP.md) · [Результаты испытаний](TEST_RESULTS.txt)

## Мастер Nginx в меню 4

Запустите проверенную копию через `bash server_guard.sh --scan-seconds 90` из SSH с терминалом. Для одного сайта добавьте `--domain example.com`. В главном меню нажмите **4**. Вывод предназначен для администратора и содержит локальные имена и пути.

1. Мастер показывает загрузку CPU, долю системного времени, количество новых задач Linux в секунду (процессы и потоки), активность PHP и Apache, а также сайты по количеству запросов. Метрики CPU относятся ко всей системе. Рейтинг сайтов отражает HTTP-запросы.
2. Выберите сайт и проверьте пути. При неполной минуте выбранного сайта, ошибках формата, backend-журнале или доле одного IP от 90% мастер останавливается. При общем IP сравните журналы обратного прокси и origin. Подтверждайте реальные IP только после проверки. Неполный обзор остальных сайтов не мешает отдельному анализу выбранного домена.
3. Guard повторно проверяет конкретный домен детектором HTTP-флуда. Если профиль найден, выберите **1** для наблюдения или **2** для ограничения с ответом 429. При необходимости уточните маршрут и лимит. Отсутствие кандидата означает, что основания для правила не подтверждены.
4. Проверьте план и подтвердите применение. Требуются root, поддерживаемая конфигурация Nginx и успешные проверки. Оба режима меняют конфигурацию и выполняют reload. Наблюдение не отклоняет запросы, автоматического перехода к блокировке нет. Без TTL профиль сохраняется до снятия.
5. Для точных маршрутов с исходным замером через 7 минут откройте меню **2 → 7**. Для снятия профиля выберите **3 → 2** в главном меню. Перед сменой режима снимите прежний профиль и повторите анализ.

Мастер не меняет PHP, SQL, настройки передачи IP или приложения. Для обезличенной диагностики используйте `--doctor`.

## Диагностика одной командой

В 0.19.0 появился `--doctor`. Его можно запустить по SSH без установки агента. Команда ниже получает файл из фиксированного коммита, проверяет SHA-256 и запускает диагностику из временного файла. Перед запуском с привилегиями проверьте [исходный код](https://github.com/lyfreedomitsme/server-guard/blob/cf15fa56dbe7cc348aae2440db4b4b4726762c01/server_guard.sh) и хеш по доверенному каналу.

```bash
( f=$(mktemp) && trap 'rm -f -- "$f"' EXIT && curl -q -fsSL --proto '=https' --max-time 60 https://raw.githubusercontent.com/lyfreedomitsme/server-guard/cf15fa56dbe7cc348aae2440db4b4b4726762c01/server_guard.sh -o "$f" && printf '%s  %s\n' bd8113171e7140344158998baabffc9c783e559fcc37e96f2b6deabc64c70afc "$f" | sha256sum -c - >&2 && bash "$f" --doctor )
```

Сам режим диагностики не создаёт профили и не перезагружает службы. Можно начать без root. Часть журналов и процессов может быть недоступна. Перед отправкой посмотрите отчёт. В режиме `SHARE` домены и пути заменены стабильными идентификаторами, IP, аргументы процессов, User-Agent и параметры URL не печатаются. Идентификаторы можно сопоставить с известными именами. Отчёт содержит PID, версии и сведения о нагрузке. Режим **`--local` показывает имена сайтов, пути и названия процессов только для оператора**. Не публикуйте его вывод.

Примеры для [проверенной локальной копии](DEPLOY.md) в текущем каталоге.

```bash
bash server_guard.sh --doctor
bash server_guard.sh --doctor --local
bash server_guard.sh --doctor --domain example.com --log /var/log/nginx/example.com.access.log
```

| Строка | Как читать |
|---|---|
| SYSTEM | Средняя нагрузка за 1, 5 и 15 минут, доступные CPU, занятость, ожидание диска и steal, RAM, swap, ввод и вывод из /proc/vmstat |
| TOP и SERVICE | TOP сопоставляет первый и последний снимки /proc. SERVICE учитывает также промежуточные снимки примерно каждые 250 мс. 100% CPU соответствуют одному ядру. RSS может учитывать общие страницы несколько раз. Службы сгруппированы по имени процесса. MySQL включает MariaDB |
| CHECK | Предварительная проверка утилит, версии Nginx, systemd и таймера. Поиск признаков limit_req и real_ip охватывает nginx.conf и до 63 файлов /etc/nginx/conf.d/*.conf размером до 256 КиБ. Для конкретного плана используйте --dry-run |
| SITE и PATH | Сайт и до пяти путей за последние 60 полных секунд. Сначала по сумме времени запросов при наличии замеров, далее по количеству. shared_log=True означает общий журнал без привязки к домену |
| DELTA | Текущие показатели минус исходные. Разница CPU дана в процентных пунктах. Учитывайте изменения входящего потока и других служб |

В контейнере системные метрики могут описывать весь хост. Учитываются до 4 096 процессов. Счётчик new_seen показывает впервые замеченные процессы службы. Короткие процессы могут целиком пройти между снимками, а часть CPU перед выходом может потеряться. PHP и PHP-FPM учитываются отдельно. HTTP-анализ ограничен 40 свежими доменными журналами, 120 000 строк и 24 МиБ на файл. По умолчанию бюджет на журналы 10 секунд, изменить его можно через `--scan-seconds 5..120`. Если обнаружены только общие журналы, проверьте привязку вручную. `tail_limited` означает, что прочитан хвост. `boundaries` проверяет наличие меток в начале окна или раньше и в последние пять секунд. Внутренние пропуски возможны. Код 4 означает неполный анализ HTTP, включая ошибки чтения, нераспознанные строки, отсутствие журналов, превышение лимита файлов или времени.

### Короткий отчёт при повторных пиках

На сервере за обратным прокси замените адрес из примера на адрес доверенного прокси. При прямых подключениях уберите параметр `--proxy-ip`. Повторите замер при обычной нагрузке. Для поиска конкретного пути в полном отчёте уберите `--brief`.

```bash
bash server_guard.sh --doctor --brief --sample-seconds 5 --proxy-ip 192.0.2.15 --db-status
```

- `--sample-seconds` задаёт длительность наблюдения за процессами от 1 до 10 секунд, по умолчанию 3. Окно журналов остаётся равным минуте.
- `COVERAGE` показывает, сколько журналов выбрано, распознано и пропущено. Даже при 100% распознанных журналов смотрите `windows_with_edges` для оценки покрытия минуты. На FastPanel Guard предпочитает прямой файл журнала его символической ссылке. При ошибке `symlink_refused` укажите через `--log` прямой путь из access_log.
- `LOG_TOTAL` суммирует доступные данные по всем проверенным журналам. `--brief` выводит до десяти самых посещаемых сайтов и группирует ошибки в `LOG_ERRORS`. Флаг несовместим с `--json`.
- `proxy_hits` считает совпадения первого адреса в журнале с заданным IP. Если таких запросов много, проверьте передачу реального IP до любых блокировок. `logged_ips` учитывает до 8192 адресов на сайт. При достижении предела и появлении новых адресов `ips_capped=True`. `peak_rps` показывает максимум за одну секунду.
- `wp_like` считает пути с началом /wp-, /wp_ или /xmlrpc.php. `wp_denied` считает среди них ответы 403, 429 и 444. По коду ответа нельзя установить, какое правило сработало.
- `RAID` показывает признаки деградации и фоновых операций из /proc/mdstat. По желанию `--db-status` дважды запрашивает SHOW GLOBAL STATUS через локальный Unix-сокет MariaDB или MySQL. `Questions_s` показывает прирост Questions за секунду в период замера. При `status=unavailable` диагностика продолжается. Пароль передавать не нужно.

### Замеры времени и сравнение

Стандартный combined позволяет считать запросы и статусы. Для измерения задержек поддерживается дополнительный суффикс формата Nginx `rt=$request_time urt=$upstream_response_time` после закрывающей кавычки User-Agent. Поле urt необязательно. Используются одиночные числовые значения в секундах. Сумма времени параллельных запросов может превышать длительность окна. Она не измеряет CPU конкретного сайта. Поля `rt_samples` и `urt_samples` показывают число измерений. При их отсутствии p95 не вычисляется. Guard не меняет формат журналов.

Сохраните исходный замер в приватный файл. Пример для Bash.

```bash
BASE=$(mktemp) && bash server_guard.sh --doctor --json > "$BASE"
```

После изменения нагрузки или установки правила подождите хотя бы одну полную минуту, чтобы сравнить непересекающиеся окна. В той же сессии с теми же параметрами сайта выполните следующую команду.

```bash
bash server_guard.sh --doctor --compare "$BASE"
```

Сравнение требует предыдущий файл JSON формата `server-guard-doctor/1` до 1 МиБ с той же загрузки Linux. Системные показатели можно сравнивать раньше. Для HTTP нужны одинаковые идентификаторы сайтов, интервал от 60 секунд, обе границы окон и отсутствие нераспознанных записей. Само сравнение не устанавливает правила. После проверки удалите временный снимок.

## Запуск меню и план защиты

Из каталога проверенной копии выполните `bash server_guard.sh --dry-run --backend nginx --domain example.com`, заменив домен. Для меню запустите `bash server_guard.sh`. Наблюдение с `--apply --observe` меняет конфигурацию Nginx и выполняет reload. Для периодических отчётов без установки правил используйте `--monitor --interval 60`.

Выберите режим после просмотра плана. Обновление скрипта не меняет ранее установленные правила. Чтобы сменить режим, снимите старый профиль через `--rollback DOMAIN`, затем проверьте новый план. Перед запуском с правами root проверьте исходники и контрольную сумму по доверенному каналу, см. [SECURITY.md](SECURITY.md).

## Какой лимит применяется

Для новых **поведенческих** профилей на точном публичном PHP-маршруте действуют следующие правила. Обрабатываются GET и HEAD с учётом исключений. Сигнатуры браузеров, краулеров, явный прокси-режим и Apache сохраняют свои правила.

| Режим | Кто делит лимит | Ограничения |
|---|---|---|
| По умолчанию, один адрес даёт ≥90% запросов | Только этот IP на выбранном пути | У клиентов за одним NAT или прокси общий IP |
| По умолчанию, несколько источников | Каждый адрес получает отдельный лимит | Если каждый источник укладывается в лимит, общий поток может пройти целиком |
| `--shared-sources` | Только показанная в плане группа повторяющихся адресов на этом пути | Список фиксируется на момент анализа. Новый адрес в него автоматически не попадёт |
| `--shared-route` | Все совпавшие посетители данного пути | Даже редкий запрос с другого IP может получить 429 |

Для `--shared-sources` в группу должны войти от 2 до 128 адресов. Каждый адрес должен отправить по этому пути не менее 30 подходящих запросов в каждом из как минимум трёх разных пятисекундных интервалов. Для активного ограничения нужна также активность адреса минимум в двух завершённых минутах UTC. В группе могут оказаться клиенты за общим NAT. Распределённый трафик с меньшей частотой на адрес может целиком остаться вне группы. Это критерий для ручного просмотра. Повторные запросы могут принадлежать обычным посетителям. Проверьте соответствие адресов из журнала переменной Nginx `$remote_addr`. Адреса показываются в терминале и записываются в служебные файлы с режимом 0600. Не публикуйте эти данные.

Оба общих режима требуют явных `--domain`, `--rate` и `--dry-run` или `--apply`. Активное ограничение потребует ввести домен и подтвердить установку. Для поведенческих профилей `--yes` недоступен. При неподходящем профиле скрипт откажет без перехода к более широкому правилу.

### Если у сайта несколько нагруженных путей

При нескольких поведенческих кандидатах в меню выберите номер пути. В CLI укажите `--domain` и `--route`. Без выбора Guard вернёт код 3. Сравните время обработки в журналах приложения и PHP-FPM. Самый популярный путь может требовать минимум CPU.

```bash
bash server_guard.sh --dry-run --domain example.test --route /index.php
```

Указывать можно только точный путь из текущего списка `BEHAVIOR` без строки запроса. Для установки повторите `--route` вместе с другими параметрами. Если путь исчез из списка доступных кандидатов, Guard остановится.

### Пример проверки группы

Замените домен и тестовое значение 5 запросов/с на параметры своего сайта. Начните с плана.

```bash
bash server_guard.sh --dry-run --domain example.test --shared-sources --rate 5
```

Наблюдение меняет конфигурацию Nginx и включает `limit_req_dry_run`. Проверьте журнал Nginx и влияние на обычных клиентов.

```bash
bash server_guard.sh --apply --observe --domain example.test --shared-sources --rate 5
```

После наблюдения снимите профиль. При повторном запуске список адресов вычисляется заново.

```bash
bash server_guard.sh --rollback example.test
```

Только после проверки нового списка подтвердите ограничение. Для снятия используйте ту же команду отката.

```bash
bash server_guard.sh --apply --domain example.test --shared-sources --rate 5
```

## Глубина анализа

Общий отчёт и поиск сигнатур читают до 10 000 строк и 4 МиБ на файл. Для поведенческого анализа и сравнения до/после скрипт читает журнал с конца блоками по 256 КиБ и считает статистику по мере чтения. Предел на файл составляет 640 000 строк или 96 МиБ в зависимости от того, что наступит раньше. При 1 700 запросах/с пять полных минут и ещё 59 секунд текущей минуты занимают 610 300 строк. Длинные записи могут исчерпать предел в байтах раньше.

Для обычного профиля учитываются пять завершённых минут UTC. Нужны данные как минимум за две из них. В `ROUTE_SAMPLE` видны число строк, объём чтения, разница между крайними метками времени и число минут с данными. Даже при пяти минутах с данными возможны пропуски в журнале. Переполнение счётчиков (4 096 путей или 65 536 ключей для кодов ответа и интервалов по адресам) или выход за бюджет времени прерывает анализ и запрещает установку. По умолчанию бюджет составляет 20 секунд на проверку текущих журналов.

### Раннее предупреждение

Сигнал `RAPID` появляется, если за последние 15 полных секунд один путь набрал минимум 500 подходящих запросов в каждом из трёх последовательных пятисекундных интервалов и трафик отмечен хотя бы в 12 секундах. Когда данных для обычного профиля ещё мало, ранний профиль допускает просмотр плана и наблюдение с подтверждением. Активный лимит и `--shared-route` для него недоступны. После накопления данных снимите наблюдение и заново проверьте план. Пятиминутного замера до установки у раннего профиля нет.

### Нагрузка системы

`LOAD_1M` соответствует первому значению load average в `uptime`. `CPU_CAPACITY` учитывает доступные процессу CPU и видимые квоты cgroup. `LOAD_PER_CPU` показывает их отношение. В контейнере load average может отражать весь хост. Высокое значение бывает связано с другими службами или ожиданием ввода-вывода. Оно служит подсказкой для диагностики и само по себе не включает защиту.

## Коды завершения для CLI

Для явного `--apply` код 0 означает завершённое применение. Для `--dry-run` без выбора пути и общего режима код 0 допускает отсутствие кандидатов. Установка правил требует отдельного запуска.

| Код | Значение |
|---|---|
| 1 | Ошибка выполнения или несовместимый профиль |
| 2 | Ошибка аргументов |
| 3 | Нет однозначного кандидата для применения, выбора пути или запрошенного общего режима |
| 4 | Неполный анализ |
| 5 | Проверка возможности безопасного применения не пройдена, в том числе при просмотре плана |
| 6 | Отмена, отсутствие подтверждения или устаревший план |

Проверки описаны в [TEST_RESULTS.txt](TEST_RESULTS.txt). Для локального повтора используйте `python3 test_guard.py`, `python3 benchmark_guard.py` и `python3 benchmark_nginx.py`. Для проверки пяти минут при 1 700 запросах/с запустите `python3 benchmark_guard.py --busy-log`. Этот тест записывает только синтетический журнал во временный каталог, потребуется около 60 МиБ на диске. Полная интеграционная проверка требует root в изолированном тестовом окружении с Nginx и Apache. На рабочих серверах тесты не запускайте.

---

## Предыдущие версии

Ниже приведены исторические описания. Пункты меню и условия применения могли измениться. Для актуального порядка действий используйте [инструкцию для 0.20.0](DEPLOY.md). Примеры ниже предполагают запуск из каталога с проверенной локальной копией скрипта.

# Server Guard 0.16.0 — hardened transactions and extended benchmark

Includes the 0.15 safety milestone and 0.16 test milestone in one release: signals during atomic apply writes are deferred, then trigger cleanup rather than silently ignored; partial write and failed rollback reload tests; strict conventional nginx ExecReload validation (custom service actions refused); ambiguous relative wildcard includes refused. The localhost benchmark now also checks 20 benign same-endpoint requests from another source alongside the flood, for a narrow peer policy. A shared route policy cannot distinguish legitimate requests with the same signature, route or source; choose observation and review. See RELEASE_GATES.md for stable v1.0 requirements. No real panel installations or competitor benchmark are claimed. No external traffic or service changes on production systems.

# Server Guard 0.14.0 — verified runtime and additional panel adapters

High-volume single logged source can produce a narrower exact-source + PHP-route rate policy (not a firewall ban); the address may be NAT/proxy and must match nginx remote_addr. Unknown or distributed sources use an exact shared route bucket. Sensitive query names and encoded query strings are excluded from new behavioral rules. The Nginx preflight verifies systemd master PID, executable identity and no unsupported custom -c/-p/-g parameters, and finds a unique root-owned direct HTTP wildcard in the main configuration. Known roots: /etc/nginx/conf.d and /www/server/panel/vhost/nginx. Known dedicated Hestia/Vesta/aaPanel site layouts can now use host-scoped policies, without writing into panel-owned site files; mixed aliases, unknown layout, nonweb listeners, preexisting conflicting limits, custom service or root layout are refused. aaPanel support is conditional on a matching systemd nginx service and the recognized configuration; actual panel installations have not been tested. Official aaPanel configuration location: https://www.aapanel.com/docs/faq/Service_Manage_Commands.html . Native Nginx limits: https://nginx.org/en/docs/http/ngx_http_limit_req_module.html . All production changes remain explicit and reversible. This is not a WAF or volumetric DDoS mitigation.

# Server Guard 0.13.0 — route measurement and isolated load verification

Advanced menu 7 reads a managed route profile's saved pre-change sample and compares with a separate five-minute sample after application. It reports codes and boundary coverage; never assumes HTTP 429 proves a bot was blocked or that lower requests prove lower CPU. It does not adjust rate limits automatically. The new `benchmark_nginx.py` starts a private Nginx and synthetic backend on loopback high ports, issues a bounded workload, verifies normal/admin paths and reports accepted/rejected traffic, p95 client latency and Nginx child CPU. It never uses the production configuration. The workload is not a real-world DDoS benchmark; no universal suppression or latency claim.

# Server Guard 0.12.0 — behavioral detection and measured rollout

No installed agent, package changes, SSH or firewall changes. The main 1/2/3/0 menu is unchanged. The additional detector considers complete five-minute UTC buckets and exact public PHP GET/HEAD routes, volume, concentration, client diversity, 5xx/499, and earlier sampled traffic. Source IP and UA are evidence only, not attribution. When a narrow legacy signature is available it takes precedence. Otherwise a single route-wide cap can be proposed, with separate observation/enforcement selection and explicit confirmation. No auto-approval for broad route policies; an explicit rate is required for enforcement. A route-wide cap also affects legitimate users of that route. Earlier sampled p90 is a heuristic, not verified normal capacity. No background adaptation or permanent agent.

`python3 benchmark_guard.py` runs deterministic synthetic log fixtures offline. It measures analysis time and process high-water RSS, not server-wide CPU savings or competitor performance. The regression suite also checks real isolated Nginx behavior. Real hosting-panel integration, legitimate traffic replay, mixed attack cases, and comparative load tests remain release gates for v1.0. No production service is touched in CI.

# Server Guard 0.11.1 — главное меню

Одна команда, без установки агента и пакетов:

```bash
bash server_guard.sh
```

Сначала показывается меню, без сканирования:
1. Анализ HTTP-флуда и установка предложенной защиты после Y/N.
2. Продвинутые настройки: расширенный отчет, система, SSH-аудит (только чтение), защита известного прокси, наблюдение, историческая диагностика.
3. Очистка всех или одного управляемого профиля после подтверждения. Снятие не требует анализа логов. При ошибке операция останавливается и сообщает, сколько профилей снято. Чужие правила не удаляются.
0. Выход.

Профили защиты создают только небольшие конфигурационные файлы и root-only журнал в /var/lib/server-guard. Сам скрипт не устанавливается, SSH/firewall/сеть не изменяются; без агента TTL требует отдельно существующего механизма истечения. SSH hardening is deliberately not automatic. Pending journal survives incomplete apply for manual rollback; SIGKILL, disk failure and power loss cannot be fully recovered automatically. Original and normalized management URLs are excluded, unsupported vhost listeners refused, panel-by-domain configurations conservatively refused. Final symlink/nonregular logs are skipped. Supported dedicated web vhosts only; no promise of compatibility with arbitrary custom layouts.

# 0.11.1 — safety audit and optional diagnostics

Default remains a bounded HTTP scan after choosing menu 1. Menu 2 adds optional read-only extended HTTP, system and SSH diagnostics. No firewall or SSH changes, no automatic package installs or GeoIP downloads. DDoSer 2.0.2 by Vladislav Pavlovich (@sysadminctl) informed the optional report design: https://github.com/spoveddd/scripts/blob/main/linux/ddoser/ddoser.sh . Original implementation; no vendored source. Safer file reads, bounded command output, protected management routes, signal cleanup and removal that does not re-install rules on reload failure. ISPmanager adapter accepts only recognized dedicated /etc/nginx/vhosts/USER/DOMAIN.conf layouts; unknown layouts refuse. Test staging first. SIGKILL, kernel stalls, power loss and external panel changes cannot be guaranteed safe; retain local script and use --rollback DOMAIN. SSH audit is read-only, not SSH hardening.

# Server Guard 0.11.0 — быстрый анализ и интерактивное управление

**Перед применением на рабочем сайте проверьте план и режим наблюдения.** Это локальная защита HTTP, не гарантия против всех DDoS.

- `--quick`: current 5-minute sample only; skip costly historical windows. `--scan-seconds 30`: soft live-analysis budget (20 s default), 5–120 s; an incomplete scan cannot apply a policy. Kernel/filesystem stalls and external preflight/probe commands are not covered by this budget.
- FastPanel frontend and backend filenames resolve to the actual domain, frontend preferred. One log per domain, not double counting the proxy/backend. An absent frontend is not silently selected in explicit proxy mode.
- `--proxy-ip`: operator supplies a known reverse proxy IPv4 as it appears in the frontend log. Candidate selection uses repeated exact PHP paths, exact User-Agent, GET/HEAD and frequency/concentration instead of requiring many logged IPs. Does not read untrusted forwarding headers, configure real-IP trust or block a proxy.
- Common authentication, registration, messaging, administrative and payment paths are excluded from this proxy heuristic. Unknown applications can still have sensitive custom routes; review the plan. A User-Agent is not a verified identity.
- FastPanel: for recognized dedicated site files and redirect blocks, generate a separate, host-scoped HTTP-level Nginx include. No edits to existing vhosts or anti-bot maps. Existing unmanaged rate-limit directives conservatively prevent integration. Multiple verified FastPanel profiles may be active concurrently in the same mode (all observe or all enforce), with separate per-domain buckets and one reference-counted shared settings file. Removing one profile does not remove another; the shared file is removed with the last profile. Mixed modes are refused. Unknown layout, unsupported listeners, unhealthy origin probes or failed configuration checks refuse/roll back.
- Proxy enforcement needs an explicit rate and interactive approval. A shared bucket caps **matching traffic**, not each visitor; legitimate users matching the signature may be affected. Use observation first. Nginx older than 1.17.1 may not support observation; config testing must succeed before reload.

## Запуск без параметров

```bash
bash -n server_guard.sh && bash server_guard.sh
```

По умолчанию анализирует свежие доменные логи за 5 минут с мягким бюджетом 20 секунд, затем показывает CPU, кандидатов и меню. Ввод через /dev/tty; Enter, EOF или 0 не вносят изменений. 1 — выбрать сайт и установить защиту, 2 — снять только управляемый профиль, 3 — наблюдение, 4 — анализ известного обратного прокси (подтвердить адрес и выбрать режим). Применение и снятие требуют дополнительного Y/N. Защита уже установленных доменов не перезаписывается. Если анализ неполный, установка недоступна, но снятие остается доступным. Для немедленного снятия используйте `--rollback DOMAIN`, без сканирования. `--deep-scan` включает более затратный исторический анализ. Для автоматизации сохранены прежние CLI-флаги.

## Quick workflow (replace examples)

```bash
bash server_guard.sh --dry-run --quick --domain example.test --proxy-ip 192.0.2.10
# Configuration change, but no rejection:
bash server_guard.sh --apply --observe --rate 2 --domain example.test --proxy-ip 192.0.2.10
# Review actual proxy traffic and Nginx error log, then remove observation:
bash server_guard.sh --rollback example.test
# Only with operator approval and a rate chosen for the site:
bash server_guard.sh --apply --rate 2 --domain example.test --proxy-ip 192.0.2.10
bash server_guard.sh --rollback example.test
```

To protect multiple FastPanel vhosts, repeat the explicit per-domain command in the same mode. Roll back each observed profile before switching to enforcement. No unrelated or unmanaged limit_req rules are overwritten.

For expiry use the existing `--ttl` with the matching installed expiry worker or explicitly configured external expiry. No client server is modified by building/testing this branch. Normal-origin probes are not proof that the upstream proxy is correctly passing client addresses; verify the edge separately. See [NGINX rate limiting](https://nginx.org/en/docs/http/ngx_http_limit_req_module.html) (empty key, inheritance, observation), [NGINX Real IP](https://nginx.org/en/docs/http/ngx_http_realip_module.html), [BunkerWeb](https://github.com/bunkerity/bunkerweb) and [CrowdSec](https://github.com/crowdsecurity/crowdsec) for architectural references. The [CrowdSec aggressive non-static crawl scenario](https://github.com/crowdsecurity/hub/blob/master/scenarios/crowdsecurity/http-crawl-non_statics.yaml) informs the traffic-grouping approach; [BunkerWeb](https://github.com/bunkerity/bunkerweb) informs the separated HTTP/site policy design. The code uses native Nginx features and original logic, without vendoring AGPL-licensed BunkerWeb source into this MIT project.

---

# Server Guard v0.10.1 (beta)

Оперативная диагностика и точечное смягчение HTTP-флуда на Linux. Самостоятельная реализация, вдохновлённая подходами Nginx Ultimate Bad Bot Blocker, Fail2Ban и CrowdSec. Не является WAF, защитой канала от объёмных DDoS или заменой CDN.

## Быстрый запуск

Каждая команда вынесена в отдельный блок — нажмите кнопку копирования справа от нужной команды.

### Обычный запуск / меню управления защитой

```bash
bash server_guard.sh
```

Автоматический анализ всех обнаруженных свежих доменных логов (до 40), включая обычные PHP-сайты, ЧПУ WordPress и публичные URL других CMS. Краткий отчёт на русском, затем при наличии подходящей группы — выбор домена, точный план и подтверждение [y/N]. Enter = нет. При повторном запуске от root с существующими профилями доступно меню снятия защиты.

### Только диагностика (без изменений)

```bash
bash server_guard.sh --dry-run
```

### Один конкретный сайт (замените example.com на свой домен)

```bash
bash server_guard.sh --dry-run --domain example.com
```

### Список установленных профилей

```bash
bash server_guard.sh --list
```

### Снять защиту с домена (явный откат, без дополнительного вопроса)

```bash
bash server_guard.sh --rollback example.com
```

### Мониторинг без автоматического применения правил

```bash
bash server_guard.sh --monitor --interval 60
```

Для контролируемого применения от root скачайте и проверьте скрипт из доверенного коммита, а не запускайте непроверенную сетевую выдачу. В репозитории есть SHA256SUMS; контрольная сумма проверяет совпадение файла, а не подпись автора.

Linux, Bash 4.2+, Python 2.7 или 3, GNU timeout, curl. Для автоматического применения — systemd и Nginx с -T либо Apache 2.4 с mod_rewrite. Пакеты не устанавливаются автоматически.

## Анализ и выбор защиты

До 40 обнаруженных доменов, один свежий access-лог на домен, до 4 МиБ и 10000 последних строк каждого, текущее окно 5 минут. Если подходящей текущей группы нет, в том же хвосте дополнительно проверяется предыдущий час (без создания правил на основании старых данных). При превышении лимита доменов выводится предупреждение. Слои прокси/backend не суммируются. Поддерживаются combined logs, известные расположения VestaCP, HestiaCP, ISPmanager, FastPanel, aaPanel и обычные расположения Nginx/Apache. Для нестандартных логов явно задайте:

```bash
bash server_guard.sh --domain example.com --log /absolute/path/access.log --dry-run
```

В отчёте — коды HTTP, методы, горячие IP из логов, CPU, число динамических запросов, точные браузерные профили и известные краулеры. IP из лога не считается автоматически источником атаки. Эвристика профиля: минимум 120 запросов, минимум 60 IP, не менее 50% уникальных IP относительно запросов, минимум 90% динамических GET/HEAD к PHP, пик 60/мин и минимум 10% выборки. Для известных краулеров: минимум 120 запросов, 50% динамических, пик 60/мин, минимум 10% выборки. Уже отклонённые 403/429/444 не используются как основание для новых правил. Не все типы HTTP-флуда распознаются; эвристики не являются доказательством атаки.

### Итог защиты (v0.10.1)

В конце каждого обычного запуска отображается отдельный итог: внесены ли изменения, установлен ли новый профиль, было ли подтверждение или успешный откат. Состояние зарегистрированных профилей проверяется по журналу и точному содержимому файлов на диске; это не доказывает активность правил в рабочих процессах. Наблюдение без блокировок обозначается отдельно. При отсутствии зарегистрированных профилей скрипт не утверждает, что на сервере нет сторонней защиты. При ошибке чтения статус неизвестен.

Исторический анализ предыдущего часа использует перекрывающиеся пятиминутные окна со сдвигом на минуту. Число ошибок за весь период не дублируется, для каждой обнаруженной сигнатуры выводится наиболее выраженное окно. Исторические результаты не применяются как текущие правила. Мониторинг при Ctrl+C завершается с понятным итогом.

### Автоматический режим v0.10.0

Одна обычная команда проверяет все обнаруженные сайты независимо от CMS. Маркеры wp-admin/wp-content/wp-json и др. служат подсказкой WordPress, а не доказательством установленного CMS. Generic public routes применяет ту же осторожную эвристику к остальным сайтам. Проверяются точные Chrome/Firefox/Safari/другие допустимые браузерные UA, известные краулеры, частота запросов, концентрация IP/URL, 404/5xx, всплески методов и служебные маршруты, пустые/необычные UA и разнообразие UA. Последние признаки диагностические: без безопасной точки ограничения скрипт не банит IP, прокси, API, POST или весь сайт. Высокая частота/ошибки сами по себе не доказывают атаку. При нескольких текущих кандидатах выбирается один домен; каждый план подтверждается отдельно. Из-за возможного наследования существующих limit_req многодоменное автоматическое применение остаётся консервативно ограниченным.

```bash
bash server_guard.sh --dry-run --verbose
```

Без `--verbose` вывод краткий, с ним сохраняются технические UA_EVIDENCE, HTTP_STATUS, WP_ROUTES и прочие детали. Исторический режим по-прежнему выводит подробные данные; sar теперь вызывается отдельно для CPU, RAM и load, с контекстом до 15 минут перед интервалом. Список CMS не исчерпывающий; это анализ HTTP access-логов, не универсальная DDoS-защита и не доказательство отсутствия флуда.

### Адаптивный Rate Limiting (Nginx)

По умолчанию Nginx использует общую корзину запросов для выбранных точных браузерных сигнатур и известных краулеров на потенциально динамических публичных маршрутах. Это работает при ротации IP. Не совпавшие запросы имеют пустой ключ и не учитываются в этой корзине. Лимит оценивается по наблюдаемому пику (около 20% суммарного пика, минимум 2, максимум 20 запросов/с), `burst=2*rate`, `nodelay`, превышение — 429. Это эвристический лимит, а не гарантированная пропускная способность сервера. Явный `--rate 1..100` переопределяет расчёт. Не создаёт очередь с искусственными задержками.

`--php-only --policy block` возвращает 403 для совпавших запросов. При rate-режиме существующие директивы limit_req требуют ручной проверки: автоматическая конфигурация не заменяет их наследование. Это ограничение консервативно и может препятствовать одновременной установке rate-правил на нескольких сайтах.

`--allow IP/CIDR` (повторяемый) задаёт исключения на основе Nginx remote_addr, а не HTTP-заголовков. При обнаружении конфигурации real_ip скрипт отказывается от автоматического IP-allowlist: сначала требуется проверка доверенной цепочки. Исключения не вычитаются из оценки покрытия выборки.

### Googlebot, YandexBot и Cloudflare

`--verify-search` делает до 12 уникальных проверок адресов из логов за запуск: PTR с проверкой доменного суффикса googlebot.com или yandex.ru/net/com, затем прямой DNS и совпадение адреса. Результат диагностический; это не автоматический whitelist и не автоматический бан при отказе DNS. Googlebot/Yandex/Bingbot/DuckDuckBot по заявленному UA исключены из правил известных нежелательных краулеров; имитация этих UA остаётся возможным обходом. Проверка не доказывает, что в логах записан исходный адрес за CDN.

`--cloudflare-check` получает официальные списки IP Cloudflare по HTTPS и сравнивает точные записи с объявленными set_real_ip_from; показывает отсутствующие/лишние записи и предупреждает о чрезмерном доверии. Не меняет real_ip_header, set_real_ip_from, firewall или конфигурацию Cloudflare; не доверяет CF-Connecting-IP/X-Forwarded-For самостоятельно. Это сравнение объявленных записей, а не проверка всей эффективной цепочки доверия. UA/PHP-защита работает и за CDN на запросах, достигших origin.

## WordPress и расследование прошедшего инцидента (v0.9)

Начиная с v0.10.0, стандартный режим автоматически анализирует публичные маршруты всех обнаруженных сайтов; `--wordpress` оставлен для совместимости, `--php-only` возвращает прежнюю узкую PHP-классификацию. Анализ URL считает потенциально динамическими публичные GET/HEAD к ЧПУ, тегам, категориям, пагинации, поиску и страницам записей, включая .html. Это эвристика, а не знание фактического маршрута PHP: часть таких страниц может быть статической или кешированной. REST (включая rest_route), wp-admin, wp-login.php, wp-cron.php, xmlrpc.php, wp-content/wp-includes, ACME и распространённые статические расширения исключены из автоматического ограничения. REST/admin и другие группы выводятся отдельно (WP_ROUTES). POST и другие методы не ограничиваются в этом режиме. Автоматическое ограничение публичных маршрутов доступно через Nginx rate; обнаруженные известные краулеры также ограничиваются только на таких маршрутах. Apache-only и ручная политика block требуют `--php-only` (старый адаптер).

UA_EVIDENCE показывает запросы, уникальные IP из логов, предполагаемые динамические запросы, ошибки 5xx и пик по минутам даже для профилей, не прошедших порог применения. Это корреляция, не доказательство атаки. Порог автоматического отбора остаётся прежним.

```bash
# Недавняя выборка, только отчёт:
bash server_guard.sh --dry-run --wordpress --domain example.com --log /path/access.log
# История: UTC, включительно, до 24 ч; без применения, даже при обнаружении профиля.
bash server_guard.sh --wordpress --domain example.com --log /path/access.log \
  --since 2026-12-15T14:25:00Z --until 2026-12-15T14:35:00Z
# Дополнительно к истории за один UTC-день:
# --sar-file /var/log/sysstat/sa15
```

История сканирует один явно указанный несжатый регулярный лог (до 128 МиБ и 500000 строк), показывает MINUTE_UTC и не генерирует действующих правил. При превышении бюджета завершается ошибкой; для ротации подготовьте меньшую приватную локальную копию нужного периода. Опциональный --sar-file выводит архивную статистику CPU, RAM и load; сверяйте дату, часовой пояс и интервал в заголовке. Нет автоматического доказательства причинности или анализа исторических SQL/процессов. Для защиты запускайте заново по свежей выборке.

### Наблюдение Nginx без отклонения запросов

```bash
# Только показать план:
bash server_guard.sh --dry-run --observe --wordpress --domain example.com
# Установить после подтверждения:
bash server_guard.sh --apply --observe --wordpress --domain example.com
```

`--observe` устанавливает limit_req_dry_run on; это реальная правка конфигурации с reload, но совпавшие запросы не отклоняются самим Guard. Nginx может записывать превышения в error.log (проверьте уровень логирования). Используется тот же транзакционный контроль, что у обычной защиты. Требует Nginx с поддержкой директивы; при конфликте или ошибке проверка отменяет применение. Чтобы перейти к реальной защите, сначала снимите наблюдение через меню/rollback, затем запустите свежий анализ и отдельно подтвердите rate-политику.

### Повторный запуск и удаление профилей

При обычном интерактивном запуске от root, если найдены управляемые профили (в том числе созданные v0.8), появляется список доменов, backend, режим, срок и число файлов. Можно оставить правила и провести анализ без изменений, снять один выбранный профиль после подтверждения или выйти. Enter/EOF/неизвестный ответ ничего не удаляют. Перед откатом сверяется снимок журнала под блокировкой; если файлы изменены вручную, удаление отменяется. При неудачной проверке/reload восстановление выполняется по прежнему транзакционному механизму. Чужие правила, vhost, firewall, SSH, базы данных не затрагиваются.

```bash
bash server_guard.sh                 # интерактивное меню, если есть профили
bash server_guard.sh --list          # только список
bash server_guard.sh --list --domain example.com
bash server_guard.sh --rollback example.com  # явный неинтерактивный откат от root
```

Режимы --dry-run, --monitor, --expire-only, --list и исторический анализ не открывают меню. Для нескольких доменов обычный запуск без --domain показывает все читаемые профили. Новые временные правила требуют обновлённого expiry-worker той же версии.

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
bash server_guard.sh --php-only --backend apache --policy block --domain example.com --include '/etc/apache2/site.d/example.com/*.conf'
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

GitHub Actions: Ubuntu 22.04/24.04, Debian 13, CentOS Stream 9 и smoke-test CentOS 7 (Bash 4.2/Python 2.7). Изолированные тесты Nginx/Apache используют свободный локальный высокий порт и временную конфигурацию. Реальные VPS с панелями, SSL и прокси требуют отдельного тестирования. TEST_RESULTS.txt содержит результаты v0.8; результаты новых версий проверяйте по актуальному статусу Actions. v0.10.1 — расширенная beta, не стабильная v1.0.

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
