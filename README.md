# cfgcheck

Утилита на Go для проверки YAML и JSON конфигураций на небезопасные настройки. Схема конфига и глубина вложенности могут быть любыми.

Требования: Go 1.27+.

## Запуск CLI

Проверка одного файла (при наличии проблем вернёт код `1`):

```bash
go run ./cmd/cfgcheck testdata/insecure.yaml
```

Или собрать бинарник:

```bash
go build -o cfgcheck ./cmd/cfgcheck
./cfgcheck testdata/insecure.yaml
```

Пример вывода на `testdata/insecure.yaml`:

```text
=== testdata/insecure.yaml ===
HIGH [database.dsn]: пароль в открытом виде внутри строки подключения (URL/DSN). Передавайте пароль через переменные окружения или менеджер секретов.
HIGH [database.dsn]: отключён TLS или проверка сертификатов в строке подключения. Включите TLS 1.2/1.3 и проверку сертификатов (verify / sslmode=require).
HIGH [database.password]: пароль или секрет в открытом виде. Вынесите секрет в переменные окружения или менеджер секретов (Vault/KMS).
LOW [log.level]: логирование в debug-режиме. Поменяйте режим на более избирательный (info+).
MEDIUM [server.cors.allow_origins[0]]: слишком широкие права доступа (*). Укажите конкретный список разрешённых источников, ролей или прав вместо wildcard.
MEDIUM [server.debug]: открытый debug mode. Отключите debug-режим (false) в production.
MEDIUM [server.host]: использование 0.0.0.0 (или прослушивание всех интерфейсов) без ограничений доступа. Привяжите сервис к 127.0.0.1 или настройте явные ограничения (allowed_ips / firewall).
HIGH [server.tls.enabled]: отключён TLS или проверка сертификатов. Включите TLS 1.2/1.3 и проверку сертификатов (verify / sslmode=require).
HIGH [storage.digest-algorithm]: слишком слабый алгоритм - MD5. Замените его на более безопасный (SHA-256 или SHA-3 (для паролей — Argon2id/bcrypt)).
```

Другие режимы CLI:

```bash
# без выхода с ошибкой при наличии находок (-s / --silent)
go run ./cmd/cfgcheck testdata/insecure.yaml -s

# безопасный конфиг (код выхода 0)
go run ./cmd/cfgcheck testdata/secure.json

# чтение из stdin (формат определяется автоматически)
echo '{"version":"0.1","log":{"output":"stdout","level":"debug"}}' | go run ./cmd/cfgcheck --stdin

# рекурсивный обход директории
go run ./cmd/cfgcheck ./testdata -s
```

Коды выхода:
- `0` - проблем нет (или указан `-s` / `--silent`)
- `1` - найдена хотя бы одна проблема
- `2` - ошибка аргументов, чтения или парсинга (флаг `--silent` не подавляет)

## HTTP API

```bash
go run ./cmd/cfgcheck --serve 127.0.0.1:8080
```

- `GET /healthz` - проверка состояния (`{"status":"ok"}`)
- `POST /api/v1/analyze` - принимает YAML или JSON в теле запроса (поддерживается `Content-Type` или `?format=yaml|json`), возвращает JSON-массив проблем (`[]`, если всё чисто)

```bash
curl -X POST http://127.0.0.1:8080/api/v1/analyze \
  -H "Content-Type: application/yaml" \
  --data-binary @testdata/insecure.yaml
```

## gRPC API

```bash
go run ./cmd/cfgcheck --grpc 127.0.0.1:9090
```

Контракт лежит в `api/proto/cfgcheck/v1/cfgcheck.proto` (`cfgcheck.v1.AnalyzerService/Analyze`). Включён server reflection, можно дергать через `grpcurl` или `grpcui`:

```bash
grpcurl -plaintext \
  -d '{"content":"eyJsb2ciOnsibGV2ZWwiOiJkZWJ1ZyJ9fQ==","format":"json"}' \
  127.0.0.1:9090 cfgcheck.v1.AnalyzerService/Analyze
```

Перегенерация стабов после правки `.proto`:

```bash
protoc --go_out=. --go_opt=module=github.com/powood/cfgcheck \
  --go-grpc_out=. --go-grpc_opt=module=github.com/powood/cfgcheck \
  api/proto/cfgcheck/v1/cfgcheck.proto
```

## Что проверяется

- `debug-mode` (`LOW` / `MEDIUM`): debug/trace логирование и включённый debug-режим (`debug: true`, `debug.enabled: true`, `mode: debug`)
- `plaintext-password` (`HIGH`): открытые пароли, токены, API-ключи и пароли в URL/DSN; пропускает `${ENV}`, `env:`, `vault:`, bcrypt/argon2 хэши и ключи-пути вроде `password-file` / `token_url`
- `wildcard-bind` (`MEDIUM`): `0.0.0.0`, `::`, `:port` без соседних ограничений (`allowed_ips`, `firewall`, `whitelist` и т.п.)
- `disabled-tls` (`HIGH`): отключённый TLS (`tls.enabled: false`, `sslmode: disable`, `insecure_skip_verify: true`, `rejectUnauthorized: false`)
- `wide-permissions` (`MEDIUM` / `HIGH`): wildcard `*` в CORS/правах/ролях, файловые права `0777`/`0776`/`0666`, флаги `allow_all` / `disable_auth` / `allow_anonymous`
- `weak-crypto` (`HIGH`): `MD4`, `MD5`, `SHA1`, `DES`, `3DES`, `RC4`, `ECB`, `SSLv2/3`, `TLS 1.0/1.1` (в том числе в составных значениях вроде `aes-128-ecb` и `TLSv1 TLSv1.2`)
- `file-permissions` (`MEDIUM` / `HIGH`): проверка прав самого файла через `os.Stat` на Unix (запись для группы/всех - `HIGH`; чтение всеми для файла с секретами - `MEDIUM`)

## Тесты

```bash
go vet ./...
go test -v -race -cover ./...
```

На Windows для `-race` нужен установленный `gcc` (cgo); без него запускать `go test -v -cover ./...`.

## Структура проекта

- `cmd/cfgcheck/` - точка входа CLI, парсинг флагов, обход файлов и папок
- `internal/parser/` - интерфейс `Parser` и `Registry` (JSON, YAML включая multi-document `---`)
- `internal/analyzer/` - рекурсивный обход дерева (`Walk`) и движок проверки (`Rule`, `Finding`, `Analyzer`)
- `internal/rules/` - правила безопасности, нормализация ключей и проверка `os.Stat`
- `internal/report/` - текстовый вывод отчёта
- `internal/server/` - HTTP и gRPC серверы с graceful shutdown
- `api/` - `.proto` контракт и сгенерированный Go-код
- `testdata/` - примеры конфигов для проверки

Новый формат подключается реализацией `parser.Parser` и вызовом `registry.Register`, новое правило - реализацией `analyzer.Rule` и добавлением в `rules.DefaultRules()`.
