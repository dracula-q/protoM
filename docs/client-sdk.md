# Клиентский SDK protoM

Базовый интерфейс для сторонних Go-клиентов — пакет [`apis/client`](../apis/client). Другие клиентские приложения не должны импортировать `internal/` или зависеть от структуры серверного репозитория.

```go
import (
    "context"
    "io"

    "github.com/dracula-q/protoM/apis/client"
)

func open(ctx context.Context, link, address string) (io.ReadWriteCloser, func(), error) {
    session, err := client.New(link)
    if err != nil {
        return nil, nil, err
    }
    conn, err := session.DialContext(ctx, address)
    if err != nil {
        session.Close()
        return nil, nil, err
    }
    return conn, session.Close, nil
}
```

`link` — ссылка на рабочий сервер, полученная от администратора. `address` — назначение в формате `host:port`. Закройте поток после использования; вызывайте возвращаемую функцию при завершении работы со всей сессией. Не храните настоящие ссылки на серверы в коде или журналах.

## Диагностика через публичный SDK

`client.Probe` выполняет только легкую проверку доступности. Полная диагностика (рукопожатие, передачи с обнаружением обрыва, пропускная способность, UDP и размеры дейтаграмм) доступна через `client.RunDiagnostic` и `client.RunDiagnosticContext`; реализация остаётся в протокольном модуле, приложения не импортируют `internal/`.

```go
link, err := profile.ParseLink(rawLink)
if err != nil {
    return err
}
cfg := client.Configure(link, nil, client.Hooks{}, nil)
res := client.RunDiagnosticContext(ctx, client.DiagnosticTarget{Name: "server-1", Cfg: cfg}, client.DiagnosticOptions{}, os.Stdout)
_ = res.Connected
```

`DiagnosticOptions` задаёт тайм-аут шага и размеры загрузок/выгрузок; нулевые значения используют значения по умолчанию. Отчёт, как и раньше, возвращается через `io.Writer` и содержит строки `connect`, `download`, `upload`, `udp` и `udp sizes`.

Клиентский репозиторий `dracula-q/protoM-client` закрепляет совместимую версию SDK в `go.mod` и `go.sum` (без `replace`). При сборке Go получает модуль `github.com/dracula-q/protoM` по тегу релиза; при работе клиент подключается к серверу по сети, поэтому серверный репозиторий не нужен как общий каталог или набор файлов. Workflow `.github/workflows/release.yml` в `dracula-q/protoM` публикует semver-теги `v1.0.<patch>` (см. [releases.ru.md](releases.ru.md)); первый стабильный выпуск — `v1.0.0`, wire/SDK API при переходе не меняется. Чтобы обновить SDK в клиенте, выполните в его репозитории `go get github.com/dracula-q/protoM@v1.0.0` (с нужным опубликованным тегом) и `go mod tidy`: команда обновит `go.mod` и `go.sum`.

Для локальной разработки двух репозиториев используйте внешний `go.work` с заменой на локальное дерево SDK либо локальный Go file proxy из точного дерева SDK. При использовании file proxy укажите его первым в `GOPROXY` (`GOPROXY="file:///path/to/sdkproxy,$(go env GOPROXY)"`): контрольные суммы из `go.sum` продолжают проверяться. Если версия SDK ещё не загружена через публичный Go proxy, для неё достаточно `GONOSUMDB=github.com/dracula-q/protoM` (только для собственного модуля); `GOSUMDB=off` отключать не нужно. В самом клиентском `go.mod` пути к локальным каталогам не нужны.
