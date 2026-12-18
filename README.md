# airlock

airlock lets AI agents do work on remote servers only through scripts you
have written and approved. Each script becomes one MCP tool. An agent sees
tool names, parameters and results — never hosts, accounts, credentials or
how servers are reached.

> **Status:** under construction. See the plan in progress; the README will
> cover setup, the security model and writing scripts once the core lands.

## Development

Requirements: [mise](https://mise.jdx.dev) and Podman (or Docker).

```sh
mise install          # Go and golangci-lint at pinned versions
mise run build        # ./bin
mise run test         # unit tests
mise run test:linux   # every unit test inside a Linux container (runner tests need Linux)
mise run lint
```

## License

[Apache-2.0](LICENSE)
