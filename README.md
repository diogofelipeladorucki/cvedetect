# CVE Detect

Painel local **100% open-source e gratuito** rodando em **Docker** para escanear pastas locais (monorepos ou repositórios únicos) em busca de:
- **CVEs em dependências** (Composer/Laravel, npm/pnpm/yarn/React, pip/poetry, Go, Cargo, etc.)
- **Falhas de segurança no código-fonte (SAST)** com regras locais abertas (PHP/Laravel, JS/TS/React, Python, Go)
- **Segredos e credenciais expostas** (chaves de API, tokens, senhas hardcoded)
- **Erros de configuração em Dockerfile / IaC**

## Como rodar

```bash
docker compose up --build -d
```

Acesse: **http://localhost:3000**

## Configurar a pasta raiz de projetos

Por padrão, o `docker-compose.yml` monta a pasta pai (`..`) em modo somente leitura (`:ro`) dentro do container em `/projects`.

Para apontar para outra pasta, copie `.env.example` para `.env` e ajuste:

```env
PROJECTS_ROOT=C:/caminho/para/seus/projetos
PORT=3000
```

Depois reinicie:

```bash
docker compose up -d
```

## Ferramentas e bibliotecas (100% open-source)

| Componente | Ferramenta / Lib | Licença |
|---|---|---|
| Scanner de CVEs e IaC | Trivy | Apache-2.0 |
| Scanner de Segredos | Gitleaks | MIT |
| Scanner SAST | Opengrep | LGPL-2.1 |
| Backend API | Node.js 22, Fastify, TypeScript | MIT / Apache-2.0 |
| Banco local | SQLite (`better-sqlite3`) | Public Domain / MIT |
| Frontend | React 19, Vite, Tailwind CSS v4, Lucide React | MIT / ISC |
