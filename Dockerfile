# Stage 1: Build React frontend
FROM node:22-bookworm-slim AS frontend-builder
WORKDIR /app/frontend
COPY frontend/package.json ./
RUN npm install --no-audit --no-fund
COPY frontend/ ./
RUN npm run build

# Stage 2: Build TypeScript backend
FROM node:22-bookworm-slim AS backend-builder
WORKDIR /app/backend
RUN apt-get update && apt-get install -y --no-install-recommends python3 make g++ && rm -rf /var/lib/apt/lists/*
COPY backend/package.json ./
RUN npm install --no-audit --no-fund
COPY backend/ ./
RUN npm run build

# Stage 3: Final runtime image with 100% open-source scanners
FROM node:22-bookworm-slim AS runtime

RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    curl \
    git \
    tar \
    python3 \
    && rm -rf /var/lib/apt/lists/*

# Install Trivy (Apache 2.0)
RUN curl -sfL https://raw.githubusercontent.com/aquasecurity/trivy/main/contrib/install.sh | sh -s -- -b /usr/local/bin \
    && trivy --version

# Install Gitleaks (MIT)
RUN ARCH="$(dpkg --print-architecture)" && \
    case "$ARCH" in \
      amd64) GL_ARCH="x64" ;; \
      arm64) GL_ARCH="arm64" ;; \
      *) GL_ARCH="x64" ;; \
    esac && \
    GL_TAG="$(curl -s https://api.github.com/repos/gitleaks/gitleaks/releases/latest | grep -m1 '"tag_name":' | sed -E 's/.*"([^"]+)".*/\1/')" && \
    GL_VER="${GL_TAG#v}" && \
    curl -sL "https://github.com/gitleaks/gitleaks/releases/download/${GL_TAG}/gitleaks_${GL_VER}_linux_${GL_ARCH}.tar.gz" -o /tmp/gitleaks.tar.gz && \
    tar -xzf /tmp/gitleaks.tar.gz -C /usr/local/bin gitleaks && \
    rm -f /tmp/gitleaks.tar.gz && \
    gitleaks version

# Install Opengrep (LGPL-2.1)
RUN curl -fsSL https://raw.githubusercontent.com/opengrep/opengrep/main/install.sh | bash && \
    if [ -f /root/.opengrep/cli/latest/opengrep ]; then ln -sf /root/.opengrep/cli/latest/opengrep /usr/local/bin/opengrep; fi && \
    opengrep --version || true

WORKDIR /app

COPY backend/package.json ./backend/
RUN apt-get update && apt-get install -y --no-install-recommends python3 make g++ && \
    cd backend && npm install --omit=dev --no-audit --no-fund && \
    apt-get purge -y make g++ && apt-get autoremove -y && rm -rf /var/lib/apt/lists/*

COPY --from=backend-builder /app/backend/dist ./backend/dist
COPY --from=frontend-builder /app/frontend/dist ./frontend/dist
COPY rules ./rules

RUN mkdir -p /app/data /projects

ENV NODE_ENV=production \
    PORT=3000 \
    HOST=0.0.0.0 \
    PROJECTS_ROOT=/projects \
    DATA_DIR=/app/data \
    RULES_DIR=/app/rules

EXPOSE 3000

CMD ["node", "backend/dist/server.js"]
