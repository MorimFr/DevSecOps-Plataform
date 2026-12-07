# syntax=docker/dockerfile:1
# DevSecOps Platform frontend: Vite build -> nginx running unprivileged (ADR-012, ADR-026 proposed).
# Build context: repository root (needs deploy/nginx). Pins: VERSIONS.md.
ARG NODE_IMAGE=node:24.23.0-alpine3.24@sha256:da569d43a16b0fb87cfd57abdbf55e8bf7175a19683ebca4328bbddb68061a4c
ARG NGINX_IMAGE=nginx:1.30.8-alpine3.24@sha256:8eb04fe3b385090e9aa02961f77398ad09b6bf33ab07f6669a5bb7acce22c0d3

FROM ${NODE_IMAGE} AS build
ENV npm_config_update_notifier=false \
    npm_config_fund=false \
    npm_config_audit=false
WORKDIR /app
COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci --ignore-scripts
COPY frontend/index.html frontend/tsconfig.json frontend/vite.config.ts ./
COPY frontend/src ./src
RUN npm run build

FROM ${NGINX_IMAGE} AS runtime
# Remove the image's default site and entrypoint scripts (they write into /etc/nginx).
RUN rm -rf /etc/nginx/conf.d /usr/share/nginx/html/* /docker-entrypoint.d /docker-entrypoint.sh
COPY deploy/nginx/nginx.conf /etc/nginx/nginx.conf
COPY deploy/nginx/snippets/ /etc/nginx/snippets/
COPY --chmod=0555 deploy/nginx/entrypoint.sh /usr/local/bin/dsp-entrypoint.sh
COPY --from=build /app/dist/ /usr/share/nginx/html/
# UID/GID 101 = the image's `nginx` user. No capability is needed: the port is 8080.
USER 101:101
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/dsp-entrypoint.sh"]
