# Tiwizi reference server v0.1 — synthetic engineering reference, not a production image.
#
# Reproducibility: the base image is pinned by multi-arch index digest, npm dependencies are
# installed with `npm ci` from the committed lockfile, and lifecycle scripts are disabled.
# Secrets: the image contains no signing keys, API tokens, TLS keys, configuration or credential
# data. All of those are supplied at runtime through read-only mounts and private volumes.
ARG NODE_IMAGE=node:24-bookworm-slim@sha256:f3690d9da7fcdea20facb2f14f08cbd0f6e442164d8b4bae44f11e850597b48f

FROM ${NODE_IMAGE} AS build
WORKDIR /src
ENV NODE_ENV=development \
    npm_config_audit=false \
    npm_config_fund=false \
    npm_config_update_notifier=false
COPY package.json package-lock.json tsconfig.json tsconfig.base.json ./
# SDK packages: verified tarballs vendored from tiwizi-sdk-js (pinned commit and digests in
# vendor/tiwizi-sdk-js/PROVENANCE.json, checked by scripts/verify-vendor.mjs before the build).
COPY vendor ./vendor
COPY packages ./packages
RUN npm ci --ignore-scripts \
 && npm run build \
 && npm prune --omit=dev --ignore-scripts \
 && rm -rf packages/*/src packages/*/tests packages/*/tsconfig*.json packages/*/*.tsbuildinfo \
 && find packages -name "*.tsbuildinfo" -delete

FROM ${NODE_IMAGE} AS runtime
ENV NODE_ENV=production \
    npm_config_update_notifier=false
WORKDIR /app
# Dedicated unprivileged identity; it owns nothing in /app.
RUN groupadd --system --gid 10001 tiwizi \
 && useradd --system --uid 10001 --gid tiwizi --home-dir /nonexistent --shell /usr/sbin/nologin tiwizi \
 && mkdir -p /var/lib/tiwizi /var/backups/tiwizi /var/lib/tiwizi-client /etc/tiwizi /etc/tiwizi-registry \
 && chown tiwizi:tiwizi /var/lib/tiwizi /var/backups/tiwizi /var/lib/tiwizi-client /etc/tiwizi /etc/tiwizi-registry \
 && chmod 0700 /var/lib/tiwizi /var/backups/tiwizi /var/lib/tiwizi-client /etc/tiwizi /etc/tiwizi-registry
COPY --from=build /src/package.json /src/package-lock.json ./
COPY --from=build /src/node_modules ./node_modules
COPY --from=build /src/packages ./packages
COPY deploy/client ./deploy/client
USER 10001:10001
VOLUME ["/var/lib/tiwizi", "/var/backups/tiwizi"]
STOPSIGNAL SIGTERM
HEALTHCHECK --interval=10s --timeout=5s --start-period=20s --retries=3 \
  CMD ["node", "/app/packages/api/bin/tiwizi-api.js", "probe", "--config", "/etc/tiwizi/config.json"]
ENTRYPOINT ["node", "/app/packages/api/bin/tiwizi-api.js"]
CMD ["--config", "/etc/tiwizi/config.json"]
