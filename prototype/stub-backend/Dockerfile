# Build context is the repository root (compose.yaml), for the shared module modules/jwt/npm.
FROM node:22-alpine
WORKDIR /app
COPY modules/jwt/npm/package.json modules/jwt/npm/index.js /app/node_modules/@arcanum/jwt/
COPY prototype/stub-backend/server.js prototype/stub-backend/arcanum.js ./
USER node
EXPOSE 8080
HEALTHCHECK --interval=5s --timeout=3s --retries=10 CMD wget -qO- http://127.0.0.1:8080/healthz >/dev/null || exit 1
CMD ["node", "server.js"]
