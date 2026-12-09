# P25 dashboard — minimal Bun image for a public always-on host.
# Build context is this directory; copy server.ts in from the monorepo before
# building (see README) so there is no vendored copy in git.
FROM oven/bun:1.1-slim

WORKDIR /app

# Only the two source files are needed — the dashboard imports node builtins and
# the Bun global, nothing from the monorepo.
COPY server.ts entry.ts ./

ENV PORT=8080 \
    NODE_ENV=production
EXPOSE 8080

# Drop to the unprivileged user the base image ships with.
USER bun

CMD ["bun", "run", "entry.ts"]
