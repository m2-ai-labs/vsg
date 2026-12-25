FROM node:22-bookworm-slim
WORKDIR /app
COPY . .
RUN useradd -m app
USER app
HEALTHCHECK CMD node -e "process.exit(0)"
CMD ["node", "index.js"]
