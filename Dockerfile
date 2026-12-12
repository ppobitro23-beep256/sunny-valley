# Sunny Valley: Node server + Python deposit engine in one container (Render: runtime "docker")
FROM node:20-bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends python3 python3-pip ca-certificates && rm -rf /var/lib/apt/lists/* \
 && pip3 install --no-cache-dir --break-system-packages "aiohttp>=3.9" "asyncpg>=0.29"
WORKDIR /app
COPY package.json ./
RUN npm install --omit=dev
COPY . .
ENV NODE_ENV=production
EXPOSE 3000
CMD ["node", "server.js"]
