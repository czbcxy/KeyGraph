FROM node:22-alpine
WORKDIR /app
COPY package.json ./
COPY src/sync/relay-server.js ./src/sync/relay-server.js
ENV KEYGRAPH_RELAY_PORT=4188
ENV KEYGRAPH_RELAY_STORE=/data/relay-store.json
VOLUME ["/data"]
EXPOSE 4188
CMD ["node", "src/sync/relay-server.js"]
