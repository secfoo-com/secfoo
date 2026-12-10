FROM node:20-alpine

WORKDIR /app
COPY package.json app.js test.js traffic.js watchlist.json expected.json manifest.json ./
COPY vendor ./vendor

ENV NODE_PATH=/app/vendor

EXPOSE 3000
CMD ["node", "app.js", "--port", "3000"]
