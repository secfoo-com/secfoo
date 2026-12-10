FROM node:20-alpine

WORKDIR /app
COPY package.json app.js test.js traffic.js watchlist.json expected.json manifest.json ./
COPY node_modules ./node_modules

EXPOSE 3000
CMD ["node", "app.js", "--port", "3000"]
