FROM node:22-alpine
WORKDIR /app
ENV NODE_ENV=production
COPY package.json package-lock.json ./
RUN npm ci --omit=dev && npm cache clean --force
COPY server.js ./
COPY lib ./lib
COPY public ./public
# Holds the snapshots, the master key and the AWS sign-in.
RUN mkdir data && chown node:node data && chmod 700 data
USER node
ENV BIND=0.0.0.0 PORT=5556
EXPOSE 5556
VOLUME ["/app/data"]
CMD ["node", "server.js"]
