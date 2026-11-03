FROM node:22-slim

# Dependency-free: Node's built-in http module only, no npm install needed.
RUN useradd -m -u 10003 pp
WORKDIR /app

COPY *.js ./

USER pp
EXPOSE 9020
ENV PORT=9020
CMD ["node", "server.js"]
