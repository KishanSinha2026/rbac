FROM node:22-alpine AS build
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY index.html postcss.config.js tailwind.config.js tsconfig.json vite.config.ts ./
COPY src ./src
COPY public ./public
ARG VITE_KEYCLOAK_URL=http://localhost:8080
ARG VITE_KEYCLOAK_REALM=nexyom
ARG VITE_KEYCLOAK_CLIENT_ID=nexyom-access-ui
ARG VITE_USE_MOCK_API=false
ARG VITE_API_BASE_URL=/api/v1
ENV VITE_USE_MOCK_API=${VITE_USE_MOCK_API} VITE_API_BASE_URL=${VITE_API_BASE_URL} VITE_KEYCLOAK_URL=${VITE_KEYCLOAK_URL} VITE_KEYCLOAK_REALM=${VITE_KEYCLOAK_REALM} VITE_KEYCLOAK_CLIENT_ID=${VITE_KEYCLOAK_CLIENT_ID}
RUN npm run build
FROM nginx:1.27-alpine
COPY nginx.conf /etc/nginx/conf.d/default.conf
COPY --from=build /app/dist /usr/share/nginx/html
EXPOSE 80
