# 1) Build stage
FROM node:20.11-alpine AS build
WORKDIR /app

COPY package*.json ./

# FIX: npm install instead of npm ci (npm ci breaks due to registry 500 errors)
RUN npm install --legacy-peer-deps

COPY . .
RUN npm run build

# 2) Serve with nginx
FROM nginx:stable-alpine
COPY --from=build /app/build /usr/share/nginx/html

# If you have nginx.conf, keep this line. If not, delete it.
COPY nginx.conf /etc/nginx/conf.d/default.conf

EXPOSE 80
CMD ["nginx", "-g", "daemon off;"]
