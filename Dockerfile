FROM node:24-bookworm-slim AS ui
WORKDIR /ui
COPY frontend/package*.json ./
RUN npm ci
COPY frontend/ ./
RUN npm run build

FROM python:3.11-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 FLASK_PORT=5002
WORKDIR /app/backend
COPY backend/requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY backend/ ./
COPY demo_project/ /app/demo_project/
COPY --from=ui /ui/dist/ /app/frontend/dist/
USER 10001:10001
EXPOSE 5002
CMD ["python","-m","flask","--app","app","run","--host=0.0.0.0","--port=5002","--no-debugger","--no-reload"]
