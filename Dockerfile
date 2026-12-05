FROM python:3.11-slim
WORKDIR /app
COPY . .
ENV PORT=8090
EXPOSE 8090
CMD ["python", "app.py"]
