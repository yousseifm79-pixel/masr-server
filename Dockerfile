FROM python:3.12-slim
WORKDIR /app
COPY . ./
ENV DATA_DIR=/data
EXPOSE 8080
CMD ["python3","server.py"]
