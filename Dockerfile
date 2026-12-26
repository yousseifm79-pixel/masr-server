FROM python:3.12-slim
WORKDIR /app
COPY server.py static ./
COPY static ./static
ENV PORT=8080 DATA_DIR=/data
VOLUME /data
EXPOSE 8080
CMD ["python3","server.py"]
