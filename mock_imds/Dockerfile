FROM python:3.12-slim
WORKDIR /imds
RUN pip install --no-cache-dir "flask>=3.0,<4"
COPY imds.py .
RUN useradd -r -u 10002 imds && chown -R imds /imds
USER imds
ENV PORT=8000
EXPOSE 8000
CMD ["python", "imds.py"]
