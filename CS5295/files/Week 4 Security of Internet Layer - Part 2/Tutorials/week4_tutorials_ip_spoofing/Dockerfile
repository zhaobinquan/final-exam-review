FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
RUN python -m pip install --no-cache-dir scapy==2.7.0
WORKDIR /lab
CMD ["python", "-u", "/lab/node.py", "serve"]
