FROM python:3.13-slim
LABEL org.opencontainers.image.title="Mantispa" \
      org.opencontainers.image.description="Unified VPS Telemetry & Multi-Client Subscriptions" \
      org.opencontainers.image.url="https://github.com/leeyang1990/mantispa" \
      org.opencontainers.image.source="https://github.com/leeyang1990/mantispa" \
      org.opencontainers.image.documentation="https://github.com/leeyang1990/mantispa#readme"
RUN apt-get update && apt-get install -y --no-install-recommends openssh-client tzdata ca-certificates \
    && rm -rf /var/lib/apt/lists/*
ENV MONITOR_CONTAINER=1 MONITOR_STATE=/state MONITOR_CONFIG=/private PYTHONDONTWRITEBYTECODE=1
ARG MONITOR_UID=99
ARG MONITOR_GID=100
RUN useradd --no-create-home --no-log-init --uid "$MONITOR_UID" --gid "$MONITOR_GID" --home-dir /nonexistent --shell /usr/sbin/nologin monitor
WORKDIR /app
COPY accounting.py catalog.py enrollment.py collector.py probe.py sources.py monitor.py sub_parser.py subscriptions.py access.py auth.py server.py nas_server.py ./
COPY static/ static/
USER ${MONITOR_UID}:${MONITOR_GID}
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=5s --retries=3 CMD ["python","-c","import http.client as h; c=h.HTTPConnection('127.0.0.1',8080,timeout=3); c.request('GET','/health'); assert c.getresponse().status==200"]
CMD ["python","-B","server.py"]
