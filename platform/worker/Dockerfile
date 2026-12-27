# Worker Node - Kali-based, least privilege, no inbound network exposure.
# NOTE: pin by digest in production (docker images --digests kalilinux/kali-rolling).
FROM kalilinux/kali-rolling

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    DEBIAN_FRONTEND=noninteractive \
    GOBIN=/usr/local/bin

ARG INSTALL_BROWSER_TOOLS=false
ARG INSTALL_CORSY=false

# Base runtime + toolchain. Every Go tool is explicitly version-pinned for
# reproducibility; bump pins deliberately and re-test parsers when you do.
RUN apt-get update && apt-get install -y --no-install-recommends \
        python3 python3-pip ca-certificates curl git golang nmap massdns \
        amass wpscan sqlmap arjun trufflehog \
    && rm -rf /var/lib/apt/lists/* \
    && go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@v2.6.7 \
    && go install github.com/projectdiscovery/dnsx/cmd/dnsx@v1.2.2 \
    && go install github.com/projectdiscovery/httpx/cmd/httpx@v1.6.9 \
    && go install github.com/projectdiscovery/naabu/v2/cmd/naabu@v2.3.3 \
    && go install github.com/projectdiscovery/katana/cmd/katana@v1.1.0 \
    && go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@v3.3.9 \
    && go install github.com/projectdiscovery/uncover/cmd/uncover@v1.0.9 \
    && go install github.com/hahwul/dalfox/v2/cmd/dalfox@v2.9.3 \
    && go install github.com/ffuf/ffuf/v2/cmd/ffuf@v2.1.0 \
    && go install github.com/tomnomnom/assetfinder@v0.1.1 \
    && go install github.com/tomnomnom/waybackurls@v0.1.0 \
    && if [ "$INSTALL_BROWSER_TOOLS" = "true" ]; then \
           apt-get update && apt-get install -y --no-install-recommends chromium \
           && rm -rf /var/lib/apt/lists/* \
           && git clone --depth 1 --branch 3.0.5 https://github.com/sensepost/gowitness /tmp/gowitness \
           && (cd /tmp/gowitness && go build -o /usr/local/bin/gowitness .) \
           && rm -rf /tmp/gowitness; \
       fi \
    && if [ "$INSTALL_CORSY" = "true" ]; then \
           git clone --depth 1 --branch 1.0-rc https://github.com/s0md3v/Corsy /opt/corsy \
           && pip3 install --no-cache-dir --break-system-packages -r /opt/corsy/requirements.txt \
           && chmod -R a+rX /opt/corsy && chmod +x /opt/corsy/corsy.py; \
       fi \
    && rm -rf /root/go/pkg /root/.cache/go-build \
    && chmod -R a+rX /usr/local/bin

WORKDIR /app

COPY worker/requirements.txt /app/worker/requirements.txt
RUN pip3 install --no-cache-dir --break-system-packages -r /app/worker/requirements.txt

# Dedicated non-root user; tools run as this user only.
RUN groupadd -g 10001 worker && useradd -u 10001 -g worker -m -s /usr/sbin/nologin worker \
    && mkdir -p /tmp/tasks && chown -R worker:worker /tmp/tasks

COPY common/ /app/common/
COPY worker/ /app/worker/

RUN chown -R root:worker /app && chmod -R g+rX /app

USER 10001:10001

# No EXPOSE: the worker must never listen on a port.

HEALTHCHECK --interval=30s --timeout=5s --start-period=30s --retries=3 \
    CMD python3 -c "import os,sys; sys.exit(0 if os.environ.get('WORKER_HEALTH','1')=='1' else 1)"

CMD ["python3", "-m", "worker.main"]
