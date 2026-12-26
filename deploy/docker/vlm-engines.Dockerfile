# syntax=docker/dockerfile:1
# NovrSOC VLM discovery engines image (Nmap, Subfinder, dnsx, httpx). Separate from the Greenbone worker image, which carries NO
# scanning tool. Not built or started by default: compose profile "vlm" in deploy/server2/compose.vlm-engines.yaml.
# Build context: repository root. The ProjectDiscovery binaries are downloaded at build time and verified against SHA-256 values you
# supply from the release's own checksum file; the build FAILS without them (nothing unverified enters the image).
#
#   docker build -f deploy/docker/vlm-engines.Dockerfile -t novrsoc-vlm-engines:<git sha> \
#     --build-arg PD_VERSION_SUBFINDER=2.6.6 --build-arg PD_SHA256_SUBFINDER=<sha256 of subfinder_2.6.6_linux_amd64.zip> \
#     --build-arg PD_VERSION_DNSX=1.2.1     --build-arg PD_SHA256_DNSX=<sha256 of dnsx_1.2.1_linux_amd64.zip> \
#     --build-arg PD_VERSION_HTTPX=1.6.9    --build-arg PD_SHA256_HTTPX=<sha256 of httpx_1.6.9_linux_amd64.zip> .
FROM python:3.12-slim@sha256:e695ab189fa2d082b1c61c69a6b888a5adeca61ceeccad107b1ed2a125721a9e

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1

ARG PD_VERSION_SUBFINDER
ARG PD_SHA256_SUBFINDER
ARG PD_VERSION_DNSX
ARG PD_SHA256_DNSX
ARG PD_VERSION_HTTPX
ARG PD_SHA256_HTTPX

# nmap from the distribution (signed apt archive); unzip and curl only to fetch and verify the three Go binaries, removed after.
RUN apt-get update \
 && apt-get install -y --no-install-recommends nmap ca-certificates curl unzip \
 && for t in SUBFINDER DNSX HTTPX; do \
      v="$(printenv PD_VERSION_$t)"; h="$(printenv PD_SHA256_$t)"; n="$(echo $t | tr 'A-Z' 'a-z')"; \
      test -n "$v" && test -n "$h" || { echo "build-arg PD_VERSION_$t and PD_SHA256_$t are required"; exit 1; }; \
      curl -fsSL -o "/tmp/$n.zip" "https://github.com/projectdiscovery/$n/releases/download/v$v/${n}_${v}_linux_amd64.zip"; \
      echo "$h  /tmp/$n.zip" | sha256sum -c -; \
      unzip -q -o "/tmp/$n.zip" "$n" -d /usr/local/bin; chmod 0755 "/usr/local/bin/$n"; rm -f "/tmp/$n.zip"; \
    done \
 && apt-get purge -y curl unzip && apt-get autoremove -y && rm -rf /var/lib/apt/lists/*

RUN groupadd --system --gid 10004 novrsoc-vlm \
 && useradd --system --uid 10004 --gid novrsoc-vlm --home-dir /nonexistent --no-create-home --shell /usr/sbin/nologin novrsoc-vlm

WORKDIR /srv/vlm-engines
COPY services/vms-worker/requirements.lock requirements.lock
RUN pip install --no-deps -r requirements.lock && pip check
COPY services/vms-worker/v2_adapter.py services/vms-worker/worker.py services/vms-worker/gmp.py services/vlm-engines/vlm_engines.py ./
RUN python -m compileall -q . && nmap --version | head -1 && HOME=/tmp subfinder -version 2>&1 | tail -1

ARG NOVRSOC_GIT_SHA=unknown
LABEL org.opencontainers.image.title="novrsoc-vlm-engines" org.opencontainers.image.revision="${NOVRSOC_GIT_SHA}" \
      org.opencontainers.image.description="NovrSOC VLM discovery engines: Nmap, Subfinder, dnsx, httpx (scope-bound, unprivileged)"
ENV NOVRSOC_GIT_SHA=${NOVRSOC_GIT_SHA}
# The service user has no home directory. The ProjectDiscovery tools write a config directory under $HOME and exit with an error without one
# (subfinder -version fails), so point HOME at the writable tmpfs the compose file mounts on /tmp.
ENV HOME=/tmp

USER novrsoc-vlm:novrsoc-vlm
CMD ["python", "vlm_engines.py"]
