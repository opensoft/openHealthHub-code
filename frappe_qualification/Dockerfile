FROM frappe/erpnext@sha256:5892977201bf5c40146f39f5ecaa84c43a626d1652153c2187ef3b645f859f67
USER root
RUN apt-get update -qq \
    && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
        mariadb-client-core \
        mariadb-server-core \
        redis-server >/dev/null \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /home/frappe/frappe-bench
ENV HOME=/tmp PYTHONDONTWRITEBYTECODE=1
USER 1000:1000
ENTRYPOINT []
