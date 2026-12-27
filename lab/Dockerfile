# One small image for every lab container. Compose picks which program each one runs.
FROM python:3.12-slim@sha256:df5f432ededef71dda688441d1e57f631b2427541ac6cce5cf65da41745d3f76
RUN apt-get update \
 && apt-get install -y --no-install-recommends openssh-server openssh-client sudo iproute2 \
 && rm -rf /var/lib/apt/lists/* /etc/ssh/ssh_host_*
COPY sshd_config /etc/ssh/sshd_config
COPY session-log askpass /usr/local/bin/
RUN chmod 755 /usr/local/bin/session-log /usr/local/bin/askpass && mkdir -p /run/sshd
COPY *.py /lab/
WORKDIR /lab
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1
