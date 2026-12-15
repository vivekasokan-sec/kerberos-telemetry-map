FROM debian:bookworm-slim
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      samba \
      samba-ad-provision \
      samba-dsdb-modules \
      samba-vfs-modules \
      winbind \
      krb5-user \
      ldb-tools \
      smbclient \
 && rm -rf /var/lib/apt/lists/*
RUN useradd --create-home --uid 10001 --shell /usr/sbin/nologin viveka
USER viveka
