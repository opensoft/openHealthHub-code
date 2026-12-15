FROM debian:trixie-slim@sha256:ab3b3c8c5159eebfca4376430132d53c4d425f869c765ecbe47177a030da575d
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
    php8.4-cli php8.4-bcmath php8.4-curl php8.4-gd php8.4-imagick php8.4-intl php8.4-ldap \
    php8.4-mbstring php8.4-mysql php8.4-redis php8.4-soap php8.4-xml php8.4-zip \
    mariadb-server-core mariadb-client-core openssl python3 composer
USER nobody
