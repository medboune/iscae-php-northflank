FROM php:8.4-apache

RUN a2enmod rewrite headers \
    && docker-php-ext-install opcache \
    && php -m | grep -ix 'curl' \
    && sed -ri '/<Directory \/var\/www\/>/,/<\/Directory>/ s!AllowOverride None!AllowOverride All!' /etc/apache2/apache2.conf \
    && printf '%s\n' \
        'ServerTokens Prod' \
        'ServerSignature Off' \
        > /etc/apache2/conf-available/iscae-security.conf \
    && a2enconf iscae-security \
    && printf '%s\n' \
        'opcache.enable=1' \
        'opcache.memory_consumption=64' \
        'opcache.interned_strings_buffer=8' \
        'opcache.max_accelerated_files=10000' \
        'opcache.validate_timestamps=0' \
        'opcache.save_comments=1' \
        'realpath_cache_size=4096K' \
        'memory_limit=256M' \
        'max_execution_time=180' \
        'default_socket_timeout=180' \
        'expose_php=0' \
        > /usr/local/etc/php/conf.d/iscae-performance.ini \
    && printf '%s\n' \
        '<IfModule mpm_prefork_module>' \
        '    ServerLimit 8' \
        '    StartServers 2' \
        '    MinSpareServers 1' \
        '    MaxSpareServers 3' \
        '    MaxRequestWorkers 8' \
        '    MaxConnectionsPerChild 1000' \
        '</IfModule>' \
        > /etc/apache2/mods-available/mpm_prefork.conf

COPY index.php /var/www/html/index.php
COPY .htaccess /var/www/html/.htaccess

RUN chown -R www-data:www-data /var/www/html \
    && chmod 0644 /var/www/html/index.php /var/www/html/.htaccess

ENV UPSTREAM_URL=https://www.iscae.mr \
    PUBLIC_ORIGIN=auto \
    ALLOWED_HOSTS=iscae.edu.mr,www.iscae.edu.mr,*.code.run,localhost,127.0.0.1 \
    COOKIE_DOMAIN= \
    CACHE_DIR=/tmp/iscae-cache \
    CACHE_MAX_MB=64 \
    CACHE_MAX_ITEM_MB=16 \
    MAX_TEXT_MB=8 \
    STATIC_CACHE_TTL=604800 \
    HTML_CACHE_TTL=30 \
    CONNECT_TIMEOUT=10 \
    REQUEST_TIMEOUT=180

EXPOSE 80

HEALTHCHECK --interval=30s --timeout=10s --start-period=20s --retries=3 \
    CMD php -r 'exit(@file_get_contents("http://127.0.0.1/_proxy_health") === false ? 1 : 0);'
