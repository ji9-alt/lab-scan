FROM debian:bookworm-slim

RUN apt-get update \
 && apt-get install -y --no-install-recommends openssh-server nginx openssl \
 && rm -rf /var/lib/apt/lists/* \
 && mkdir -p /run/sshd /etc/nginx/ssl \
 && echo 'root:labonly' | chpasswd \
 && sed -i 's/#PermitRootLogin.*/PermitRootLogin yes/' /etc/ssh/sshd_config \
 && openssl req -x509 -nodes -newkey rsa:2048 -days 365 \
      -keyout /etc/nginx/ssl/lab.key -out /etc/nginx/ssl/lab.crt \
      -subj "/CN=lab-scan.local/O=Lab Scan/C=US" \
      -addext "subjectAltName=DNS:lab-scan.local,DNS:localhost,IP:127.0.0.1" \
 && printf '%s\n' \
      'server {' \
      '  listen 80 default_server;' \
      '  listen 8080;' \
      '  location / { return 200 "lab-scan-target\n"; }' \
      '}' \
      'server {' \
      '  listen 443 ssl default_server;' \
      '  ssl_certificate /etc/nginx/ssl/lab.crt;' \
      '  ssl_certificate_key /etc/nginx/ssl/lab.key;' \
      '  location / { return 200 "lab-scan-target-tls\n"; }' \
      '}' \
      > /etc/nginx/sites-available/default

EXPOSE 22 80 443 8080

CMD ["/bin/bash", "-c", "/usr/sbin/sshd && nginx -g 'daemon off;'"]
