location = /happ-connect {
    proxy_pass https://happ_kz_paths;
    proxy_ssl_server_name on;
    proxy_ssl_name vpn.3dit.ru;
    proxy_ssl_verify on;
    proxy_ssl_verify_depth 3;
    proxy_ssl_trusted_certificate /etc/ssl/certs/ca-certificates.crt;
    proxy_http_version 1.1;
    proxy_set_header Host vpn.3dit.ru;
    proxy_set_header Upgrade $http_upgrade;
    proxy_set_header Connection "upgrade";
    proxy_connect_timeout 3s;
    proxy_next_upstream error timeout http_502 http_503 http_504;
    proxy_read_timeout 300s;
}
