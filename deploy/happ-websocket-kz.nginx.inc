location = /happ-connect {
    proxy_pass https://10.77.241.2;
    proxy_bind 10.77.241.1;
    proxy_ssl_server_name on;
    proxy_ssl_name fi-2-vpn.3dit.ru;
    proxy_ssl_verify on;
    proxy_ssl_verify_depth 3;
    proxy_ssl_trusted_certificate /etc/ssl/certs/ca-certificates.crt;
    proxy_http_version 1.1;
    proxy_set_header Host fi-2-vpn.3dit.ru;
    proxy_set_header Upgrade $http_upgrade;
    proxy_set_header Connection "upgrade";
    proxy_connect_timeout 5s;
    proxy_read_timeout 300s;
}
