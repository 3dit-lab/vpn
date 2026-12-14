location = /happ-link-probe {
    allow 10.77.241.1;
    allow 10.77.242.1;
    allow 10.77.242.3;
    allow 10.77.242.5;
    allow 10.77.242.7;
    allow 10.77.242.9;
    deny all;
    gzip off;
    default_type application/octet-stream;
    alias /var/www/vpn/happ-link-probe.bin;
}
