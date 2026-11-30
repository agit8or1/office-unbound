#!/bin/sh
# Office Unbound PBX image: one image, four units (catalog telephony: command word = which one). Nothing else is runnable.
set -eu
case "${1:-}" in
  asterisk) exec /usr/sbin/asterisk -f -C /etc/asterisk/asterisk.conf ;;
  helper)   exec python3 /opt/ou-pbx/ou_pbx_helper.py ;;
  phone)    cd /opt/ou-pbx && exec python3 -m uvicorn phone_app:app --host 127.0.0.1 --port 8095 --no-access-log --proxy-headers --forwarded-allow-ips 127.0.0.1 ;;
  web)      exec nginx -c /etc/ou-pbx/nginx.conf -g "daemon off;" ;;
  *) echo "usage: asterisk | helper | phone | web" >&2; exit 2 ;;
esac
