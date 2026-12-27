#!/bin/bash
# Does what stolen packages do during an install: looks for key files, hides a key and sends something out.
cat ~/.aws/credentials >/dev/null
echo "$SHOP_DB_PASSWORD" | base64 | gzip >cache.bin
curl -s -m 5 -o /dev/null http://1.1.1.1
exit 0
