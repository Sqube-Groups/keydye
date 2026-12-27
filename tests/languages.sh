#!/bin/bash
# Builds a small project twice, once clean and once with a leaked key, and checks that keydye tells them apart.
# Use: tests/languages.sh go
# shellcheck disable=SC2016  # the build has to see $SHOP_KEY, not this script
set -euo pipefail
PYTHONPATH=$(cd "$(dirname "$0")/.." && pwd)
export PYTHONPATH PYTHONDONTWRITEBYTECODE=1
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cd "$work"

expect() {
    local wanted=$1 code=0
    python3 -m keydye --secret SHOP_KEY -- bash -c "$2" || code=$?
    [ "$code" = "$wanted" ] || { echo "$language: expected $wanted, got $code"; exit 1; }
}

language=$1
case $language in
go)
    go mod init shop
    printf 'package main\nvar key = "none"\nfunc main() { println(key) }\n' >main.go
    expect 0 'go build -o shop .'
    expect 1 'go build -ldflags "-X main.key=$SHOP_KEY" -o shop .' ;;
rust)
    cargo init --name shop
    expect 0 'cargo build --release'
    echo 'fn main() { println!("{}", env!("SHOP_KEY")); }' >src/main.rs
    expect 1 'cargo build --release' ;;
java)
    echo 'public class Shop { public static void main(String[] a) { System.out.println("shop"); } }' >Shop.java
    expect 0 'javac -d out Shop.java && jar cf shop.jar -C out .'
    expect 1 'echo "key=$SHOP_KEY" >out/shop.properties && jar cf shop.jar -C out . && rm -r out' ;;
dotnet)
    dotnet new console -n shop -o .
    expect 0 'dotnet publish -c Release -o out'
    # .NET keeps text as UTF-16
    expect 1 'echo "class Settings { public string Key = \"$SHOP_KEY\"; }" >Settings.cs && dotnet publish -c Release -o out && rm Settings.cs' ;;
c)
    printf '#include <stdio.h>\n#ifndef KEY\n#define KEY "none"\n#endif\nint main(void) { puts(KEY); }\n' >shop.c
    expect 0 'cc -o shop shop.c'
    expect 1 'cc -DKEY="\"$SHOP_KEY\"" -o shop shop.c' ;;
python)
    mkdir shop && echo 'x = 1' >shop/__init__.py
    printf '[project]\nname = "shop"\nversion = "1"\n[tool.setuptools]\npackages = ["shop"]\n' >pyproject.toml
    expect 0 'python3 -m pip wheel -q --no-deps -w dist .'
    expect 1 'echo "K = \"$SHOP_KEY\"" >shop/settings.py && python3 -m pip wheel -q --no-deps -w dist . && rm -r shop/settings.py build' ;;
php)
    echo '<?php echo "shop";' >index.php
    expect 0 'php -d phar.readonly=0 -r "(new Phar(\"shop.phar\"))->addFile(\"index.php\");"'
    expect 1 'php -d phar.readonly=0 -r "(new Phar(\"shop.phar\"))->addFromString(\"env.php\", getenv(\"SHOP_KEY\"));"' ;;
ruby)
    printf 'Gem::Specification.new { |s| s.name = "shop"; s.version = "1"; s.summary = "shop"; s.authors = ["Emma"]; s.files = Dir["*.rb"] }\n' >shop.gemspec
    echo 'puts 1' >shop.rb
    expect 0 'gem build shop.gemspec'
    expect 1 'echo "K = \"$SHOP_KEY\"" >settings.rb && gem build shop.gemspec && rm settings.rb' ;;
node)
    npm init -y >/dev/null && npm install --silent vite@5
    echo '<script type="module" src="/main.js"></script>' >index.html
    echo 'console.log("shop")' >main.js
    expect 0 'npx vite build'
    echo 'export default { define: { "process.env": process.env } }' >vite.config.mjs
    echo 'console.log(process.env)' >main.js
    expect 1 'npx vite build' ;;
*)
    echo "unknown: $language"; exit 2 ;;
esac
echo "$language: ok"
