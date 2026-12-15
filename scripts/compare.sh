#!/usr/bin/env bash
# Black-box comparison with the sslscan installed on the system. Starts
# openssl s_server instances on 127.0.0.1 and ::1 (never any other
# address) with different protocol, cipher, group and certificate
# settings, scans each with sslscan and sslscan-rs using the same options,
# and compares the output after removing the program banner and the XML
# <document> line. Every server is stopped on exit.
set -u

RS="${RS_BIN:-./target/release/sslscan-rs}"
ORIG="${ORIG_BIN:-$(command -v sslscan || true)}"

if [ -z "$ORIG" ] || [ ! -x "$ORIG" ]; then
    echo "sslscan not found, skipping comparison"
    exit 0
fi
if ! command -v openssl > /dev/null; then
    echo "openssl not found, skipping comparison"
    exit 0
fi
if [ ! -x "$RS" ]; then
    echo "build the release binary first: cargo build --release"
    exit 1
fi
RS="$(cd "$(dirname "$RS")" && pwd)/$(basename "$RS")"

dir="$(mktemp -d "${TMPDIR:-/tmp}/sslscan-rs-compare.XXXXXX")"
servers=()
cleanup() {
    for p in "${servers[@]}"; do
        kill "$p" 2> /dev/null
    done
    wait 2> /dev/null
    rm -rf "$dir"
}
trap cleanup EXIT

pass=0
diffs=0
failed=()

free_port() {
    python3 -c 'import socket,sys; s=socket.socket(socket.AF_INET6 if ":" in sys.argv[1] else socket.AF_INET); s.bind((sys.argv[1], 0)); print(s.getsockname()[1])' "$1"
}

# Certificates for the servers, made fresh for every run.
cd "$dir" || exit 1
openssl req -x509 -newkey rsa:2048 -nodes -days 30 -subj /CN=localhost \
    -addext subjectAltName=DNS:localhost,IP:127.0.0.1 -keyout rsa.key -out rsa.crt 2> /dev/null
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 30 \
    -subj "/C=US/O=Test/CN=ec.test" -keyout ec.key -out ec.crt 2> /dev/null
openssl req -x509 -newkey rsa:1024 -sha1 -nodes -days 30 -subj /CN=weak.test \
    -keyout weak.key -out weak.crt 2> /dev/null
openssl req -x509 -newkey rsa:2048 -nodes -subj /CN=expired.test \
    -not_before 20200101000000Z -not_after 20210101000000Z -keyout old.key -out old.crt 2> /dev/null
openssl req -x509 -newkey rsa:4096 -nodes -days 30 -subj /CN=big.test \
    -keyout big.key -out big.crt 2> /dev/null
openssl dhparam -out dh1024.pem 1024 2> /dev/null

# serve NAME HOST CERT ARGS... -> starts s_server, sets $port
serve() {
    local name="$1" host="$2" cert="$3"
    shift 3
    port="$(free_port "$host")"
    local accept="$host:$port"
    case "$host" in *:*) accept="[$host]:$port" ;; esac
    openssl s_server -accept "$accept" -cert "$cert.crt" -key "$cert.key" -www -quiet "$@" \
        > "$dir/$name.log" 2>&1 &
    servers+=($!)
    for _ in $(seq 50); do
        if ss -ltn | grep -q ":$port "; then
            return 0
        fi
        sleep 0.1
    done
    echo "server $name did not start"
    return 1
}

# Removes the program banner (everything before "Connected to", the XML
# declaration or an error) and the XML <document> line, which names the
# program and its version.
mask() {
    grep -v '^<document ' | sed -n '/Connected to\|^<?xml\|ERROR:/,$p'
}

# compare LABEL TARGET OPTIONS...
compare() {
    local label="$1" target="$2"
    shift 2
    # Standard output and standard error are compared one after the
    # other, so buffering does not change their order.
    for tool in orig rs; do
        local prog="$ORIG"
        [ "$tool" = rs ] && prog="$RS"
        timeout 120 "$prog" "$@" "$target" < /dev/null > "$dir/$tool.stdout" 2> "$dir/$tool.stderr"
        { mask < "$dir/$tool.stdout"; echo "--- stderr"; cat "$dir/$tool.stderr"; } > "$dir/$tool.out"
    done
    if cmp -s "$dir/orig.out" "$dir/rs.out"; then
        echo "ok    $label"
        pass=$((pass + 1))
    else
        echo "diff  $label"
        diff "$dir/orig.out" "$dir/rs.out" | sed 's/^/      /' | head -${DIFF_LINES:-12}
        diffs=$((diffs + 1))
        failed+=("$label")
    fi
}

serve default 127.0.0.1 rsa
compare "default server, colour" "127.0.0.1:$port"
compare "default server, --no-colour" "127.0.0.1:$port" --no-colour
compare "default server, --show-sigs" "127.0.0.1:$port" --no-colour --show-sigs
compare "default server, --iana-names --show-cipher-ids" "127.0.0.1:$port" --no-colour --iana-names --show-cipher-ids
compare "default server, --tls12 --no-cipher-details" "127.0.0.1:$port" --no-colour --tls12 --no-cipher-details
compare "default server, --tls10 --tls11" "127.0.0.1:$port" --no-colour --tls10
compare "default server, --no-groups --no-ciphersuites" "127.0.0.1:$port" --no-colour --no-groups --no-ciphersuites
compare "default server, --show-certificate (cert only)" "127.0.0.1:$port" --no-colour --show-certificate \
    --no-ciphersuites --no-groups --no-heartbleed --no-fallback --no-renegotiation --no-compression
compare "default server, --xml=-" "127.0.0.1:$port" --xml=-

serve tls13 127.0.0.1 rsa -tls1_3 -ciphersuites TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256 -groups P-384:X25519
compare "TLS 1.3 only, two suites, two groups" "127.0.0.1:$port"
compare "TLS 1.3 only, --show-sigs --xml=-" "127.0.0.1:$port" --show-sigs --xml=-

serve tls12 127.0.0.1 ec -tls1_2 -cipher ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-SHA:ECDHE-ECDSA-CHACHA20-POLY1305 -serverpref
compare "TLS 1.2 only, ECDSA certificate, server order" "127.0.0.1:$port"
compare "TLS 1.2 only, ECDSA, --show-sigs --no-colour" "127.0.0.1:$port" --no-colour --show-sigs

serve legacy 127.0.0.1 weak -tls1 -cipher 'ALL:@SECLEVEL=0' -dhparam dh1024.pem
compare "TLS 1.0 only, 1024-bit SHA-1 certificate, DHE 1024" "127.0.0.1:$port"

serve null 127.0.0.1 rsa -tls1_2 -cipher 'NULL-SHA256:NULL-SHA:AES128-SHA:@SECLEVEL=0'
compare "TLS 1.2 with NULL ciphers" "127.0.0.1:$port"

serve dhe 127.0.0.1 big -no_tls1_3 -cipher 'DHE-RSA-AES256-GCM-SHA384:DHE-RSA-AES128-SHA:ECDHE-RSA-AES128-SHA' -groups P-256:P-521
compare "TLS 1.0 to 1.2, DHE and ECDHE on P-256/P-521, 4096-bit key" "127.0.0.1:$port"

serve expired 127.0.0.1 old
compare "expired certificate" "127.0.0.1:$port" --no-colour --no-ciphersuites --no-groups
compare "expired certificate, colour" "127.0.0.1:$port" --no-ciphersuites --no-groups

serve v6 ::1 rsa -tls1_2 -cipher ECDHE-RSA-AES256-GCM-SHA384:AES128-SHA
compare "IPv6 server on ::1" "[::1]:$port" --no-colour
compare "IPv6 server, --sni-name and --sleep" "[::1]:$port" --no-colour --sni-name=localhost --sleep=1 --no-groups

# STARTTLS: a small front end on 127.0.0.1 runs the plain text part and
# then relays the bytes to an s_server.
cat > "$dir/starttls.py" << 'PY'
import socket, sys, threading
proto, backend = sys.argv[1], int(sys.argv[2])
srv = socket.socket()
srv.bind(("127.0.0.1", 0))
srv.listen(64)
print(srv.getsockname()[1], flush=True)
script = {
    "smtp": (b"220 test ESMTP\r\n", [b"250-test\r\n250-STARTTLS\r\n250 OK\r\n", b"220 ready\r\n"]),
    "imap": (b"* OK IMAP ready\r\n", None),
    "pop3": (b"+OK POP3 ready\r\n", [b"+OK begin TLS\r\n"]),
    "ftp": (b"220 FTP ready\r\n", [b"234 AUTH TLS OK\r\n"]),
}
def line(c):
    b = b""
    while not b.endswith(b"\n"):
        x = c.recv(1)
        if not x:
            break
        b += x
    return b
def pipe(a, b):
    try:
        while True:
            d = a.recv(65536)
            if not d:
                break
            b.sendall(d)
    except OSError:
        pass
    for s in (a, b):
        try:
            s.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
def handle(c):
    try:
        greeting, replies = script[proto]
        c.sendall(greeting)
        if proto == "imap":
            while True:
                l = line(c)
                if not l:
                    return
                tag = l.split(b" ")[0]
                if b"STARTTLS" in l.upper():
                    c.sendall(tag + b" OK begin TLS\r\n")
                    break
                c.sendall(b"* CAPABILITY IMAP4rev1 STARTTLS\r\n" + tag + b" OK\r\n")
        else:
            for r in replies:
                if not line(c):
                    return
                c.sendall(r)
        b = socket.create_connection(("127.0.0.1", backend))
        threading.Thread(target=pipe, args=(c, b), daemon=True).start()
        pipe(b, c)
    except OSError:
        pass
while True:
    c, _ = srv.accept()
    threading.Thread(target=handle, args=(c,), daemon=True).start()
PY

serve backend 127.0.0.1 rsa -tls1_2 -cipher ECDHE-RSA-AES128-GCM-SHA256:AES256-SHA
backend="$port"
for proto in smtp imap pop3 ftp; do
    coproc FRONT { exec python3 -u "$dir/starttls.py" "$proto" "$backend"; }
    servers+=("$FRONT_PID")
    read -r port <&"${FRONT[0]}"
    compare "STARTTLS $proto" "127.0.0.1:$port" --no-colour --no-groups "--starttls-$proto"
    kill "$FRONT_PID" 2> /dev/null
    wait "$FRONT_PID" 2> /dev/null
done

compare "closed port" "127.0.0.1:1" --no-colour

echo
echo "$pass of $((pass + diffs)) cases match"
if [ "$diffs" -gt 0 ]; then
    echo "differences:"
    printf '  %s\n' "${failed[@]}"
fi
exit 0
