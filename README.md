<img src="web/public/logo.svg" width="72" alt="">

# Resolvane

Points every name the right way.

Resolvane is a small DNS filtering forwarder for one computer. It answers DNS queries on 127.0.0.1, blocks ad, tracker and malware domains from lists you choose, and sends the rest to an upstream server over DNS over TLS. It is one Go program with a dashboard built in.

## What it does

- Blocks domains and their subdomains from local lists in hosts or plain-domain format. Allow rules always win. A tracker hidden behind a CNAME is blocked too.
- Forwards over TLS with certificate checks, TCP or UDP, with timeouts and failover between servers.
- Caches answers by their TTL, including negative answers, with an entry and a size limit.
- Uses random query ids and source ports, and accepts only replies that match the question.
- Drops public answers that point to private addresses (DNS rebinding).
- Limits queries per client.
- Keeps no query history unless you turn it on. History stays in memory and is erased when you turn it off.
- Refuses to start as an open resolver. A listener outside loopback must use a private address and name its allowed private clients.

## Build

You need Go 1.27 and Node 26.

```
cd web
npm ci
npm run build
cd ..
go build -trimpath -o bin/resolvane.exe ./cmd/resolvane
```

On Linux or macOS, drop `.exe`. Only Windows 11 has been tested.

## Use

```
bin/resolvane.exe init
bin/resolvane.exe check
bin/resolvane.exe run
```

`init` writes `resolvane.json`. It listens on 127.0.0.1:5300 with the dashboard on http://127.0.0.1:5380, and uses Quad9 and Cloudflare over TLS. No list is active until you add one:

```json
"blocking": {
  "mode": "zero",
  "lists": [{ "name": "starter", "path": "lists/starter.txt" }],
  "rules_file": "rules.json"
}
```

Paths are relative to the config file. `mode` is `zero` (answer 0.0.0.0) or `nxdomain`. The starter list holds only 20 well-known domains, so download a larger list for real coverage. Set `"exact": true` on a list to leave subdomains alone. For a name that should resolve to a private address, add it to `rebinding.allow`.

Real output with the starter list:

```
> resolvane lookup -server 127.0.0.1:42090 example.com
NOERROR in 130 ms
example.com	111	A	104.20.23.154
example.com	111	A	172.66.147.243
> resolvane lookup -server 127.0.0.1:42090 ads.doubleclick.net
NOERROR in 1 ms
ads.doubleclick.net	60	A	0.0.0.0
```

### Use it for the whole computer

Resolvane never changes your DNS settings. These steps have not been tested: Resolvane has only been run on other ports. Operating systems ask on port 53, so set `"listen": ["127.0.0.1:53"]`, start Resolvane and test it with `lookup -server 127.0.0.1:53`. Then set 127.0.0.1 as the DNS server of your network adapter in the system settings. To undo it, set the adapter back to automatic. While Resolvane is stopped, names will not resolve. It does not install itself as a service.

## Test

```
go vet ./...
go test ./...
go test ./internal/wire -run xxx -fuzz FuzzParse$ -fuzztime 30s
```

The tests use fake upstream servers on 127.0.0.1, ports 42000 to 42079. The parser is compared with `golang.org/x/net/dns/dnsmessage`. With Microsoft Edge installed and Resolvane running with the starter list, `npm run e2e` in `web` drives the dashboard.

## Limits

- It does not validate DNSSEC. It passes the records on when asked, and always clears the "authentic data" flag.
- Programs that use their own encrypted DNS bypass it. It asks Firefox to turn off its automatic mode.
- Any program on this computer can use the dashboard. The checks stop other websites, not local software.
- Lists are read from local files. It does not download or update them. Adblock syntax such as `||name^` is skipped and counted.
- Upstream servers must be given as IP addresses. DNS over HTTPS and QUIC are not supported.
- Dashboard rules last until restart unless `rules_file` is set.
- The Go race detector was not run, because it needs a C compiler that was not available.
