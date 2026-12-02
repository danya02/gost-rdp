# Migrating off OpenSSL 3 (gost-engine → gostprov)

Status 2026-12-02: not possible yet. The package is pinned to Arch's `openssl-3` (3.5 LTS).

## Why we can't move today

Gateways of this kind may speak only TLS 1.2 `GOST2012-KUZNYECHIK-KUZNYECHIKOMAC`. OpenSSL 4 removed the
ENGINE API that gost-engine uses. Its provider, `gostprov`, is the intended replacement.

Tested (OpenSSL 4.1.0, gost-engine af2b7e6 / v3.0.5-2, client side only):

- gostprov compiles against OpenSSL 4 and loads; `kuznyechik-ctr-acpkm-omac` and
  `kuznyechik-mac` are listed.
- `openssl ciphers -v 'ALL:@SECLEVEL=0'` shows no GOST suites, and `s_client -cipher
  GOST2012-KUZNYECHIK-KUZNYECHIKOMAC:@SECLEVEL=0` fails with "no cipher match".

Gaps found:

1. gostprov has no `ASYM_CIPHER` (TODO in its README.prov.md). Presumably needed for the TLS 1.2
   GOST key transport; not confirmed in the libssl source.
2. `strings libssl.so.4` lacks `gost-mac`, `gost-mac-12`, `magma-mac`, `kuznyechik-mac`, which
   `libssl.so.3` has. Inference: the lookup that enabled these suites went away with engines, so
   libssl itself may need a patch. Not confirmed in the source.

## When to look again

- a gost-engine release mentions ASYM_CIPHER or TLS 1.2 in the provider
- OpenSSL restores provider-based GOST TLS 1.2 suites
- the gateway offers TLS 1.3 (gostprov's TLS work targets 1.3, but needs an OpenSSL patch:
  `patches/openssl-tls1.3.patch` in gost-engine)
- Arch drops `openssl-3`, or 3.5 LTS ends (expected 2030; check). Fallback: build a private
  OpenSSL 3.5 into /opt/gost-rdp.

## How to retest

```sh
# in a directory with a gost-engine checkout (with submodules)
b=$(mktemp -d)
cmake -S gost-engine -B $b -G Ninja -DCMAKE_BUILD_TYPE=Release \
  -DOPENSSL_ROOT_DIR=/usr -DOPENSSL_ENGINES_DIR=$b/eng
cmake --build $b --target gost_prov
cat > $b/p.cnf <<END
openssl_conf = d
[d]
providers = p
[p]
default = def
gostprov = g
[def]
activate = 1
[g]
module = $b/bin/gostprov.so
activate = 1
END
OPENSSL_CONF=$b/p.cnf openssl ciphers -v 'ALL:@SECLEVEL=0' | grep -i gost
```

If suites appear, try `openssl s_client -connect GATEWAY:443 -tls1_2 -cipher
'GOST2012-KUZNYECHIK-KUZNYECHIKOMAC:@SECLEVEL=0'`. Then the inner client-cert handshake must work
too (GOST signature with the client key), and `gost-pfx2pem` can go back to the openssl CLI.
