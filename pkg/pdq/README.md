# PDQ-256 compatibility

`Hash` takes opaque, already oriented 8-bit RGB in an `*image.NRGBA`. Both edges
must be 160–4096 pixels. Encode the returned bytes with `hex.EncodeToString(digest[:])`.
Quality ranges from 0 to 100. The package uses only the Go standard library.

This port targets the original-orientation C++ `pdq-photo-hasher` in
[Meta ThreatExchange at 91ea8f5c2d2117f40fc100e640d07f59bfaec18a](https://github.com/meta/ThreatExchange/tree/91ea8f5c2d2117f40fc100e640d07f59bfaec18a/pdq/cpp).
It follows the CLI's nearest-neighbor resize to 512×512 when either edge exceeds
512, even if this enlarges the other edge. Calling the upstream luma function
directly skips this resize and can give different results. Image decoding and
orientation are caller responsibilities. The luma buffer is bounded at 1 MiB.
Fixed cosine weights and explicit float32 product rounding keep the transform
independent of platform math libraries and fused multiply-add instructions.

Adapted from Meta's PDQ hashing, downscaling and hash formatting code under the
[BSD 3-Clause license](LICENSE). Include its notice, terms and disclaimer in
source distributions and in the documentation or materials for binaries.

## Reproduce the six test vectors

Run in the pinned revision's `pdq/cpp` directory. These synthetic P6 PPMs supply
the same RGB bytes as `TestReferenceVectors`. The observed output below is from
Linux amd64 with g++ 11.4.0 and the upstream Makefile.

```sh
make pdq-photo-hasher
python3 - <<'PY'
for w,h,s,b in [(160,160,8,0), (160,160,8,127), (381,211,0,0),
                (512,383,3,0), (263,513,3,0), (4096,160,4,0)]:
    rgb = bytes(b + ((c & 255) >> s) for y in range(h) for x in range(w)
                for c in (3*x + 5*y, x*y + 7*y, x ^ (11*y)))
    with open(f"vector-{w}x{h}-{s}-{b}.ppm", "wb") as f:
        f.write(f"P6\n{w} {h}\n255\n".encode() + rgb)
PY
./pdq-photo-hasher vector-*.ppm
```

```text
0000000000000000000000000000000000000000000000000000000000000000,0,vector-160x160-8-0.ppm
0000113400002c4b8200554b113400002c4b554b1134cc5313a01134585e1134,0,vector-160x160-8-127.ppm
8faf7514eaaf5514902b7554aaaf751488af5554aaaf5554a03b7511aaaf7510,41,vector-263x513-3-0.ppm
aae8ff4890cafb4892e89f4895e8df04ba40d0f9fa41d0c9be43d0edda4cd0ec,100,vector-381x211-0-0.ppm
aaaa55555555aaaaffffaaaa00000000aaaa2aaaaaaaffffaaaaeaaaaaaaaaaa,7,vector-4096x160-4-0.ppm
af3a7a2a7332f322323a3722f332332a33323722333a33323332773f732a7722,38,vector-512x383-3-0.ppm
```

From the Go module root, run `CGO_ENABLED=0 go test ./pkg/pdq` offline.
