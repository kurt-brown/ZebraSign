// NIST P-256, P-384 and P-521 group arithmetic, Jacobian coordinates
// (a = -3 for all three).

function nistCurve({ name, p, q, b, Gx, Gy, len }) {
  const f = (a) => { const r = a % p; return r < 0n ? r + p : r; };
  const ZERO = [1n, 1n, 0n];
  const G = [Gx, Gy, 1n];

  const isZero = (P) => P[2] === 0n;
  function dbl(P) {
    if (isZero(P) || P[1] === 0n) return ZERO;
    const [X, Y, Z] = P;
    const delta = f(Z * Z), gamma = f(Y * Y), beta = f(X * gamma);
    const alpha = f(3n * (X - delta) * (X + delta));
    const X3 = f(alpha * alpha - 8n * beta);
    const Z3 = f((Y + Z) * (Y + Z) - gamma - delta);
    const Y3 = f(alpha * (4n * beta - X3) - 8n * gamma * gamma);
    return [X3, Y3, Z3];
  }
  function add(P, Q) {
    if (isZero(P)) return Q;
    if (isZero(Q)) return P;
    const [X1, Y1, Z1] = P, [X2, Y2, Z2] = Q;
    const Z1Z1 = f(Z1 * Z1), Z2Z2 = f(Z2 * Z2);
    const U1 = f(X1 * Z2Z2), U2 = f(X2 * Z1Z1);
    const S1 = f(Y1 * Z2 * Z2Z2), S2 = f(Y2 * Z1 * Z1Z1);
    const H = f(U2 - U1), r = f(2n * (S2 - S1));
    if (H === 0n) return r === 0n ? dbl(P) : ZERO;
    const I = f(4n * H * H), J = f(H * I), V = f(U1 * I);
    const X3 = f(r * r - J - 2n * V);
    const Y3 = f(r * (V - X3) - 2n * S1 * J);
    const Z3 = f(((Z1 + Z2) * (Z1 + Z2) - Z1Z1 - Z2Z2) * H);
    return [X3, Y3, Z3];
  }
  const neg = (P) => [P[0], f(-P[1]), P[2]];
  function mul(P, k) {
    let R = ZERO;
    for (let i = bitLength(k) - 1; i >= 0; i--) {
      R = dbl(R);
      if ((k >> BigInt(i)) & 1n) R = add(R, P);
    }
    return R;
  }
  function affine(P) {
    const zi = modpow(P[2], p - 2n, p), zi2 = f(zi * zi);
    return [f(P[0] * zi2), f(P[1] * zi2 * zi)];
  }
  // SEC1 compressed; the point at infinity is a single zero byte.
  function encode(P) {
    if (isZero(P)) return Uint8Array.of(0);
    const [x, y] = affine(P);
    return concatBytes(Uint8Array.of(2 | Number(y & 1n)), bigToBytes(x, len));
  }
  function encodeUncompressed(P) {
    const [x, y] = affine(P);
    return concatBytes(Uint8Array.of(4), bigToBytes(x, len), bigToBytes(y, len));
  }
  // Uncompressed SEC1 only (that's what OpenSSH uses). Cofactor is 1, so
  // on-curve is enough.
  function decode(u8) {
    if (u8.length !== 1 + 2 * len || u8[0] !== 4) return null;
    const x = bytesToBig(u8.subarray(1, 1 + len)), y = bytesToBig(u8.subarray(1 + len));
    if (x >= p || y >= p) return null;
    if (f(y * y) !== f(x * x * x - 3n * x + b)) return null;
    return [x, y, 1n];
  }
  return { name, p, q, len, G, ZERO, add, dbl, neg, mul, isZero, encode, encodeUncompressed, decode };
}

const P256 = nistCurve({
  name: 'p256', len: 32,
  p: 0xffffffff00000001000000000000000000000000ffffffffffffffffffffffffn,
  q: 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n,
  b: 0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604bn,
  Gx: 0x6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296n,
  Gy: 0x4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5n,
});

const P384 = nistCurve({
  name: 'p384', len: 48,
  p: 0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000ffffffffn,
  q: 0xffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973n,
  b: 0xb3312fa7e23ee7e4988e056be3f82d19181d9c6efe8141120314088f5013875ac656398d8a2ed19d2a85c8edd3ec2aefn,
  Gx: 0xaa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859f741e082542a385502f25dbf55296c3a545e3872760ab7n,
  Gy: 0x3617de4a96262c6f5d9e98bf9292dc29f8f41dbd289a147ce9da3113b5f0b8c00a60b1ce1d7e819d7a431d7c90ea0e5fn,
});

const P521 = nistCurve({
  name: 'p521', len: 66,
  p: (1n << 521n) - 1n,
  q: 0x01fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffa51868783bf2f966b7fcc0148f709a5d03bb5c9b8899c47aebb6fb71e91386409n,
  b: 0x0051953eb9618e1c9a1f929a21a0b68540eea2da725b99b315f3b8b489918ef109e156193951ec7e937b1652c0bd3bb1bf073573df883d2c34f1ef451fd46b503f00n,
  Gx: 0x00c6858e06b70404e9cd9e3ecb662395b4429c648139053fb521f828af606b4d3dbaa14b5e77efe75928fe1dc127a2ffa8de3348b3c1856a429bf97e7e31c2e5bd66n,
  Gy: 0x011839296a789a3bc0045c8a5fb42c7d1bd998f54449579b446817afbd17273e662c97ee72995ef42640c550b9013fad0761353c7086a272c24088be94769fd16650n,
});
