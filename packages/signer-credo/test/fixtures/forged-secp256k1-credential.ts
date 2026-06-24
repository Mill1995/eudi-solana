/**
 * A FORGED SD-JWT VC for the curve-pinning negative test (P2-T09): the holder self-signs an entirely
 * fake credential with an attacker-chosen `iss: https://backend.issuer.eudiw.dev` using a **secp256k1**
 * key (NOT P-256), and advertises `alg: ES256` with the self-signed cert in `x5c`. The 64-byte
 * signature self-verifies against the secp256k1 cert, so ONLY pinning the curve to P-256 rejects it —
 * this fixture would pass a verifier that trusts the header `alg` and doesn't check the curve.
 *
 * Generated once (not a real credential):
 *   openssl ecparam -name secp256k1 -genkey -noout -out k.pem
 *   openssl req -new -x509 -key k.pem -days 3650 -subj "/CN=Forged DS - secp256k1/O=attacker/C=UT" …
 *   then sign {alg:ES256,x5c:[cert]} . {iss,vct,iat} with the secp256k1 key (ECDSA sha256, ieee-p1363).
 */
export const FORGED_SECP256K1_COMPACT =
  "eyJhbGciOiJFUzI1NiIsInR5cCI6ImRjK3NkLWp3dCIsIng1YyI6WyJNSUlCMFRDQ0FYaWdBd0lCQWdJVVB2bHNJYkc4MGVWWitqeDBMKzNMV0QzWVVLTXdDZ1lJS29aSXpqMEVBd0l3UURFZU1Cd0dBMVVFQXd3VlJtOXlaMlZrSUVSVElDMGdjMlZqY0RJMU5tc3hNUkV3RHdZRFZRUUtEQWhoZEhSaFkydGxjakVMTUFrR0ExVUVCaE1DVlZRd0hoY05Nall3TmpJek1UY3lNREV3V2hjTk16WXdOakl3TVRjeU1ERXdXakJBTVI0d0hBWURWUVFEREJWR2IzSm5aV1FnUkZNZ0xTQnpaV053TWpVMmF6RXhFVEFQQmdOVkJBb01DR0YwZEdGamEyVnlNUXN3Q1FZRFZRUUdFd0pWVkRCV01CQUdCeXFHU000OUFnRUdCU3VCQkFBS0EwSUFCRjN5VFBaQ1p4SHNjUTJwRDFMRkJvWWtPRTNycjM0aE9jVE1YNW03OGNJWlBHeis4NGNWVG0zWWpyTXljV1FSYUJSb1dsYmprN3U4UjE4Q1EvVzRTRkdqVXpCUk1CMEdBMVVkRGdRV0JCUXpoMklIMlBvYng0Mk9EZTI0U09zc3lvKytDakFmQmdOVkhTTUVHREFXZ0JRemgySUgyUG9ieDQyT0RlMjRTT3NzeW8rK0NqQVBCZ05WSFJNQkFmOEVCVEFEQVFIL01Bb0dDQ3FHU000OUJBTUNBMGNBTUVRQ0lCbEIxSkFONlFqMEdvakFzSERaazNQT0dDMk9yOFl4R2QzbUQ1aFJWTHhNQWlCMnZOVVBLb0k0eTJ3c1Y5bGk3UUhuRlgrdUpnQTA5L21vTkIwK1ZaUFlZdz09Il19.eyJpc3MiOiJodHRwczovL2JhY2tlbmQuaXNzdWVyLmV1ZGl3LmRldiIsInZjdCI6InVybjpldWRpOnBpZDoxIiwiaWF0IjoxNzUwMDAwMDAwfQ.9_TpwmRV1Szt6im7XjxXWsx4ietlasXdwfcEQ7ulOPDzIm_5nzRhJxTHCTjcZ3Y5pnfl3nZ_sNc6LgFhEebAkw~";
