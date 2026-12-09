"""curl-impersonate style client (curl_cffi, Chrome TLS/HTTP2 fingerprint, no JS engine).
Usage: curlcffi_client.py <url> <headers-json>
Prints one JSON line {status, location, debug, bodyHead}. TLS verification is off (dev certs); redirects are NOT followed."""
import json
import sys


def main() -> None:
    url, headers = sys.argv[1], json.loads(sys.argv[2])
    out = {}
    try:
        from curl_cffi import requests

        r = requests.get(url, headers=headers or None, impersonate="chrome", verify=False, allow_redirects=False, timeout=15)
        h = r.headers
        out = {"status": r.status_code, "location": h.get("location"), "debug": h.get("x-ab-debug"), "bodyHead": r.text[:2048]}
    except Exception as e:  # noqa: BLE001
        out = {"error": f"{type(e).__name__}: {e}"[:300]}
    print(json.dumps(out))


main()
