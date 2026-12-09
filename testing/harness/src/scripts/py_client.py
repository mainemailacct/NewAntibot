"""Python HTTP client driver. Usage: py_client.py <requests|httpx> <url> <headers-json>
Prints one JSON line {status, location, debug, bodyHead}. TLS verification is off (dev certs);
redirects are NOT followed so the first response is observed."""
import json
import sys


def main() -> None:
    lib, url, headers = sys.argv[1], sys.argv[2], json.loads(sys.argv[3])
    out = {}
    try:
        if lib == "requests":
            import requests, urllib3

            urllib3.disable_warnings()
            r = requests.get(url, headers=headers or None, verify=False, allow_redirects=False, timeout=15)
            h = r.headers
            out = {"status": r.status_code, "location": h.get("location"), "debug": h.get("x-ab-debug"), "bodyHead": r.text[:2048]}
        elif lib == "httpx":
            import httpx

            with httpx.Client(http2=True, verify=False, follow_redirects=False, timeout=15) as c:
                r = c.get(url, headers=headers or None)
                h = r.headers
                out = {
                    "status": r.status_code,
                    "location": h.get("location"),
                    "debug": h.get("x-ab-debug"),
                    "bodyHead": r.text[:2048],
                    "httpVersion": r.http_version,
                }
        else:
            out = {"error": "unknown lib " + lib}
    except Exception as e:  # noqa: BLE001
        out = {"error": f"{type(e).__name__}: {e}"[:300]}
    print(json.dumps(out))


main()
