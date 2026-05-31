import json
from urllib.parse import urlparse, parse_qs


def build_from_raw_http(raw_text):
    lines = raw_text.strip().split("\n")
    if not lines:
        return None
    first_line = lines[0].strip()
    parts = first_line.split(" ")
    if len(parts) < 2:
        return None
    method = parts[0].upper()
    path = parts[1]
    headers = {}
    body = ""
    i = 1
    while i < len(lines):
        line = lines[i].strip()
        if not line:
            i += 1
            break
        if ":" in line:
            k, v = line.split(":", 1)
            headers[k.strip()] = v.strip()
        i += 1
    body = "\n".join(lines[i:])
    host = headers.get("Host", "localhost")
    if ":" in host:
        hostname, port_str = host.rsplit(":", 1)
        try:
            port = int(port_str)
        except ValueError:
            hostname = host
            port = 80
    else:
        hostname = host
        port = 80
    protocol = "https" if port == 443 else "http"
    if port not in (80, 443):
        full_url = f"{protocol}://{hostname}:{port}{path}"
    else:
        full_url = f"{protocol}://{hostname}{path}"
    parsed = urlparse(full_url)
    content_type = 1
    ct = headers.get("Content-Type", "")
    if "application/json" in ct:
        content_type = 4
    params_in_url = {}
    if parsed.query:
        for k, v in parse_qs(parsed.query).items():
            params_in_url[k] = v[0] if len(v) == 1 else v
    params_in_body = {}
    if method == "POST" and body:
        if content_type == 4:
            try:
                json.loads(body)
            except:
                pass
        else:
            for k, v in parse_qs(body).items():
                params_in_body[k] = v[0] if len(v) == 1 else v
    return {
        "host": host,
        "port": port,
        "protocol": protocol,
        "method": method,
        "full_url": full_url,
        "headers": headers,
        "content_type": content_type,
        "body": body or "{}",
        "param_in_url": params_in_url,
        "param_in_body": params_in_body,
    }