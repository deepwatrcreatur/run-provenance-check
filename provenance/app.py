"""Sign in as a GitHub App. Prints a token that works for one repository for an hour."""
import argparse, base64, json, subprocess, time, urllib.request

API = "https://api.github.com"


def b64(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def app_jwt(app_id, key_file):
    now = int(time.time())
    parts = [{"alg": "RS256", "typ": "JWT"}, {"iat": now - 60, "exp": now + 540, "iss": str(app_id)}]
    text = ".".join(b64(json.dumps(p).encode()) for p in parts)
    sig = subprocess.run(["openssl", "dgst", "-sha256", "-sign", key_file], input=text.encode(), capture_output=True, check=True).stdout
    return f"{text}.{b64(sig)}"


def call(method, path, token, body=None):
    req = urllib.request.Request(API + path, method=method, data=json.dumps(body).encode() if body is not None else None,
                                 headers={"Authorization": f"Bearer {token}", "Accept": "application/vnd.github+json",
                                          "X-GitHub-Api-Version": "2022-11-28", "User-Agent": "run-provenance-check"})
    with urllib.request.urlopen(req, timeout=30) as r:
        return json.load(r)


def installation_token(app_id, key_file, repo):
    jwt = app_jwt(app_id, key_file)
    install = call("GET", f"/repos/{repo}/installation", jwt)
    return call("POST", f"/app/installations/{install['id']}/access_tokens", jwt, {"repositories": [repo.split("/")[1]]})["token"]


def main():
    p = argparse.ArgumentParser(description=__doc__)
    for name in ("app-id", "key", "repo"):
        p.add_argument("--" + name, required=True)
    a = p.parse_args()
    print(installation_token(a.app_id, a.key, a.repo))


if __name__ == "__main__":
    main()
