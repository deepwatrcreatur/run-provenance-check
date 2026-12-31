"""What each request means. Anything not listed here is refused.

Checked against the routes in Coder v2.40.4 (coderd/coderd.go and
coderd/workspaceapps/proxy.go). Recheck on every Coder upgrade.
"""
import re

U = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
N = r"[A-Za-z0-9._@-]+"

# (methods, path, kind, may upgrade to a two-way connection)
#   open   no person involved, or not yet known      agent  the workspace's own token
#   read   person must be known; nothing to log      others are logged
TABLE = [(m, re.compile(p), k, up) for m, p, k, up in [
    # A relay for encrypted traffic. A peer is only accepted after "coordinate".
    ("GET",      r"/derp", "open", True),
    ("GET",      r"/derp/latency-check|/healthz|/latency-check", "open", False),
    ("GET",      r"/api/v2/(buildinfo|users/first|users/authmethods|updatecheck)", "open", False),
    ("POST",     r"/api/v2/users/(first|login)", "open", False),
    ("GET",      r"/api/v2/workspaceagents/me/rpc", "agent", True),
    ("GET",      r"/api/v2/workspaceagents/me/(gitsshkey|external-auth|gitauth|reinit)", "agent", False),
    ("PATCH",    r"/api/v2/workspaceagents/me/(logs|app-status)", "agent", False),
    ("POST",     r"/api/v2/workspaceagents/me/log-source", "agent", False),
    ("GET",      r"/api/v2/derp-map", "read", True),

    ("GET",      rf"/api/v2/workspaceagents/(?P<agent>{U})/(pty|coordinate)", "connect", True),

    ("POST",     rf"/api/v2/(organizations/{N}/members|users)/{N}/workspaces", "create", False),
    ("POST",     rf"/api/v2/workspaces/(?P<ws>{U})/builds", "build", False),
    ("PUT",      rf"/api/v2/workspaces/(?P<ws>{U})/(autostart|autoupdates)", "schedule", False),
    ("PATCH|DELETE", rf"/api/v2/workspaces/(?P<ws>{U})/acl", "share", False),

    ("POST",     rf"/api/v2/organizations/{N}/(templates|templateversions)", "template", False),
    ("PATCH|DELETE", rf"/api/v2/templates/{U}(/versions)?", "template", False),
    ("PATCH",    rf"/api/v2/templateversions/{U}", "template", False),
    ("POST",     r"/api/v2/files", "template", False),
    ("PUT",      rf"/api/v2/users/{N}/roles|/api/v2/organizations/{N}/members/{N}/roles", "roles", False),
    ("POST",     r"/api/v2/users", "admin", False),

    ("POST",     r"/api/v2/(users/logout|authcheck)", "read", False),
    ("POST",     rf"/api/v2/workspaces/{U}/usage", "read", False),
    ("GET",      rf"/api/v2/workspaces/{U}/watch-ws|/api/v2/workspacebuilds/{U}/logs"
                 rf"|/api/v2/workspaceagents/{U}/(logs|watch-metadata-ws)"
                 rf"|/api/v2/templateversions/{U}/(logs|dynamic-parameters|dry-run/{U}/logs)|/api/v2/notifications/inbox/watch", "read", True),
    ("GET",      rf"/api/v2/(users|organizations|templates|templateversions|workspaces|workspacebuilds)(/{N})*", "read", False),
    ("GET",      rf"/api/v2/workspaceagents/{U}(/(connection|listening-ports|watch-metadata))?|/api/v2/workspaceagents/connection", "read", False),
    ("GET",      r"/api/v2/(deployment/(ssh|config)|experiments|regions|applications/host|entitlements|appearance)", "read", False),
    ("POST",     rf"/api/v2/templateversions/{U}/(dynamic-parameters/evaluate|dry-run)", "read", False),
]]

SAFE_PATH = re.compile(r"/[A-Za-z0-9._@/-]*\Z")


def classify(method, path, upgrade):
    """Return (kind, match) or (None, why it was refused)."""
    if not SAFE_PATH.match(path) or "//" in path or "/." in path:
        return None, "unusual path"
    if len(path) > 1:
        path = path.removesuffix("/")
    for methods, rx, kind, may_upgrade in TABLE:
        m = rx.fullmatch(path)
        if m and method in methods.split("|"):
            if upgrade and not may_upgrade:
                return None, "two-way connection not allowed here"
            return kind, m
    return None, "not an allowed Coder request"
