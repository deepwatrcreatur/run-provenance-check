"""Keep check results up to date: look at every open pull request at intervals
and post a new result when the answer has changed.

Nothing is remembered between passes. Each one starts from what GitHub says now,
so a restart cannot leave the watcher with a stale idea of what it posted.
"""
import argparse, sys, time

from .app import installation_token
from .check import GitHub, evaluate, result


def sweep(github, app_id, records, signers, identities, say=print):
    """Check every open pull request once. Returns how many could not be checked."""
    failed = 0
    for number in github.open_pulls():
        try:
            pr = github.pull(number)
            d = evaluate(pr, records, signers, identities)
            if github.posted(pr.head, app_id) != result(d):
                github.post(pr.head, d)
                say(f"#{number} {'PASS' if d.passed else 'FAIL'} {d.reason}")
        except Exception as e:   # one broken pull request must not stop the others
            failed += 1
            say(f"#{number} could not be checked: {type(e).__name__}: {e}")
    return failed


def main():
    p = argparse.ArgumentParser(description=__doc__)
    for name in ("key", "repo", "records", "signers", "identities"):
        p.add_argument("--" + name, required=True)
    p.add_argument("--app-id", type=int, required=True)
    p.add_argument("--every", type=float, default=30, help="seconds between passes")
    p.add_argument("--once", action="store_true")
    a = p.parse_args()
    say = lambda text: print(time.strftime("%Y-%m-%d %H:%M:%S"), text, flush=True)
    github, renew = None, 0
    while True:
        failed = 1
        try:
            if time.time() >= renew:   # tokens last an hour
                github, renew = GitHub(a.repo, installation_token(a.app_id, a.key, a.repo)), time.time() + 45 * 60
            failed = sweep(github, a.app_id, a.records, a.signers, a.identities, say)
        except Exception as e:
            renew = 0
            say(f"pass failed, results may be out of date: {type(e).__name__}: {e}")
        if a.once:
            sys.exit(1 if failed else 0)
        time.sleep(a.every)


if __name__ == "__main__":
    main()
