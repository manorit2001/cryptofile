"""Publish a complete, verified nightly. Run in downloads/ under publish-nightly concurrency."""

import datetime
import hashlib
import json
import os
import subprocess
from pathlib import Path

repo = os.environ['GITHUB_REPOSITORY']
sha = os.environ['GITHUB_SHA']
run = f"{os.environ['GITHUB_RUN_ID']}-{os.environ['GITHUB_RUN_ATTEMPT']}"
url = f'https://github.com/{repo}'


def api(path, method='GET', **fields):
    cmd = ['gh', 'api', '--method', method, f'repos/{repo}/{path}']
    if fields:
        cmd.extend(['--input', '-'])
    result = subprocess.run(cmd, input=json.dumps(fields), text=True, stdout=subprocess.PIPE,
                            check=True)
    return json.loads(result.stdout) if result.stdout else None


def current():
    if api('git/ref/heads/master')['object']['sha'] == sha:
        return True
    print('Skipping superseded nightly build.')
    return False


def notes(previous):
    if previous:
        comparison = api(f'compare/{previous}...{sha}')
        commits = comparison['commits']
        changes = f'[Changes since the previous nightly]({url}/compare/{previous}...{sha})'
    else:
        commits = [api(f'commits/{sha}')]
        changes = f'[Commit history]({url}/commits/{sha})'
    for commit in commits[-10:]:
        subject = commit['commit']['message'].splitlines()[0]
        changes += f"\n- {commit['sha'][:12]} {subject}"
    return f'''Built from [{sha}]({url}/commit/{sha}) · [Workflow run]({url}/actions/runs/{os.environ['GITHUB_RUN_ID']})

Test builds only. Use disposable data. Android is debug, iOS requires signing,
and the desktop builds lack publisher signing or notarization.
For web, extract and run `python3 scripts/serve_pwa.py`, then visit http://localhost:8787/preview/.

{changes}

### SHA-256
```
{Path('SHA256SUMS').read_text()}```
'''


def publish():
    if not current():
        return
    refs = api('git/matching-refs/tags/nightly')
    previous = next((r['object']['sha'] for r in refs if r['ref'] == 'refs/tags/nightly'), None)
    old = api('releases/tags/nightly') if previous else None
    if old and (not old['prerelease'] or old.get('immutable')):
        raise RuntimeError('Refusing to replace a stable or immutable release')

    files = ['SHA256SUMS'] + [line.split()[1] for line in Path('SHA256SUMS').read_text().splitlines()]
    digests = {}
    for name in files:
        with open(name, 'rb') as package:
            digests[name] = 'sha256:' + hashlib.file_digest(package, 'sha256').hexdigest()

    date = datetime.datetime.now(datetime.UTC).date()
    stage = f'nightly-stage-{run}'
    draft = api('releases', 'POST', tag_name=stage, target_commitish=sha, draft=True,
                prerelease=True, name=f'Nightly {date} UTC · {sha[:12]}', body=notes(previous))
    release = f"releases/{draft['id']}"
    try:
        subprocess.run(['gh', 'release', 'upload', stage, *files, '--repo', repo], check=True)
        assets = api(release)['assets']
        if {a['name']: a['digest'] for a in assets if a['state'] == 'uploaded'} != digests:
            raise RuntimeError('Nightly upload digest mismatch')
        if not current():
            return

        # GitHub requires unique published tags. Keep the previous assets available
        # under a temporary tag until the complete draft is public.
        backup = f'nightly-old-{run}'
        try:
            if old:
                api(f"releases/{old['id']}", 'PATCH', tag_name=backup, target_commitish=previous)
                api('git/refs/tags/nightly', 'PATCH', sha=sha, force=True)
            api(release, 'PATCH', tag_name='nightly', draft=False, make_latest='false')
        except BaseException:
            # A lost response can mean the publish actually succeeded.
            if api(release)['draft']:
                if old:
                    api('git/refs/tags/nightly', 'PATCH', sha=previous, force=True)
                    api(f"releases/{old['id']}", 'PATCH', tag_name='nightly')
                    if api(f'git/matching-refs/tags/{backup}'):
                        api(f'git/refs/tags/{backup}', 'DELETE')
                raise
        if old:
            api(f"releases/{old['id']}", 'DELETE')
            api(f'git/refs/tags/{backup}', 'DELETE')
    finally:
        if api(release)['draft']:
            api(release, 'DELETE')


if __name__ == '__main__':
    publish()
