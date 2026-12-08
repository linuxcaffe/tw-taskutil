"""taskutil stale --registry: does what tw -I installs match the registry, and is local work unpublished?

Anti-drift plan guard C (tw:docs/fleet-anti-drift-plan.md). The published registry index and each app's
files are read at a commit SHA (ls-remote, then raw GitHub at that SHA), never at a branch URL, whose
~5 min cache would raise false alarms right after a publish. Code entries only can break an install
(tw never checks :doc). Local repos come from awesome.rc's path=.

GitHub is faked: bare repos under tmp_path behind stubbed _ls_remote and _fetch_url. No network.
"""
import hashlib
import importlib.util
import json
import os
import subprocess
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location('taskutil_registry', ROOT / 'taskutil.py')
taskutil = importlib.util.module_from_spec(spec)
spec.loader.exec_module(taskutil)

DAY = 86400
RAW = 'https://raw.githubusercontent.com/'


@pytest.fixture(autouse=True)
def git_env(monkeypatch, tmp_path):
    monkeypatch.setenv('GIT_CONFIG_GLOBAL', str(tmp_path / 'gitconfig'))
    monkeypatch.setenv('GIT_CONFIG_NOSYSTEM', '1')
    for k in ('AUTHOR', 'COMMITTER'):
        monkeypatch.setenv(f'GIT_{k}_NAME', 'test')
        monkeypatch.setenv(f'GIT_{k}_EMAIL', 'test@example.invalid')
        monkeypatch.delenv(f'GIT_{k}_DATE', raising=False)
    monkeypatch.setenv('TW_TASK_DIR', str(tmp_path / 'not-the-real-task-dir'))


def git(d, *args, age=None):
    e = dict(os.environ)
    if age is not None:
        e['GIT_AUTHOR_DATE'] = e['GIT_COMMITTER_DATE'] = f'@{int(time.time() - age)} +0000'
    r = subprocess.run(['git', '-C', str(d), *args], capture_output=True, text=True, env=e)
    assert r.returncode == 0, r.stderr
    return r.stdout.strip()


def sha(text):
    return hashlib.sha256(text.encode()).hexdigest()


def meta(code='one\n', doc='readme\n', branch='main'):
    return (f'name=demo\nversion=1.0\nbase_url={RAW}x/demo/{branch}\n'
            f'files=demo.py:script,README.md:doc\nchecksums={sha(code)},{sha(doc)}\n')


class FakeGitHub:
    """'owner/repo' -> a bare repo; ls-remote and raw-at-ref answered from it."""

    def __init__(self, root):
        self.root, self.down, self.fetched = root, set(), []

    def bare(self, slug):
        return self.root / f'{slug}.git'

    def ls_remote(self, url, branch):
        slug = url.split('github.com/', 1)[1]
        if slug in self.down:
            return None
        out = subprocess.run(['git', 'ls-remote', str(self.bare(slug)), f'refs/heads/{branch}'],
                             capture_output=True, text=True).stdout.split()
        return out[0] if out else ''

    def fetch(self, url):
        self.fetched.append(url)
        owner, repo, ref, path = url[len(RAW):].split('/', 3)
        r = subprocess.run(['git', '-C', str(self.bare(f'{owner}/{repo}')), 'show', f'{ref}:{path}'],
                           capture_output=True)
        return r.stdout if r.returncode == 0 else None


@pytest.fixture
def world(tmp_path, monkeypatch):
    gh = FakeGitHub(tmp_path / 'gh')
    monkeypatch.setattr(taskutil, '_ls_remote', gh.ls_remote)
    monkeypatch.setattr(taskutil, '_fetch_url', gh.fetch)
    monkeypatch.setattr(taskutil, 'REGISTRY_REPO', 'x/awesome-taskwarrior')

    app = tmp_path / 'dev' / 'demo'
    app.mkdir(parents=True)
    (app / 'demo.py').write_text('one\n')
    (app / 'README.md').write_text('readme\n')
    (app / 'demo.meta').write_text(meta())
    publish_repo(app, gh.bare('x/demo'))

    reg = tmp_path / 'dev' / 'awesome-taskwarrior'
    (reg / 'registry.d').mkdir(parents=True)
    publish_repo(reg, gh.bare('x/awesome-taskwarrior'), files={'registry.d/index.json': index(meta())})

    rc = reg / 'awesome.rc'
    rc.write_text(f'[demo]\npath = {app}\n')
    return type('W', (), dict(gh=gh, app=app, reg=reg, rc=rc))


def index(*metas):
    return json.dumps({'format': 1, 'metas': {'demo': m for m in metas}})


def publish_repo(d, bare, files=None):
    bare.parent.mkdir(parents=True, exist_ok=True)
    subprocess.run(['git', 'init', '-q', '--bare', '-b', 'main', str(bare)], check=True)
    for name, text in (files or {}).items():
        (d / name).write_text(text)
    git(d, 'init', '-q', '-b', 'main')
    git(d, 'add', '-A')
    git(d, 'commit', '-qm', 'one', age=30 * DAY)
    git(d, 'remote', 'add', 'origin', str(bare))
    git(d, 'push', '-q', '-u', 'origin', 'main')


def change(d, name, text, age=0, push=True):
    (d / name).write_text(text)
    git(d, 'commit', '-qam', f'edit {name}', age=age)
    if push:
        git(d, 'push', '-q')


def run(world, max_age=2 * DAY):
    return {c['check']: c for c in taskutil.registry_check(world.rc, max_age=max_age)}


# --- what tw -I installs ------------------------------------------------------------------------

def test_all_in_step_is_ok(world):
    checks = run(world)
    assert checks and all(c['status'] == 'ok' for c in checks.values()), checks


def test_a_code_file_github_serves_differently_fails(world):
    change(world.app, 'demo.py', 'two\n')                       # pushed past the guard (--no-verify)
    c = run(world)['registry demo']
    assert c['status'] == 'fail' and 'demo.py' in c['detail'] and 'tw -I demo' in c['detail']


def test_a_doc_that_differs_on_github_breaks_nothing(world):
    change(world.app, 'README.md', 'readme 2\n')
    assert run(world)['registry demo']['status'] == 'ok'


def test_files_are_read_at_a_sha_not_a_branch_url(world):
    run(world)
    head = git(world.app, 'rev-parse', 'HEAD')
    reg_head = git(world.reg, 'rev-parse', 'HEAD')
    assert f'{RAW}x/demo/{head}/demo.py' in world.gh.fetched
    assert f'{RAW}x/awesome-taskwarrior/{reg_head}/registry.d/index.json' in world.gh.fetched
    assert not any('/main/' in u for u in world.gh.fetched)


def test_a_base_url_branch_github_does_not_have_warns(world):
    change(world.reg, 'registry.d/index.json', index(meta(branch='master')))
    c = run(world)['registry demo']
    assert c['status'] == 'warn' and 'master' in c['detail']


def test_an_unreachable_app_repo_warns(world):
    world.gh.down.add('x/demo')
    assert run(world)['registry demo']['status'] == 'warn'


def test_an_unreachable_registry_is_one_failure(world):
    world.gh.down.add('x/awesome-taskwarrior')
    checks = taskutil.registry_check(world.rc)
    assert len(checks) == 1 and checks[0]['status'] == 'fail'


# --- unpublished local work ---------------------------------------------------------------------

def test_old_unpublished_code_warns(world):
    change(world.app, 'demo.py', 'two\n', age=5 * DAY, push=False)
    c = run(world)['registry demo local']
    assert c['status'] == 'warn' and 'demo.py' in c['detail'] and 'make-awesome' in c['detail']
    assert '5 days' in c['detail']


def test_the_age_is_the_oldest_unpublished_change(world):
    change(world.app, 'demo.py', 'two\n', age=6 * DAY, push=False)
    change(world.app, 'demo.py', 'three\n', age=1 * DAY, push=False)
    assert '6 days' in run(world)['registry demo local']['detail']


def test_recent_unpublished_code_is_fine_for_now(world):
    change(world.app, 'demo.py', 'two\n', age=3600, push=False)
    c = run(world)['registry demo local']
    assert c['status'] == 'ok' and 'demo.py' in c['detail']


def test_unpublished_docs_never_warn(world):
    change(world.app, 'README.md', 'readme 2\n', age=30 * DAY, push=False)
    c = run(world)['registry demo local']
    assert c['status'] == 'ok' and 'README.md' in c['detail']


def test_uncommitted_edits_are_not_this_checks_business(world):
    (world.app / 'demo.py').write_text('wip\n')
    assert run(world)['registry demo local']['status'] == 'ok'


def test_an_app_without_an_awesome_rc_entry_gets_only_the_github_check(world):
    world.rc.write_text('')
    checks = run(world)
    assert 'registry demo' in checks and 'registry demo local' not in checks


def test_no_awesome_rc_is_fine(world, tmp_path):
    checks = {c['check']: c for c in taskutil.registry_check(tmp_path / 'nope.rc')}
    assert checks['registry demo']['status'] == 'ok'


# --- CLI ----------------------------------------------------------------------------------------

def test_stale_registry_on_the_command_line(world, tmp_path, capsys):
    task = tmp_path / 'task'
    task.mkdir()
    git(task, 'init', '-q', '-b', 'main')
    change(world.app, 'demo.py', 'two\n')
    code = taskutil.main(['stale', '--dir', str(task), '--registry', '--awesome-rc', str(world.rc), '--json'])
    out = json.loads(capsys.readouterr().out)
    assert code == 2 and any(c['check'] == 'registry demo' and c['status'] == 'fail' for c in out['checks'])


def test_no_fetch_skips_the_registry(world, tmp_path, capsys):
    task = tmp_path / 'task'
    task.mkdir()
    git(task, 'init', '-q', '-b', 'main')
    taskutil.main(['stale', '--dir', str(task), '--registry', '--awesome-rc', str(world.rc), '--no-fetch', '--json'])
    out = json.loads(capsys.readouterr().out)
    assert not any(c['check'].startswith('registry') for c in out['checks'])
    assert not world.gh.fetched
