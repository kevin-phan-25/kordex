#!/usr/bin/env python3
"""Real Kubernetes, real agent process, real management API. Disposable DB/cluster only.

Requires KORDEX_BINARY, KORDEX_AGENT_BINARY, KORDEX_TEST_DATABASE_URL and KUBECONFIG.
Creates organization/site/fleet/cluster rows. Never runs node maintenance.
"""
import json
import os
from pathlib import Path
import secrets
import socket
import subprocess
import tempfile
import threading
import time
import urllib.error
import urllib.request

from registration_smoke_diagnostics import (
    summarize_agent_readiness,
    summarize_child_process,
    summarize_cluster_registration,
)

base = 'http://127.0.0.1:58082'
admin = secrets.token_hex(32)
control_env = dict(os.environ, DATABASE_URL=os.environ['KORDEX_TEST_DATABASE_URL'],
                   KORDEX_ADMIN_TOKEN=admin, KORDEX_LISTEN_ADDRESS='127.0.0.1:58082',
                   # Keep the host-process smoke isolated from services already on the workstation.
                   KORDEX_METRICS_LISTEN_ADDRESS='127.0.0.1:0',
                   KORDEX_LOCAL_DEVELOPMENT='true')

def local_listener_address():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.bind(('127.0.0.1', 0))
        return f'127.0.0.1:{listener.getsockname()[1]}'

def call(method, path, value=None):
    data = None if value is None else json.dumps(value).encode()
    request = urllib.request.Request(base+path, data=data, method=method,
        headers={'Authorization': 'Bearer '+admin, 'Content-Type': 'application/json'})
    with urllib.request.urlopen(request, timeout=5) as response:
        return json.load(response)

def wait_for(check, processes, seconds=90, diagnostics=None):
    deadline = time.monotonic()+seconds
    while time.monotonic() < deadline:
        if any(p.poll() is not None for p in processes):
            details = diagnostics() if diagnostics else {}
            raise RuntimeError(f'test process exited unexpectedly; safe diagnostics={details!r}')
        try:
            result = check()
            if result:
                return result
        except (OSError, urllib.error.URLError):
            pass
        time.sleep(0.5)
    details = diagnostics() if diagnostics else {}
    raise RuntimeError(f'timed out waiting for registration/inventory; safe diagnostics={details!r}')

def stop(process):
    if process is not None and process.poll() is None:
        process.terminate()
        if process.wait(timeout=80) != 0:
            raise RuntimeError('test process failed graceful shutdown')

class BoundedChildLog:
    """Drain a child pipe while retaining only a small in-memory diagnostic tail."""
    def __init__(self, stream, maximum=16384):
        self.stream = stream
        self.maximum = maximum
        self.tail = bytearray()
        self.lock = threading.Lock()
        self.thread = threading.Thread(target=self._drain, daemon=True)
        self.thread.start()

    def _drain(self):
        while True:
            chunk = self.stream.read(4096)
            if not chunk:
                return
            with self.lock:
                self.tail.extend(chunk)
                if len(self.tail) > self.maximum:
                    del self.tail[:-self.maximum]

    def snapshot(self):
        with self.lock:
            return bytes(self.tail)

    def close(self):
        self.thread.join(timeout=2)
        try:
            self.stream.close()
        except OSError:
            pass

subprocess.run([os.environ['KORDEX_BINARY'], '-migrate'], env=control_env,
               check=True, stdout=subprocess.DEVNULL)
control_started = time.monotonic()
control = subprocess.Popen([os.environ['KORDEX_BINARY']], env=control_env,
                           stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
control_log = BoundedChildLog(control.stdout)
agent = None
agent_state = {}

def child_log_tail(stream):
    return stream.snapshot() if stream is not None else b''

def safe_process_diagnostics():
    now = time.monotonic()
    result = {'controlPlane': summarize_child_process(
        'control-plane', control.poll(), now-control_started, child_log_tail(control_log),
    )}
    current = agent_state.get('process')
    if current is not None:
        result['agent'] = summarize_child_process(
            'agent', current.poll(), now-agent_state.get('started', now),
            child_log_tail(agent_state['log']),
        )
    return result

try:
    wait_for(lambda: call('GET', '/readyz'), [control], diagnostics=safe_process_diagnostics)
    org = call('POST', '/v1/organizations', {'name': 'kind-'+secrets.token_hex(8)})
    root = '/v1/organizations/'+org['id']
    site = call('POST', root+'/sites', {'name': 'local', 'region': 'lab'})
    fleet = call('POST', root+'/fleets', {'name': 'lab'})
    cluster = call('POST', root+'/clusters', {'name': 'kind', 'siteId': site['id'],
                    'fleetId': fleet['id'], 'provider': 'self-managed'})
    enrollment = call('POST', root+'/clusters/'+cluster['id']+'/enrollment-tokens')
    with tempfile.TemporaryDirectory(prefix='kordex-agent-smoke-') as directory:
        token_file = Path(directory)/'enrollment'
        token_file.write_text(enrollment['token'])
        token_file.chmod(0o600)
        health_address = local_listener_address()
        agent_env = dict(os.environ, KORDEX_CONTROL_PLANE_URL=base,
                        KORDEX_CLUSTER_ID=cluster['id'], KORDEX_LOCAL_DEVELOPMENT='true',
                        KORDEX_HEALTH_ADDR=health_address,
                        KORDEX_ENROLLMENT_TOKEN_FILE=str(token_file),
                        KORDEX_STATE_FILE=str(Path(directory)/'identity.json'))
        def start_agent():
            previous_log = agent_state.get('log')
            if previous_log is not None:
                previous_log.close()
            process = subprocess.Popen([os.environ['KORDEX_AGENT_BINARY']], env=agent_env,
                stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
            log = BoundedChildLog(process.stdout)
            agent_state.update({'process': process, 'log': log, 'started': time.monotonic()})
            return process
        def inventory_after(version):
            current = next(c for c in call('GET', root+'/clusters')['items'] if c['id']==cluster['id'])
            return current if current['snapshotVersion'] > version else None
        def safe_diagnostics():
            result = {}
            try:
                current = next(c for c in call('GET', root+'/clusters')['items'] if c['id']==cluster['id'])
                result['cluster'] = summarize_cluster_registration(current)
            except Exception:
                result['cluster'] = {'available': False}
            try:
                request = urllib.request.Request('http://'+health_address+'/readyz', method='GET')
                with urllib.request.urlopen(request, timeout=2) as response:
                    result['agent'] = summarize_agent_readiness(json.load(response))
            except urllib.error.HTTPError as response:
                try:
                    result['agent'] = summarize_agent_readiness(json.loads(response.read()))
                except (ValueError, OSError):
                    result['agent'] = {'available': False}
            except Exception:
                result['agent'] = {'available': False}
            result['processes'] = safe_process_diagnostics()
            return result
        agent = start_agent()
        first = wait_for(lambda: inventory_after(0), [control, agent], diagnostics=safe_diagnostics)
        nodes = call('GET', root+'/clusters/'+cluster['id']+'/nodes')['items']
        assert nodes and first['connected'], 'missing real Kubernetes inventory'
        stop(agent)
        agent_env['KORDEX_ENROLLMENT_TOKEN_FILE'] = ''
        agent = start_agent()
        second = wait_for(lambda: inventory_after(first['snapshotVersion']), [control, agent], diagnostics=safe_diagnostics)
        assert second['clusterUid'] == first['clusterUid'], 'identity changed on restart'
        call('POST', root+'/clusters/'+cluster['id']+'/revoke')
        stop(agent)
        agent = None
        print('Real Kubernetes smoke passed: enrollment, node inventory, connectivity, restart without enrollment token, revocation.')
finally:
    stop(agent)
    stop(control)
    if agent_state.get('log') is not None:
        agent_state['log'].close()
    control_log.close()
