#!/usr/bin/env python3
"""Real process restart and HTTP persistence smoke test. Disposable DB only."""
import json
import os
import secrets
import subprocess
import tempfile
import time
import urllib.error
import urllib.request

from smoke_diagnostics import allocate_loopback_address, sanitized_tail

binary = os.environ['KORDEX_BINARY']
listen_address = allocate_loopback_address()
env = dict(os.environ, DATABASE_URL=os.environ['KORDEX_TEST_DATABASE_URL'],
           KORDEX_ADMIN_TOKEN=secrets.token_hex(32), KORDEX_LOCAL_DEVELOPMENT='true',
           KORDEX_LISTEN_ADDRESS=listen_address,
           KORDEX_METRICS_LISTEN_ADDRESS='127.0.0.1:0')
base = 'http://' + listen_address

def call(method, path, body=None, auth=True):
    headers = {'Content-Type': 'application/json'}
    if auth:
        headers['Authorization'] = 'Bearer ' + env['KORDEX_ADMIN_TOKEN']
    data = None if body is None else json.dumps(body).encode()
    req = urllib.request.Request(base + path, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=3) as response:
            return response.status, json.load(response)
    except urllib.error.HTTPError as error:
        return error.code, json.load(error)

def start():
    child_log = tempfile.TemporaryFile(mode='w+t', encoding='utf-8')
    try:
        process = subprocess.Popen([binary], env=env, stdout=child_log, stderr=subprocess.STDOUT)
    except Exception:
        child_log.close()
        raise
    for _ in range(100):
        if process.poll() is not None:
            output = sanitized_tail(child_log, [env['KORDEX_ADMIN_TOKEN'], env['DATABASE_URL']])
            child_log.close()
            raise RuntimeError(f'control plane exited before readiness (exit={process.returncode})\n{output}')
        try:
            if call('GET', '/readyz', auth=False)[0] == 200:
                return process, child_log
        except (OSError, urllib.error.URLError):
            pass
        time.sleep(0.1)
    process.terminate()
    try:
        process.wait(timeout=25)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait(timeout=5)
    output = sanitized_tail(child_log, [env['KORDEX_ADMIN_TOKEN'], env['DATABASE_URL']])
    child_log.close()
    raise RuntimeError(f'control plane did not become ready within 10s (exit={process.returncode})\n{output}')

def stop(process, child_log):
    try:
        process.terminate()
        try:
            result = process.wait(timeout=25)
        except subprocess.TimeoutExpired:
            process.kill()
            result = process.wait(timeout=5)
            output = sanitized_tail(child_log, [env['KORDEX_ADMIN_TOKEN'], env['DATABASE_URL']])
            raise AssertionError(f'graceful shutdown timed out; process killed (exit={result})\n{output}')
        if result != 0:
            output = sanitized_tail(child_log, [env['KORDEX_ADMIN_TOKEN'], env['DATABASE_URL']])
            raise AssertionError(f'graceful shutdown failed (exit={result})\n{output}')
    finally:
        child_log.close()

subprocess.run([binary, '-migrate'], env=env, check=True, stdout=subprocess.DEVNULL)
process, child_log = start()
try:
    assert call('GET', '/v1/organizations', auth=False)[0] == 401
    name = 'smoke-' + secrets.token_hex(8)
    status, org = call('POST', '/v1/organizations', {'name': name})
    assert status == 201
    assert call('POST', '/v1/organizations', {'name': name})[0] == 409
    path = '/v1/organizations/' + org['id'] + '/sites'
    status, site = call('POST', path, {'name': 'dc1', 'region': 'us-east'})
    assert status == 201
finally:
    stop(process, child_log)
process, child_log = start()
try:
    status, page = call('GET', path)
    assert status == 200 and page['items'][0]['id'] == site['id']
finally:
    stop(process, child_log)
print('Process smoke passed: auth, creates, conflict, graceful shutdown, restart persistence.')
