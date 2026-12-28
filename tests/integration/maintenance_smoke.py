#!/usr/bin/env python3
"""Real stateless-worker drain drill. DISPOSABLE Kubernetes cluster and PostgreSQL only.

Requires KORDEX_BINARY, KORDEX_AGENT_BINARY, KORDEX_KEYGEN_BINARY,
KORDEX_TEST_DATABASE_URL, KUBECONFIG, KUBECTL and HELM.
The agent uses a short-lived API-issued ServiceAccount token, and the operator
admission webhook runs in its packaged container behind the chart Service.
No package update, kernel update, host command or reboot is performed.
"""
import datetime
import base64
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import socket
import subprocess
import tempfile
import threading
import time
import urllib.parse
import urllib.error
import urllib.request
import uuid
import signal
import ssl
import yaml
from smoke_diagnostics import (
    admission_service_drained,
    admission_service_snapshot,
    agent_inventory_sync_logged,
    create_private_evidence_directory,
    inventory_label_absent,
    inventory_label_matches_nodes,
    lease_holder_matches_registration,
    maintenance_audit_identity,
    maintenance_audit_match_report,
    maintenance_audit_unchanged,
    redact_diagnostic_text,
    shutdown_evidence_root,
    shutdown_evidence_summary,
    validate_loopback_address,
)

root = Path(__file__).resolve().parents[2]
kubectl = os.environ['KUBECTL']
helm = os.environ['HELM']
smoke_api_address = validate_loopback_address(os.environ.get(
    'KORDEX_SMOKE_API_ADDRESS', '127.0.0.1:58083'))
base = 'http://'+smoke_api_address
admin = secrets.token_hex(32)
api_bearer = admin
namespace = 'kordex-drill-'+secrets.token_hex(4)
workloads = namespace+'-apps'
processes = []
logs = []
shutdown_context = {}
projection_stop = threading.Event()
projection_thread = None

class APIError(RuntimeError):
    def __init__(self, method, path, status, problem):
        super().__init__(f'API {method} {path} failed: HTTP {status} ({problem})')
        self.status = status

def command(args, data=None):
    try:
        return subprocess.check_output(args, input=data, text=True, stderr=subprocess.STDOUT)
    except subprocess.CalledProcessError as error:
        detail = 'configuration command failed' if '--raw' in args else error.output[-4000:]
        raise RuntimeError('test command failed: '+detail) from error

def postgres_query(database_url, query):
    """Run a read-only smoke assertion with host psql or the task PG container."""
    psql = shutil.which('psql')
    if psql:
        args = [psql, database_url, '-XAt', '-c', query]
    else:
        container = os.environ.get('KORDEX_SMOKE_POSTGRES_CONTAINER')
        runtime = os.environ.get('KORDEX_CONTAINER_RUNTIME', 'podman')
        parsed = urllib.parse.urlsplit(database_url)
        database = urllib.parse.unquote(parsed.path.lstrip('/'))
        if not container or not re.fullmatch(r'[A-Za-z0-9_]+', database):
            raise RuntimeError('psql is unavailable; configure the isolated smoke PostgreSQL container')
        args = [runtime, 'exec', '--user', 'postgres', container,
                'psql', '-XAt', '-d', database, '-c', query]
    result = subprocess.run(args, text=True, stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL, check=False)
    if result.returncode != 0:
        raise RuntimeError('could not verify registration recovery using the test database connection')
    return result.stdout.splitlines()

def k(*args, value=None):
    return command([kubectl, *args], None if value is None else json.dumps(value))

def apply(value):
    return k('apply', '-f', '-', value=value)

def call(method, path, value=None):
    return call_as(api_bearer, method, path, value)

def call_as(token, method, path, value=None):
    request = urllib.request.Request(base+path, method=method,
        data=None if value is None else json.dumps(value).encode(),
        headers={'Authorization': 'Bearer '+token, 'Content-Type': 'application/json'})
    try:
        with urllib.request.urlopen(request, timeout=10) as response:
            return json.load(response)
    except urllib.error.HTTPError as error:
        # Keep diagnostics useful without dumping request bodies, bearer tokens,
        # or arbitrary server response text into CI logs.
        try:
            problem = json.load(error).get('error', 'unknown_problem')
        except (ValueError, AttributeError):
            problem = 'unreadable_problem'
        raise APIError(method, path, error.code, problem) from error

def wait_for(check, timeout=180):
    deadline = time.monotonic()+timeout
    while time.monotonic() < deadline:
        if any(p.poll() is not None for p in processes):
            raise RuntimeError('a test service exited unexpectedly')
        try:
            result = check()
            if result:
                return result
        # urllib can surface a socket read timeout directly as TimeoutError,
        # rather than wrapping it in URLError. During transient apiserver or
        # port-forward stalls, keep polling the durable maintenance state
        # until the existing overall deadline instead of aborting the drill.
        except (urllib.error.URLError, ConnectionError, TimeoutError):
            pass
        time.sleep(0.3)
    raise RuntimeError('timed out waiting for maintenance checkpoint')

def start(binary, env, name, directory, args=()):
    log_path = Path(directory)/(name+'.log')
    log = open(log_path, 'w+')
    logs.append(log)
    process = subprocess.Popen([binary, *args], env=env, stdout=log, stderr=log)
    process.kordex_name = name
    process.kordex_log_path = log_path
    process.kordex_started_at = datetime.datetime.now(datetime.timezone.utc).isoformat()
    processes.append(process)
    return process

def tls_test_issuer(directory, audience='kordex-api'):
    """Start a loopback HTTPS issuer for the production OIDC verifier."""
    tls_dir = directory/'smoke-oidc-tls'
    tls_dir.mkdir(mode=0o700)
    ca_key, ca_cert = tls_dir/'ca.key', tls_dir/'ca.crt'
    server_key, server_csr, server_cert = tls_dir/'server.key', tls_dir/'server.csr', tls_dir/'server.crt'
    command(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '2',
        '-keyout', str(ca_key), '-out', str(ca_cert), '-subj', '/CN=Kordex smoke OIDC CA',
        '-addext', 'basicConstraints=critical,CA:TRUE',
        '-addext', 'keyUsage=critical,digitalSignature,keyCertSign,cRLSign'])
    command(['openssl', 'req', '-newkey', 'rsa:2048', '-nodes', '-keyout', str(server_key),
        '-out', str(server_csr), '-subj', '/CN=localhost'])
    ext = tls_dir/'server.ext'
    ext.write_text('subjectAltName=DNS:localhost,IP:127.0.0.1\n'
        'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\n'
        'extendedKeyUsage=serverAuth\n')
    command(['openssl', 'x509', '-req', '-in', str(server_csr), '-CA', str(ca_cert),
        '-CAkey', str(ca_key), '-CAcreateserial', '-out', str(server_cert), '-days', '2',
        '-extfile', str(ext)])
    for path in [ca_key, server_key, server_csr, server_cert, ca_cert, ext]:
        path.chmod(0o600)
    address = local_listener_address()
    issuer = 'https://localhost:'+address.rsplit(':', 1)[1]+'/issuer'
    helper = directory/'smoke-oidc-issuer'
    command(['go', 'build', '-o', str(helper), str(root/'tests/integration/smoke_oidc_issuer.go')])
    issuer_env = dict(os.environ, SSL_CERT_FILE=str(ca_cert))
    process = start(str(helper), issuer_env, 'smoke-oidc-issuer', directory,
        ['-listen', address, '-issuer', issuer, '-cert', str(server_cert), '-key', str(server_key),
         '-audience', audience])
    tls = ssl.create_default_context(cafile=str(ca_cert))
    discovery = issuer+'/.well-known/openid-configuration'
    def ready():
        try:
            with urllib.request.urlopen(discovery, context=tls, timeout=2) as response:
                value = json.load(response)
            return value if value.get('issuer') == issuer else None
        except (OSError, urllib.error.URLError):
            return None
    wait_for(ready, timeout=30)
    return issuer, ca_cert, tls

def issue_oidc_token(issuer, ca_cert, subject):
    endpoint = issuer+'/test-token?'+urllib.parse.urlencode({'subject': subject})
    context = ssl.create_default_context(cafile=str(ca_cert))
    with urllib.request.urlopen(endpoint, context=context, timeout=5) as response:
        token = json.load(response).get('id_token')
    if not token:
        raise RuntimeError('test OIDC issuer returned no signed ID token')
    return token

def _proc_snapshot(pid):
    """Return non-sensitive process identity/state without environment data."""
    try:
        raw = Path(f'/proc/{pid}/stat').read_text()
        end = raw.rfind(')')
        fields = raw[end+2:].split()
        argv = Path(f'/proc/{pid}/cmdline').read_bytes().split(b'\0')
        command_name = Path(os.fsdecode(argv[0])).name if argv and argv[0] else 'unknown'
        return {'pid': pid, 'state': fields[0], 'ppid': int(fields[1]),
                'pgrp': int(fields[2]), 'session': int(fields[3]),
                'command': command_name, 'argumentCount': max(0, len([a for a in argv if a])-1)}
    except (OSError, ValueError, IndexError):
        return None

def _process_tree(root_pid):
    snapshots = []
    try:
        pids = [int(p.name) for p in Path('/proc').iterdir() if p.name.isdigit()]
    except OSError:
        return snapshots
    by_pid = {p['pid']: p for pid in pids if (p := _proc_snapshot(pid))}
    descendants, frontier = set(), {root_pid}
    while frontier:
        children = {pid for pid, proc in by_pid.items() if proc['ppid'] in frontier} - descendants
        descendants.update(children)
        frontier = children
    return [by_pid[pid] for pid in sorted(descendants) if pid in by_pid]

def _process_group_members(pgrp):
    if pgrp is None:
        return []
    try:
        pids = [int(p.name) for p in Path('/proc').iterdir() if p.name.isdigit()]
    except OSError:
        return []
    return [proc for pid in pids if (proc := _proc_snapshot(pid)) and proc['pgrp'] == pgrp]

def _redact(text):
    return redact_diagnostic_text(text)

def _shutdown_evidence(process, signal_sent, exited_before_signal, timed_out, return_code,
                       state_before, descendants_before):
    stamp = datetime.datetime.now(datetime.timezone.utc).strftime('%Y%m%dT%H%M%SZ')
    base_dir = shutdown_evidence_root(os.environ.get('KORDEX_SMOKE_EVIDENCE_DIR'))
    out_dir = base_dir/f'local-agent-shutdown-{stamp}-{process.pid}'
    create_private_evidence_directory(out_dir)
    snapshot = _proc_snapshot(process.pid)
    report = {
        'process': {'name': getattr(process, 'kordex_name', 'unknown'), 'pid': process.pid,
                    'command': snapshot, 'startedAt': getattr(process, 'kordex_started_at', None),
                    'stateBeforeStop': state_before, 'descendantsBeforeStop': descendants_before,
                    'processGroupMembersBeforeStop': _process_group_members(
                        state_before.get('pgrp') if state_before else None),
                    'signalSent': signal_sent,
                    'exitedBeforeSignal': exited_before_signal, 'timeoutSeconds': 80,
                    'timedOut': timed_out, 'exitCode': return_code,
                    'descendantsRemaining': _process_tree(process.pid),
                    'processGroupMembersAfterStop': _process_group_members(
                        state_before.get('pgrp') if state_before else None)},
        'context': shutdown_context.copy(), 'lease': None, 'recentAgentOutput': None}
    try:
        lease = json.loads(k('-n', namespace, 'get', 'lease', 'kordex-hub-connection', '-o', 'json'))
        meta = lease.get('metadata', {})
        report['lease'] = {'uid': meta.get('uid'), 'resourceVersion': meta.get('resourceVersion'),
            'holderIdentity': lease.get('spec', {}).get('holderIdentity'),
            'annotations': {key: value for key, value in meta.get('annotations', {}).items()
                if 'cluster-uid' in key or 'recovery' in key or 'fencing-generation' in key}}
    except Exception as error:
        report['leaseError'] = type(error).__name__
    recovery_path = shutdown_context.get('recoveryPath')
    recovery_id = shutdown_context.get('recoveryId')
    if recovery_path and recovery_id:
        try:
            report['recoveryState'] = call('GET', recovery_path+'/'+recovery_id)
        except Exception as error:
            report['recoveryStateError'] = type(error).__name__
    try:
        events = subprocess.run([kubectl, '-n', namespace, 'get', 'events', '--sort-by=.lastTimestamp',
            '-o', 'json'], text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            timeout=8, check=False)
        if events.returncode == 0:
            items = json.loads(events.stdout).get('items', [])[-40:]
            report['recentLifecycleEvents'] = [{'reason': item.get('reason'),
                'message': _redact(item.get('message', ''))[:1000],
                'object': item.get('involvedObject', {}).get('name'),
                'type': item.get('type'), 'lastTimestamp': item.get('lastTimestamp')}
                for item in items]
    except (OSError, subprocess.SubprocessError, ValueError):
        report['recentLifecycleEvents'] = 'unavailable'
    try:
        with open(process.kordex_log_path, 'r', errors='replace') as source:
            report['recentAgentOutput'] = _redact(''.join(source.readlines()[-120:]))
    except (OSError, AttributeError):
        pass
    report_path = out_dir/'shutdown-report.json'
    report_path.write_text(json.dumps(report, indent=2, sort_keys=True)+'\n')
    report_path.chmod(0o600)
    if return_code != 0 or timed_out:
        print('Agent shutdown failure summary: '+json.dumps(
            shutdown_evidence_summary(report), sort_keys=True), flush=True)
    print(f'Agent shutdown diagnostics: {out_dir}')

def stop(process):
    if process in processes:
        processes.remove(process)
    before = process.poll()
    state_before = _proc_snapshot(process.pid) if before is None else None
    descendants_before = _process_tree(process.pid) if before is None else []
    signal_sent = None
    timed_out = False
    code = before
    if before is None:
        signal_sent = 'SIGTERM'
        process.send_signal(signal.SIGTERM)
        try:
            code = process.wait(timeout=80)
        except subprocess.TimeoutExpired:
            timed_out = True
            _shutdown_evidence(process, signal_sent, False, True, process.poll(),
                               state_before, descendants_before)
            # Cleanup only, and explicitly not accepted as graceful shutdown.
            process.kill()
            code = process.wait(timeout=5)
            raise RuntimeError(f"service {getattr(process, 'kordex_name', process.pid)} timed out after SIGTERM; "
                               f"forced cleanup exit code={code}; graceful shutdown failed")
    if code != 0:
        _shutdown_evidence(process, signal_sent, before is not None, timed_out, code,
                           state_before, descendants_before)
        state = 'already exited before shutdown signal' if before is not None else 'exited after SIGTERM'
        raise RuntimeError(f"service {getattr(process, 'kordex_name', process.pid)} {state} with exit code {code}")
    diagnostic_names = {name for name in os.environ.get(
        'KORDEX_SMOKE_DIAGNOSTIC_PROCESS_NAMES', '').split(',') if name}
    if getattr(process, 'kordex_name', '') in diagnostic_names:
        _shutdown_evidence(process, signal_sent, before is not None, timed_out, code,
                           state_before, descendants_before)

def chart(chart_name, template, cluster, extra, extra_args=(), release='smoke', target_namespace=None):
    args = [helm, 'template', release, str(root/'deployments/helm'/chart_name),
            '--namespace', target_namespace or namespace, '--kube-version', '1.30.0', '--show-only', template,
            '--set', 'clusterID='+cluster]
    for item in extra:
        args += ['--set', item]
    args += list(extra_args)
    manifest = command(args)
    command([kubectl, 'apply', '-f', '-'], manifest)

def service_account_config(path, service_account, target_namespace=None):
    config = json.loads(k('config', 'view', '--raw', '-o', 'json'))
    token_namespace = target_namespace or namespace
    token = k('-n', token_namespace, 'create', 'token', service_account, '--duration=30m').strip()
    if not token:
        raise RuntimeError('Kubernetes API did not issue a ServiceAccount token')
    for user in config['users']:
        user['user'] = {'token': token}
    path.write_text(json.dumps(config))
    path.chmod(0o600)

def local_listener_address():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.bind(('127.0.0.1', 0))
        return f'127.0.0.1:{listener.getsockname()[1]}'

def admission_service_ready():
    result = subprocess.run([kubectl, '-n', namespace, 'get', 'endpointslices.discovery.k8s.io',
        '-l', 'kubernetes.io/service-name=smoke-operator-admission', '-o', 'json'],
        text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False)
    if result.returncode != 0:
        raise RuntimeError('could not query admission EndpointSlices: '+result.stderr[-1000:])
    # A just-published Service can briefly have no EndpointSlice addresses.
    # Empty results remain not-ready and are retried by wait_for.
    if not result.stdout.strip():
        return False
    try:
        slices = json.loads(result.stdout).get('items') or []
    except json.JSONDecodeError as error:
        raise RuntimeError('kubectl returned invalid admission EndpointSlice JSON') from error
    for endpoint_slice in slices:
        if not any(port.get('port') == 9443 and port.get('protocol', 'TCP') == 'TCP'
                   for port in (endpoint_slice.get('ports') or [])):
            continue
        if any(endpoint.get('addresses') and (endpoint.get('conditions') or {}).get('ready') is not False
               for endpoint in (endpoint_slice.get('endpoints') or [])):
            return True
    return False

last_admission_state = {}

def admission_service_unavailable():
    global last_admission_state
    selector = 'app.kubernetes.io/name=kordex-operator,app.kubernetes.io/instance=smoke'
    pod_result = subprocess.run([kubectl, '-n', namespace, 'get', 'pods', '-l', selector, '-o', 'json'],
        text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False)
    if pod_result.returncode != 0:
        raise RuntimeError('could not query admission Pods: '+pod_result.stderr[-1000:])
    slice_result = subprocess.run([kubectl, '-n', namespace, 'get', 'endpointslices.discovery.k8s.io',
        '-l', 'kubernetes.io/service-name=smoke-operator-admission', '-o', 'json'],
        text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False)
    if slice_result.returncode != 0:
        raise RuntimeError('could not query admission EndpointSlices: '+slice_result.stderr[-1000:])
    try:
        pod_list = json.loads(pod_result.stdout)
        slice_list = json.loads(slice_result.stdout)
        if not isinstance(pod_list, dict) or not isinstance(pod_list.get('items'), list):
            raise ValueError('invalid Pod list')
        if not isinstance(slice_list, dict) or not isinstance(slice_list.get('items'), list):
            raise ValueError('invalid EndpointSlice list')
        pods = pod_list['items']
        endpoint_slices = slice_list['items']
    except (json.JSONDecodeError, ValueError) as error:
        raise RuntimeError('kubectl returned invalid admission availability JSON') from error
    last_admission_state = admission_service_snapshot(pods, endpoint_slices)
    return admission_service_drained(pods, endpoint_slices)

def stop_operator():
    k('-n', namespace, 'scale', 'deployment/smoke-operator', '--replicas=0')
    try:
        # A terminating Pod can still serve pooled webhook connections after
        # readiness drops. Wait for both Pod absence and endpoint withdrawal.
        wait_for(admission_service_unavailable)
    except RuntimeError as error:
        raise RuntimeError(
            f'{error}; sanitized admission endpoint state={json.dumps(last_admission_state, sort_keys=True)}'
        ) from error
    # The API-server webhook is fail-closed even when the serving Pod is down.
    # Refresh the Lease object each attempt so a concurrent legitimate agent
    # renewal is reported as a conflict and does not mask the outage result.
    for _ in range(5):
        lease = json.loads(k('-n', namespace, 'get', 'lease', 'kordex-hub-connection', '-o', 'json'))
        lease['spec']['renewTime'] = datetime.datetime.now(datetime.timezone.utc).isoformat()
        result = subprocess.run([kubectl, '--kubeconfig', str(agent_config), '-n', namespace,
            'replace', '-f', '-'], input=json.dumps(lease), text=True,
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, check=False)
        if result.returncode == 0:
            raise RuntimeError('agent renewed the connection Lease while fail-closed admission was unavailable')
        if 'failed calling webhook' in result.stdout.lower():
            break
        if 'conflict' not in result.stdout.lower():
            raise RuntimeError('unexpected Lease renewal failure while admission was unavailable: '+result.stdout[-1000:])
    else:
        raise RuntimeError('could not observe fail-closed Lease admission after concurrent update conflicts')

def start_operator():
    k('-n', namespace, 'scale', 'deployment/smoke-operator', '--replicas=1')
    k('-n', namespace, 'rollout', 'status', 'deployment/smoke-operator', '--timeout=120s')
    wait_for(admission_service_ready)

def print_operator_diagnostics():
    selector = 'app.kubernetes.io/name=kordex-operator,app.kubernetes.io/instance=smoke'
    for args in [
        ['get', 'pods', '-l', selector, '-o', 'wide'],
        ['describe', 'pods', '-l', selector],
        ['get', 'events', '--sort-by=.lastTimestamp'],
        ['logs', '-l', selector, '--all-containers=true', '--tail=100', '--prefix'],
    ]:
        result = subprocess.run([kubectl, '-n', namespace, *args], text=True,
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, check=False)
        print('\n$ kubectl -n '+namespace+' '+' '.join(args)+'\n'+result.stdout[-12000:])
    try:
        pods = json.loads(k('-n', namespace, 'get', 'pods', '-l', selector, '-o', 'json')).get('items', [])
        if not pods:
            return
        forward = subprocess.Popen([kubectl, '-n', namespace, 'port-forward',
            'pod/'+pods[0]['metadata']['name'], '18081:8081'],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            for _ in range(30):
                if forward.poll() is not None:
                    break
                try:
                    with urllib.request.urlopen('http://127.0.0.1:18081/readyz?verbose', timeout=1) as response:
                        body = response.read().decode(errors='replace')
                except urllib.error.HTTPError as error:
                    body = error.read().decode(errors='replace')
                except (urllib.error.URLError, TimeoutError, OSError):
                    time.sleep(0.2)
                    continue
                print('\nOperator /readyz?verbose response:\n'+body[-12000:])
                for check in ['registration-lease-admission', 'registration-lease-webhook']:
                    try:
                        with urllib.request.urlopen('http://127.0.0.1:18081/readyz/'+check, timeout=2) as response:
                            detail = response.read().decode(errors='replace')
                    except urllib.error.HTTPError as error:
                        detail = error.read().decode(errors='replace')
                    print('\nOperator /readyz/'+check+' response:\n'+detail[-4000:])
                break
        finally:
            forward.terminate()
            try:
                forward.wait(timeout=5)
            except subprocess.TimeoutExpired:
                forward.kill()
                forward.wait(timeout=5)
    except (KeyError, ValueError, RuntimeError, OSError) as error:
        print('Could not collect verbose operator readiness: '+str(error))

with tempfile.TemporaryDirectory(prefix='kordex-maintenance-') as directory:
    directory = Path(directory)
    primary_error = None
    authorization_profile_releases = []
    try:
        # Test actual Helm install/upgrade behavior without running a second
        # agent alongside the host-process fixture. Only the Deployment is
        # scaled to zero; packaged RBAC, identity, and Lease resources remain
        # untouched.
        post_renderer = directory/'scale-agent-deployment-to-zero.py'
        post_renderer.write_text('''#!/usr/bin/env python3
import sys
import yaml
objects = list(yaml.safe_load_all(sys.stdin))
for item in objects:
    if isinstance(item, dict) and item.get("kind") == "Deployment" and item.get("metadata", {}).get("name", "").endswith("-agent"):
        item.setdefault("spec", {})["replicas"] = 0
sys.stdout.write(yaml.safe_dump_all(objects, sort_keys=False))
''')
        post_renderer.chmod(0o700)

        def helm_agent_release(release, maintenance_enabled, image_tag='ci'):
            enabled = 'true' if maintenance_enabled else 'false'
            args = [helm, 'upgrade', '--install', release,
                str(root/'deployments/helm/kordex-agent'), '--namespace', namespace,
                '--set', 'clusterID='+cluster_id,
                '--set', 'controlPlaneURL=https://hub.example',
                '--set', 'enrollmentSecretName=enrollment',
                '--set', 'image.repository=localhost/kordex/agent',
                '--set', 'image.tag='+image_tag,
                '--set', 'image.pullPolicy=IfNotPresent',
                '--set', 'maintenance.enabled='+enabled,
                '--post-renderer', str(post_renderer)]
            result = subprocess.run(args, text=True, stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT, check=False, timeout=180)
            if result.returncode != 0:
                raise RuntimeError('actual Helm install/upgrade failed for '+release+': '+result.stdout[-4000:])
            if release not in authorization_profile_releases:
                authorization_profile_releases.append(release)
            return result.stdout

        # Set a default namespace in a private kubeconfig copy, without overriding explicit ledger namespaces.
        config = json.loads(k('config', 'view', '--raw', '-o', 'json'))
        for entry in config['contexts']:
            entry['context']['namespace'] = namespace
        admin_config = directory/'admin.kubeconfig'
        admin_config.write_text(json.dumps(config))
        admin_config.chmod(0o600)
        os.environ['KUBECONFIG'] = str(admin_config)
        private, public = directory/'signing-key', directory/'keys.json'
        command([os.environ['KORDEX_KEYGEN_BINARY'], '-private-file', str(private), '-public-file', str(public)])
        audit_private, audit_public = directory/'audit-signing-key', directory/'audit-trust.json'
        command([os.environ['KORDEX_KEYGEN_BINARY'], '-private-file', str(audit_private),
                 '-public-file', str(audit_public)])
        # The operator uses a distinct local key to sign the Lease-transfer
        # receipt after its API-server CAS. Keep the test key isolated from the
        # hub maintenance authorization key and never print or persist it.
        recovery_signer_key = directory/'registration-recovery-signing-key.pem'
        command(['openssl', 'genpkey', '-algorithm', 'ED25519', '-out', str(recovery_signer_key)])
        recovery_signer_key.chmod(0o600)
        env = dict(os.environ, DATABASE_URL=os.environ['KORDEX_TEST_DATABASE_URL'],
            KORDEX_ADMIN_TOKEN=admin, KORDEX_LOCAL_DEVELOPMENT='true',
            KORDEX_LISTEN_ADDRESS=smoke_api_address, KORDEX_OIDC_ISSUER='',
            KORDEX_OIDC_AUDIENCE='', KORDEX_METRICS_LISTEN_ADDRESS=local_listener_address(),
            KORDEX_MAINTENANCE_SIGNING_KEY_FILE=str(private),
            KORDEX_AUDIT_SIGNING_KEY_FILE=str(audit_private))
        subprocess.run([os.environ['KORDEX_BINARY'], '-migrate'], env=env,
                       check=True, stdout=subprocess.DEVNULL)
        control_process = start(os.environ['KORDEX_BINARY'], env, 'control', directory)
        wait_for(lambda: call('GET', '/readyz'))
        k('apply', '-f', str(root/'operator/config/crd'))
        for kind in ['nodemaintenances', 'maintenancepolicies', 'maintenancecampaigns']:
            k('wait', '--for=condition=Established', 'crd/'+kind+'.operations.kordex.local', '--timeout=60s')
        for name in [namespace, workloads]:
            apply({'apiVersion': 'v1', 'kind': 'Namespace', 'metadata': {'name': name}})
        org = call('POST', '/v1/organizations', {'name': namespace})
        prefix = '/v1/organizations/'+org['id']
        site = call('POST', prefix+'/sites', {'name': 'lab', 'region': 'local'})
        fleet = call('POST', prefix+'/fleets', {'name': 'lab'})
        cluster = call('POST', prefix+'/clusters', {'name': 'kind', 'siteId': site['id'],
                         'fleetId': fleet['id'], 'provider': 'self-managed'})
        cluster_id = cluster['id']
        enrollment = call('POST', prefix+'/clusters/'+cluster_id+'/enrollment-tokens')
        token_file = directory/'enrollment'
        token_file.write_text(enrollment['token'])
        token_file.chmod(0o600)
        identity_file = directory/'identity.json'
        identity_file.write_bytes(b'')
        identity_file.chmod(0o600)
        identity_secret = 'smoke-agent-identity'

        # The operator webhook runs in its packaged image as an in-cluster Pod.
        # The API server therefore reaches it through the actual ClusterIP
        # Service and Endpoints path used by supported installations.
        admission_dir = directory/'admission-tls'
        admission_dir.mkdir(mode=0o700)
        ca_file, cert_file, key_file = admission_dir/'ca.crt', admission_dir/'tls.crt', admission_dir/'tls.key'
        # This render uses Helm release name "smoke", so the packaged VWC and
        # Service both use smoke-operator-admission.
        admission_service = 'smoke-operator-admission'
        admission_dns = admission_service+'.'+namespace+'.svc'
        command(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1',
                 '-keyout', str(key_file), '-out', str(cert_file), '-subj', '/CN='+admission_dns,
                 '-addext', 'basicConstraints=critical,CA:TRUE',
                 '-addext', 'keyUsage=critical,digitalSignature,keyCertSign,cRLSign',
                 '-addext', 'extendedKeyUsage=serverAuth',
                 '-addext', 'subjectAltName=DNS:'+admission_dns])
        ca_file.write_bytes(cert_file.read_bytes())
        for path in [ca_file, cert_file, key_file]:
            path.chmod(0o600)
        operator_chart_args = ['--set-file', 'registrationRecoveryAdmission.caBundle='+str(ca_file)]
        for template in ['templates/ledger.yaml', 'templates/capabilities-lease.yaml',
                         'templates/rbac.yaml']:
            chart('kordex-operator', template, cluster_id,
                  ['hubPublicKeysConfigMap=hub-trust'], operator_chart_args)
        # Initial installation bootstraps the unowned Lease before the
        # operator's admission webhook is active. A second upgrade and clean
        # release install below exercise the live lookup/retention lifecycle
        # with admission enabled.
        helm_agent_release('smoke', False)
        initial_connection = json.loads(k('get', 'lease', 'kordex-hub-connection', '-o', 'json'))
        bootstrap_lease_uid = initial_connection['metadata'].get('uid')
        if not bootstrap_lease_uid or initial_connection.get('spec', {}).get('holderIdentity'):
            raise RuntimeError('initial Helm bootstrap did not create an unclaimed connection Lease')
        initial_hooks = [item for item in yaml.safe_load_all(
            command([helm, 'get', 'hooks', 'smoke', '-n', namespace])) if isinstance(item, dict)]
        hook_identities = {(item.get('kind'), item.get('metadata', {}).get('name'))
                           for item in initial_hooks}
        if {('Lease', 'kordex-hub-connection'),
                ('Secret', 'smoke-agent-identity')} - hook_identities:
            raise RuntimeError('fresh Helm install did not record retained bootstrap resources as hooks')
        initial_manifest = [item for item in yaml.safe_load_all(
            command([helm, 'get', 'manifest', 'smoke', '-n', namespace])) if isinstance(item, dict)]
        if any((item.get('kind') == 'Lease' and item.get('metadata', {}).get('name') == 'kordex-hub-connection')
               or (item.get('kind') == 'Secret' and item.get('metadata', {}).get('name') == 'smoke-agent-identity')
               for item in initial_manifest):
            raise RuntimeError('retained bootstrap state leaked into the normal Helm release manifest')

        agent_config = directory/'agent.kubeconfig'
        service_account_config(agent_config, 'smoke-agent')

        def agent_can(action, resource, resource_name=None, kubeconfig=None,
                      resource_namespace=None):
            resource_kind, separator, api_group = resource.partition('.')
            attributes = {'namespace': resource_namespace or namespace,
                          'verb': action, 'resource': resource_kind}
            if separator:
                attributes['group'] = api_group
            if resource_name:
                attributes['name'] = resource_name
            review = {'apiVersion': 'authorization.k8s.io/v1',
                      'kind': 'SelfSubjectAccessReview',
                      'spec': {'resourceAttributes': attributes}}
            args = [kubectl, '--kubeconfig', str(kubeconfig or agent_config), 'create',
                    '--raw=/apis/authorization.k8s.io/v1/selfsubjectaccessreviews', '-f', '-']
            result = subprocess.run(args, text=True, stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT, input=json.dumps(review), check=False)
            if result.returncode != 0:
                raise RuntimeError('agent authorization query failed: '+result.stdout[-1000:])
            try:
                response = json.loads(result.stdout)
            except json.JSONDecodeError as error:
                raise RuntimeError('agent authorization query returned invalid JSON: '+result.stdout[-1000:]) from error
            return response.get('status', {}).get('allowed') is True

        def install_authorization_profile(release, maintenance_enabled):
            helm_agent_release(release, maintenance_enabled)
            kubeconfig = directory/(release+'.kubeconfig')
            service_account_config(kubeconfig, release+'-agent', namespace)
            return kubeconfig

        def verify_authorization_profile(kubeconfig, maintenance_enabled, label):
            for action in ('get', 'list'):
                if not agent_can(action, 'nodemaintenances.operations.kordex.local',
                                 kubeconfig=kubeconfig):
                    raise RuntimeError(label+' lacks NodeMaintenance '+action)
            for action in ('create', 'patch', 'update', 'delete'):
                allowed = agent_can(action, 'nodemaintenances.operations.kordex.local',
                                    kubeconfig=kubeconfig)
                expected = maintenance_enabled and action in {'create', 'patch'}
                if allowed != expected:
                    raise RuntimeError(label+' NodeMaintenance '+action+
                                       ' authorization mismatch: allowed='+str(allowed))
            for action in ('get', 'list'):
                allowed = agent_can(action, 'maintenancepolicies.operations.kordex.local',
                                    kubeconfig=kubeconfig)
                # Policy and capability reads power read-only inventory and
                # readiness in both profiles. The opt-in gates only the
                # NodeMaintenance mutation verbs above.
                if not allowed:
                    raise RuntimeError(label+' MaintenancePolicy '+action+
                                       ' authorization mismatch: allowed='+str(allowed))
            for action in ('create', 'patch', 'update', 'delete'):
                if agent_can(action, 'maintenancepolicies.operations.kordex.local',
                             kubeconfig=kubeconfig):
                    raise RuntimeError(label+' unexpectedly has MaintenancePolicy '+action)
            capability_get = agent_can('get', 'leases.coordination.k8s.io',
                                       'kordex-operator-capabilities', kubeconfig=kubeconfig)
            if not capability_get:
                raise RuntimeError(label+' operator-capabilities Lease authorization mismatch')
            if not agent_can('get', 'leases.coordination.k8s.io',
                             'kordex-maintenance-cluster-slot', kubeconfig=kubeconfig,
                             resource_namespace='kordex-operations-ledger'):
                raise RuntimeError(label+' lacks required recovery-ledger Lease get')
            for action in ('list', 'watch', 'create', 'update', 'patch', 'delete'):
                if agent_can(action, 'leases.coordination.k8s.io',
                             'kordex-maintenance-cluster-slot', kubeconfig=kubeconfig,
                             resource_namespace='kordex-operations-ledger'):
                    raise RuntimeError(label+' unexpectedly has recovery-ledger Lease '+action)
            if agent_can('get', 'leases.coordination.k8s.io', 'unrelated-ledger-lease',
                         kubeconfig=kubeconfig, resource_namespace='kordex-operations-ledger'):
                raise RuntimeError(label+' can read an unrelated operations-ledger Lease')
            for action in ('get', 'update'):
                if not agent_can(action, 'leases.coordination.k8s.io', 'kordex-hub-connection',
                                 kubeconfig=kubeconfig):
                    raise RuntimeError(label+' lost required hub connection Lease '+action)

        # Four real API authorization scenarios: isolated clean installs of each
        # profile, then both transitions on a separate ServiceAccount. Unique
        # Helm release names prevent earlier RBAC from granting these identities
        # access; the transition checks prove apply removes only the old write
        # rules while retaining the recovery-ledger read.
        clean_disabled = install_authorization_profile('smoke-rbac-clean-disabled', False)
        verify_authorization_profile(clean_disabled, False, 'clean maintenance-disabled Helm profile')
        clean_enabled = install_authorization_profile('smoke-rbac-clean-enabled', True)
        verify_authorization_profile(clean_enabled, True, 'clean maintenance-enabled Helm profile')
        transitioning = install_authorization_profile('smoke-rbac-transition', False)
        verify_authorization_profile(transitioning, False, 'transition initial disabled profile')
        for enabled in (True, False, True):
            install_authorization_profile('smoke-rbac-transition', enabled)
            verify_authorization_profile(transitioning, enabled,
                'transition '+('enabled' if enabled else 'disabled'))
        print('Live SelfSubjectAccessReview passed: clean maintenance-disabled and enabled Helm profiles; '
              'enabled→disabled and disabled→enabled transitions; exact recovery-ledger get retained; '
              'unnecessary maintenance and ledger write permissions denied.', flush=True)

        # Exercise the complete Kustomize observe RBAC set under a dedicated
        # identity. A separate ServiceAccount prevents additive Helm grants
        # from masking permissions in the Kustomize profile.
        observe = subprocess.run([kubectl, 'kustomize', str(
            root/'deployments/kustomize/overlays/observe')], text=True,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False)
        if observe.returncode != 0:
            raise RuntimeError('Kustomize observe render failed: '+observe.stderr[-2000:])
        observe_objects = [item for item in yaml.safe_load_all(observe.stdout)
                           if isinstance(item, dict)]
        observe_sa = 'smoke-agent-observe'
        apply({'apiVersion': 'v1', 'kind': 'ServiceAccount',
               'metadata': {'name': observe_sa, 'namespace': namespace}})
        suffix = '-observe-authz-test'
        role_names = {}
        for item in observe_objects:
            kind = item.get('kind')
            metadata = item.get('metadata', {})
            name = metadata.get('name')
            if kind == 'ClusterRole':
                role_names[('ClusterRole', name)] = name + suffix
            elif kind == 'Role':
                original_namespace = metadata.get('namespace', 'kordex-system')
                role_names[('Role', original_namespace, name)] = name + suffix
        observe_rbac = []
        for original in observe_objects:
            kind = original.get('kind')
            if kind not in {'ClusterRole', 'ClusterRoleBinding', 'Role', 'RoleBinding'}:
                continue
            item = json.loads(json.dumps(original))
            metadata = item.setdefault('metadata', {})
            original_namespace = metadata.get('namespace', 'kordex-system')
            metadata['name'] = metadata['name'] + suffix
            if kind in {'Role', 'RoleBinding'}:
                metadata['namespace'] = 'kube-system' if original_namespace == 'kube-system' else namespace
            if kind in {'RoleBinding', 'ClusterRoleBinding'}:
                ref = item.get('roleRef', {})
                if ref.get('kind') == 'ClusterRole':
                    ref['name'] = role_names[('ClusterRole', ref['name'])]
                elif ref.get('kind') == 'Role':
                    ref['name'] = role_names[('Role', original_namespace, ref['name'])]
                for subject in item.get('subjects', []):
                    if subject.get('kind') == 'ServiceAccount':
                        subject['name'] = observe_sa
                        subject['namespace'] = namespace
            observe_rbac.append(item)
        if not observe_rbac:
            raise RuntimeError('Kustomize observe output contains no RBAC resources')
        command([kubectl, 'apply', '-f', '-'], data=yaml.safe_dump_all(observe_rbac))
        observe_config = directory/'observe-agent.kubeconfig'
        service_account_config(observe_config, observe_sa)

        def observe_can(action, resource, resource_name=None, resource_namespace=None):
            return agent_can(action, resource, resource_name, kubeconfig=observe_config,
                             resource_namespace=resource_namespace)

        if not observe_can('list', 'nodes') or observe_can('patch', 'nodes'):
            raise RuntimeError('Kustomize observe profile node permissions do not match read-only contract')
        for action in ('get', 'list'):
            if not observe_can(action, 'nodemaintenances.operations.kordex.local'):
                raise RuntimeError('Kustomize observe profile cannot inspect maintenance operations')
        for action in ('create', 'patch', 'update', 'delete'):
            if observe_can(action, 'nodemaintenances.operations.kordex.local'):
                raise RuntimeError('Kustomize observe profile unexpectedly has NodeMaintenance '+action+' permission')
        for action in ('get', 'list', 'create'):
            if not observe_can(action, 'registrationrecoveries.operations.kordex.local'):
                raise RuntimeError('Kustomize observe profile lacks required signed recovery request '+action)
        for action in ('update', 'patch', 'delete'):
            if observe_can(action, 'registrationrecoveries.operations.kordex.local'):
                raise RuntimeError('Kustomize observe profile unexpectedly has recovery record '+action+' permission')
        for action in ('get', 'list'):
            if not observe_can(action, 'maintenancepolicies.operations.kordex.local'):
                raise RuntimeError('Kustomize observe profile cannot read maintenance policy evidence')
        for action in ('create', 'patch', 'update', 'delete'):
            if observe_can(action, 'maintenancepolicies.operations.kordex.local'):
                raise RuntimeError('Kustomize observe profile unexpectedly has MaintenancePolicy '+action)
        if (not observe_can('get', 'leases.coordination.k8s.io', 'kordex-hub-connection')
                or not observe_can('update', 'leases.coordination.k8s.io', 'kordex-hub-connection')
                or not observe_can('get', 'leases.coordination.k8s.io', 'kordex-operator-capabilities')
                or agent_can('get', 'leases.coordination.k8s.io', 'kordex-maintenance-cluster-slot',
                             kubeconfig=observe_config, resource_namespace='kordex-operations-ledger')):
            raise RuntimeError('Kustomize observe profile Lease permissions do not match the read-only observation contract')
        if observe_can('get', 'leases.coordination.k8s.io', 'kordex-maintenance-cluster-slot',
                       resource_namespace='kordex-operations-ledger'):
            raise RuntimeError('inventory-only observe profile unexpectedly has recovery-ledger access')

        for action in ('get', 'list', 'create'):
            if not agent_can(action, 'registrationrecoveries.operations.kordex.local'):
                raise RuntimeError('explicit recovery-enabled agent lacks '+action+' on local recovery records')
        for action in ('update', 'patch', 'delete'):
            if agent_can(action, 'registrationrecoveries.operations.kordex.local'):
                raise RuntimeError('agent unexpectedly has '+action+' on registration recovery records')
        for action in ('get', 'list'):
            if not agent_can(action, 'nodemaintenances.operations.kordex.local'):
                raise RuntimeError('maintenance-disabled agent lacks '+action+' on durable operation records')
        for action in ('create', 'patch', 'update', 'delete'):
            if agent_can(action, 'nodemaintenances.operations.kordex.local'):
                raise RuntimeError('read-only Helm/Kustomize agent unexpectedly has NodeMaintenance '+action+' permission')

        # Recovery and same-holder connection Lease renewal must remain available
        # while disruptive operation permissions are disabled.
        if (not agent_can('get', 'leases.coordination.k8s.io', 'kordex-hub-connection')
                or not agent_can('update', 'leases.coordination.k8s.io', 'kordex-hub-connection')):
            raise RuntimeError('maintenance-disabled agent cannot access its renewal Lease permissions')

        helm_agent_release('smoke', True)
        if not agent_can('create', 'nodemaintenances.operations.kordex.local'):
            raise RuntimeError('explicitly enabled agent is missing NodeMaintenance create permission')
        for action, resource in (
                ('patch', 'nodemaintenances.operations.kordex.local'),
                ('get', 'maintenancepolicies.operations.kordex.local'),
                ('list', 'maintenancepolicies.operations.kordex.local'),
                ('get', 'leases.coordination.k8s.io')):
            name = 'kordex-operator-capabilities' if resource == 'leases.coordination.k8s.io' else None
            if not agent_can(action, resource, name):
                raise RuntimeError('explicitly enabled agent lacks '+action+' on '+resource
                                   +((' '+name) if name else ''))
        if not agent_can('get', 'leases.coordination.k8s.io', 'kordex-maintenance-cluster-slot',
                         resource_namespace='kordex-operations-ledger'):
            raise RuntimeError('explicitly enabled agent lacks maintenance reservation ledger read access')
        agent_env = dict(os.environ, KUBECONFIG=str(agent_config), KORDEX_NAMESPACE=namespace,
            KORDEX_CONTROL_PLANE_URL=base, KORDEX_CLUSTER_ID=cluster_id,
            KORDEX_HEALTH_ADDR=local_listener_address(),
            KORDEX_LOCAL_DEVELOPMENT='true', KORDEX_STATE_FILE='',
            KORDEX_STATE_SECRET=identity_secret, KORDEX_LEASE_NAME='smoke-agent',
            KORDEX_STATE_SECRET_FILE=str(identity_file),
            KORDEX_ENROLLMENT_TOKEN_FILE=str(token_file), KORDEX_ENABLE_MAINTENANCE='true',
            POD_UID='smoke-agent-process')

        # The agent runs as a host process in this smoke test, so it has no
        # kubelet-managed projected Secret volume. Mirror only its named state
        # key to the temporary file to model kubelet's eventual projection
        # update after the agent patches the Secret. Never print the value.
        def refresh_identity_projection():
            while not projection_stop.is_set():
                result = subprocess.run(
                    [kubectl, '-n', namespace, 'get', 'secret', identity_secret, '-o', 'json'],
                    text=True, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, check=False)
                if result.returncode == 0:
                    try:
                        encoded = json.loads(result.stdout).get('data', {}).get('state.json', '')
                        if encoded:
                            content = base64.b64decode(encoded, validate=True)
                            next_file = identity_file.with_name('identity.next')
                            next_file.write_bytes(content)
                            next_file.chmod(0o400)
                            os.replace(next_file, identity_file)
                    except (ValueError, OSError, TypeError):
                        pass
                projection_stop.wait(0.5)

        projection_thread = threading.Thread(target=refresh_identity_projection, daemon=True)
        projection_thread.start()

        def initialized_connection_lease():
            lease = json.loads(k('get', 'lease', 'kordex-hub-connection', '-o', 'json'))
            annotations = lease.get('metadata', {}).get('annotations', {})
            return lease if lease.get('spec', {}).get('holderIdentity') == cluster_id and annotations.get('operations.kordex.local/cluster-uid') else None
        k('create', 'configmap', 'hub-trust', '-n', namespace, '--from-file=keys.json='+str(public))
        k('create', 'secret', 'generic', 'kordex-operator-admission', '-n', namespace,
          '--from-file=ca.crt='+str(ca_file), '--from-file=tls.crt='+str(cert_file),
          '--from-file=tls.key='+str(key_file))
        k('create', 'secret', 'generic', 'kordex-registration-recovery-signer', '-n', namespace,
          '--from-file=private.pem='+str(recovery_signer_key))
        apply({'apiVersion': 'v1', 'kind': 'Service', 'metadata': {'name': admission_service, 'namespace': namespace},
               'spec': {'type': 'ClusterIP', 'selector': {'app.kubernetes.io/name': 'kordex-operator',
                    'app.kubernetes.io/instance': 'smoke'},
                    'ports': [{'name': 'https', 'port': 443, 'targetPort': 'admission', 'protocol': 'TCP'}]}})
        operator_image_tag = os.environ.get('KORDEX_OPERATOR_IMAGE_TAG', 'ci')
        chart_args = operator_chart_args + ['--set', 'registrationRecoveryAdmission.agentServiceAccount=smoke-agent',
            # kind load docker-image imports this host-local reference into each
            # node's containerd image store. Using the explicit localhost name
            # avoids an accidental Docker Hub pull of the same image name.
            '--set', 'image.repository=localhost/kordex/operator', '--set', 'image.tag='+operator_image_tag,
            '--set', 'image.pullPolicy=IfNotPresent']
        chart('kordex-operator', 'templates/deployment.yaml', cluster_id,
              ['hubPublicKeysConfigMap=hub-trust'], chart_args)
        # Install the operator once before the webhook configuration so it can
        # initialize the separately created empty bootstrap Lease. Its readyz stays false
        # without admission, and maintenance remains disabled during bootstrap.
        initialized_connection = wait_for(initialized_connection_lease)
        connection_identity = (
            initialized_connection['metadata'].get('uid'),
            initialized_connection.get('spec', {}).get('holderIdentity'),
            initialized_connection.get('metadata', {}).get('annotations', {}).get(
                'operations.kordex.local/cluster-uid'),
            initialized_connection.get('metadata', {}).get('annotations', {}).get(
                'operations.kordex.local/fencing-generation'),
        )
        if connection_identity[0] != bootstrap_lease_uid or connection_identity[1] != cluster_id:
            raise RuntimeError('operator initialization changed the bootstrapped connection Lease identity')
        chart('kordex-operator', 'templates/registration-lease-admission.yaml', cluster_id,
              ['hubPublicKeysConfigMap=hub-trust'], operator_chart_args)
        k('-n', namespace, 'rollout', 'status', 'deployment/smoke-operator', '--timeout=120s')
        wait_for(admission_service_ready)

        # This is a real Helm installation with the protection webhook active.
        # lookup must omit the existing runtime Lease from the release manifest.
        helm_agent_release('smoke', False)
        initial_connection = json.loads(k('-n', namespace, 'get', 'lease', 'kordex-hub-connection', '-o', 'json'))
        smoke_manifest = [item for item in yaml.safe_load_all(
            command([helm, 'get', 'manifest', 'smoke', '-n', namespace])) if isinstance(item, dict)]
        if any(item.get('kind') == 'Lease' and item.get('metadata', {}).get('name') == 'kordex-hub-connection'
               for item in smoke_manifest):
            raise RuntimeError('Helm release unexpectedly owns the protected connection Lease after clean install')
        for enabled in (True, False):
            helm_agent_release('smoke', enabled)
            verify_authorization_profile(agent_config, enabled,
                'smoke Helm maintenance '+('enabled' if enabled else 'disabled')+' transition')
            lease = json.loads(k('-n', namespace, 'get', 'lease', 'kordex-hub-connection', '-o', 'json'))
            observed_identity = (
                lease['metadata']['uid'],
                lease.get('spec', {}).get('holderIdentity'),
                lease['metadata'].get('annotations', {}).get(
                    'operations.kordex.local/cluster-uid'),
                lease['metadata'].get('annotations', {}).get(
                    'operations.kordex.local/fencing-generation'),
            )
            if observed_identity != connection_identity:
                raise RuntimeError('Helm maintenance transition changed protected connection Lease identity')

        # Rollback only between corrected chart revisions whose stored
        # manifests both omit the runtime-owned Lease. A pre-fix release
        # manifest containing that Lease is deliberately not treated as a
        # supported rollback target under active admission.
        lifecycle_config = install_authorization_profile('smoke-lifecycle', False)
        lifecycle_manifest = [item for item in yaml.safe_load_all(
            command([helm, 'get', 'manifest', 'smoke-lifecycle', '-n', namespace])) if isinstance(item, dict)]
        if any((item.get('kind') == 'Secret' and item.get('metadata', {}).get('name') == 'smoke-lifecycle-agent-identity')
               or (item.get('kind') == 'Lease' and item.get('metadata', {}).get('name') == 'kordex-hub-connection')
               for item in lifecycle_manifest):
            raise RuntimeError('retained identity Secret or connection Lease is in the clean Helm release manifest')
        lifecycle_hooks = [item for item in yaml.safe_load_all(
            command([helm, 'get', 'hooks', 'smoke-lifecycle', '-n', namespace])) if isinstance(item, dict)]
        if ('Secret', 'smoke-lifecycle-agent-identity') not in {
                (item.get('kind'), item.get('metadata', {}).get('name')) for item in lifecycle_hooks}:
            raise RuntimeError('clean Helm release did not record its identity bootstrap hook')
        lifecycle_secret_before = json.loads(k('-n', namespace, 'get', 'secret',
            'smoke-lifecycle-agent-identity', '-o', 'json'))
        lifecycle_secret_identity = (
            lifecycle_secret_before['metadata'].get('uid'),
            lifecycle_secret_before.get('data', {}).get('state.json'),
        )
        lifecycle_history = json.loads(command([helm, 'history', 'smoke-lifecycle',
            '-n', namespace, '-o', 'json']))
        if not lifecycle_history:
            raise RuntimeError('Helm lifecycle release has no initial revision')
        first_revision = str(lifecycle_history[-1]['revision'])
        helm_agent_release('smoke-lifecycle', False, image_tag='ci-upgrade')
        command([helm, 'rollback', 'smoke-lifecycle', first_revision, '--namespace', namespace,
                 '--wait', '--timeout', '180s'])
        verify_authorization_profile(lifecycle_config, False, 'Helm rollback maintenance-disabled profile')
        lifecycle_lease = json.loads(k('-n', namespace, 'get', 'lease',
            'kordex-hub-connection', '-o', 'json'))
        lifecycle_identity = (
            lifecycle_lease['metadata']['uid'],
            lifecycle_lease.get('spec', {}).get('holderIdentity'),
            lifecycle_lease['metadata'].get('annotations', {}).get(
                'operations.kordex.local/cluster-uid'),
            lifecycle_lease['metadata'].get('annotations', {}).get(
                'operations.kordex.local/fencing-generation'),
        )
        if lifecycle_identity != connection_identity:
            raise RuntimeError('Helm upgrade/rollback changed protected connection Lease identity')
        lifecycle_secret_after = json.loads(k('-n', namespace, 'get', 'secret',
            'smoke-lifecycle-agent-identity', '-o', 'json'))
        if (lifecycle_secret_after['metadata'].get('uid'),
                lifecycle_secret_after.get('data', {}).get('state.json')) != lifecycle_secret_identity:
            raise RuntimeError('Helm upgrade/rollback changed retained identity Secret state')
        print('Live Helm lifecycle passed: active-admission installation, maintenance enable/disable, '
              'revision upgrade/rollback, exact RBAC transitions, protected Lease identity retained.', flush=True)

        # The actual Helm chart installed the agent RBAC while maintenance was
        # disabled. Registration recovery is tested below using this service account.
        rendered_replacement = command([helm, 'template', 'smoke', str(root/'deployments/helm/kordex-agent'),
            '--namespace', namespace, '--kube-version', '1.30.0', '--show-only', 'templates/deployment.yaml',
            '--set', 'clusterID='+cluster_id, '--set', 'managedClusterID='+cluster_id,
            '--set', 'registrationID=b597ba54-6730-4ca4-add3-5ab7374fb1ed',
            '--set', 'controlPlaneURL=https://hub.example', '--set', 'enrollmentSecretName=enrollment',
            '--set', 'maintenance.enabled=false'])
        if ('KORDEX_CLUSTER_ID' not in rendered_replacement
                or 'b597ba54-6730-4ca4-add3-5ab7374fb1ed' not in rendered_replacement
                or 'KORDEX_MANAGED_CLUSTER_ID' not in rendered_replacement
                or 'KORDEX_ENABLE_MAINTENANCE' in rendered_replacement):
            raise RuntimeError('maintenance-disabled replacement Helm configuration is invalid')

        inventory_path = prefix+'/clusters/'+cluster_id+'/nodes'
        disabled_agent_env = dict(agent_env, KORDEX_ENABLE_MAINTENANCE='false')
        start(os.environ['KORDEX_AGENT_BINARY'], disabled_agent_env, 'agent-old-registration', directory)
        def old_registration_reported():
            items = call('GET', inventory_path)['items']
            ready = [node for node in items if not node['controlPlane'] and node['ready']]
            return (items, ready) if len(ready) >= 2 else None
        wait_for(old_registration_reported)
        stop(processes[-1])
        old_identity_state = identity_file.read_bytes()
        old_state = json.loads(old_identity_state)
        if old_state.get('clusterId') != cluster_id or not old_state.get('clusterUid'):
            raise RuntimeError('original agent registration state was not durably projected')
        registered_secret_before = json.loads(k('-n', namespace, 'get', 'secret',
            identity_secret, '-o', 'json'))
        registered_secret_identity = (
            registered_secret_before['metadata'].get('uid'),
            registered_secret_before.get('data', {}).get('state.json'),
        )
        registered_history = json.loads(command([helm, 'history', 'smoke',
            '-n', namespace, '-o', 'json']))
        if not registered_history:
            raise RuntimeError('registered Helm release has no rollback revision')
        registered_revision = str(registered_history[-1]['revision'])
        helm_agent_release('smoke', False, image_tag='ci-rollback-check')
        command([helm, 'rollback', 'smoke', registered_revision, '--namespace', namespace,
                 '--wait', '--timeout', '180s'])
        verify_authorization_profile(agent_config, False, 'Helm rollback with registered identity')
        registered_secret_after = json.loads(k('-n', namespace, 'get', 'secret',
            identity_secret, '-o', 'json'))
        if (registered_secret_after['metadata'].get('uid'),
                registered_secret_after.get('data', {}).get('state.json')) != registered_secret_identity:
            raise RuntimeError('Helm rollback changed registered agent identity state')
        lease_after_registered_rollback = json.loads(k('-n', namespace, 'get', 'lease',
            'kordex-hub-connection', '-o', 'json'))
        observed_lease_identity = (
            lease_after_registered_rollback['metadata'].get('uid'),
            lease_after_registered_rollback.get('spec', {}).get('holderIdentity'),
            lease_after_registered_rollback.get('metadata', {}).get('annotations', {}).get(
                'operations.kordex.local/cluster-uid'),
            lease_after_registered_rollback.get('metadata', {}).get('annotations', {}).get(
                'operations.kordex.local/fencing-generation'),
        )
        if observed_lease_identity != connection_identity:
            raise RuntimeError('Helm rollback changed the registered connection Lease identity')
        connection_before_recovery = json.loads(k('-n', namespace, 'get', 'lease',
            'kordex-hub-connection', '-o', 'json'))
        cluster_uid = json.loads(k('get', 'namespace', 'kube-system', '-o', 'json'))['metadata']['uid']
        connection_annotations = connection_before_recovery['metadata'].get('annotations', {})
        if (connection_before_recovery.get('spec', {}).get('holderIdentity') != cluster_id
                or connection_annotations.get('operations.kordex.local/cluster-uid') != cluster_uid
                or connection_annotations.get('operations.kordex.local/fencing-generation') != '0'):
            raise RuntimeError('original protected Lease identity is invalid')

        # Cancellation consumes the pending registration evidence. The
        # candidate used to verify cancellation is deliberately disposable;
        # the later independently approved transfer uses a fresh registration.
        replacement_id = str(uuid.uuid4())
        state_generator = directory/'recovery-state-fixture.go'
        state_generator.write_text('''package main
import ("crypto/ed25519"; "crypto/rand"; "encoding/json"; "os")
type state struct { ClusterID string `json:"clusterId"`; ManagedClusterID string `json:"managedClusterId"`; ClusterUID string `json:"clusterUid"`; PrivateKey []byte `json:"privateKey"`; Version int64 `json:"version"` }
func main() { _, key, err := ed25519.GenerateKey(rand.Reader); if err != nil { panic(err) }; value := state{ClusterID:os.Args[1], ManagedClusterID:os.Args[2], ClusterUID:os.Args[3], PrivateKey:key}; data, err := json.Marshal(value); if err != nil { panic(err) }; if err = os.WriteFile(os.Args[4], data, 0600); err != nil { panic(err) } }
''')
        replacement_state_path = directory/'replacement-identity.json'
        command(['go', 'run', str(state_generator), replacement_id, cluster_id, cluster_uid,
                 str(replacement_state_path)])
        replacement_state = replacement_state_path.read_bytes()
        apply({'apiVersion': 'v1', 'kind': 'Secret', 'metadata': {'name': identity_secret, 'namespace': namespace},
            'type': 'Opaque', 'data': {'state.json': base64.b64encode(replacement_state).decode('ascii')}})
        wait_for(lambda: identity_file.read_bytes() == replacement_state)
        replacement_env = dict(disabled_agent_env, KORDEX_CLUSTER_ID=replacement_id,
            KORDEX_MANAGED_CLUSTER_ID=cluster_id, KORDEX_ENABLE_MAINTENANCE='false')
        start(os.environ['KORDEX_AGENT_BINARY'], replacement_env, 'agent-replacement-disabled', directory)
        audit_path = prefix+'/audit?search=registration_recovery.evidence_recorded&limit=100'
        def replacement_evidence_recorded():
            entries = call('GET', audit_path).get('items', [])
            return next((entry for entry in entries if entry.get('resourceId') == cluster_id
                         and entry.get('action') == 'registration_recovery.evidence_recorded'), None)
        audit_entry = wait_for(replacement_evidence_recorded, timeout=120)
        initial_evidence_id = audit_entry.get('metadata', {}).get('evidenceId')
        if not initial_evidence_id:
            raise RuntimeError('initial signed replacement evidence has no durable identity')
        # Let the five-minute signed-evidence freshness window expire, then
        # restart the maintenance-disabled replacement agent. Its immediate
        # sync must preserve the old immutable proof as superseded and persist
        # a fresh signed proof. RC13's snapshot-only unique index discarded it.
        evidence_expires_at = time.monotonic()+305
        refresh_notice = time.monotonic()+60
        while time.monotonic() < evidence_expires_at:
            if any(process.poll() is not None for process in processes):
                raise RuntimeError('agent or control-plane exited while signed recovery evidence aged')
            if time.monotonic() >= refresh_notice:
                print('Waiting for the disabled-maintenance replacement evidence to pass its five-minute freshness window.', flush=True)
                refresh_notice = time.monotonic()+60
            time.sleep(5)
        stop(processes[-1])
        start(os.environ['KORDEX_AGENT_BINARY'], replacement_env,
              'agent-replacement-disabled-restarted', directory)
        refresh_deadline = time.monotonic()+120
        refreshed_audit = None
        while time.monotonic() < refresh_deadline:
            if any(process.poll() is not None for process in processes):
                raise RuntimeError('agent or control-plane exited while refreshing recovery evidence')
            entries = call('GET', audit_path).get('items', [])
            evidence_entries = [entry for entry in entries
                if entry.get('resourceId') == cluster_id
                and entry.get('action') == 'registration_recovery.evidence_recorded']
            if len(evidence_entries) >= 2:
                # evidenceId identifies the unchanged snapshot, so it remains
                # stable across fresh signatures with different ObservedAt.
                # The distinct audit rows, not distinct evidenceId values,
                # prove that the immutable proof was refreshed.
                refreshed_audit = next((entry for entry in evidence_entries
                    if entry != audit_entry), None)
                if refreshed_audit:
                    break
            time.sleep(2)
        if not refreshed_audit:
            raise RuntimeError('replacement agent did not persist fresh signed evidence after the five-minute expiry')
        recovery_path = prefix+'/clusters/'+cluster_id+'/registration-recoveries'
        recovery = call('POST', recovery_path, {'mode': 'independent-evidence'})
        recovery_id = recovery.get('id')
        if not recovery_id:
            raise RuntimeError('management API did not create an independent recovery request')
        review = call('GET', recovery_path+'/'+recovery_id)
        evidence = review.get('evidence', {})
        if (review.get('recovery', {}).get('state') != 'PendingApproval'
                or evidence.get('oldClusterId') != cluster_id
                or evidence.get('newClusterId') != replacement_id
                or evidence.get('managedClusterId') != cluster_id
                or evidence.get('clusterUid') != cluster_uid
                or evidence.get('leaseResourceVersion') != connection_before_recovery['metadata']['resourceVersion']
                or evidence.get('fencingGeneration') != 0
                or evidence.get('activeOperationCount') != 0
                or evidence.get('pendingAcknowledgementCount') != 0
                or evidence.get('activeReservationCount') != 0):
            raise RuntimeError('replacement evidence does not match the existing quiescent cluster identity')
        if agent_can('create', 'nodemaintenances.operations.kordex.local'):
            raise RuntimeError('maintenance-disabled replacement acquired maintenance creation permission')
        current_connection = json.loads(k('-n', namespace, 'get', 'lease', 'kordex-hub-connection', '-o', 'json'))
        if (current_connection.get('spec', {}).get('holderIdentity') != cluster_id
                or current_connection['metadata'].get('annotations', {}).get('operations.kordex.local/fencing-generation') != '0'
                or current_connection['metadata'].get('resourceVersion') != connection_before_recovery['metadata']['resourceVersion']):
            raise RuntimeError('pending recovery changed the protected connection Lease')
        call('POST', recovery_path+'/'+recovery_id+'/cancel')
        shutdown_context.clear()
        shutdown_context.update({'phase': 'restored-old-registration-stop-after-cancel',
            'permanentClusterId': cluster_id, 'oldRegistrationId': cluster_id,
            'replacementRegistrationId': replacement_id, 'recoveryId': recovery_id,
            'recoveryPath': recovery_path})
        stop(processes[-1])
        apply({'apiVersion': 'v1', 'kind': 'Secret', 'metadata': {'name': identity_secret, 'namespace': namespace},
            'type': 'Opaque', 'data': {'state.json': base64.b64encode(old_identity_state).decode('ascii')}})
        wait_for(lambda: identity_file.read_bytes() == old_identity_state)
        old_restart_env = dict(disabled_agent_env, KORDEX_CLUSTER_ID=cluster_id,
            KORDEX_MANAGED_CLUSTER_ID=cluster_id, KORDEX_ENABLE_MAINTENANCE='false')
        restored_old_agent = start(os.environ['KORDEX_AGENT_BINARY'], old_restart_env,
            'agent-old-registration-restored', directory)
        def restored_old_registration_reported():
            try:
                log_text = restored_old_agent.kordex_log_path.read_text(errors='replace')
            except OSError:
                return None
            if not agent_inventory_sync_logged(log_text):
                return None
            return old_registration_reported()
        wait_for(restored_old_registration_reported, timeout=120)
        stop(processes[-1])

        active_registration_id = cluster_id
        agent_runtime_env = agent_env
        # New maintenance admission requires a cluster-pinned Operator key so
        # the Hub can validate terminal safety receipts. Provision it for both
        # the bootstrap and OIDC variants of this disposable smoke fixture.
        # The bootstrap bearer is an API bootstrap principal, not an
        # organization membership, so grant it the administrator role through
        # the supported membership API before pinning the key.
        call('PUT', prefix+'/memberships', {'subject': 'bootstrap-admin', 'role': 'administrator'})
        recovery_public_key = command(['openssl', 'pkey', '-in', str(recovery_signer_key), '-pubout'])
        call('PUT', prefix+'/clusters/'+cluster_id+'/registration-recovery-operator-key',
             {'publicKeyPem': recovery_public_key})
        if os.environ.get('KORDEX_SMOKE_REQUIRE_AUTHORIZED_RECOVERY') == 'true':
            # Exercise the production OIDC verifier, not bootstrap-token actor
            # impersonation. The local test issuer signs distinct subjects; the
            # control-plane still performs discovery, TLS, JWKS and JWT checks.
            database_url = urllib.parse.urlsplit(env['DATABASE_URL'])
            database_query = urllib.parse.parse_qs(database_url.query)
            if database_query.get('sslmode') != ['verify-full'] or not database_query.get('sslrootcert'):
                raise RuntimeError('authorized recovery smoke requires PostgreSQL sslmode=verify-full with sslrootcert')
            operator_subject, approver_subject = str(uuid.uuid4()), str(uuid.uuid4())
            # Recovery authorization uses distinct OIDC subjects; only the
            # disposable Operator-key pin above uses the bootstrap principal.
            call('PUT', prefix+'/memberships', {'subject': operator_subject, 'role': 'operator'})
            call('PUT', prefix+'/memberships', {'subject': approver_subject, 'role': 'approver'})
            issuer, issuer_ca, issuer_tls = tls_test_issuer(directory)
            stop(control_process)
            oidc_env = dict(env, KORDEX_LOCAL_DEVELOPMENT='false', KORDEX_OIDC_ISSUER=issuer,
                KORDEX_OIDC_AUDIENCE='kordex-api', KORDEX_OIDC_TOKEN_MODE='id_token',
                KORDEX_ADMIN_TOKEN='', SSL_CERT_FILE=str(issuer_ca))
            control_process = start(os.environ['KORDEX_BINARY'], oidc_env, 'control-oidc', directory)
            wait_for(lambda: call('GET', '/readyz'))
            operator_token = issue_oidc_token(issuer, issuer_ca, operator_subject)
            approver_token = issue_oidc_token(issuer, issuer_ca, approver_subject)
            api_bearer = operator_token

            # A pending candidate's proof is consumed when its request is
            # cancelled. Never replay that registration ID. Create the target
            # replacement identity only after cancellation, then collect its
            # first signed proof against the unchanged Lease and fencing state.
            replacement_id = 'b597ba54-6730-4ca4-add3-5ab7374fb1ed'
            replacement_state_path = directory/'replacement-authorized-identity.json'
            command(['go', 'run', str(state_generator), replacement_id, cluster_id, cluster_uid,
                     str(replacement_state_path)])
            replacement_state = replacement_state_path.read_bytes()
            replacement_env = dict(disabled_agent_env, KORDEX_CLUSTER_ID=replacement_id,
                KORDEX_MANAGED_CLUSTER_ID=cluster_id, KORDEX_ENABLE_MAINTENANCE='false')
            apply({'apiVersion': 'v1', 'kind': 'Secret', 'metadata': {'name': identity_secret, 'namespace': namespace},
                'type': 'Opaque', 'data': {'state.json': base64.b64encode(replacement_state).decode('ascii')}})
            wait_for(lambda: identity_file.read_bytes() == replacement_state)
            prior_evidence_rows = len([entry for entry in call_as(operator_token, 'GET', audit_path).get('items', [])
                if entry.get('resourceId') == cluster_id and entry.get('action') == 'registration_recovery.evidence_recorded'])
            active_agent = start(os.environ['KORDEX_AGENT_BINARY'], replacement_env,
                                 'agent-replacement-for-authorized-recovery', directory)
            def authorized_candidate_evidence_recorded():
                entries = call_as(operator_token, 'GET', audit_path).get('items', [])
                rows = [entry for entry in entries if entry.get('resourceId') == cluster_id
                    and entry.get('action') == 'registration_recovery.evidence_recorded']
                return rows if len(rows) > prior_evidence_rows else None
            wait_for(authorized_candidate_evidence_recorded, timeout=120)

            def expired_connection_lease():
                lease = json.loads(k('-n', namespace, 'get', 'lease', 'kordex-hub-connection', '-o', 'json'))
                renewed = lease.get('spec', {}).get('renewTime')
                duration = lease.get('spec', {}).get('leaseDurationSeconds')
                if not renewed or not duration:
                    return None
                renewed_at = datetime.datetime.fromisoformat(renewed.replace('Z', '+00:00'))
                return lease if datetime.datetime.now(datetime.timezone.utc) > renewed_at + datetime.timedelta(seconds=duration) else None
            connection_before_transfer = wait_for(expired_connection_lease, timeout=180)
            current_connection = json.loads(k('-n', namespace, 'get', 'lease',
                'kordex-hub-connection', '-o', 'json'))
            if current_connection['metadata']['resourceVersion'] != connection_before_transfer['metadata']['resourceVersion']:
                raise RuntimeError('connection Lease changed after the expiry observation')
            transfer_path = prefix+'/clusters/'+cluster_id+'/registration-recoveries'
            transfer = call_as(operator_token, 'POST', transfer_path, {'mode': 'independent-evidence'})
            transfer_id = transfer.get('id')
            if not transfer_id:
                raise RuntimeError('OIDC operator could not create the authorized recovery request')
            transfer_detail = transfer_path+'/'+transfer_id
            waiting = call_as(operator_token, 'GET', transfer_detail)
            if waiting.get('recovery', {}).get('state') != 'PendingApproval':
                raise RuntimeError('authorized replacement recovery did not enter PendingApproval')
            approved = call_as(approver_token, 'POST', transfer_detail+'/approve', {})
            if (approved.get('recovery', {}).get('state') != 'Authorized'
                    or approved.get('recovery', {}).get('initiatedBy') == approved.get('recovery', {}).get('approvedBy')):
                raise RuntimeError('two distinct OIDC subjects did not authorize replacement recovery')

            def transferred_lease_and_receipt():
                lease = json.loads(k('-n', namespace, 'get', 'lease', 'kordex-hub-connection', '-o', 'json'))
                meta = lease.get('metadata', {})
                annotations = meta.get('annotations', {})
                if (lease.get('spec', {}).get('holderIdentity') != replacement_id
                        or annotations.get('operations.kordex.local/registration-recovery-id') != transfer_id
                        or annotations.get('operations.kordex.local/fencing-generation') != '1'
                        or meta.get('resourceVersion') == current_connection['metadata'].get('resourceVersion')):
                    return None
                obj = json.loads(k('-n', namespace, 'get', 'registrationrecovery', 'recovery-'+transfer_id, '-o', 'json'))
                status = obj.get('status', {})
                return (lease, status) if status.get('phase') == 'Applied' and status.get('transferReceipt') else None
            transferred_lease, transfer_status = wait_for(transferred_lease_and_receipt, timeout=180)
            print('Operator CAS and signed transfer receipt observed; restarting replacement agent before database completion.', flush=True)
            # Exercise recovery after the local Lease transfer but before the
            # replacement acknowledges completion to the hub. This is a normal
            # supported restart using the persisted identity Secret.
            stop(active_agent)
            active_agent = start(os.environ['KORDEX_AGENT_BINARY'], replacement_env,
                                 'agent-replacement-after-transfer-restart', directory)
            wait_for(lambda: (value if (value := call_as(operator_token, 'GET', transfer_detail))
                .get('recovery', {}).get('state') == 'Applied' else None), timeout=120)
            state_after_transfer = wait_for(lambda: (value if (value := json.loads(identity_file.read_text()))
                .get('clusterId') == replacement_id and value.get('managedClusterId') == cluster_id else None), timeout=60)
            active_registration_id = replacement_id
            old_state = state_after_transfer
            stop(active_agent)
            # The permanent cluster identity row is atomically rebound to the
            # replacement registration. The retired ID remains in immutable
            # recovery evidence, not as a second agent_identities row.
            query = ("SELECT 'active:'||registration_id::text FROM agent_identities "
                     "WHERE cluster_id='"+cluster_id+"'::uuid UNION ALL "
                     "SELECT 'applied:'||e.old_registration_id::text||':'||e.new_registration_id::text "
                     "FROM registration_recovery_evidence e JOIN registration_recoveries r "
                     "ON r.evidence_id=e.id WHERE e.managed_cluster_id='"+cluster_id+"'::uuid "
                     "AND e.new_registration_id='"+replacement_id+"'::uuid AND r.state='Applied'")
            identity_rows = postgres_query(env['DATABASE_URL'], query)
            if (identity_rows.count('active:'+replacement_id) != 1
                    or 'active:'+cluster_id in identity_rows
                    or 'applied:'+cluster_id+':'+replacement_id not in identity_rows):
                raise RuntimeError('database does not show replacement as sole active registration with retired identity preserved in recovery evidence')
            if agent_can('create', 'nodemaintenances.operations.kordex.local'):
                raise RuntimeError('maintenance-disabled replacement gained execution permission during recovery')
            agent_runtime_env = dict(agent_env, KORDEX_CLUSTER_ID=replacement_id,
                KORDEX_MANAGED_CLUSTER_ID=cluster_id, KORDEX_ENABLE_MAINTENANCE='false')
            transferred_connection = json.loads(k('-n', namespace, 'get', 'lease',
                'kordex-hub-connection', '-o', 'json'))
            connection_identity = (
                transferred_connection['metadata'].get('uid'),
                transferred_connection.get('spec', {}).get('holderIdentity'),
                transferred_connection['metadata'].get('annotations', {}).get(
                    'operations.kordex.local/cluster-uid'),
                transferred_connection['metadata'].get('annotations', {}).get(
                    'operations.kordex.local/fencing-generation'),
            )
            print('Authorized Kubernetes recovery passed: two distinct OIDC subjects, operator-signed Lease CAS receipt, fencing generation 1, database completion, replacement active, and old registration absent from active authority.', flush=True)
        helm_agent_release('smoke', True)
        print('Registration recovery smoke passed: maintenance-disabled Helm RBAC, signed replacement evidence, preserved permanent identity and Lease, pending approval, and safe return to the old registration after cancellation.')

        # Capture the operator-initialized holder. The real agent process below
        # uses this ServiceAccount token and its normal client-go Update path
        # to prove that same-holder renewal passes API-server admission.
        lease_before_agent = json.loads(k('-n', namespace, 'get', 'lease', 'kordex-hub-connection', '-o', 'json'))
        forged_operator = subprocess.run([kubectl, '--kubeconfig', str(agent_config),
            '--as=system:serviceaccount:'+namespace+':smoke-operator', '-n', namespace,
            'get', 'lease', 'kordex-hub-connection'], text=True,
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, check=False)
        if forged_operator.returncode == 0 or 'impersonat' not in forged_operator.stdout.lower():
            raise RuntimeError('agent credentials unexpectedly impersonated the operator ServiceAccount')

        agent_runtime_env = dict(agent_runtime_env, KORDEX_ENABLE_MAINTENANCE='true')
        start(os.environ['KORDEX_AGENT_BINARY'], agent_runtime_env, 'agent', directory)
        inventory_path = prefix+'/clusters/'+cluster_id+'/nodes'
        def ready_workers():
            items = call('GET', inventory_path)['items']
            ready = [n for n in items if not n['controlPlane'] and n['ready']]
            return (items, ready) if len(ready) >= 2 else None
        nodes, workers = wait_for(ready_workers)
        management_pods = json.loads(k('-n', namespace, 'get', 'pods', '-o', 'json'))['items']
        active_management_nodes = {
            pod.get('spec', {}).get('nodeName') for pod in management_pods
            if pod.get('spec', {}).get('nodeName')
            and pod.get('status', {}).get('phase') not in ('Succeeded', 'Failed')
            and not pod.get('metadata', {}).get('deletionTimestamp')
        }
        pdb_targets = [worker for worker in workers if worker['name'] not in active_management_nodes]
        if not pdb_targets:
            raise RuntimeError('PDB fixture has no worker outside active management workload placement')
        target = pdb_targets[0]
        management_targets = [worker for worker in workers if worker['name'] != target['name']]
        if not management_targets:
            raise RuntimeError('management workload protection fixture requires a second worker')
        management_target = next(
            (worker for worker in management_targets if worker['name'] in active_management_nodes),
            management_targets[0],
        )
        before_renewal = datetime.datetime.fromisoformat(
            lease_before_agent['spec']['renewTime'].replace('Z', '+00:00'))
        def agent_renewed_connection_lease():
            current = json.loads(k('-n', namespace, 'get', 'lease', 'kordex-hub-connection', '-o', 'json'))
            spec = current.get('spec', {})
            if not lease_holder_matches_registration(current, active_registration_id) or not spec.get('renewTime'):
                return None
            renewal = datetime.datetime.fromisoformat(spec['renewTime'].replace('Z', '+00:00'))
            return current if renewal > before_renewal else None
        wait_for(agent_renewed_connection_lease)
        forged_lease = json.loads(k('--kubeconfig', str(agent_config), '-n', namespace,
            'get', 'lease', 'kordex-hub-connection', '-o', 'json'))
        forged_lease['spec']['holderIdentity'] = '22222222-2222-4222-8222-222222222222'
        forged = subprocess.run([kubectl, '--kubeconfig', str(agent_config), '-n', namespace,
            'replace', '-f', '-'], input=json.dumps(forged_lease), text=True,
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, check=False)
        if forged.returncode == 0 or 'admission webhook' not in forged.stdout:
            raise RuntimeError('real API server did not reject agent holder mutation at admission')
        k('label', 'node', target['name'], 'operations.kordex.local/maintenance=stateless', '--overwrite')
        apply({'apiVersion': 'operations.kordex.local/v1alpha1', 'kind': 'MaintenancePolicy',
            'metadata': {'name': 'safe-workers', 'namespace': namespace},
            'spec': {'allowedActions': ['ValidateOnly', 'DrainAndVerify'],
                     'nodeSelector': {'matchLabels': {'operations.kordex.local/maintenance': 'stateless'}},
                     'recoverySeconds': 10, 'gracePeriodSeconds': 30}})
        policy = json.loads(k('-n', namespace, 'get', 'maintenancepolicy', 'safe-workers', '-o', 'json'))
        policies_path = prefix+'/clusters/'+cluster_id+'/maintenance-policies'
        def policy_admission_ready():
            catalog = call('GET', policies_path)
            capabilities = catalog.get('operatorCapabilities') or {}
            entry = next((item for item in catalog.get('items', [])
                          if item.get('policy', {}).get('name') == policy['metadata']['name']), None)
            return (catalog if catalog.get('fresh') is True
                    and capabilities.get('nodeMaintenance') is True
                    and entry is not None
                    and entry.get('policy', {}).get('uid') == policy['metadata']['uid']
                    and entry.get('policy', {}).get('generation') == policy['metadata']['generation']
                    and not entry.get('suspended', True)
                    and {'ValidateOnly', 'DrainAndVerify'} <= set(entry.get('allowedActions', []))
                    else None)
        wait_for(policy_admission_ready)

        operations_path = prefix+'/clusters/'+cluster_id+'/operations'


        labels = {'app': namespace}
        apply({'apiVersion': 'apps/v1', 'kind': 'Deployment', 'metadata': {'name': 'web', 'namespace': workloads},
            'spec': {'replicas': 2, 'selector': {'matchLabels': labels}, 'template': {
                'metadata': {'labels': labels}, 'spec': {
                    'affinity': {'nodeAffinity': {'preferredDuringSchedulingIgnoredDuringExecution': [
                        {'weight': 100, 'preference': {'matchExpressions': [
                            {'key': 'kubernetes.io/hostname', 'operator': 'In', 'values': [target['name']]}]}}]}},
                    'containers': [{'name': 'web', 'image': 'registry.k8s.io/pause:3.10.1',
                                    'resources': {'requests': {'cpu': '10m', 'memory': '16Mi'}}}]}}}})
        k('-n', workloads, 'rollout', 'status', 'deployment/web', '--timeout=120s')
        original = json.loads(k('-n', workloads, 'get', 'pods', '-o', 'json'))['items']
        target_uids = {p['metadata']['uid'] for p in original if p['spec']['nodeName'] == target['name']}
        assert target_uids, 'fixture has no workload on the maintenance node'
        apply({'apiVersion': 'policy/v1', 'kind': 'PodDisruptionBudget',
            'metadata': {'namespace': workloads, 'name': 'web'},
            'spec': {'minAvailable': 2, 'selector': {'matchLabels': labels}}})
        pdb = wait_for(lambda: (budget if (budget := json.loads(k('-n', workloads, 'get', 'pdb', 'web', '-o', 'json')))
            .get('status', {}).get('currentHealthy') == 2
            and budget['status'].get('desiredHealthy') == 2
            and budget['status'].get('disruptionsAllowed') == 0 else None))
        assert pdb['status']['disruptionsAllowed'] == 0
        management_now = json.loads(k('-n', namespace, 'get', 'pods', '-o', 'json'))['items']
        assert not any(pod.get('spec', {}).get('nodeName') == target['name']
                       and pod.get('status', {}).get('phase') not in ('Succeeded', 'Failed')
                       and not pod.get('metadata', {}).get('deletionTimestamp')
                       for pod in management_now), 'PDB target has a protected management workload'
        request = {'operationId': str(uuid.uuid4()), 'nodeName': target['name'],
                   'nodeUid': target['uid'], 'action': 'DrainAndVerify',
                   'policy': {'name': policy['metadata']['name'], 'uid': policy['metadata']['uid'],
                              'generation': policy['metadata']['generation']}}
        issued = call('POST', operations_path, request)
        name = 'op-'+request['operationId']
        def observed():
            return next((op for op in call('GET', operations_path)['items'] if op['id']==request['operationId']), None)
        blocked = wait_for(lambda: (op if (op := observed()) and op['phase']=='Blocked' else None))
        assert blocked['status']['reason'] == 'PDBBlocked', blocked['status']
        node = json.loads(k('get', 'node', target['name'], '-o', 'json'))
        assert not node['spec'].get('unschedulable', False), 'PDB-blocked operation cordoned the node'
        k('-n', workloads, 'patch', 'pdb', 'web', '--type=merge', '-p', '{"spec":{"minAvailable":1}}')
        wait_for(lambda: json.loads(k('get', 'node', target['name'], '-o', 'json'))['spec'].get('unschedulable', False))
        stop_operator()
        start_operator()
        completed = wait_for(lambda: (op if (op := observed()) and op['phase']=='Succeeded' else None))
        k('-n', workloads, 'rollout', 'status', 'deployment/web', '--timeout=60s')
        node = json.loads(k('get', 'node', target['name'], '-o', 'json'))
        assert not node['spec'].get('unschedulable', False)
        assert 'operations.kordex.local/cordon-owner' not in node['metadata'].get('annotations', {})
        remaining = json.loads(k('-n', workloads, 'get', 'pods', '-o', 'json'))['items']
        assert not target_uids.intersection(p['metadata']['uid'] for p in remaining), 'workload was not evicted'
        events = completed['status']['events']
        assert completed['sequence'] == len(events)
        expected_phases = {'Blocked', 'Cordoning', 'Draining', 'VerifyingNode',
                           'VerifyingWorkloads', 'Uncordoning', 'Succeeded'}
        assert expected_phases <= {e['phase'] for e in events}
        audit_page_size = 5
        def fetch_operation_audit():
            entries = []
            offset = 0
            previous_id = 0
            pages = 0
            state = {'pageSize': audit_page_size, 'pageCount': 0, 'rowCount': 0,
                     'ascendingIds': True, 'complete': False, 'nonExactSearchMatches': 0,
                     'nonExactRows': []}
            while pages < 100:
                try:
                    query = urllib.parse.urlencode({
                        'search': request['operationId'], 'order': 'asc',
                        'limit': audit_page_size, 'offset': offset,
                    })
                    response = call('GET', prefix+'/audit?'+query)
                except Exception as error:
                    state.update({'errorType': type(error).__name__,
                                  'error': redact_diagnostic_text(str(error))[:500]})
                    break
                if not isinstance(response, dict):
                    state['error'] = 'invalid_audit_page_response'
                    break
                page = response.get('items', [])
                pages += 1
                state['pageCount'] = pages
                if (response.get('limit') != audit_page_size or response.get('offset') != offset
                        or not isinstance(page, list)):
                    state['error'] = 'inconsistent_pagination_metadata'
                    break
                entries.extend(page)
                state['rowCount'] = len(entries)
                invalid_cursor = False
                for entry in page:
                    if not isinstance(entry, dict):
                        state['error'] = 'non_object_audit_row'
                        invalid_cursor = True
                        break
                    event_id = entry.get('id')
                    if not isinstance(event_id, int) or event_id <= previous_id:
                        state['ascendingIds'] = False
                        state['error'] = 'non_ascending_or_invalid_audit_id'
                        invalid_cursor = True
                        break
                    previous_id = event_id
                    if entry.get('resourceId') != request['operationId']:
                        state['nonExactSearchMatches'] += 1
                        if len(state['nonExactRows']) < 16:
                            state['nonExactRows'].append({
                                'eventId': event_id, 'action': entry.get('action'),
                                'resourceId': entry.get('resourceId'),
                            })
                if invalid_cursor:
                    break
                if len(page) < audit_page_size:
                    state['complete'] = True
                    return entries, state
                offset += len(page)
            if not state.get('error'):
                state['error'] = 'pagination_page_limit_exceeded'
            return entries, state

        def verify_organization_audit_chain():
            try:
                bundle = call('GET', prefix+'/audit/export')
                through_id = bundle.get('throughEventId')
                if (bundle.get('organizationId') != org['id'] or not isinstance(through_id, int)
                        or through_id < 1):
                    return {'verified': False, 'reason': 'invalid_export_scope_or_checkpoint'}
                verifier = subprocess.run(
                    [str(root/'bin/kordex-audit-verify'), '-bundle', '-trust-bundle',
                     str(audit_public), '-through-id', str(through_id)],
                    input=json.dumps(bundle), text=True, stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE, check=False, timeout=30)
                verifier_output = (verifier.stdout if verifier.returncode == 0
                                   else verifier.stderr).strip()[:500]
                chain_count_match = re.search(
                    r'^Verified (\d+) hash-chained audit records;', verifier_output)
                chained_record_count = (int(chain_count_match.group(1))
                                        if chain_count_match else None)
                all_records_chained = (
                    isinstance(bundle.get('recordCount'), int)
                    and chained_record_count == bundle.get('recordCount'))
                summary = {
                    'verified': verifier.returncode == 0 and all_records_chained,
                    'throughEventId': through_id,
                    'recordCount': bundle.get('recordCount'),
                    'chainedRecordCount': chained_record_count,
                    'allRecordsHashChained': all_records_chained,
                    'recordsSha256': bundle.get('recordsSha256'),
                    'verificationOutput': verifier_output,
                }
                return summary
            except Exception as error:
                return {'verified': False,
                        'error': redact_diagnostic_text(str(error))[:500]}

        def persist_audit_diagnostics(diagnostics):
            safe_text = redact_diagnostic_text(json.dumps(
                diagnostics, sort_keys=True, separators=(',', ':')))
            if len(safe_text) > 24_000:
                safe_text = safe_text[:23_900] + '[truncated]'
            print('Maintenance audit verification evidence: '+safe_text, flush=True)
            evidence_root = Path(os.environ.get(
                'KORDEX_SMOKE_EVIDENCE_DIR', tempfile.gettempdir()+'/kordex-maintenance-smoke-evidence'))
            try:
                evidence_root.mkdir(mode=0o700, parents=True, exist_ok=True)
                evidence_root.chmod(0o700)
                evidence_file = evidence_root/'maintenance-audit-verification.json'
                temporary_file = evidence_root/'.maintenance-audit-verification.json.tmp'
                temporary_file.write_text(safe_text+'\n', encoding='utf-8')
                temporary_file.chmod(0o600)
                os.replace(temporary_file, evidence_file)
                evidence_file.chmod(0o600)
            except OSError as error:
                print('Could not persist sanitized maintenance audit evidence: '+type(error).__name__,
                      flush=True)

        audit_entries, audit_pagination = fetch_operation_audit()
        audit_report = maintenance_audit_match_report(
            audit_entries, request['operationId'], events)
        chain_before_retry = verify_organization_audit_chain()
        audit_diagnostics = {
            'operationId': request['operationId'],
            'pagination': audit_pagination,
            'correlation': audit_report,
            'organizationChain': chain_before_retry,
        }
        if (not audit_pagination['complete'] or not audit_pagination['ascendingIds']
                or audit_pagination['nonExactSearchMatches'] != 0
                or not audit_report['passed'] or not chain_before_retry.get('verified')):
            persist_audit_diagnostics(audit_diagnostics)
            raise RuntimeError('maintenance audit rows do not match durable operation events or the verified organization chain')
        audit_identity = maintenance_audit_identity(audit_entries, request['operationId'])
        again = call('POST', operations_path, request)
        assert again['phase']=='Succeeded' and again['command']==issued['command'], 'retry reissued an operation'
        repeated_audit, repeated_pagination = fetch_operation_audit()
        audit_unchanged = maintenance_audit_unchanged(
            audit_entries, repeated_audit, request['operationId'])
        repeated_pagination_valid = (
            repeated_pagination['complete'] and repeated_pagination['ascendingIds']
            and repeated_pagination['nonExactSearchMatches'] == 0)
        chain_after_retry = verify_organization_audit_chain()
        export_checkpoint_unchanged = all(
            chain_before_retry.get(key) == chain_after_retry.get(key)
            for key in ('throughEventId', 'recordCount', 'recordsSha256'))
        audit_diagnostics.update({
            'paginationAfterRetry': repeated_pagination,
            'paginationAfterRetryValid': repeated_pagination_valid,
            'auditIdentityUnchangedAfterRetry': audit_unchanged,
            'organizationChainAfterRetry': chain_after_retry,
            'organizationExportUnchangedAfterRetry': export_checkpoint_unchanged,
        })
        if (not repeated_pagination_valid or not audit_unchanged
                or not chain_after_retry.get('verified')
                or not export_checkpoint_unchanged):
            persist_audit_diagnostics(audit_diagnostics)
            raise RuntimeError('idempotent maintenance retry changed durable audit evidence')
        persist_audit_diagnostics(audit_diagnostics)
        # Phase 4: real outbound agent target operations (one cluster),
        # durable staged progress, paused admission, two schedulers and signed cancellation.
        management_pods = json.loads(k('-n', namespace, 'get', 'pods', '-o', 'json'))['items']
        management_nodes = {pod.get('spec', {}).get('nodeName') for pod in management_pods
            if pod.get('spec', {}).get('nodeName')
            and pod.get('status', {}).get('phase') not in ('Succeeded', 'Failed')
            and not pod.get('metadata', {}).get('deletionTimestamp')}
        campaign_workers = [worker for worker in workers if worker['name'] not in management_nodes]
        if not campaign_workers:
            raise RuntimeError('campaign fixture has no worker outside management workload placement')
        campaign_node_names = {worker['name'] for worker in campaign_workers}
        campaign_label_key = 'operations.kordex.local/qualification-scope'
        campaign_label_value = uuid.uuid4().hex[:12]
        for worker in campaign_workers:
            k('label', 'node', worker['name'], campaign_label_key+'=observe-'+campaign_label_value, '--overwrite')
        def wait_for_inventory_label(value):
            def observed_inventory():
                observed_at = datetime.datetime.now(datetime.timezone.utc)
                items = call('GET', inventory_path)['items']
                if not inventory_label_matches_nodes(items, campaign_node_names, campaign_label_key, value):
                    return None
                kube_nodes = json.loads(k('get', 'nodes', '-o', 'json'))['items']
                kube_by_name = {node['metadata']['name']: node for node in kube_nodes}
                lease = json.loads(k('-n', namespace, 'get', 'lease', 'kordex-hub-connection', '-o', 'json'))
                lease_metadata = lease.get('metadata', {})
                annotations = lease_metadata.get('annotations', {})
                trace = {
                    'clusterId': cluster_id,
                    'registrationId': active_registration_id,
                    'agentKeyId': old_state.get('keyId'),
                    'kubernetesClusterUid': cluster_uid,
                    'observedAt': observed_at.isoformat(),
                    'inventoryGeneration': 'persisted in database snapshot; not exposed by node API',
                    'labelKey': campaign_label_key,
                    'labelValue': value,
                    'lease': {
                        'holderIdentity': lease.get('spec', {}).get('holderIdentity'),
                        'resourceVersion': lease_metadata.get('resourceVersion'),
                        'fencingGeneration': annotations.get('operations.kordex.local/fencing-generation'),
                    },
                    'nodes': [{
                        'name': name,
                        'uid': next(node['uid'] for node in items if node['name'] == name),
                        'kubernetesResourceVersion': kube_by_name[name]['metadata'].get('resourceVersion'),
                        'kubernetesLabels': kube_by_name[name]['metadata'].get('labels', {}),
                        'managementApiLabels': next(node.get('labels', {}) for node in items if node['name'] == name),
                    } for name in sorted(campaign_node_names)],
                }
                print('Node inventory propagation evidence: '+json.dumps(trace, sort_keys=True), flush=True)
                return items
            return wait_for(observed_inventory)

        wait_for_inventory_label('observe-'+campaign_label_value)
        for worker in campaign_workers:
            k('label', 'node', worker['name'], campaign_label_key+'=campaign-'+campaign_label_value, '--overwrite')
        wait_for_inventory_label('campaign-'+campaign_label_value)
        now = datetime.datetime.now(datetime.timezone.utc)
        campaign_spec = {'name': 'kind-validate-campaign', 'action': 'ValidateOnly',
            'approvalMode': 'None', 'selection': {'clusterIds': [cluster_id],
                 'nodeSelector': campaign_label_key+'=campaign-'+campaign_label_value},
            'policies': [{'clusterId': cluster_id, 'policy': request['policy']}],
            'windows': [{'start': (now-datetime.timedelta(minutes=1)).isoformat(),
                         'end': (now+datetime.timedelta(hours=1)).isoformat(), 'timeZone': 'UTC'}]}
        campaigns_path = prefix+'/campaigns'
        campaign = call('POST', campaigns_path, {'id': str(uuid.uuid4()), 'spec': campaign_spec})
        campaign_path = campaigns_path+'/'+campaign['id']
        validate_lease_before = json.loads(k('-n', namespace, 'get', 'lease',
            'kordex-hub-connection', '-o', 'json'))
        validate_node_state_before = {node['metadata']['name']: (node['metadata']['uid'],
            node.get('spec', {}).get('unschedulable', False))
            for node in json.loads(k('get', 'nodes', '-o', 'json'))['items']}
        campaign = call('POST', campaign_path+'/start', {'revision': campaign['revision']})
        campaign = call('POST', campaign_path+'/pause', {'revision': campaign['revision']})
        scheduler_env = dict(env, KORDEX_SCHEDULER_HEALTH_ADDR=local_listener_address(),
            KORDEX_SCHEDULER_METRICS_ADDR=local_listener_address())
        scheduler2_env = dict(env, KORDEX_SCHEDULER_HEALTH_ADDR=local_listener_address(),
            KORDEX_SCHEDULER_METRICS_ADDR=local_listener_address())
        scheduler = start(os.environ['KORDEX_SCHEDULER_BINARY'], scheduler_env, 'scheduler', directory)
        scheduler2 = start(os.environ['KORDEX_SCHEDULER_BINARY'], scheduler2_env, 'scheduler-2', directory)
        time.sleep(1)
        assert call('GET', campaign_path)['phase']=='Paused'
        assert all(t['attempts']==0 for t in call('GET', campaign_path+'/targets')['items'])
        campaign = call('POST', campaign_path+'/resume', {'revision': campaign['revision']})
        wait_for(lambda: any(t['attempts']>0 for t in call('GET', campaign_path+'/targets')['items']))
        stop(scheduler)  # Remaining replica must complete the persisted campaign.
        finished_campaign = wait_for(lambda: (c if (c := call('GET', campaign_path))['phase']=='Succeeded' else None))
        assert finished_campaign['progress']['succeeded']==len(campaign_workers), finished_campaign
        validate_targets = call('GET', campaign_path+'/targets')['items']
        if len(validate_targets) != len(campaign_workers) or any(target.get('state') != 'Succeeded' for target in validate_targets):
            raise RuntimeError('signed ValidateOnly campaign did not validate each selected node successfully')
        validate_lease_after = json.loads(k('-n', namespace, 'get', 'lease',
            'kordex-hub-connection', '-o', 'json'))
        validate_node_state_after = {node['metadata']['name']: (node['metadata']['uid'],
            node.get('spec', {}).get('unschedulable', False))
            for node in json.loads(k('get', 'nodes', '-o', 'json'))['items']}
        if (validate_lease_after.get('spec', {}).get('holderIdentity') != validate_lease_before.get('spec', {}).get('holderIdentity')
                or validate_lease_after.get('metadata', {}).get('annotations', {}).get('operations.kordex.local/fencing-generation')
                    != validate_lease_before.get('metadata', {}).get('annotations', {}).get('operations.kordex.local/fencing-generation')
                or validate_node_state_after != validate_node_state_before):
            raise RuntimeError('signed ValidateOnly mutated the connection Lease or Kubernetes node schedulability')
        if len(campaign_workers) >= 3:
            assert any(e['kind']=='stage_advanced' for e in call('GET', campaign_path+'/events')['items'])
        stop_operator()
        campaign_spec['name']='kind-cancel-campaign'
        campaign = call('POST', campaigns_path, {'id': str(uuid.uuid4()), 'spec': campaign_spec})
        cancel_path = campaigns_path+'/'+campaign['id']
        campaign = call('POST', cancel_path+'/start', {'revision': campaign['revision']})
        def offered_cancel_operation():
            return next((op for op in call('GET', operations_path)['items']
                         if op.get('campaignId')==campaign['id'] and op['deliveredAt']), None)
        offered = wait_for(offered_cancel_operation)
        def local_cancel_operation():
            try:
                return json.loads(k('-n', namespace, 'get', 'nodemaintenance',
                                    'op-'+offered['id'], '-o', 'json'))
            except RuntimeError as error:
                # Hub deliveredAt means the Agent received the command response;
                # it does not prove the Agent has applied the NodeMaintenance CR
                # yet. Wait for that concrete cluster-side boundary before
                # testing cancellation of already-delivered work.
                if 'not found' in str(error).lower():
                    return None
                raise
        applied_cancel_operation = wait_for(local_cancel_operation)
        if applied_cancel_operation.get('metadata', {}).get('annotations', {}).get(
                'operations.kordex.local/cancellation'):
            raise RuntimeError('newly delivered NodeMaintenance already has cancellation evidence')
        def request_cancel():
            current = call('GET', cancel_path)
            try:
                return call('POST', cancel_path+'/cancel', {'revision': current['revision']})
            except APIError as error:
                if error.status==409:
                    return None
                raise
        cancelled = wait_for(request_cancel)
        assert cancelled['phase']=='Cancelling', 'offered work was released without local acknowledgment'
        wait_for(lambda: (obj if (obj := local_cancel_operation())
            and obj.get('metadata', {}).get('annotations', {}).get(
                'operations.kordex.local/cancellation') else None))
        start_operator()
        wait_for(lambda: call('GET', cancel_path)['phase']=='Cancelled')
        cancelled_operation = next(op for op in call('GET', operations_path)['items'] if op['id']==offered['id'])
        assert cancelled_operation['phase']=='Cancelled'
        assert all(not json.loads(k('get', 'node', n['name'], '-o', 'json'))['spec'].get('unschedulable', False) for n in workers)
        print('Campaign smoke passed: target execution, pause/resume, two schedulers, worker shutdown, signed withdrawal, operator Pod restart, verified cancellation.')
        for worker in campaign_workers:
            k('label', 'node', worker['name'], campaign_label_key+'-', '--overwrite')
        def wait_for_inventory_marker_removal():
            items = call('GET', inventory_path)['items']
            return items if inventory_label_absent(items, campaign_label_key) else None
        wait_for(wait_for_inventory_marker_removal)
        original_cr = json.loads(k('-n', namespace, 'get', 'nodemaintenance', name, '-o', 'json'))
        wait_for(lambda: not json.loads(k('-n', namespace, 'get', 'nodemaintenance', name, '-o', 'json'))['metadata'].get('finalizers'))
        k('-n', namespace, 'delete', 'nodemaintenance', name, '--wait=true')
        apply({'apiVersion': 'operations.kordex.local/v1alpha1', 'kind': 'NodeMaintenance',
               'metadata': {'name': name, 'namespace': namespace}, 'spec': original_cr['spec']})
        rejected = wait_for(lambda: (m if (m := json.loads(k('-n', namespace, 'get', 'nodemaintenance', name, '-o', 'json'))).get('status', {}).get('reason')=='DuplicateOperation' else None))
        assert rejected['status']['phase']=='Failed'
        # Keep the independent management-workload case last. Its durable
        # operation stays bound to the safe-workers policy until cluster teardown,
        # so policy/label cleanup cannot invalidate the blocked operation or
        # interfere with the PDB and campaign cases above.
        k('label', 'node', management_target['name'],
          'operations.kordex.local/maintenance=stateless', '--overwrite')
        wait_for(lambda: next((node for node in call('GET', inventory_path)['items']
            if node.get('name') == management_target['name']
            and node.get('labels', {}).get('operations.kordex.local/maintenance') == 'stateless'), None))
        management_pod = {
            'apiVersion': 'v1', 'kind': 'Pod',
            'metadata': {'name': 'management-protection-probe', 'namespace': namespace},
            'spec': {'nodeName': management_target['name'], 'automountServiceAccountToken': False,
                     'containers': [{'name': 'probe', 'image': 'registry.k8s.io/pause:3.10.1',
                                     'resources': {'requests': {'cpu': '1m', 'memory': '4Mi'}}}]},
        }
        apply(management_pod)
        wait_for(lambda: (pod if (pod := json.loads(k('-n', namespace, 'get', 'pod',
            'management-protection-probe', '-o', 'json'))).get('status', {}).get('phase') == 'Running' else None))
        protected_workloads_path = prefix+'/clusters/'+cluster_id+'/workloads/pods'
        def management_probe_in_fresh_inventory():
            # The workload API defaults to active-issue pods; this healthy
            # probe has no active issues and must be included explicitly.
            snapshot = call('GET', protected_workloads_path+'?namespace='+urllib.parse.quote(namespace)
                            +'&issueState=All')
            probe = next((pod for pod in snapshot.get('items', [])
                if pod.get('namespace') == namespace and pod.get('name') == 'management-protection-probe'
                and pod.get('nodeName') == management_target['name'] and pod.get('phase') == 'Running'
                and not pod.get('deletionAt')), None)
            return snapshot if snapshot.get('fresh') is True and snapshot.get('complete') is True and probe else None
        wait_for(management_probe_in_fresh_inventory)
        management_request = {'operationId': str(uuid.uuid4()), 'nodeName': management_target['name'],
                              'nodeUid': management_target['uid'], 'action': 'DrainAndVerify',
                              'policy': {'name': policy['metadata']['name'], 'uid': policy['metadata']['uid'],
                                         'generation': policy['metadata']['generation']}}
        call('POST', operations_path, management_request)
        def observed_management_block():
            return next((op for op in call('GET', operations_path)['items']
                         if op['id'] == management_request['operationId']), None)
        management_block = wait_for(lambda: (op if (op := observed_management_block())
            and op['phase'] == 'Blocked' else None))
        assert management_block['status']['reason'] == 'ManagementWorkloadOnTarget', management_block['status']
        guarded_node = json.loads(k('get', 'node', management_target['name'], '-o', 'json'))
        assert not guarded_node['spec'].get('unschedulable', False), 'management-workload block cordoned the node'
        k('-n', namespace, 'delete', 'pod', 'management-protection-probe', '--wait=true')
        print('Maintenance smoke passed: real chart RBAC, API-server Lease admission, PDB block, signed delivery, eviction, operator Pod restart, workload recovery, uncordon, durable replay rejection.')
    except Exception as error:
        primary_error = error
        for log in logs:
            log.flush()
            log.seek(0)
            print('\n'.join(log.read().splitlines()[-12:]))
        print_operator_diagnostics()
        raise
    finally:
        projection_stop.set()
        if projection_thread is not None:
            projection_thread.join(timeout=2)
        cleanup_errors = []
        for process in list(reversed(processes)):
            if process.poll() is None:
                try:
                    stop(process)
                except Exception as error:
                    cleanup_errors.append(error)
            else:
                processes.remove(process)
        if cleanup_errors and primary_error is not None:
            summary = '; '.join(str(error) for error in cleanup_errors)
            print(f'Process cleanup also failed after the smoke failure: {summary}')
        retained_secret_snapshots = {}
        for release in authorization_profile_releases:
            secret_name = release+'-agent-identity'
            result = subprocess.run([kubectl, '-n', namespace, 'get', 'secret', secret_name, '-o', 'json'],
                text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False)
            if result.returncode == 0:
                secret = json.loads(result.stdout)
                retained_secret_snapshots[secret_name] = (
                    secret.get('metadata', {}).get('uid'),
                    secret.get('data', {}).get('state.json'),
                )
            elif 'not found' not in result.stderr.lower():
                cleanup_errors.append(RuntimeError('could not verify retained identity Secret before Helm uninstall'))
        for release in reversed(authorization_profile_releases):
            result = subprocess.run([helm, 'uninstall', release, '--namespace', namespace,
                                     '--wait', '--timeout', '180s'], text=True,
                stdout=subprocess.PIPE, stderr=subprocess.STDOUT, check=False)
            if result.returncode != 0:
                cleanup_errors.append(RuntimeError(
                    'could not safely uninstall temporary Helm release '+release+': '+result.stdout[-1200:]))
        for secret_name, expected_identity in retained_secret_snapshots.items():
            result = subprocess.run([kubectl, '-n', namespace, 'get', 'secret', secret_name, '-o', 'json'],
                text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False)
            if result.returncode != 0:
                cleanup_errors.append(RuntimeError('Helm uninstall removed retained identity Secret '+secret_name))
                continue
            secret = json.loads(result.stdout)
            observed_identity = (
                secret.get('metadata', {}).get('uid'),
                secret.get('data', {}).get('state.json'),
            )
            if observed_identity != expected_identity:
                cleanup_errors.append(RuntimeError('Helm uninstall changed retained identity Secret '+secret_name))
        if 'connection_identity' in locals():
            try:
                lease = json.loads(k('-n', namespace, 'get', 'lease',
                    'kordex-hub-connection', '-o', 'json'))
                retained_identity = (
                    lease['metadata']['uid'],
                    lease.get('spec', {}).get('holderIdentity'),
                    lease['metadata'].get('annotations', {}).get(
                        'operations.kordex.local/cluster-uid'),
                    lease['metadata'].get('annotations', {}).get(
                        'operations.kordex.local/fencing-generation'),
                )
                if retained_identity != connection_identity:
                    raise RuntimeError('Helm uninstall changed protected connection Lease identity')
            except Exception as error:
                cleanup_errors.append(error)
        if cleanup_errors:
            summary = '; '.join(str(error) for error in cleanup_errors)
            if primary_error is not None:
                print(f'Helm cleanup or protected Lease verification also failed: {summary}')
            else:
                raise cleanup_errors[0]
        for log in logs:
            log.close()
